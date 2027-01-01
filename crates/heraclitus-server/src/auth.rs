use crate::engine::registo::Registo;
use heraclitus_core::config::{BANCO_PRINCIPAL, TODOS_OS_BANCOS};
use heraclitus_core::{
    AccessCredential, AccessRole, AccessScope, HeraclitusConfig, HeraclitusError,
};
use std::sync::{Arc, RwLock};
use tokio::sync::watch;
use tonic::{Request, Status};

#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub roles: Arc<Vec<AccessRole>>,
    /// BLAKE3 do token com que entrou, para se saber se ainda vale numa ligação
    /// longa. `None` quando não houve credencial.
    pub credencial: Option<[u8; 32]>,
    /// Vazio = sem limite além do papel (ver `crate::alcance`).
    pub scopes: Arc<Vec<AccessScope>>,
    /// Os bancos em que entra. Vazio é só o principal.
    pub databases: Arc<Vec<String>>,
}

impl Principal {
    pub fn allows(&self, required: AccessRole) -> bool {
        self.roles.iter().any(|role| role.allows(required))
    }

    pub fn entra_em(&self, banco: &str) -> bool {
        if self.databases.is_empty() {
            return banco == BANCO_PRINCIPAL;
        }
        self.databases
            .iter()
            .any(|b| b == TODOS_OS_BANCOS || b == banco)
    }

    /// O banco de um pedido que não diz qual quer: o único em que a credencial entra,
    /// ou o principal.
    pub fn banco_por_omissao(&self) -> &str {
        match &self.databases[..] {
            [so] if so != TODOS_OS_BANCOS => so,
            _ => BANCO_PRINCIPAL,
        }
    }

    /// Pode criar e suspender bancos e utilizadores.
    pub fn administra_o_servidor(&self) -> bool {
        self.allows(AccessRole::Admin) && self.databases.iter().any(|b| b == TODOS_OS_BANCOS)
    }
}

type Credenciais = Arc<Vec<(Principal, [u8; 32])>>;

/// Quem pode entrar. Uma credencial vem da configuração, do ficheiro de credenciais ou
/// do registo de utilizadores, e as duas últimas mudam com o servidor ligado.
///
/// Todos os bancos partilham as mesmas; cada um tem o seu [`Self::do_banco`], que só
/// reconhece as que lá entram.
pub struct Authenticator {
    geral: Arc<Geral>,
    banco: Option<Arc<str>>,
    /// `true` quando o banco vai sair do ar: quem ainda lá está tem de sair.
    fechado: watch::Sender<bool>,
}

struct Geral {
    credentials: RwLock<Credenciais>,
    /// As que não mudam sem reiniciar: o `auth_token`.
    fixas: Vec<(Principal, [u8; 32])>,
    da_configuracao: RwLock<Vec<AccessCredential>>,
    do_registo: RwLock<Vec<AccessCredential>>,
    auth_required: bool,
    com_papeis: bool,
}

fn trancar<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

impl Geral {
    /// Troca uma das listas e refaz o conjunto. Se não ficar válido, nada muda.
    fn trocar(
        &self,
        qual: &RwLock<Vec<AccessCredential>>,
        novas: &[AccessCredential],
    ) -> Result<(), HeraclitusError> {
        // Sempre pela mesma ordem, para duas trocas ao mesmo tempo não se perderem.
        let mut credentials = trancar(&self.credentials);
        let antigas = std::mem::replace(&mut *trancar(qual), novas.to_vec());
        match self.juntar() {
            Ok(todas) => {
                *credentials = Arc::new(todas);
                Ok(())
            }
            Err(e) => {
                *trancar(qual) = antigas;
                Err(e)
            }
        }
    }

    fn juntar(&self) -> Result<Vec<(Principal, [u8; 32])>, HeraclitusError> {
        let ler =
            |l: &RwLock<Vec<AccessCredential>>| l.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut todas = ler(&self.da_configuracao);
        todas.extend(ler(&self.do_registo));
        heraclitus_core::config::validar_credenciais(&todas)?;
        let mut credentials = descodificar(&todas)?;
        credentials.extend(self.fixas.iter().cloned());
        Ok(credentials)
    }
}

impl Authenticator {
    pub fn from_config(config: &HeraclitusConfig) -> Result<Self, HeraclitusError> {
        Self::com_utilizadores(config, &Default::default())
    }

    /// Com os utilizadores que já estão no registo do banco principal.
    pub fn com_utilizadores(
        config: &HeraclitusConfig,
        registo: &Registo,
    ) -> Result<Self, HeraclitusError> {
        let mut fixas = Vec::new();
        if let Some(token) = &config.auth_token {
            let digest = *blake3::hash(token.as_bytes()).as_bytes();
            fixas.push((
                Principal {
                    name: "legacy-admin".into(),
                    roles: Arc::new(vec![AccessRole::Admin]),
                    credencial: Some(digest),
                    scopes: Default::default(),
                    databases: Arc::new(vec![TODOS_OS_BANCOS.into()]),
                },
                digest,
            ));
        }
        // Também com os utilizadores todos bloqueados: bloquear o último não abre o
        // servidor a toda a gente.
        let com_papeis = !config.access_credentials.is_empty() || !registo.utilizadores.is_empty();
        let geral = Geral {
            credentials: Default::default(),
            auth_required: com_papeis || !fixas.is_empty(),
            com_papeis,
            fixas,
            da_configuracao: RwLock::new(config.access_credentials.clone()),
            do_registo: RwLock::new(registo.credenciais()),
        };
        *trancar(&geral.credentials) = Arc::new(geral.juntar()?);
        Ok(Self {
            geral: Arc::new(geral),
            banco: None,
            fechado: watch::Sender::new(false),
        })
    }

    /// As mesmas credenciais, vistas de um banco: só valem as que lá entram.
    pub fn do_banco(&self, nome: &str) -> Self {
        Self {
            geral: self.geral.clone(),
            banco: Some(nome.into()),
            fechado: watch::Sender::new(false),
        }
    }

    /// O banco vai fechar: as subscrições abertas acabam.
    pub fn fechar(&self) {
        self.fechado.send_replace(true);
    }

    pub fn a_fechar(&self) -> watch::Receiver<bool> {
        self.fechado.subscribe()
    }

    /// Troca as do ficheiro de credenciais. Uma lista vazia recusa-se: deixava o
    /// servidor sem ninguém que o administrasse.
    pub fn recarregar(&self, novas: &[AccessCredential]) -> Result<(), HeraclitusError> {
        if novas.is_empty() {
            return Err(HeraclitusError::Config(
                "a lista de credenciais ficou vazia; mantêm-se as anteriores".into(),
            ));
        }
        self.geral.trocar(&self.geral.da_configuracao, novas)
    }

    /// Troca as do registo de utilizadores.
    pub fn utilizadores(&self, novos: &[AccessCredential]) -> Result<(), HeraclitusError> {
        self.geral.trocar(&self.geral.do_registo, novos)
    }

    /// As que vêm da configuração ou do ficheiro.
    pub fn da_configuracao(&self) -> Vec<AccessCredential> {
        self.geral
            .da_configuracao
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// `true` se, com estes no registo, ainda há quem administre o servidor.
    pub fn ha_quem_administre(&self, registados: &[AccessCredential]) -> bool {
        let administra = |c: &AccessCredential| {
            c.roles.contains(&AccessRole::Admin)
                && c.databases.iter().flatten().any(|b| b == TODOS_OS_BANCOS)
        };
        !self.geral.fixas.is_empty()
            || registados
                .iter()
                .chain(&self.da_configuracao())
                .any(administra)
    }

    fn actuais(&self) -> Credenciais {
        self.geral
            .credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn entra(&self, p: &Principal) -> bool {
        self.banco.as_ref().is_none_or(|b| p.entra_em(b))
    }

    /// `true` se a credencial com que `p` entrou ainda existe e ainda lhe dá
    /// `papel`. Para as ligações longas, que só se autenticam ao abrir.
    pub fn ainda_vale(&self, p: &Principal, papel: AccessRole) -> bool {
        !self.geral.auth_required
            || self.actuais().iter().any(|(actual, digest)| {
                Some(*digest) == p.credencial
                    && actual.name == p.name
                    && actual.allows(papel)
                    && actual.scopes == p.scopes
                    && self.entra(actual)
            })
    }

    pub fn is_required(&self) -> bool {
        self.geral.auth_required
    }

    /// `true` quando estao configuradas credenciais com papeis.
    pub fn tem_papeis(&self) -> bool {
        self.geral.com_papeis
    }

    /// Resolve um segredo em bruto no `Principal` correspondente, sem saber de
    /// que superficie veio.
    ///
    /// Existe para o REST poder reutilizar exactamente esta politica em vez de
    /// a reescrever: a comparacao em tempo constante, o hash do segredo, e —
    /// sobretudo — a regra de aberto-por-omissao. Duas copias desta decisao era
    /// como as duas superficies ficaram com autorizacoes diferentes.
    pub fn resolver(&self, segredo: Option<&str>) -> Option<Principal> {
        if !self.geral.auth_required {
            return Some(Principal {
                name: "local-loopback".into(),
                roles: Arc::new(vec![AccessRole::Admin]),
                credencial: None,
                scopes: Default::default(),
                databases: Arc::new(vec![TODOS_OS_BANCOS.into()]),
            });
        }
        let segredo = segredo.filter(|s| !s.is_empty())?;
        let got = blake3::hash(segredo.as_bytes());
        self.actuais()
            .iter()
            .find(|(_, expected)| crate::rest::ct_eq(got.as_bytes(), expected))
            .map(|(principal, _)| principal.clone())
            .filter(|p| self.entra(p))
    }

    /// `true` se o segredo é de alguém, mas não deste banco.
    fn doutro_banco(&self, segredo: Option<&str>) -> bool {
        let geral = Self {
            geral: self.geral.clone(),
            banco: None,
            fechado: watch::Sender::new(false),
        };
        self.banco.is_some() && geral.resolver(segredo).is_some()
    }

    #[allow(clippy::result_large_err)]
    pub fn authenticate(&self, mut req: Request<()>) -> Result<Request<()>, Status> {
        // Authentication metadata is security-sensitive and therefore must be
        // unambiguous. Different HTTP/2 intermediaries may disagree about how
        // repeated Authorization fields are combined. Accepting the first one
        // would make authentication depend on header order, so repeated values
        // fail closed regardless of which token comes first.
        let token = {
            let mut values = req.metadata().get_all("authorization").iter();
            let first = values.next();
            if values.next().is_some() {
                return Err(Status::unauthenticated(
                    "multiple authorization metadata values are not allowed",
                ));
            }
            first
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned)
        };
        match self.resolver(token.as_deref()) {
            Some(principal) => {
                req.extensions_mut().insert(principal);
                Ok(req)
            }
            None if self.doutro_banco(token.as_deref()) => Err(Status::permission_denied(format!(
                "esta credencial não entra no banco '{}'",
                self.banco.as_deref().unwrap_or(BANCO_PRINCIPAL)
            ))),
            None => Err(Status::unauthenticated("missing or invalid bearer token")),
        }
    }
}

fn descodificar(
    credenciais: &[AccessCredential],
) -> Result<Vec<(Principal, [u8; 32])>, HeraclitusError> {
    credenciais
        .iter()
        .map(|c| {
            let digest = decode_digest(&c.token_blake3).map_err(|e| {
                HeraclitusError::Config(format!("token_blake3 inválido para {}: {e}", c.principal))
            })?;
            let p = Principal {
                name: c.principal.clone(),
                roles: Arc::new(c.roles.clone()),
                credencial: Some(digest),
                scopes: Arc::new(c.scopes.clone().unwrap_or_default()),
                databases: Arc::new(c.databases.clone().unwrap_or_default()),
            };
            Ok((p, digest))
        })
        .collect()
}

fn decode_digest(hex: &str) -> Result<[u8; 32], &'static str> {
    if hex.len() != 64 {
        return Err("comprimento deve ser 64");
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "digest não hexadecimal")?;
    }
    Ok(out)
}

pub fn require<T>(req: &Request<T>, role: AccessRole) -> Result<Principal, Status> {
    let principal = req
        .extensions()
        .get::<Principal>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("principal ausente"))?;
    if principal.allows(role) {
        Ok(principal)
    } else {
        Err(Status::permission_denied(format!(
            "principal '{}' não possui papel {:?}",
            principal.name, role
        )))
    }
}

/// Vincula o aprovador de uma accao humana a identidade AUTENTICADA.
///
/// # Porque e que isto existe
///
/// As duas superficies recebiam o `approver` no CORPO do pedido e persistiam-no
/// tal e qual. Um registo de aprovacao humana existe precisamente para atribuir
/// responsabilidade — e assim qualquer chamador registava uma aprovacao em nome
/// de outra pessoa. Pior: o gRPC ja mandava a identidade real para
/// `audit_admin`, portanto a auditoria sabia quem era e o registo de aprovacao
/// nao sabia.
///
/// # A regra
///
/// O aprovador registado e SEMPRE `identidade`. O campo do corpo passa a ser
/// opcional e, quando vem, e apenas VERIFICADO: divergir e um erro, nao uma
/// correccao silenciosa, para que a tentativa fique visivel a quem le os logs.
///
/// Vive aqui, e nao em cada superficie, porque uma politica escrita duas vezes
/// diverge — foi exactamente assim que o REST e o gRPC ficaram com regras de
/// autorizacao diferentes.
#[cfg(feature = "soc")]
pub fn vincular_aprovador<'a>(
    pedido: Option<&str>,
    identidade: &'a str,
) -> Result<&'a str, String> {
    match pedido {
        Some(p) if p != identidade => Err(format!(
            "approver '{p}' nao coincide com a identidade autenticada '{identidade}' —              uma aprovacao so pode ser registrada em nome de quem a faz"
        )),
        _ => Ok(identidade),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "soc")]
    #[test]
    fn aprovador_e_sempre_a_identidade_autenticada() {
        assert_eq!(vincular_aprovador(None, "ana"), Ok("ana"));
        assert_eq!(vincular_aprovador(Some("ana"), "ana"), Ok("ana"));
        let erro = vincular_aprovador(Some("a-directora"), "ana").unwrap_err();
        assert!(
            erro.contains("a-directora") && erro.contains("ana"),
            "{erro}"
        );
    }

    #[test]
    fn duplicate_authorization_metadata_is_rejected_in_both_orders() {
        let token = "0123456789abcdef0123456789abcdef"; // gitleaks:allow -- unit-test vector
        let cfg = HeraclitusConfig {
            auth_token: Some(token.into()),
            ..crate::modulos::configuracao_com_tudo()
        };
        let auth = Authenticator::from_config(&cfg).unwrap();

        for values in [
            [format!("Bearer {token}"), "Bearer wrong".to_string()],
            ["Bearer wrong".to_string(), format!("Bearer {token}")],
        ] {
            let mut req = Request::new(());
            req.metadata_mut()
                .append("authorization", values[0].parse().unwrap());
            req.metadata_mut()
                .append("authorization", values[1].parse().unwrap());
            let err = auth.authenticate(req).unwrap_err();
            assert_eq!(err.code(), tonic::Code::Unauthenticated);
            assert!(err.message().contains("multiple authorization"));
        }
    }

    #[test]
    fn authenticates_hashed_token_and_enforces_roles() {
        let token = "0123456789abcdef0123456789abcdef"; // gitleaks:allow -- unit-test vector
        let mut cfg = crate::modulos::configuracao_com_tudo();
        cfg.access_credentials.push(AccessCredential {
            principal: "forge-ingestor".into(),
            token_blake3: blake3::hash(token.as_bytes()).to_hex().to_string(),
            roles: vec![AccessRole::Writer],
            scopes: None,
            databases: None,
        });
        let auth = Authenticator::from_config(&cfg).unwrap();
        let mut req = Request::new(());
        req.metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        let req = auth.authenticate(req).unwrap();
        assert_eq!(
            require(&req, AccessRole::Reader).unwrap().name,
            "forge-ingestor"
        );
        assert!(require(&req, AccessRole::Writer).is_ok());
        assert!(require(&req, AccessRole::Admin).is_err());
    }
}
