use heraclitus_core::{
    AccessCredential, AccessRole, AccessScope, HeraclitusConfig, HeraclitusError,
};
use std::sync::{Arc, RwLock};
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
}

impl Principal {
    pub fn allows(&self, required: AccessRole) -> bool {
        self.roles.iter().any(|role| role.allows(required))
    }
}

type Credenciais = Arc<Vec<(Principal, [u8; 32])>>;

pub struct Authenticator {
    /// Trocáveis em marcha ([`Authenticator::recarregar`]): uma credencial
    /// revogada só deixava de valer no reinício seguinte.
    credentials: RwLock<Credenciais>,
    /// Os hashes que vêm da configuração (`auth_token`) e não do ficheiro.
    fixas: Vec<(Principal, [u8; 32])>,
    auth_required: bool,
    /// Ha credenciais que carregam PAPEIS (`access_credentials`), por oposicao
    /// ao `auth_token` unico legado, que e sempre Admin.
    ///
    /// A distincao decide se vale a pena o REST aplicar papeis: com so o token
    /// legado nao existe papel nenhum para contornar — tudo e Admin de
    /// qualquer maneira — e exigir autenticacao ali seria mudar o
    /// comportamento sem fechar buraco nenhum.
    com_papeis: bool,
}

impl Authenticator {
    pub fn from_config(config: &HeraclitusConfig) -> Result<Self, HeraclitusError> {
        let mut credentials = descodificar(&config.access_credentials)?;
        let mut fixas = Vec::new();
        // Compatibilidade de transição: o token único antigo conserva poder de
        // admin, mas production_mode o proíbe na validação de configuração.
        if let Some(token) = &config.auth_token {
            let digest = *blake3::hash(token.as_bytes()).as_bytes();
            fixas.push((
                Principal {
                    name: "legacy-admin".into(),
                    roles: Arc::new(vec![AccessRole::Admin]),
                    credencial: Some(digest),
                    scopes: Default::default(),
                },
                digest,
            ));
            credentials.extend(fixas.iter().cloned());
        }
        Ok(Self {
            auth_required: !credentials.is_empty(),
            com_papeis: !config.access_credentials.is_empty(),
            credentials: RwLock::new(Arc::new(credentials)),
            fixas,
        })
    }

    /// Substitui as credenciais com papéis. Uma lista vazia é recusada: abriria
    /// o servidor a toda a gente, e o mais provável é ser um ficheiro truncado.
    pub fn recarregar(&self, novas: &[AccessCredential]) -> Result<(), HeraclitusError> {
        if novas.is_empty() {
            return Err(HeraclitusError::Config(
                "a lista de credenciais ficou vazia; mantêm-se as anteriores".into(),
            ));
        }
        let mut credentials = descodificar(novas)?;
        credentials.extend(self.fixas.iter().cloned());
        *self.credentials.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(credentials);
        Ok(())
    }

    fn actuais(&self) -> Credenciais {
        self.credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// `true` se a credencial com que `p` entrou ainda existe e ainda lhe dá
    /// `papel`. Para as ligações longas, que só se autenticam ao abrir.
    pub fn ainda_vale(&self, p: &Principal, papel: AccessRole) -> bool {
        !self.auth_required
            || self.actuais().iter().any(|(actual, digest)| {
                Some(*digest) == p.credencial
                    && actual.name == p.name
                    && actual.allows(papel)
                    && actual.scopes == p.scopes
            })
    }

    pub fn is_required(&self) -> bool {
        self.auth_required
    }

    /// `true` quando estao configuradas credenciais com papeis.
    pub fn tem_papeis(&self) -> bool {
        self.com_papeis
    }

    /// Resolve um segredo em bruto no `Principal` correspondente, sem saber de
    /// que superficie veio.
    ///
    /// Existe para o REST poder reutilizar exactamente esta politica em vez de
    /// a reescrever: a comparacao em tempo constante, o hash do segredo, e —
    /// sobretudo — a regra de aberto-por-omissao. Duas copias desta decisao era
    /// como as duas superficies ficaram com autorizacoes diferentes.
    pub fn resolver(&self, segredo: Option<&str>) -> Option<Principal> {
        if !self.auth_required {
            return Some(Principal {
                name: "local-loopback".into(),
                roles: Arc::new(vec![AccessRole::Admin]),
                credencial: None,
                scopes: Default::default(),
            });
        }
        let segredo = segredo.filter(|s| !s.is_empty())?;
        let got = blake3::hash(segredo.as_bytes());
        self.actuais()
            .iter()
            .find(|(_, expected)| crate::rest::ct_eq(got.as_bytes(), expected))
            .map(|(principal, _)| principal.clone())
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
