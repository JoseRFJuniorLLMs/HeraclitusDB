//! O registo do servidor: que bancos há e quem pode entrar.
//!
//! São registos do banco principal como outros quaisquer: ficam no histórico, com
//! quem mandou, e num cluster chegam a todos os servidores pelo consenso. O estado de
//! agora é o último registo de cada nome.

use super::*;
use heraclitus_core::config::{nome_de_banco_valido, BANCO_PRINCIPAL};
use heraclitus_core::AccessCredential;
use std::collections::BTreeMap;

pub const REGISTO_AGENTE: &str = "heraclitus-registry";
const BANCO_KIND: &str = "DatabaseDefined";
const UTILIZADOR_KIND: &str = "UserDefined";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BancoRegistado {
    pub name: String,
    pub suspended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UtilizadorRegistado {
    pub credential: AccessCredential,
    pub blocked: bool,
    /// Já não existe. O nome pode voltar a usar-se.
    #[serde(default)]
    pub removed: bool,
}

/// O que está em vigor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registo {
    pub bancos: BTreeMap<String, BancoRegistado>,
    pub utilizadores: BTreeMap<String, UtilizadorRegistado>,
}

impl Registo {
    /// As credenciais dos utilizadores que podem entrar agora.
    pub fn credenciais(&self) -> Vec<AccessCredential> {
        self.utilizadores
            .values()
            .filter(|u| !u.blocked)
            .map(|u| u.credential.clone())
            .collect()
    }
}

pub(super) fn do_registo(e: &Episode) -> bool {
    e.agent_id == REGISTO_AGENTE
        || matches!(&e.kind, EventKind::Custom(k) if k == BANCO_KIND || k == UTILIZADOR_KIND)
}

impl Engine {
    pub fn registo(&self) -> Result<Registo, HeraclitusError> {
        let mut r = Registo::default();
        if self.log.v6_arc().is_none() {
            return Ok(r);
        }
        let linhas = self
            .log
            .scan_builtin_eq_capped("agent_id", REGISTO_AGENTE, 0, u64::MAX, usize::MAX)?
            .map(|(v, _)| v)
            .unwrap_or_default();
        for (lsn, e) in linhas {
            let mau = |erro: serde_json::Error| {
                HeraclitusError::Serialization(format!("registro do servidor no LSN {lsn}: {erro}"))
            };
            match &e.kind {
                EventKind::Custom(k) if k == BANCO_KIND => {
                    let b: BancoRegistado = serde_json::from_slice(&e.content).map_err(mau)?;
                    r.bancos.insert(b.name.clone(), b);
                }
                EventKind::Custom(k) if k == UTILIZADOR_KIND => {
                    let u: UtilizadorRegistado = serde_json::from_slice(&e.content).map_err(mau)?;
                    let nome = u.credential.principal.clone();
                    if u.removed {
                        r.utilizadores.remove(&nome);
                    } else {
                        r.utilizadores.insert(nome, u);
                    }
                }
                _ => {}
            }
        }
        Ok(r)
    }

    /// Avisa quando o registo muda, venha a mudança daqui ou do consenso.
    pub fn registo_mudou(&self) -> tokio::sync::watch::Receiver<Lsn> {
        self.registo_mudou.subscribe()
    }

    fn registar(
        &self,
        quem: &str,
        kind: &str,
        corpo: &impl serde::Serialize,
    ) -> Result<Lsn, HeraclitusError> {
        if self.log.v6_arc().is_none() {
            return Err(HeraclitusError::Config(
                "o registro de bancos e usuários precisa do formato v6; migre a base primeiro"
                    .into(),
            ));
        }
        let corpo =
            serde_json::to_vec(corpo).map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
        let mut e = Episode::new(REGISTO_AGENTE, EventKind::Custom(kind.into()), corpo);
        e.attrs.insert("registry.set_by".into(), quem.into());
        self.append_internal(e)
    }

    pub fn criar_banco(&self, quem: &str, nome: &str) -> Result<Lsn, HeraclitusError> {
        if !nome_de_banco_valido(nome) {
            return Err(HeraclitusError::Config(format!(
                "'{nome}' não serve para nome de banco: use até 48 letras minúsculas sem acento, \
                 algarismos, '-' e '_', a começar por letra ou algarismo"
            )));
        }
        let _vez = self.registo_vez.lock().unwrap_or_else(|e| e.into_inner());
        if nome == BANCO_PRINCIPAL || self.registo()?.bancos.contains_key(nome) {
            return Err(HeraclitusError::Config(format!(
                "o banco '{nome}' já existe"
            )));
        }
        let b = BancoRegistado {
            name: nome.into(),
            suspended: false,
        };
        self.registar(quem, BANCO_KIND, &b)
    }

    /// Suspende ou reactiva um banco. O principal não se suspende: é nele que está
    /// escrito o que há.
    pub fn suspender_banco(
        &self,
        quem: &str,
        nome: &str,
        suspender: bool,
    ) -> Result<Lsn, HeraclitusError> {
        let _vez = self.registo_vez.lock().unwrap_or_else(|e| e.into_inner());
        if nome == BANCO_PRINCIPAL {
            return Err(HeraclitusError::Config(
                "o banco principal não se suspende".into(),
            ));
        }
        let mut b = self.registo()?.bancos.remove(nome).ok_or_else(|| {
            HeraclitusError::Config(format!("não há nenhum banco chamado '{nome}'"))
        })?;
        b.suspended = suspender;
        self.registar(quem, BANCO_KIND, &b)
    }

    /// Cria um utilizador, ou troca o que o registo já tem com esse nome. `outros` são
    /// as credenciais que vêm da configuração: um nome ou um token repetido deixava de
    /// se saber de quem era.
    pub fn definir_utilizador(
        &self,
        quem: &str,
        u: &UtilizadorRegistado,
        outros: &[AccessCredential],
    ) -> Result<Lsn, HeraclitusError> {
        let _vez = self.registo_vez.lock().unwrap_or_else(|e| e.into_inner());
        self.gravar_utilizador(quem, u, self.registo()?, outros)
    }

    /// Como [`Self::definir_utilizador`], mas o nome tem de estar livre.
    pub fn criar_utilizador(
        &self,
        quem: &str,
        u: &UtilizadorRegistado,
        outros: &[AccessCredential],
    ) -> Result<Lsn, HeraclitusError> {
        let _vez = self.registo_vez.lock().unwrap_or_else(|e| e.into_inner());
        let registo = self.registo()?;
        let nome = &u.credential.principal;
        if registo.utilizadores.contains_key(nome) {
            return Err(HeraclitusError::Config(format!(
                "o usuário '{nome}' já existe"
            )));
        }
        self.gravar_utilizador(quem, u, registo, outros)
    }

    /// Com a vez do registo na mão de quem chama.
    fn gravar_utilizador(
        &self,
        quem: &str,
        u: &UtilizadorRegistado,
        registo: Registo,
        outros: &[AccessCredential],
    ) -> Result<Lsn, HeraclitusError> {
        let mut todos = registo.utilizadores;
        todos.insert(u.credential.principal.clone(), u.clone());
        let mut credenciais = outros.to_vec();
        credenciais.extend(
            todos
                .into_values()
                .filter(|u| !u.removed)
                .map(|u| u.credential),
        );
        heraclitus_core::config::validar_credenciais(&credenciais)?;
        self.registar(quem, UTILIZADOR_KIND, u)
    }

    /// Muda o utilizador `nome`, que tem de estar no registo.
    pub fn mudar_utilizador(
        &self,
        quem: &str,
        nome: &str,
        mudar: impl FnOnce(&mut UtilizadorRegistado),
        outros: &[AccessCredential],
    ) -> Result<Lsn, HeraclitusError> {
        self.mudar_utilizador_se(quem, nome, |_, _| Ok(()), mudar, outros)
    }

    /// Como [`Self::mudar_utilizador`], se `pode` o aceitar. O que `pode` vê é o que
    /// está em vigor na altura em que a mudança se grava: lido antes de esperar pela
    /// vez, desfazia-se a mudança de quem passou à frente.
    pub fn mudar_utilizador_se(
        &self,
        quem: &str,
        nome: &str,
        pode: impl FnOnce(&Registo, &UtilizadorRegistado) -> Result<(), HeraclitusError>,
        mudar: impl FnOnce(&mut UtilizadorRegistado),
        outros: &[AccessCredential],
    ) -> Result<Lsn, HeraclitusError> {
        let _vez = self.registo_vez.lock().unwrap_or_else(|e| e.into_inner());
        let registo = self.registo()?;
        let mut u = registo.utilizadores.get(nome).cloned().ok_or_else(|| {
            HeraclitusError::Config(format!(
                "o usuário '{nome}' não está no registro; os da configuração mudam-se no \
                 arquivo de credenciais"
            ))
        })?;
        pode(&registo, &u)?;
        mudar(&mut u);
        self.gravar_utilizador(quem, &u, registo, outros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::{AccessRole, HeraclitusConfig};

    fn credencial(nome: &str, n: u8) -> UtilizadorRegistado {
        UtilizadorRegistado {
            credential: AccessCredential {
                principal: nome.into(),
                token_blake3: format!("{n:02x}").repeat(32),
                roles: vec![AccessRole::Writer],
                scopes: None,
                databases: Some(vec!["saude".into()]),
            },
            blocked: false,
            removed: false,
        }
    }

    #[test]
    fn o_registo_diz_o_que_vale_agora_e_sobrevive_ao_reinicio() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().into(),
            ..Default::default()
        };
        let e = Engine::open(&cfg).unwrap();
        let mut mudou = e.registo_mudou();
        mudou.mark_unchanged();
        e.criar_banco("jose", "saude").unwrap();
        assert!(mudou.has_changed().unwrap());
        for mau in ["saude", "principal", "", "Saude", "../x", "a/b", "con", "é"] {
            assert!(e.criar_banco("jose", mau).is_err(), "{mau}");
        }
        e.suspender_banco("jose", "saude", true).unwrap();
        assert!(e.suspender_banco("jose", "principal", true).is_err());
        assert!(e.suspender_banco("jose", "obras", true).is_err());

        e.definir_utilizador("jose", &credencial("ana", 1), &[])
            .unwrap();
        // O mesmo token noutro nome, e um nome que a configuração já usa.
        assert!(e
            .definir_utilizador("jose", &credencial("rui", 1), &[])
            .is_err());
        let da_config = [credencial("eva", 9).credential];
        assert!(e
            .definir_utilizador("jose", &credencial("eva", 2), &da_config)
            .is_err());
        e.definir_utilizador("jose", &credencial("rui", 2), &[])
            .unwrap();
        e.mudar_utilizador("jose", "ana", |u| u.blocked = true, &[])
            .unwrap();
        e.mudar_utilizador("jose", "rui", |u| u.removed = true, &[])
            .unwrap();
        assert!(e.mudar_utilizador("jose", "rui", |_| {}, &[]).is_err());

        let falso = Episode::new("x", EventKind::Custom("DatabaseDefined".into()), vec![]);
        assert!(e.append(falso).is_err());
        drop(e);
        let r = Engine::open(&cfg).unwrap().registo().unwrap();
        assert!(r.bancos["saude"].suspended);
        assert_eq!(r.utilizadores.len(), 1);
        assert!(r.credenciais().is_empty());
    }

    /// Um bloqueio pedido enquanto outro pedido muda o mesmo utilizador não se perde.
    #[test]
    fn duas_mudancas_ao_mesmo_tempo_valem_as_duas() {
        use std::sync::mpsc::channel;
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().into(),
            ..Default::default()
        };
        let e = Engine::open(&cfg).unwrap();
        e.definir_utilizador("jose", &credencial("ana", 1), &[])
            .unwrap();
        let (leu, ja_leu) = channel();
        let (bloqueou, ja_bloqueou) = channel::<()>();
        let base = &e;
        std::thread::scope(|s| {
            s.spawn(move || {
                base.mudar_utilizador(
                    "rui",
                    "ana",
                    |u| {
                        leu.send(()).unwrap();
                        // Dá tempo ao bloqueio; se ele ficar à espera da vez, segue.
                        let _ = ja_bloqueou.recv_timeout(Duration::from_millis(300));
                        u.credential.token_blake3 = "02".repeat(32);
                    },
                    &[],
                )
                .unwrap();
            });
            ja_leu.recv().unwrap();
            e.mudar_utilizador("jose", "ana", |u| u.blocked = true, &[])
                .unwrap();
            let _ = bloqueou.send(());
        });
        let ana = e.registo().unwrap().utilizadores["ana"].clone();
        assert!(ana.blocked, "o bloqueio perdeu-se");
        assert_eq!(ana.credential.token_blake3, "02".repeat(32));
    }
}
