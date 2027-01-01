//! O alcance de uma credencial: que registos ela vê e que registos pode gravar.
//!
//! Uma credencial sem `scopes` vê tudo o que o papel permite. Com `scopes`, vê e
//! grava só os registos cujos atributos caibam num deles. Em ambos os casos o
//! rasto da auditoria (quem consultou, quem foi recusado, o diário
//! administrativo) fica para Auditor e Admin.
//!
//! Vive aqui, e não em cada superfície, para o gRPC, o Flight e as consultas não
//! poderem discordar sobre o que é visível.

use crate::auth::Principal;
use crate::engine::{e_auditoria, Engine, PRINCIPAL_ATTR};
use heraclitus_core::{AccessRole, AccessScope, Episode, HeraclitusError};
use heraclitus_query::alcance::Alcance;
use heraclitus_query::ast::Value;
use heraclitus_query::backend::{EventLookup, QueryBackend};

const FORA: &str = "os atributos deste registro não cabem no alcance desta credencial";

impl Principal {
    /// O alcance em que o registo cabe. `Err` se a credencial é limitada e ele
    /// não cabe em nenhum; `Ok(None)` se não é limitada.
    fn alcance_de(&self, e: &Episode) -> Result<Option<&AccessScope>, HeraclitusError> {
        if self.scopes.is_empty() {
            return Ok(None);
        }
        self.scopes
            .iter()
            .find(|s| s.contains(&e.attrs))
            .map(Some)
            .ok_or_else(|| HeraclitusError::Forbidden(FORA.into()))
    }

    /// Autoriza a gravação de `e` e devolve a chave de idempotência a usar.
    ///
    /// Lê o log (para as causas), portanto corre na pool bloqueante.
    ///
    /// A chave é de quem a escolheu: com uma só lista para todos, um órgão que
    /// reutilizasse a chave de outro recebia um conflito, ficava a saber que ela
    /// existia e não conseguia gravar. A de uma credencial limitada passa a ser
    /// própria do seu alcance.
    pub fn autorizar_escrita(
        &self,
        engine: &Engine,
        e: &Episode,
        chave: &str,
    ) -> Result<String, HeraclitusError> {
        let Some(alcance) = self.alcance_de(e)? else {
            return Ok(chave.to_owned());
        };
        for causa in &e.parents {
            let existe = match engine.read_event(&causa.to_string())? {
                EventLookup::Found(_, ep) => self.ve(&ep),
                EventLookup::Absent => false,
                // Sem índice não se sabe, e adivinhar deixaria apontar para fora.
                EventLookup::Unknown => {
                    return Err(HeraclitusError::Config(
                        "este servidor arrancou sem índices e não consegue conferir as causas \
                         indicadas"
                            .into(),
                    ))
                }
            };
            if !existe {
                return Err(HeraclitusError::Forbidden(format!(
                    "a causa {causa} não existe ou está fora do alcance desta credencial"
                )));
            }
        }
        if chave.is_empty() {
            return Ok(String::new());
        }
        let mut h = blake3::Hasher::new();
        h.update(b"heraclitus:idempotencia:alcance:v1");
        for campo in alcance.keys() {
            for parte in [campo.as_str(), e.attrs[campo].as_str()] {
                h.update(&(parte.len() as u64).to_le_bytes());
                h.update(parte.as_bytes());
            }
        }
        h.update(chave.as_bytes());
        Ok(format!("esc-{}", h.finalize().to_hex()))
    }
}

impl Alcance for Principal {
    fn ve(&self, e: &Episode) -> bool {
        // Uma parte de um ficheiro lê-se pelo registo dele.
        if heraclitus_core::partes::parte(e) {
            return false;
        }
        if e_auditoria(e) && !self.allows(AccessRole::Auditor) {
            return false;
        }
        self.alcance_de(e).is_ok()
    }

    fn limitado(&self) -> bool {
        !self.scopes.is_empty()
    }

    fn escrita(
        &self,
        _label: Option<&str>,
        props: &[(String, Value)],
    ) -> Result<Vec<(String, Value)>, HeraclitusError> {
        let mut attrs = std::collections::BTreeMap::new();
        for (k, v) in props {
            attrs.insert(k.clone(), v.as_text());
        }
        if self.limitado() && !self.scopes.iter().any(|s| s.contains(&attrs)) {
            return Err(HeraclitusError::Forbidden(FORA.into()));
        }
        let mut props = props.to_vec();
        props.push((PRINCIPAL_ATTR.into(), Value::Str(self.name.clone())));
        Ok(props)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::HeraclitusConfig;
    use heraclitus_query::alcance::ComAlcance;

    #[test]
    fn uma_consulta_nao_escreve_nomes_reservados() {
        let d = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: d.path().into(),
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        let quem = crate::auth::Authenticator::from_config(&cfg)
            .unwrap()
            .resolver(None)
            .unwrap();
        let visto = ComAlcance {
            be: &engine,
            alcance: &quem,
        };
        for a in [
            "__heraclitus_shredded",
            "__heraclitus_encrypted_fields_v1",
            "__heraclitus_commitment",
            "__heraclitus_author_key",
            PRINCIPAL_ATTR,
        ] {
            let r = heraclitus_query::execute(&format!("CREATE (n:Nota {{{a}: \"x\"}})"), &visto);
            assert!(r.is_err(), "{a}: {r:?}");
        }
        heraclitus_query::execute("CREATE (n:Nota {a: \"x\"})", &visto).unwrap();
        assert_eq!(engine.head(), 1);
    }
}
