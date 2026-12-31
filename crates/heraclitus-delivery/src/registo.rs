//! Um registo tal como se entrega, e a posição até onde já se entregou.

use base64::{engine::general_purpose::STANDARD, Engine};
use heraclitus_core::data::iso_ms_utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const RESERVADO: &str = "__heraclitus_";

/// Até onde o destino já recebeu. O identificador diz se o registo dessa posição
/// ainda é o mesmo: numa base restaurada pode já ser outro. Vem vazio quando a posição
/// foi só o ponto de partida.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marca {
    pub database: String,
    pub lsn: u64,
    pub event_id: String,
}

/// O mesmo formato da entrada, mais o que o servidor lhe juntou.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Registo {
    pub lsn: u64,
    pub event_id: String,
    pub recorded_at: String,
    pub agent_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Só quando o conteúdo não é texto.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    pub attrs: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<String>,
    /// A credencial que o gravou.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_by: Option<String>,
    /// Quem o assinou. A assinatura confere-se com o pacote de evidência.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// O titular foi apagado: o conteúdo já não existe.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub erased: bool,
}

/// O que o `Subscribe` manda.
#[derive(Deserialize)]
struct Recebido {
    lsn: u64,
    id: String,
    agent_id: String,
    session_id: String,
    kind: String,
    content: String,
    attrs: BTreeMap<String, String>,
    parents: Vec<String>,
    ts_hlc: u64,
    valid_from: Option<u64>,
    valid_to: Option<u64>,
}

fn iso(ms: u64) -> String {
    iso_ms_utc(ms as i64)
}

/// `hex:` é como o servidor escreve o que não é texto.
fn bytes_de(texto: &str) -> Option<Vec<u8>> {
    let hex = texto.strip_prefix("hex:")?.as_bytes();
    hex.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

impl Registo {
    pub fn ler(json: &str) -> Result<Self, String> {
        let mut r: Recebido = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut tirar = |nome: &str| r.attrs.remove(&format!("{RESERVADO}{nome}"));
        let recorded_by = tirar("authenticated_principal");
        let author = tirar("author");
        let erased = tirar("shredded").is_some();
        r.attrs.retain(|k, _| !k.starts_with(RESERVADO));
        let (content, content_base64) = match bytes_de(&r.content) {
            // Um texto que começa por `hex:` também vem assim.
            Some(b) => match String::from_utf8(b) {
                Ok(t) => (Some(t), None),
                Err(e) => (None, Some(STANDARD.encode(e.as_bytes()))),
            },
            None => (Some(r.content), None),
        };
        Ok(Self {
            lsn: r.lsn,
            event_id: r.id,
            recorded_at: iso(r.ts_hlc >> 16),
            agent_id: r.agent_id,
            session_id: r.session_id,
            kind: r.kind,
            content,
            content_base64,
            attrs: r.attrs,
            parents: r.parents,
            valid_from: r.valid_from.map(iso),
            valid_to: r.valid_to.map(iso),
            recorded_by,
            author,
            erased,
        })
    }

    pub fn marca(&self, database: &str) -> Marca {
        Marca {
            database: database.into(),
            lsn: self.lsn,
            event_id: self.event_id.clone(),
        }
    }

    /// Aproximado: serve para não juntar lotes enormes.
    pub fn peso(&self) -> usize {
        let conteudo = self.content.as_ref().or(self.content_base64.as_ref());
        let attrs: usize = self.attrs.iter().map(|(k, v)| k.len() + v.len()).sum();
        256 + conteudo.map_or(0, String::len) + attrs
    }
}

/// Que registos interessam a este destino.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct Filtro {
    /// Só registos deste tipo. Pode repetir-se.
    #[arg(long = "kind")]
    pub kinds: Vec<String>,
    /// Só registos com este atributo, como orgao=saude. Repetido, têm de ter todos.
    #[arg(long = "attr", value_parser = par)]
    pub attrs: Vec<(String, String)>,
}

fn par(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.into(), v.into())),
        _ => Err("use nome=valor".into()),
    }
}

/// O que o servidor escreve quando alguém lhe pergunta alguma coisa.
pub const CONSULTA: &str = "AuditQuery";

impl Filtro {
    pub fn serve(&self, r: &Registo) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&r.kind))
            && self.attrs.iter().all(|(k, v)| r.attrs.get(k) == Some(v))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub fn exemplo(lsn: u64, content: &str) -> Registo {
        let j = json!({
            "lsn": lsn, "id": format!("E{lsn}"), "agent_id": "a", "session_id": "",
            "kind": "Nota", "content": content, "parents": [], "ts_hlc": 1_800_000_000_000u64 << 16,
            "attrs": {"orgao": "saude", "__heraclitus_authenticated_principal": "app",
                      "__heraclitus_author": "maria", "__heraclitus_idempotency_hash": "x"},
            "valid_from": 0, "valid_to": null,
        });
        Registo::ler(&j.to_string()).unwrap()
    }

    #[test]
    fn o_que_se_entrega() {
        let r = exemplo(7, "olá");
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({
                "lsn": 7, "event_id": "E7", "recorded_at": "2027-01-15T08:00:00.000Z",
                "agent_id": "a", "kind": "Nota", "content": "olá", "attrs": {"orgao": "saude"},
                "valid_from": "1970-01-01T00:00:00.000Z", "recorded_by": "app", "author": "maria",
            })
        );
        let r = exemplo(7, "hex:ff00");
        assert_eq!((r.content, r.content_base64), (None, Some("/wA=".into())));
        // "hex:zz" em texto vem escapado pelo servidor.
        let r = exemplo(7, "hex:6865783a7a7a");
        assert_eq!(r.content.as_deref(), Some("hex:zz"));
    }

    #[test]
    fn o_filtro() {
        let r = exemplo(1, "x");
        let f = |kinds: &[&str], attrs: &[&str]| Filtro {
            kinds: kinds.iter().map(|k| k.to_string()).collect(),
            attrs: attrs.iter().map(|a| par(a).unwrap()).collect(),
        };
        assert!(f(&[], &[]).serve(&r));
        assert!(f(&["Outro", "Nota"], &["orgao=saude"]).serve(&r));
        assert!(!f(&["Outro"], &[]).serve(&r));
        assert!(!f(&[], &["orgao=saude", "x=1"]).serve(&r));
        assert!(par("semigual").is_err());
    }
}
