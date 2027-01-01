//! Um evento em JSON, para quem não fala gRPC. É o mesmo formato na entrada HTTP
//! do servidor e na fila do `heraclitus-carontes`.

use crate::v1::{AppendBatchRequest, AppendRequest, AuthorSignature, Expect};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Um evento por gravar. Um campo com o nome errado é recusado, em vez de se
/// perder em silêncio.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evento {
    /// Quem fala: a pessoa, o sistema ou o titular dos dados. Obrigatório: é por
    /// ele que se escolhe a chave da cifra, e que se apaga alguém.
    #[serde(default)]
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Um texto grava-se tal como está; qualquer outro valor, como JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    /// Para conteúdo que não é texto, em vez de `content`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idempotency_key: String,
    #[serde(default)]
    pub receipt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Condicao>,
    /// ISO 8601, ou milissegundos desde 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<Value>,
    /// A assinatura de quem envia.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<Autor>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Autor {
    pub name: String,
    pub signed_at_ms: u64,
    /// 64 bytes, em base64.
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condicao {
    #[serde(default)]
    pub attr: String,
    pub value: String,
    #[serde(default)]
    pub last_lsn: Option<u64>,
}

/// O corpo de um pedido: um evento, ou vários em `events`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lote {
    events: Vec<Evento>,
    #[serde(default)]
    atomic: bool,
    #[serde(default)]
    receipt: bool,
}

#[derive(Debug)]
pub enum Corpo {
    Um(Box<AppendRequest>),
    Lote(AppendBatchRequest),
}

/// Texto, número ou booleano, como o texto que fica gravado.
fn simples(campo: &str, v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(format!("{campo} tem de ser texto, número ou booleano")),
    }
}

impl Evento {
    pub fn pedido(self) -> Result<AppendRequest, String> {
        if self.agent_id.is_empty() {
            return Err(
                "falta agent_id: a pessoa, o sistema ou o titular a quem o registro pertence"
                    .into(),
            );
        }
        let content = match (self.content, self.content_base64) {
            (Some(_), Some(_)) => return Err("use content ou content_base64, não os dois".into()),
            (Some(Value::String(s)), None) => s.into_bytes(),
            (Some(v), None) => v.to_string().into_bytes(),
            (None, Some(b)) => STANDARD
                .decode(b.trim())
                .map_err(|e| format!("content_base64: {e}"))?,
            (None, None) => Vec::new(),
        };
        let data = |campo: &str, v: Option<Value>| match v {
            None | Some(Value::Null) => Ok(String::new()),
            Some(v) => simples(campo, &v),
        };
        Ok(AppendRequest {
            agent_id: self.agent_id,
            session_id: self.session_id,
            kind: self.kind,
            content,
            attrs: self
                .attrs
                .into_iter()
                .map(|(k, v)| Ok((k.clone(), simples(&format!("attrs.{k}"), &v)?)))
                .collect::<Result<_, String>>()?,
            parents: self.parents,
            idempotency_key: self.idempotency_key,
            receipt: self.receipt,
            expect: self.expect.map(|e| Expect {
                attr: e.attr,
                value: e.value,
                last_lsn: e.last_lsn,
            }),
            valid_from: data("valid_from", self.valid_from)?,
            valid_to: data("valid_to", self.valid_to)?,
            author: self
                .author
                .map(|a| {
                    Ok::<_, String>(AuthorSignature {
                        name: a.name,
                        signed_at_ms: a.signed_at_ms,
                        signature: STANDARD
                            .decode(a.signature)
                            .map_err(|e| format!("author.signature: {e}"))?,
                    })
                })
                .transpose()?,
            ..Default::default()
        })
    }
}

/// Os eventos de um corpo e se entram todos ou nenhum. Um corpo é um evento, uma
/// lista, ou `{"events": [...], "atomic": true}`.
pub fn ler_eventos(corpo: Value) -> Result<(Vec<Evento>, bool), String> {
    abrir(corpo).map(|(l, _)| (l.events, l.atomic))
}

fn abrir(corpo: Value) -> Result<(Lote, bool), String> {
    let err = |e: serde_json::Error| e.to_string();
    let solto = |events| Lote {
        events,
        atomic: false,
        receipt: false,
    };
    if corpo.is_array() {
        Ok((solto(serde_json::from_value(corpo).map_err(err)?), true))
    } else if corpo.get("events").is_some() {
        Ok((serde_json::from_value(corpo).map_err(err)?, true))
    } else {
        Ok((
            solto(vec![serde_json::from_value(corpo).map_err(err)?]),
            false,
        ))
    }
}

/// Lê o corpo de um pedido.
pub fn ler(corpo: Value) -> Result<Corpo, String> {
    let (mut l, varios) = abrir(corpo)?;
    if !varios {
        let um = l.events.pop().ok_or("falta o evento")?;
        return Ok(Corpo::Um(Box::new(um.pedido()?)));
    }
    let items = l
        .events
        .into_iter()
        .enumerate()
        .map(|(i, e)| e.pedido().map_err(|m| format!("events[{i}]: {m}")))
        .collect::<Result<_, _>>()?;
    Ok(Corpo::Lote(AppendBatchRequest {
        items,
        atomic: l.atomic,
        receipt: l.receipt,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn um(v: Value) -> Result<AppendRequest, String> {
        match ler(v)? {
            Corpo::Um(r) => Ok(*r),
            Corpo::Lote(_) => Err("lote".into()),
        }
    }

    #[test]
    fn um_evento() {
        let r = um(json!({
            "agent_id": "protocolo", "kind": "Oficio", "content": "olá",
            "attrs": {"doc_id": "7", "folhas": 3, "urgente": true},
            "valid_from": "2026-03-10", "valid_to": 1_773_100_800_000_u64,
            "expect": {"value": "7"}, "receipt": true,
        }))
        .unwrap();
        assert_eq!(r.content, "olá".as_bytes());
        assert_eq!((&*r.attrs["folhas"], &*r.attrs["urgente"]), ("3", "true"));
        assert_eq!(
            (&*r.valid_from, &*r.valid_to),
            ("2026-03-10", "1773100800000")
        );
        assert_eq!(r.expect.unwrap().last_lsn, None);
        let r = um(json!({"agent_id": "a", "content": {"b": [1, null]}})).unwrap();
        assert_eq!(r.content, br#"{"b":[1,null]}"#);
        let r = um(json!({"agent_id": "a", "content_base64": "AP8="})).unwrap();
        assert_eq!(r.content, [0, 255]);
    }

    #[test]
    fn varios_e_o_que_esta_errado() {
        let Corpo::Lote(l) = ler(json!([{"agent_id": "a"}, {"agent_id": "b"}])).unwrap() else {
            panic!()
        };
        assert_eq!((l.items.len(), l.atomic), (2, false));
        for (mau, diz) in [
            (json!({"content": "x"}), "agent_id"),
            (json!({"agent_id": ""}), "agent_id"),
            (json!({"agent_id": "a", "conteudo": "x"}), "conteudo"),
            (json!({"agent_id": "a", "attrs": {"x": [1]}}), "attrs.x"),
            (
                json!({"agent_id": "a", "content": "", "content_base64": ""}),
                "os dois",
            ),
            (
                json!({"agent_id": "a", "content_base64": "%"}),
                "content_base64",
            ),
            (
                json!({"events": [{"agent_id": "a"}, {"agent_id": ""}]}),
                "events[1]",
            ),
            (json!({"events": [], "atomico": true}), "atomico"),
        ] {
            let e = ler(mau).unwrap_err();
            assert!(e.contains(diz), "{e}");
        }
    }
}
