//! Entrega por HTTP, assinada como manda o [Standard Webhooks].
//!
//! Uma resposta 2xx confirma o lote. O que recebe pode ver o mesmo registo duas vezes,
//! se este programa cair entre a resposta e o disco: conhece-o pela base e pelo LSN.
//!
//! [Standard Webhooks]: https://www.standardwebhooks.com

use crate::levar::{passa, Destino, Falha, Lote};
use crate::pasta::Pasta;
use crate::registo::{Marca, Registo};
use base64::{engine::general_purpose::STANDARD, Engine};
use heraclitus_core::data::iso_ms_utc;
use heraclitus_http::{Cliente, Method, Resposta};
use serde::Serialize;
use std::time::Duration;

const PREFIXO: &str = "whsec_";

pub struct Segredo(ring::hmac::Key);

impl Segredo {
    /// `whsec_` e o base64 de 24 a 64 bytes.
    pub fn ler(texto: &str) -> Result<Self, String> {
        let chave = texto
            .trim()
            .strip_prefix(PREFIXO)
            .and_then(|b| STANDARD.decode(b).ok())
            .filter(|b| (24..=64).contains(&b.len()))
            .ok_or(
                "o segredo tem de ser whsec_ e o base64 de 24 a 64 bytes; crie um com new-secret",
            )?;
        Ok(Self(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &chave)))
    }

    pub fn novo() -> String {
        format!("{PREFIXO}{}", STANDARD.encode(rand::random::<[u8; 32]>()))
    }

    fn assinar(&self, id: &str, hora: i64, corpo: &str) -> String {
        let h = ring::hmac::sign(&self.0, format!("{id}.{hora}.{corpo}").as_bytes());
        format!("v1,{}", STANDARD.encode(h))
    }
}

/// O que segue em cada pedido.
#[derive(Serialize)]
struct Corpo<'a> {
    r#type: &'a str,
    timestamp: String,
    data: &'a Lote<'a>,
}

pub struct Webhook {
    pub cliente: Cliente,
    pub segredo: Option<Segredo>,
    /// `Bearer ...`, se quem recebe o pede.
    pub autorizacao: Option<String>,
    pub pasta: Pasta,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn segundos(r: &Resposta) -> Option<Duration> {
    r.cabecalho("retry-after")?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

/// O que uma resposta diz destes registos.
fn veredicto(r: &Resposta) -> Result<(), Falha> {
    match r.estado {
        200..=299 => Ok(()),
        // O pedido não chegou a ser visto por quem o devia tratar.
        300..=399 | 401 | 403 | 404 | 405 | 407 => Err(passa(format!(
            "{} (o endereço ou a credencial não servem)",
            r.resumo()
        ))),
        408 | 425 | 429 | 500..=599 => Err(Falha::Passageira(r.resumo(), segundos(r))),
        _ => Err(Falha::Recusado(r.resumo())),
    }
}

impl Destino for Webhook {
    async fn ultima(&mut self) -> Result<Option<Marca>, Falha> {
        self.pasta.ultima()
    }

    async fn entregar(&mut self, lote: &Lote<'_>, ate: &Marca) -> Result<(), Falha> {
        if let (Some(a), Some(b)) = (lote.records.first(), lote.records.last()) {
            let agora = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
            let corpo = serde_json::to_string(&Corpo {
                r#type: "heraclitusdb.records",
                timestamp: iso_ms_utc(agora),
                data: lote,
            })
            .map_err(|e| Falha::Fatal(e.to_string()))?;
            let hora = agora / 1000;
            // O mesmo lote repetido leva o mesmo identificador.
            let base = ring::digest::digest(&ring::digest::SHA256, lote.database.as_bytes());
            let id = format!("hdb_{}_{}_{}", hex(&base.as_ref()[..8]), a.lsn, b.lsn);
            let hora_texto = hora.to_string();
            let assinatura = self.segredo.as_ref().map(|s| s.assinar(&id, hora, &corpo));
            let mut h = vec![("webhook-id", &*id), ("webhook-timestamp", &*hora_texto)];
            h.extend(assinatura.iter().map(|a| ("webhook-signature", &**a)));
            h.extend(self.autorizacao.iter().map(|a| ("authorization", &**a)));
            let r = self
                .cliente
                .pedir(Method::POST, &h, corpo.into_bytes())
                .await
                .map_err(passa)?;
            veredicto(&r)?;
        }
        self.pasta.guardar(ate)
    }

    async fn recusar(&mut self, r: &Registo, motivo: &str, ate: &Marca) -> Result<(), Falha> {
        self.pasta.recusar(r, motivo)?;
        self.pasta.guardar(ate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O valor esperado foi calculado fora deste programa, com a mesma conta que dá a
    /// assinatura do exemplo publicado em docs.svix.com.
    #[test]
    fn a_assinatura_e_a_do_standard_webhooks() {
        let chave = STANDARD.encode(b"chave publica, so para os testes");
        let s = Segredo::ler(&format!("{PREFIXO}{chave}")).unwrap();
        assert_eq!(
            s.assinar(
                "msg_1",
                1614265330,
                r#"{"test": 2432232314}"#
            ),
            "v1,by+Ox17bITjri0/U3PB3MGcZKo2eOAh08eI32m98AXw="
        );
        assert!(Segredo::ler(&Segredo::novo()).is_ok());
        for mau in [
            "",
            "whsec_",
            "whsec_AAAA",
            chave.as_str(),
        ] {
            assert!(Segredo::ler(mau).is_err(), "{mau}");
        }
    }
}
