//! O aviso por HTTP: um POST em JSON para o endereço que o operador escolheu.

use crate::{Cliente, Endereco, Method};
use std::time::Duration;

/// Para onde vão os avisos.
#[derive(Clone)]
pub struct Destino {
    endereco: Endereco,
    autorizacao: Option<String>,
}

impl std::fmt::Debug for Destino {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Destino({})", self.endereco)
    }
}

impl Destino {
    pub fn ler(url: &str, token: Option<String>) -> Result<Self, String> {
        let endereco = Endereco::ler(url).map_err(|e| format!("webhook: {e}"))?;
        if token
            .as_deref()
            .is_some_and(|t| !t.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err("o token do webhook tem caracteres que não podem ir num cabeçalho".into());
        }
        Ok(Self {
            endereco,
            autorizacao: token.map(|t| format!("Bearer {t}")),
        })
    }

    /// Entrega um aviso; insiste três vezes antes de desistir.
    pub async fn enviar(&self, corpo: &serde_json::Value) -> Result<(), String> {
        let cliente = Cliente::novo(self.endereco.clone(), None)?;
        let cabecalhos: Vec<_> = self
            .autorizacao
            .iter()
            .map(|a| ("authorization", a.as_str()))
            .collect();
        let mut erro = String::new();
        for tentativa in 0..3u32 {
            if tentativa > 0 {
                tokio::time::sleep(Duration::from_secs(1 << tentativa)).await;
            }
            let corpo = corpo.to_string().into_bytes();
            match cliente.pedir(Method::POST, &cabecalhos, corpo).await {
                Ok(r) if r.certa() => return Ok(()),
                Ok(r) => erro = format!("o webhook respondeu {}", r.estado),
                Err(e) => erro = format!("webhook: {e}"),
            }
        }
        Err(erro)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn o_segredo_nao_aparece() {
        assert!(Destino::ler("http://a", Some("t\r\nX: 1".into())).is_err());
        let d = Destino::ler("https://a/segredo", Some("t".into())).unwrap();
        assert_eq!(format!("{d:?}"), "Destino(a:443)");
    }
}
