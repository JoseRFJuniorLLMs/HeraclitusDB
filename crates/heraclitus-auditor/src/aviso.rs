//! O aviso por HTTP: um POST em JSON para o endereço que o operador escolheu.

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{self, pki_types::ServerName};

const PRAZO: Duration = Duration::from_secs(10);

/// Para onde vão os avisos. O endereço costuma trazer um segredo no caminho, por
/// isso nunca aparece num log.
#[derive(Clone)]
pub struct Destino {
    tls: bool,
    host: String,
    porto: u16,
    caminho: String,
    token: Option<String>,
}

impl std::fmt::Debug for Destino {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Destino({}:{})", self.host, self.porto)
    }
}

impl Destino {
    pub fn ler(url: &str, token: Option<String>) -> Result<Self, String> {
        let (tls, resto) = match url.split_once("://") {
            Some(("https", r)) => (true, r),
            Some(("http", r)) => (false, r),
            _ => return Err("o webhook tem de começar por https:// ou http://".into()),
        };
        let (autoridade, caminho) = match resto.find('/') {
            Some(i) => resto.split_at(i),
            None => (resto, "/"),
        };
        let mau = |s: &str| !s.bytes().all(|b| b.is_ascii_graphic());
        if autoridade.contains('@') || mau(autoridade) || mau(caminho) {
            return Err("o endereço do webhook não é válido".into());
        }
        if token.as_deref().is_some_and(mau) {
            return Err("o token do webhook tem caracteres que não podem ir num cabeçalho".into());
        }
        // Um IPv6 vem entre parênteses rectos, e os dois pontos são dele.
        let (host, porto) = match autoridade.rfind(':') {
            Some(i) if !autoridade.ends_with(']') => (
                &autoridade[..i],
                autoridade[i + 1..]
                    .parse()
                    .map_err(|_| "o porto do webhook não é válido".to_string())?,
            ),
            _ => (autoridade, if tls { 443 } else { 80 }),
        };
        if host.is_empty() {
            return Err("o webhook não diz a que servidor ligar".into());
        }
        Ok(Self {
            tls,
            host: host.trim_matches(['[', ']']).into(),
            porto,
            caminho: caminho.split('#').next().unwrap_or("/").into(),
            token,
        })
    }

    /// Entrega um aviso; insiste três vezes antes de desistir.
    pub async fn enviar(&self, corpo: &serde_json::Value) -> Result<(), String> {
        let mut erro = String::new();
        for tentativa in 0..3u32 {
            if tentativa > 0 {
                tokio::time::sleep(Duration::from_secs(1 << tentativa)).await;
            }
            match tokio::time::timeout(PRAZO, self.tentar(corpo)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => erro = e,
                Err(_) => erro = "o webhook não respondeu a tempo".into(),
            }
        }
        Err(erro)
    }

    async fn tentar(&self, corpo: &serde_json::Value) -> Result<(), String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.porto))
            .await
            .map_err(|e| format!("ligação ao webhook: {e}"))?;
        if !self.tls {
            return self.pedir(tcp, corpo).await;
        }
        let mut raizes = rustls::RootCertStore::empty();
        raizes.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let provedor = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provedor)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(raizes)
            .with_no_client_auth();
        let nome = ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(nome, tcp)
            .await
            .map_err(|e| format!("TLS com o webhook: {e}"))?;
        self.pedir(tls, corpo).await
    }

    async fn pedir(
        &self,
        mut s: impl AsyncRead + AsyncWrite + Unpin,
        corpo: &serde_json::Value,
    ) -> Result<(), String> {
        let corpo = corpo.to_string();
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut pedido = format!(
            "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: heraclitus-auditor/{}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.caminho,
            self.porto,
            env!("CARGO_PKG_VERSION"),
            corpo.len(),
        );
        if let Some(t) = &self.token {
            pedido.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        pedido.push_str("\r\n");
        pedido.push_str(&corpo);
        let falha = |e: std::io::Error| format!("webhook: {e}");
        s.write_all(pedido.as_bytes()).await.map_err(falha)?;
        s.flush().await.map_err(falha)?;
        // Só interessa o estado: `HTTP/1.1 204 ...`.
        let mut linha = [0u8; 12];
        s.read_exact(&mut linha).await.map_err(falha)?;
        if linha.starts_with(b"HTTP/1.") && linha[8] == b' ' && linha[9] == b'2' {
            Ok(())
        } else {
            Err(format!(
                "o webhook respondeu {}",
                String::from_utf8_lossy(&linha[9..]).escape_default()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enderecos() {
        let d = |u: &str| Destino::ler(u, None).map(|d| (d.tls, d.host, d.porto, d.caminho));
        let certo = |t: bool, h: &str, p: u16, c: &str| Ok((t, h.to_string(), p, c.to_string()));
        assert_eq!(
            d("https://a.exemplo/x?y=1#z"),
            certo(true, "a.exemplo", 443, "/x?y=1")
        );
        assert_eq!(d("http://a:8080"), certo(false, "a", 8080, "/"));
        assert_eq!(d("http://[::1]:9/x"), certo(false, "::1", 9, "/x"));
        assert_eq!(d("https://[::1]"), certo(true, "::1", 443, "/"));
        for mau in [
            "a.exemplo",
            "ftp://a",
            "http://",
            "http://a:x",
            "http://u:p@a/",
            "http://a/\r\nX: 1",
        ] {
            assert!(Destino::ler(mau, None).is_err(), "{mau}");
        }
        assert!(Destino::ler("http://a", Some("t\r\nX: 1".into())).is_err());
        let d = Destino::ler("https://a/segredo", Some("t".into())).unwrap();
        assert_eq!(format!("{d:?}"), "Destino(a:443)");
    }
}
