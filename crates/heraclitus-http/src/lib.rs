//! Um cliente HTTP/1.1 para falar com um só endereço, o que o operador escolheu.
//!
//! Não segue redireccionamentos, não usa proxies e nunca escreve o caminho num
//! log ou num erro: o endereço de um webhook costuma trazer lá um segredo.

pub mod aviso;

pub use hyper::Method;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HeaderName, HeaderValue, CONTENT_TYPE, HOST, USER_AGENT};
use hyper::{HeaderMap, Request};
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

/// Para onde se liga.
#[derive(Clone, PartialEq, Eq)]
pub struct Endereco {
    tls: bool,
    host: String,
    porto: u16,
    caminho: String,
}

impl std::fmt::Debug for Endereco {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// O servidor e o porto, sem o caminho.
impl std::fmt::Display for Endereco {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.autoridade())
    }
}

impl Endereco {
    pub fn ler(url: &str) -> Result<Self, String> {
        let (tls, resto) = match url.trim().split_once("://") {
            Some(("https", r)) => (true, r),
            Some(("http", r)) => (false, r),
            _ => return Err("o endereço tem de começar por https:// ou http://".into()),
        };
        let (autoridade, caminho) = match resto.find('/') {
            Some(i) => resto.split_at(i),
            None => (resto, "/"),
        };
        let mau = |s: &str| !s.bytes().all(|b| b.is_ascii_graphic());
        if autoridade.contains(['@', '?', '#']) || mau(autoridade) || mau(caminho) {
            return Err("o endereço não é válido".into());
        }
        // Um IPv6 vem entre parênteses rectos, e os dois pontos são dele.
        let (host, porto) = match autoridade.rfind(':') {
            Some(i) if !autoridade.ends_with(']') => (
                &autoridade[..i],
                autoridade[i + 1..]
                    .parse()
                    .map_err(|_| "o porto do endereço não é válido".to_string())?,
            ),
            _ => (autoridade, if tls { 443 } else { 80 }),
        };
        if host.is_empty() {
            return Err("o endereço não diz a que servidor ligar".into());
        }
        Ok(Self {
            tls,
            host: host.trim_matches(['[', ']']).into(),
            porto,
            caminho: caminho.split('#').next().unwrap_or("/").into(),
        })
    }

    /// O mesmo servidor, um pouco mais abaixo.
    pub fn junto(&self, pedaco: &str) -> Self {
        Self {
            caminho: format!("{}/{pedaco}", self.caminho.trim_end_matches('/')),
            ..self.clone()
        }
    }

    pub fn cifrado(&self) -> bool {
        self.tls
    }

    /// Está neste computador: o que se lhe manda não passa pela rede.
    pub fn local(&self) -> bool {
        self.host == "localhost"
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    fn autoridade(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.porto)
        } else {
            format!("{}:{}", self.host, self.porto)
        }
    }
}

#[derive(Debug, Clone)]
pub struct Resposta {
    pub estado: u16,
    pub cabecalhos: HeaderMap,
    pub corpo: Vec<u8>,
}

impl Resposta {
    pub fn certa(&self) -> bool {
        (200..300).contains(&self.estado)
    }

    pub fn cabecalho(&self, nome: &str) -> Option<&str> {
        self.cabecalhos.get(nome)?.to_str().ok()
    }

    /// O princípio do corpo, para pôr num erro sem mexer no terminal de quem o lê.
    pub fn resumo(&self) -> String {
        let s: String = String::from_utf8_lossy(&self.corpo)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        format!("{} {}", self.estado, s.trim()).trim().to_string()
    }
}

type Ligacao = SendRequest<Full<Bytes>>;

/// Mantém a ligação aberta entre pedidos, que se fazem um de cada vez.
pub struct Cliente {
    endereco: Endereco,
    tls: Option<tokio_rustls::TlsConnector>,
    prazo: Duration,
    ligacao: Mutex<Option<Ligacao>>,
}

/// O maior corpo de resposta que se lê.
const MAX_CORPO: usize = 1 << 20;

impl Cliente {
    /// `ca_pem` substitui as autoridades do sistema.
    pub fn novo(endereco: Endereco, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        Ok(Self {
            tls: endereco.tls.then(|| conector(ca_pem)).transpose()?,
            endereco,
            prazo: Duration::from_secs(10),
            ligacao: Mutex::new(None),
        })
    }

    pub fn com_prazo(mut self, prazo: Duration) -> Self {
        self.prazo = prazo;
        self
    }

    pub fn endereco(&self) -> &Endereco {
        &self.endereco
    }

    /// Faz um pedido. `Err` é não haver resposta; uma recusa é uma [`Resposta`].
    ///
    /// Uma ligação que estava aberta e afinal já não servia refaz-se uma vez, mas
    /// só se o pedido não chegou a sair.
    pub async fn pedir(
        &self,
        metodo: Method,
        cabecalhos: &[(&str, &str)],
        corpo: Vec<u8>,
    ) -> Result<Resposta, String> {
        let mut pedido = Request::builder()
            .method(metodo)
            .uri(&self.endereco.caminho)
            .body(Full::new(Bytes::from(corpo)))
            .map_err(|_| "o caminho do endereço não é válido".to_string())?;
        let h = pedido.headers_mut();
        h.insert(HOST, valor(&self.endereco.autoridade())?);
        h.insert(
            USER_AGENT,
            HeaderValue::from_static(concat!("heraclitusdb/", env!("CARGO_PKG_VERSION"))),
        );
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for (n, v) in cabecalhos {
            let n = HeaderName::from_bytes(n.as_bytes()).map_err(|e| e.to_string())?;
            h.insert(n, valor(v)?);
        }
        tokio::time::timeout(self.prazo, self.enviar(pedido))
            .await
            .map_err(|_| format!("{} não respondeu a tempo", self.endereco))?
    }

    async fn enviar(&self, mut pedido: Request<Full<Bytes>>) -> Result<Resposta, String> {
        // Tirada daqui enquanto se usa: se o prazo cortar a meio, não fica cá uma
        // ligação com meia resposta por ler.
        let mut guardada = self.ligacao.lock().await;
        let mut resposta = None;
        if let Some(mut l) = guardada.take() {
            if l.ready().await.is_ok() {
                match l.try_send_request(pedido).await {
                    Ok(r) => {
                        resposta = Some((l, r));
                        pedido = Request::default();
                    }
                    Err(mut e) => match e.take_message() {
                        Some(p) => pedido = p,
                        None => return Err(self.falha(e.into_error())),
                    },
                }
            }
        }
        let (l, r) = match resposta {
            Some(r) => r,
            None => {
                let mut l = self.ligar().await?;
                let r = l.send_request(pedido).await.map_err(|e| self.falha(e))?;
                (l, r)
            }
        };
        let (partes, corpo) = r.into_parts();
        let corpo = Limited::new(corpo, MAX_CORPO)
            .collect()
            .await
            .map_err(|e| self.falha(e))?
            .to_bytes()
            .to_vec();
        *guardada = Some(l);
        Ok(Resposta {
            estado: partes.status.as_u16(),
            cabecalhos: partes.headers,
            corpo,
        })
    }

    fn falha(&self, e: impl std::fmt::Display) -> String {
        format!("{}: {e}", self.endereco)
    }

    async fn ligar(&self) -> Result<Ligacao, String> {
        let e = &self.endereco;
        let tcp = TcpStream::connect((e.host.as_str(), e.porto))
            .await
            .map_err(|x| self.falha(x))?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => self.apertar(tcp).await,
            Some(c) => {
                let nome = ServerName::try_from(e.host.clone()).map_err(|x| self.falha(x))?;
                let tls = c
                    .connect(nome, tcp)
                    .await
                    .map_err(|x| self.falha(format!("TLS: {x}")))?;
                self.apertar(tls).await
            }
        }
    }

    async fn apertar<S>(&self, s: S) -> Result<Ligacao, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (l, conducao) = hyper::client::conn::http1::handshake(TokioIo::new(s))
            .await
            .map_err(|e| self.falha(e))?;
        tokio::spawn(async move {
            let _ = conducao.await;
        });
        Ok(l)
    }
}

fn valor(v: &str) -> Result<HeaderValue, String> {
    // Sem dizer qual: pode ser um token.
    HeaderValue::from_str(v).map_err(|_| "há um cabeçalho com caracteres inválidos".into())
}

fn conector(ca_pem: Option<&[u8]>) -> Result<tokio_rustls::TlsConnector, String> {
    let mut raizes = RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for c in CertificateDer::pem_slice_iter(pem) {
                let c = c.map_err(|e| format!("certificado da autoridade: {e}"))?;
                raizes.add(c).map_err(|e| e.to_string())?;
            }
            if raizes.is_empty() {
                return Err("o ficheiro da autoridade não tem nenhum certificado".into());
            }
        }
        None => {
            raizes.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        }
    }
    let provedor = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provedor)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(raizes)
        .with_no_client_auth();
    Ok(Arc::new(config).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enderecos() {
        let d = |u: &str| Endereco::ler(u).map(|d| (d.tls, d.host, d.porto, d.caminho));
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
            "http://a?x",
            "http://u:p@a/",
            "http://a/\r\nX: 1",
        ] {
            assert!(Endereco::ler(mau).is_err(), "{mau}");
        }
        let e = Endereco::ler("https://a/segredo/").unwrap();
        assert_eq!(format!("{e:?} {e}"), "a:443 a:443");
        assert_eq!(e.junto("x").caminho, "/segredo/x");
        assert_eq!(Endereco::ler("http://a").unwrap().junto("x").caminho, "/x");
    }

    /// Responde a cada ligação com `v`, uma resposta por pedido, e fecha.
    async fn servidor(v: Vec<&'static str>) -> (Endereco, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = Endereco::ler(&format!("http://{}/a", l.local_addr().unwrap())).unwrap();
        let vistos = Arc::new(Mutex::new(Vec::new()));
        let guardar = vistos.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                for r in &v {
                    let (mut b, mut t) = ([0; 1024], String::new());
                    while !t.ends_with("fim") {
                        let n = s.read(&mut b).await.unwrap();
                        assert!(n > 0);
                        t.push_str(std::str::from_utf8(&b[..n]).unwrap());
                    }
                    guardar.lock().await.push(t);
                    s.write_all(r.as_bytes()).await.unwrap();
                }
            }
        });
        (e, vistos)
    }

    #[tokio::test]
    async fn repete_a_ligacao_que_se_fechou_e_mostra_a_recusa() {
        let (e, vistos) = servidor(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 409 X\r\nRetry-After: 7\r\nContent-Length: 4\r\n\r\n12\x07\n",
        ])
        .await;
        let c = Cliente::novo(e, None).unwrap();
        for volta in 0..3 {
            let r = c
                .pedir(Method::POST, &[("x-a", "1")], b"fim".to_vec())
                .await
                .unwrap();
            assert!(r.certa() && r.corpo == b"ok", "{volta}");
            let r = c.pedir(Method::POST, &[], b"fim".to_vec()).await.unwrap();
            assert_eq!((r.estado, r.cabecalho("retry-after")), (409, Some("7")));
            assert_eq!(r.resumo(), "409 12");
            // Dá tempo a que se saiba que o outro lado fechou.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let v = vistos.lock().await;
        assert_eq!(v.len(), 6);
        assert!(v[0].starts_with("POST /a HTTP/1.1\r\n") && v[0].contains("x-a: 1\r\n"));
    }

    #[tokio::test]
    async fn quem_nao_responde_nao_prende() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = Endereco::ler(&format!("http://{}/segredo", l.local_addr().unwrap())).unwrap();
        let c = Cliente::novo(e, None)
            .unwrap()
            .com_prazo(Duration::from_millis(200));
        let erro = c.pedir(Method::GET, &[], vec![]).await.unwrap_err();
        assert!(erro.contains("não respondeu a tempo"), "{erro}");
        assert!(!erro.contains("segredo"));
        assert!(c.ligacao.lock().await.is_none());
        assert!(c
            .pedir(Method::GET, &[("a", "b\r\nc: d")], vec![])
            .await
            .is_err());
    }
}
