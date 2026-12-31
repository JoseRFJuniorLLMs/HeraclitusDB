//! O servidor com TLS arranca e atende. Até à 3.0.6 entrava em pânico ao ligar
//! o TLS e, como fora do loopback o TLS é obrigatório, não atendia a rede.

use heraclitus_client::{AppendOptions, Client};
use heraclitus_core::HeraclitusConfig;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use std::time::Duration;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::{pem::LineEnding, EncodePem};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

struct Autoridade {
    chave: SigningKey,
    nome: x509_cert::name::Name,
    pem: Vec<u8>,
}

fn chave() -> SigningKey {
    SigningKey::random(&mut rand::thread_rng())
}

fn certificado(perfil: Profile, cn: &str, de: &SigningKey, por: &SigningKey) -> Vec<u8> {
    let mut b = CertificateBuilder::new(
        perfil,
        rand::random::<u32>().into(),
        x509_cert::time::Validity::from_now(Duration::from_secs(3600)).unwrap(),
        format!("CN={cn}").parse().unwrap(),
        SubjectPublicKeyInfoOwned::from_key(*de.verifying_key()).unwrap(),
        por,
    )
    .unwrap();
    if cn == "localhost" {
        let nome = GeneralName::DnsName("localhost".to_string().try_into().unwrap());
        b.add_extension(&SubjectAltName(vec![nome])).unwrap();
    }
    let cert = b.build::<DerSignature>().unwrap();
    cert.to_pem(LineEnding::LF).unwrap().into_bytes()
}

impl Autoridade {
    fn nova(cn: &str) -> Self {
        let chave = chave();
        Self {
            pem: certificado(Profile::Root, cn, &chave, &chave),
            nome: format!("CN={cn}").parse().unwrap(),
            chave,
        }
    }

    /// Certificado e chave em PEM.
    fn emitir(&self, cn: &str) -> (Vec<u8>, Vec<u8>) {
        let k = chave();
        let perfil = Profile::Leaf {
            issuer: self.nome.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        };
        let cert = certificado(perfil, cn, &k, &self.chave);
        let chave = k.to_pkcs8_pem(LineEnding::LF).unwrap();
        (cert, chave.as_bytes().to_vec())
    }
}

fn portos() -> [String; 3] {
    let l = [0; 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    l.map(|l| l.local_addr().unwrap().to_string())
}

/// Um servidor de cada vez: dois testes a escolher portos livres ao mesmo tempo podiam
/// ficar com o mesmo, e um falava com o servidor do outro.
static UM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn com_servidor<F: std::future::Future>(
    ca_de_clientes: Option<&Autoridade>,
    ca: &Autoridade,
    corpo: impl FnOnce(String) -> F,
) {
    let _vez = UM.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let (cert, chave) = ca.emitir("localhost");
    std::fs::write(dir.path().join("s.crt"), cert).unwrap();
    std::fs::write(dir.path().join("s.key"), chave).unwrap();
    let [grpc, rest, _] = portos();
    let mut config = HeraclitusConfig {
        data_dir: dir.path().join("data"),
        grpc_addr: grpc.clone(),
        rest_addr: rest,
        tls_cert_path: Some(dir.path().join("s.crt")),
        tls_key_path: Some(dir.path().join("s.key")),
        ..HeraclitusConfig::default()
    };
    if let Some(c) = ca_de_clientes {
        std::fs::write(dir.path().join("c.crt"), &c.pem).unwrap();
        config.tls_client_ca_path = Some(dir.path().join("c.crt"));
    }
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (pronto_tx, pronto) = tokio::sync::oneshot::channel::<()>();
    let servidor = tokio::spawn(async move {
        let _ = pronto_tx.send(());
        heraclitus_server::serve(config, async {
            let _ = rx.await;
        })
        .await
    });
    pronto.await.unwrap();
    let endereco = grpc.clone();
    for _ in 0..200 {
        if std::net::TcpStream::connect(&endereco).is_ok() {
            break;
        }
        assert!(!servidor.is_finished(), "não arrancou com TLS");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    corpo(grpc).await;
    let _ = tx.send(());
    servidor.await.unwrap().unwrap();
}

async fn ligar(
    addr: &str,
    ca: &Autoridade,
    eu: Option<(Vec<u8>, Vec<u8>)>,
) -> Result<Client, String> {
    let url = format!("https://{addr}");
    let mut c = Client::connect_tls(url, ca.pem.clone(), "localhost", eu, Duration::from_secs(5))
        .await
        .map_err(|e| e.to_string())?;
    // Com mTLS, a recusa do servidor só aparece na primeira chamada.
    c.append("a", b"x", AppendOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    Ok(c)
}

#[tokio::test(flavor = "multi_thread")]
async fn atende_por_tls_e_so_por_tls() {
    let (ca, outra) = (Autoridade::nova("ca"), Autoridade::nova("outra"));
    let (ca, outra) = (&ca, &outra);
    com_servidor(None, ca, |addr| async move {
        ligar(&addr, ca, None).await.unwrap();
        assert!(ligar(&addr, outra, None).await.is_err());
        let mut em_claro = match Client::connect(format!("http://{addr}")).await {
            Ok(c) => c,
            Err(_) => return,
        };
        assert!(em_claro.snapshot().await.is_err());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn com_autoridade_de_clientes_so_entra_quem_ela_certificou() {
    let (ca, clientes) = (Autoridade::nova("ca"), Autoridade::nova("clientes"));
    let (ca, clientes) = (&ca, &clientes);
    com_servidor(Some(clientes), ca, |addr| async move {
        ligar(&addr, ca, Some(clientes.emitir("eu"))).await.unwrap();
        assert!(ligar(&addr, ca, None).await.is_err());
        let estranho = ca.emitir("eu");
        assert!(ligar(&addr, ca, Some(estranho)).await.is_err());
    })
    .await;
}
