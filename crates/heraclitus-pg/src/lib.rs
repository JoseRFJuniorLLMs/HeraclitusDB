//! A ligação a um PostgreSQL, com TLS.

use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::{Client, Config, Error};
use tokio_postgres_rustls::MakeRustlsConnect;

pub use tokio_postgres;

#[derive(Clone)]
pub struct Endereco {
    config: Config,
    tls: MakeRustlsConnect,
}

impl Endereco {
    /// `ca_pem` substitui as autoridades do sistema. `programa` é o nome com que a
    /// ligação aparece no PostgreSQL.
    pub fn ler(dsn: &str, programa: &str, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        let mut config: Config = dsn.trim().parse().map_err(|_| {
            // A mensagem do analisador podia repetir a palavra-passe.
            "a ligação ao PostgreSQL não é válida: use postgresql://utilizador@servidor/base"
                .to_string()
        })?;
        config
            .application_name(programa)
            .connect_timeout(Duration::from_secs(10))
            .keepalives_idle(Duration::from_secs(30));
        Ok(Self {
            config,
            tls: tls(ca_pem)?,
        })
    }

    pub async fn ligar(&self) -> Result<Client, Error> {
        let (c, ligacao) = self.config.connect(self.tls.clone()).await?;
        tokio::spawn(async move {
            if let Err(e) = ligacao.await {
                tracing::warn!(motivo = %porque(&e), "a ligação ao PostgreSQL caiu");
            }
        });
        Ok(c)
    }
}

fn tls(ca_pem: Option<&[u8]>) -> Result<MakeRustlsConnect, String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut raizes = rustls::RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for c in CertificateDer::pem_slice_iter(pem) {
                let c = c.map_err(|e| format!("autoridade do PostgreSQL: {e:?}"))?;
                raizes
                    .add(c)
                    .map_err(|e| format!("autoridade do PostgreSQL: {e}"))?;
            }
        }
        None => {
            raizes.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        }
    }
    let provedor = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provedor)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(raizes)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls))
}

pub fn porque(e: &Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("{}: {}", d.code().code(), d.message()),
        None => {
            let causa = std::error::Error::source(e).map(|c| format!(": {c}"));
            format!("{e}{}", causa.unwrap_or_default())
        }
    }
}
