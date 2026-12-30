//! Um servidor de verdade dentro do teste.
#![allow(dead_code)]

use heraclitus_client::Client;
use heraclitus_core::{AccessCredential, AccessRole, AccessScope, HeraclitusConfig};
use std::path::Path;
use std::time::{Duration, Instant};

pub fn token(quem: &str) -> String {
    format!("{quem}-0123456789abcdef0123456789abcdef")
}

pub fn cred(quem: &str, papel: AccessRole, scopes: Option<Vec<AccessScope>>) -> AccessCredential {
    AccessCredential {
        principal: quem.into(),
        token_blake3: blake3::hash(token(quem).as_bytes()).to_hex().to_string(),
        roles: vec![papel],
        scopes,
    }
}

pub struct Servidor {
    pub addr: String,
    pub rest: String,
    fim: Option<tokio::sync::oneshot::Sender<()>>,
    tarefa: tokio::task::JoinHandle<()>,
}

impl Servidor {
    pub async fn em(dir: &Path, config: HeraclitusConfig) -> Self {
        let l = [0; 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [addr, rest, _] = l.map(|l| l.local_addr().unwrap().to_string());
        let config = HeraclitusConfig {
            data_dir: dir.join("data"),
            grpc_addr: addr.clone(),
            rest_addr: rest.clone(),
            ..config
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tarefa = tokio::spawn(async move {
            heraclitus_server::serve(config, async {
                let _ = rx.await;
            })
            .await
            .unwrap()
        });
        let prazo = Instant::now() + Duration::from_secs(60);
        while Client::connect(format!("http://{addr}")).await.is_err() {
            assert!(!tarefa.is_finished() && Instant::now() < prazo);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            addr,
            rest,
            fim: Some(tx),
            tarefa,
        }
    }

    pub async fn cliente(&self) -> Client {
        Client::connect(format!("http://{}", self.addr))
            .await
            .unwrap()
    }

    pub async fn como(&self, quem: &str) -> Client {
        self.cliente()
            .await
            .with_bearer_token(&token(quem))
            .unwrap()
    }

    pub async fn parar(mut self) {
        let _ = self.fim.take().unwrap().send(());
        self.tarefa.await.unwrap();
    }
}
