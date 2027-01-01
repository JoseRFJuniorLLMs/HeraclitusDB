//! Um servidor de verdade dentro do teste.
#![allow(dead_code)]

use heraclitus_client::Client;
use heraclitus_core::{AccessCredential, AccessRole, AccessScope, FsyncPolicy, HeraclitusConfig};
use heraclitus_proof::ChavePublica;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;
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

/// Um endereço local que nenhum outro teste deste processo recebeu. Entre
/// escolher o porto e o servidor o ocupar, o sistema pode dá-lo ao teste do
/// lado, e o cliente falava com o servidor errado.
fn endereco_novo() -> String {
    static DADOS: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    let mut dados = DADOS.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        if dados.insert(addr.port()) {
            return addr.to_string();
        }
    }
}

pub struct Servidor {
    pub addr: String,
    pub rest: String,
    fim: Option<tokio::sync::oneshot::Sender<()>>,
    tarefa: tokio::task::JoinHandle<Result<(), heraclitus_core::HeraclitusError>>,
}

impl Servidor {
    pub async fn em(dir: &Path, config: HeraclitusConfig) -> Self {
        let prazo = Instant::now() + Duration::from_secs(60);
        loop {
            match Self::tentar(dir, config.clone(), prazo).await {
                Ok(s) => return s,
                // Outro teste ficou com o porto, ou o servidor anterior ainda larga a pasta.
                Err(e) if e.contains("in use") || e.contains("já está aberto") => {
                    assert!(Instant::now() < prazo, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    async fn tentar(dir: &Path, config: HeraclitusConfig, prazo: Instant) -> Result<Self, String> {
        let [addr, rest] = [0; 2].map(|_| endereco_novo());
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
        });
        while Client::connect(format!("http://{addr}")).await.is_err() {
            assert!(Instant::now() < prazo);
            if tarefa.is_finished() {
                return Err(format!("{:?}", tarefa.await.unwrap()));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(Self {
            addr,
            rest,
            fim: Some(tx),
            tarefa,
        })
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
        self.tarefa.await.unwrap().unwrap();
    }
}

pub fn chave(dir: &Path) -> ChavePublica {
    ChavePublica::ler(&std::fs::read_to_string(dir.join("data/signing/state.pub")).unwrap())
        .unwrap()
}

/// Troca os registos todos mantendo o identificador da base: guarda o catálogo e
/// substitui o resto por um log novo com esse identificador.
pub fn refazer(log: &Path, n: u32) {
    use heraclitus_log::v6::V6Log;
    let ns = V6Log::open(log, 1 << 20, FsyncPolicy::Always)
        .unwrap()
        .manifest()
        .storage_namespace_id;
    std::fs::remove_dir_all(log).unwrap();
    std::fs::create_dir_all(log.join("segments")).unwrap();
    heraclitus_log::v6::RawSegmentWriter::create(
        &log.join("segments/00000000000000000000.active.hrkl"),
        heraclitus_log::v6::SegmentInit {
            segment_id: 0,
            created_hlc: 1,
            first_lsn: 0,
            writer_epoch: 1,
            storage_namespace_id: ns,
        },
    )
    .unwrap();
    let novo = V6Log::open(log, 1 << 20, FsyncPolicy::Always).unwrap();
    assert_eq!(novo.manifest().storage_namespace_id, ns);
    for i in 0..n {
        novo.append(heraclitus_core::Episode::new(
            "a",
            heraclitus_core::EventKind::Observation,
            format!("falso {i}").into_bytes(),
        ))
        .unwrap();
    }
}
