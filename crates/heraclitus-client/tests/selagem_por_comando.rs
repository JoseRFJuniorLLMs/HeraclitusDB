//! `admin seal` e a selagem por idade, por um servidor real.

use heraclitus_client::{AppendOptions, Client};
use heraclitus_core::HeraclitusConfig;
use std::time::{Duration, Instant};

fn porto() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("127.0.0.1:{}", l.local_addr().unwrap().port())
}

async fn servidor(
    dir: &std::path::Path,
    idade: u64,
) -> (
    Client,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let grpc = porto();
    let config = HeraclitusConfig {
        data_dir: dir.to_path_buf(),
        grpc_addr: grpc.clone(),
        rest_addr: porto(),
        v6_seal_interval_secs: idade,
        ..Default::default()
    };
    let mut plane = heraclitus_server::agent_plane::AgentPlane::default();
    plane.black_box.console.addr = porto();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tarefa = tokio::spawn(async move {
        heraclitus_server::serve_with_agent_plane(config, plane, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    let prazo = Instant::now() + Duration::from_secs(60);
    loop {
        match Client::connect(format!("http://{grpc}")).await {
            Ok(c) => return (c, tx, tarefa),
            Err(e) => {
                assert!(!tarefa.is_finished() && Instant::now() < prazo, "{e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn enviar(c: &mut Client, n: usize) {
    for i in 0..n {
        c.append(
            "teste",
            format!("envio {i}").as_bytes(),
            AppendOptions::default(),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn o_comando_sela_o_que_existe_e_responde_a_raiz() {
    let dir = tempfile::tempdir().unwrap();
    let (mut c, tx, tarefa) = servidor(dir.path(), 0).await;
    enviar(&mut c, 210).await;
    let (ok, msg) = c.admin("seal", "").await.unwrap();
    assert!(ok, "{msg}");
    let v: serde_json::Value = serde_json::from_str(&msg).unwrap();
    let ultimo = v["sealed"]["last_lsn"].as_u64().unwrap();
    assert!(ultimo >= 209, "{msg}");
    assert_eq!(v["sealed"]["logical_root"].as_str().unwrap().len(), 64);
    let _ = tx.send(());
    tarefa.await.unwrap();

    // Todos os 210 têm prova que fecha, num segmento muito abaixo de 8 MiB.
    let log = dir.path().join("log");
    let manifesto =
        heraclitus_log::v6::V6Log::open(&log, 8 << 20, heraclitus_core::FsyncPolicy::Always)
            .unwrap()
            .manifest();
    for lsn in 0..210u64 {
        let s = manifesto.find_segment_for_lsn(lsn).unwrap();
        let prova = heraclitus_log::v6::prove_lsn(
            &log.join(&s.active().unwrap().location),
            lsn,
            heraclitus_log::v6::error::HARD_MAX_BLOCK_BYTES,
            &heraclitus_log::canonical_hash_storage_payload_v6,
        )
        .unwrap()
        .unwrap();
        assert!(prova.verify(), "LSN {lsn}");
    }
}

#[tokio::test]
async fn sem_comando_nenhum_a_idade_acaba_por_selar() {
    let dir = tempfile::tempdir().unwrap();
    let (mut c, tx, tarefa) = servidor(dir.path(), 1).await;
    enviar(&mut c, 3).await;
    let segmentos = dir.path().join("log/segments");
    let prazo = Instant::now() + Duration::from_secs(20);
    loop {
        let selados = std::fs::read_dir(&segmentos)
            .unwrap()
            .filter(|e| {
                let n = e.as_ref().unwrap().file_name();
                !n.to_string_lossy().contains(".active.")
            })
            .count();
        if selados > 0 {
            break;
        }
        assert!(Instant::now() < prazo, "a idade nunca selou o segmento");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = tx.send(());
    tarefa.await.unwrap();
}
