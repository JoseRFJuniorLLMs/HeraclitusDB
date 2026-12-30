//! Quem é recusado fica registado, e quem perde a credencial perde o acesso sem
//! ser preciso reiniciar o servidor.

use heraclitus_client::{AppendOptions, Client};
use heraclitus_core::HeraclitusConfig;
use std::path::Path;
use std::time::{Duration, Instant};
use tonic::Code;

/// Reservadas ao mesmo tempo, para não sair duas vezes a mesma porta.
fn portos() -> [String; 3] {
    let l = [0; 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    l.map(|l| l.local_addr().unwrap().to_string())
}

fn token(quem: &str) -> String {
    format!("{quem}-0123456789abcdef0123456789abcdef")
}

fn gravar_credenciais(f: &Path, quem: &[(&str, &str)]) {
    let lista: Vec<_> = quem
        .iter()
        .map(|(p, papel)| {
            serde_json::json!({
                "principal": p,
                "token_blake3": blake3::hash(token(p).as_bytes()).to_hex().to_string(),
                "roles": [papel],
            })
        })
        .collect();
    std::fs::write(f, serde_json::to_vec(&lista).unwrap()).unwrap();
}

async fn ligar(addr: &str, quem: &str) -> Client {
    Client::connect(format!("http://{addr}"))
        .await
        .unwrap()
        .with_bearer_token(&token(quem))
        .unwrap()
}

/// Um pedido HTTP mínimo; devolve o estado.
fn http(addr: &str, caminho: &str) -> u16 {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(
        s,
        "GET {caminho} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut r = String::new();
    let _ = s.read_to_string(&mut r);
    r.split(' ').nth(1).unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn recusas_ficam_no_log_e_a_revogacao_vale_sem_reinicio() {
    let dir = tempfile::tempdir().unwrap();
    let cred = dir.path().join("credenciais.json");
    let todos = [
        ("escritor", "writer"),
        ("leitor", "reader"),
        ("auditor", "auditor"),
    ];
    gravar_credenciais(&cred, &todos);
    let [grpc, rest, consola] = portos();
    let config = HeraclitusConfig {
        data_dir: dir.path().join("data"),
        grpc_addr: grpc.clone(),
        rest_addr: rest.clone(),
        access_credentials: heraclitus_core::config::ler_credenciais(&cred).unwrap(),
        credentials_file: Some(cred.clone()),
        ..Default::default()
    };
    let mut plane = heraclitus_server::agent_plane::AgentPlane::default();
    plane.black_box.console.addr = consola;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let servidor = tokio::spawn(heraclitus_server::serve_with_agent_plane(
        config,
        plane,
        async {
            let _ = rx.await;
        },
    ));
    let prazo = Instant::now() + Duration::from_secs(60);
    while Client::connect(format!("http://{grpc}")).await.is_err() {
        assert!(Instant::now() < prazo);
        if servidor.is_finished() {
            panic!("não arrancou: {:?}", servidor.await);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Um leitor a escrever, um desconhecido, e as duas coisas pelo REST.
    let mut leitor = ligar(&grpc, "leitor").await;
    let e = leitor.append("a", b"x", AppendOptions::default()).await;
    assert_eq!(e.unwrap_err().code(), Code::PermissionDenied);
    let mut intruso = ligar(&grpc, "intruso").await;
    let e = intruso.query("MATCH (n) RETURN n").await;
    assert_eq!(e.unwrap_err().code(), Code::Unauthenticated);
    let r = rest.clone();
    let estado = tokio::task::spawn_blocking(move || http(&r, "/stats")).await;
    assert_eq!(estado.unwrap(), 401);

    let mut auditor = ligar(&grpc, "auditor").await;
    let linhas = auditor
        .query("MATCH (n:AuditDenied) RETURN n LIMIT 100")
        .await
        .unwrap()
        .to_string();
    for esperado in [
        "leitor",
        "Append",
        "forbidden",
        "Query",
        "unauthenticated",
        "REST",
        "GET /stats",
        "127.0.0.1",
    ] {
        assert!(linhas.contains(esperado), "falta {esperado}: {linhas}");
    }
    assert!(
        !linhas.contains(&token("intruso")),
        "o segredo não se grava"
    );

    // Ninguém escreve um registo de recusa à mão.
    let mut escritor = ligar(&grpc, "escritor").await;
    let forjado = escritor
        .query("CREATE (n:AuditDenied {principal: \"leitor\"})")
        .await;
    assert!(forjado.is_err());

    // Revogação: a chamada seguinte falha e a subscrição aberta fecha-se.
    escritor
        .append("a", b"x", AppendOptions::default())
        .await
        .unwrap();
    let mut aberta = leitor.subscribe(0).await.unwrap();
    aberta.message().await.unwrap().unwrap();
    gravar_credenciais(
        &cred,
        &todos
            .map(|(p, r)| (p, r))
            .into_iter()
            .filter(|(p, _)| *p != "leitor")
            .collect::<Vec<_>>(),
    );
    let prazo = Instant::now() + Duration::from_secs(20);
    loop {
        match leitor.snapshot().await {
            Err(e) if e.code() == Code::Unauthenticated => break,
            _ => assert!(
                Instant::now() < prazo,
                "a credencial revogada continua a valer"
            ),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let fim = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Err(e) = aberta.message().await {
                break e;
            }
        }
    })
    .await
    .expect("a subscrição revogada ficou aberta");
    assert_eq!(fim.code(), Code::Unauthenticated);

    // Um ficheiro estragado ou vazio não abre nem fecha nada.
    for mau in ["[]", "{isto não é json"] {
        std::fs::write(&cred, mau).unwrap();
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert!(auditor.snapshot().await.is_ok(), "{mau}");
        assert!(intruso.snapshot().await.is_err(), "{mau}");
    }

    let _ = tx.send(());
    servidor.await.unwrap().unwrap();
}
