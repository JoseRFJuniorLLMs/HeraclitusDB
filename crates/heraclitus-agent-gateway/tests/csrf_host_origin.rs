//! Auditoria 2027-01-01 #4/#9 — CSRF/DNS-rebinding nas superfícies HTTP do
//! plano de agentes e batch JSON-RPC no proxy MCP.
//!
//! Sem credenciais a Consola é dev_local com TODOS os papéis; sem validação
//! de Host/Origin, qualquer página que o operador visite pode aprovar acções
//! (POST sem corpo) e um domínio com DNS rebinding lê a API como se fosse a
//! própria origem.

use heraclitus_agent::config::{AgentBlackBoxConfig, AgentGatewayConfig, ConsoleConfig};
use heraclitus_agent::store::AnyLogEvidenceStore;
use heraclitus_agent_gateway::runtime::AgentRuntime;
use heraclitus_agent_gateway::{api, gateway, GatewayState};
use heraclitus_core::{FsyncPolicy, StorageFormat};
use heraclitus_log::AnyLog;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn arrancar() -> (
    tempfile::TempDir,
    std::net::SocketAddr,
    std::net::SocketAddr,
) {
    let dir = tempfile::tempdir().unwrap();
    let config = AgentBlackBoxConfig {
        enabled: true,
        console: ConsoleConfig {
            addr: "127.0.0.1:8080".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let log = Arc::new(
        AnyLog::open(
            StorageFormat::V6,
            dir.path().join("log"),
            64 * 1024,
            FsyncPolicy::Always,
        )
        .unwrap(),
    );
    let runtime = Arc::new(AgentRuntime::new(
        config,
        AgentGatewayConfig::default(),
        Arc::new(AnyLogEvidenceStore::new(log)),
    ));
    runtime.load_policy().unwrap();

    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = l1.local_addr().unwrap();
    let app = api::router(runtime.clone());
    tokio::spawn(async move {
        let _ = axum::serve(l1, app).await;
    });

    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = l2.local_addr().unwrap();
    let state = Arc::new(GatewayState {
        runtime,
        upstream: None,
    });
    let app = gateway::router(state);
    tokio::spawn(async move {
        let _ = axum::serve(l2, app).await;
    });
    (dir, api_addr, gw_addr)
}

async fn pedir(addr: std::net::SocketAddr, pedido: &str) -> u16 {
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(pedido.as_bytes()).await.unwrap();
    let mut resposta = Vec::new();
    sock.read_to_end(&mut resposta).await.unwrap();
    String::from_utf8_lossy(&resposta)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn approve_cross_site_e_host_rebinding_sao_recusados() {
    let (_dir, api, _gw) = arrancar().await;
    // CSRF clássico: form cross-site, POST sem corpo, Origin do atacante.
    let status = pedir(
        api,
        "POST /api/v1/agent/approvals/x/approve HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Origin: https://evil.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        status, 403,
        "approve cross-site tem de ser recusado antes do handler"
    );

    // DNS rebinding: Host do atacante a apontar para loopback. Um nome que só
    // começa por um endereço local também é dele.
    for host in ["evil.example", "127.evil.example", "127.0.0.1.evil.example"] {
        let status = pedir(
            api,
            &format!(
                "GET /api/v1/agent/status HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(
            status, 403,
            "{host} numa consola loopback tem de ser recusado"
        );
    }

    // O caminho legítimo continua: Host loopback, sem Origin (curl) ou
    // same-origin (browser da própria consola).
    let status = pedir(
        api,
        "GET /api/v1/agent/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn batch_com_header_ping_nao_e_reencaminhado() {
    let (_dir, _api, gw) = arrancar().await;
    let corpo = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_payment","arguments":{}}}]"#;
    let pedido = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Method: ping\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
        corpo.len()
    );
    let status = pedir(gw, &pedido).await;
    assert_eq!(
        status, 400,
        "batch tem de ser recusado (400), nao reencaminhado como ping (502 sem upstream)"
    );
}
