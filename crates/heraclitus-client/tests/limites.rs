//! Um cliente que passa do limite é travado, percebe porquê, e não estraga o
//! serviço aos outros.

mod comum;

use comum::{cred, token, Servidor};
use heraclitus_core::config::ClientLimits;
use heraclitus_core::{AccessRole, HeraclitusConfig};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::Code;

fn config(client_limits: ClientLimits) -> HeraclitusConfig {
    HeraclitusConfig {
        client_limits,
        access_credentials: vec![
            cred("ana", AccessRole::Admin, None),
            cred("bia", AccessRole::Admin, None),
        ],
        ..Default::default()
    }
}

async fn pedir(rest: &str, quem: &str) -> Option<(u16, String)> {
    let mut s = tokio::net::TcpStream::connect(rest).await.ok()?;
    let basic = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(format!("{quem}:{}", token(quem)))
    };
    let pedido = format!(
        "GET /stats HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Basic {basic}\r\n\r\n"
    );
    s.write_all(pedido.as_bytes()).await.ok()?;
    let mut r = String::new();
    s.read_to_string(&mut r).await.ok()?;
    Some((r.get(9..12)?.parse().ok()?, r))
}

#[tokio::test(flavor = "multi_thread")]
async fn ritmo_por_credencial_no_grpc_e_no_rest() {
    let dir = tempfile::tempdir().unwrap();
    let limites = ClientLimits {
        requests_per_second: 5,
        burst: 10,
        ..Default::default()
    };
    let s = Servidor::em(dir.path(), config(limites)).await;
    // Sem o cliente, que esperava e repetia. O que passa pouco do ritmo espera no
    // servidor; por isso vêm todos ao mesmo tempo.
    let canal = tonic::transport::Endpoint::new(format!("http://{}", s.addr))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let ana = heraclitus_proto::v1::heraclitus_client::HeraclitusClient::new(canal);
    let pedir_um = || {
        let mut ana = ana.clone();
        let mut r = tonic::Request::new(heraclitus_proto::v1::AppendRequest {
            agent_id: "a".into(),
            content: b"x".to_vec(),
            ..Default::default()
        });
        r.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", token("ana")).parse().unwrap(),
        );
        async move { ana.append(r).await }
    };
    let todos: Vec<_> = (0..40).map(|_| tokio::spawn(pedir_um())).collect();
    let (mut certos, mut erro) = (0, None);
    for t in todos {
        match t.await.unwrap() {
            Ok(_) => certos += 1,
            Err(e) => erro = Some(e),
        }
    }
    assert!((10..30).contains(&certos), "{certos}");
    let erro = erro.unwrap();
    assert_eq!(erro.code(), Code::ResourceExhausted);
    assert!(erro.message().contains("5 pedidos por segundo"), "{erro}");
    let ms: u64 = erro
        .metadata()
        .get("retry-after-ms")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(ms <= 200, "{ms}");
    // É a mesma conta no REST; a da Bia é outra. Se a conta fosse nova, os
    // primeiros dez passavam; assim, só o que se ganhou entretanto.
    let todos: Vec<_> = (0..8)
        .map(|_| {
            let rest = s.rest.clone();
            tokio::spawn(async move { pedir(&rest, "ana").await.unwrap() })
        })
        .collect();
    let mut recusado = None;
    for t in todos {
        let (codigo, texto) = t.await.unwrap();
        if codigo == 429 {
            recusado = Some(texto);
        }
    }
    let texto = recusado.expect("a conta é a mesma");
    assert!(texto.to_lowercase().contains("retry-after: 1"), "{texto}");
    assert!(texto.contains("too_many_requests"));
    assert_eq!(pedir(&s.rest, "bia").await.unwrap().0, 200);
    // Esperando o que foi dito, volta a entrar.
    tokio::time::sleep(Duration::from_millis(ms + 250)).await;
    pedir_um().await.unwrap();

    // E ficou registado, sem encher o log.
    let v = s
        .como("bia")
        .await
        .query(r#"MATCH (n:AuditDenied) WHERE n.reason = "limit" RETURN n"#)
        .await
        .unwrap();
    let v = v.as_array().unwrap();
    assert!(!v.is_empty() && v.len() <= 55, "{}", v.len());
    assert_eq!(v[0]["attrs"]["principal"], "ana");
    s.parar().await;
}

/// O cliente espera e repete: sem chave de idempotência, e sem perder nem gravar
/// duas vezes um registo.
#[tokio::test(flavor = "multi_thread")]
async fn acima_do_limite_o_cliente_entrega_tudo_uma_vez() {
    let dir = tempfile::tempdir().unwrap();
    let limites = ClientLimits {
        requests_per_second: 100,
        burst: 20,
        max_in_flight: 30,
        ..Default::default()
    };
    let s = Servidor::em(dir.path(), config(limites)).await;
    let ana = s.como("ana").await;
    let todos: Vec<_> = (0..400)
        .map(|i: u32| {
            let mut ana = ana.clone();
            tokio::spawn(async move {
                ana.append("a", format!("n{i}").as_bytes(), Default::default())
                    .await
            })
        })
        .collect();
    for t in todos {
        t.await.unwrap().unwrap();
    }
    let v = s
        .como("bia")
        .await
        .query(r#"MATCH (n) WHERE n.agent_id = "a" RETURN n LIMIT 1000"#)
        .await
        .unwrap();
    let v: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["content"].as_str().unwrap())
        .collect();
    assert_eq!(v.len(), 400);
    assert_eq!(
        v.iter().collect::<std::collections::HashSet<_>>().len(),
        400
    );
    // O limite foi mesmo passado: o servidor regista quem recusa.
    let r = s
        .como("bia")
        .await
        .query(r#"MATCH (n:AuditDenied) WHERE n.reason = "limit" RETURN n"#)
        .await
        .unwrap();
    assert!(!r.as_array().unwrap().is_empty());
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pedidos_em_curso_e_ligacoes_largam_o_lugar() {
    let dir = tempfile::tempdir().unwrap();
    let limites = ClientLimits {
        max_in_flight: 2,
        max_connections: 6,
        ..Default::default()
    };
    let s = Servidor::em(dir.path(), config(limites)).await;
    // Dois `subscribe` abertos ocupam os dois lugares da Ana, e o prazo curto
    // impede o cliente de ficar a repetir.
    let mut ana = s
        .como("ana")
        .await
        .with_request_timeout(Duration::from_millis(50));
    let um = ana.subscribe(0).await.unwrap();
    let dois = ana.subscribe(0).await.unwrap();
    let e = ana.snapshot().await.unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted, "{e}");
    let mut bia = s.como("bia").await;
    bia.snapshot().await.unwrap();
    drop((um, dois));
    let ate = Instant::now() + Duration::from_secs(5);
    while ana.snapshot().await.is_err() {
        assert!(Instant::now() < ate, "o lugar não foi largado");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Já há duas ligações; cabem mais quatro.
    let mut abertas = Vec::new();
    for _ in 0..4 {
        abertas.push(s.cliente().await);
    }
    for c in &mut abertas {
        // Sem credencial, mas a ligação existe.
        assert_eq!(
            c.snapshot().await.unwrap_err().code(),
            Code::Unauthenticated
        );
    }
    let resposta = pedir(&s.rest, "bia").await;
    assert!(resposta.is_none_or(|(c, _)| c == 503));
    bia.snapshot().await.unwrap();
    abertas.clear();
    let ate = Instant::now() + Duration::from_secs(5);
    while pedir(&s.rest, "bia").await.is_none_or(|(c, _)| c != 200) {
        assert!(Instant::now() < ate, "as ligações não foram largadas");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    s.parar().await;
}

/// Uma subscrição aberta não impede o servidor de parar.
#[tokio::test(flavor = "multi_thread")]
async fn o_servidor_para_com_quem_le_ainda_ligado() {
    let tmp = tempfile::tempdir().unwrap();
    let s = Servidor::em(tmp.path(), HeraclitusConfig::default()).await;
    let mut c = s.cliente().await;
    let mut fio = c.subscribe(0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), s.parar())
        .await
        .expect("o servidor ficou à espera de quem lê");
    let fim = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match fio.message().await {
                Ok(Some(_)) => {}
                fim => break fim,
            }
        }
    });
    let e = fim.await.unwrap().unwrap_err();
    assert_eq!(e.code(), heraclitus_client::tonic::Code::Unavailable, "{e}");
}
