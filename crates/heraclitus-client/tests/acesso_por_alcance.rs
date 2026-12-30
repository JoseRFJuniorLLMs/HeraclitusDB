//! Uma credencial limitada a um órgão, ou a um processo, não vê, não grava e
//! não descobre nada de fora.

use heraclitus_client::{AppendOptions, Client};
use heraclitus_core::{AccessCredential, AccessRole, AccessScope, HeraclitusConfig};
use std::time::{Duration, Instant};
use tonic::Code;

fn token(quem: &str) -> String {
    format!("{quem}-0123456789abcdef0123456789abcdef")
}

fn cred(quem: &str, papel: AccessRole, scopes: Option<Vec<AccessScope>>) -> AccessCredential {
    AccessCredential {
        principal: quem.into(),
        token_blake3: blake3::hash(token(quem).as_bytes()).to_hex().to_string(),
        roles: vec![papel],
        scopes,
    }
}

fn orgao(o: &str) -> AccessScope {
    AccessScope::new([("orgao", vec![o])])
}

struct Servidor {
    _dir: tempfile::TempDir,
    addr: String,
    fim: Option<tokio::sync::oneshot::Sender<()>>,
    tarefa: tokio::task::JoinHandle<()>,
    rest: String,
}

impl Servidor {
    async fn novo() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let l = [0; 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [addr, rest, consola] = l.map(|l| l.local_addr().unwrap().to_string());
        let so_processo = AccessScope::new([
            ("orgao", vec!["saude"]),
            ("processo", vec!["2026-1", "2026-2"]),
        ]);
        let config = HeraclitusConfig {
            data_dir: dir.path().join("data"),
            grpc_addr: addr.clone(),
            rest_addr: rest.clone(),
            audit_queries: true,
            access_credentials: vec![
                cred("saude", AccessRole::Writer, Some(vec![orgao("saude")])),
                cred("obras", AccessRole::Writer, Some(vec![orgao("obras")])),
                cred("analista", AccessRole::Reader, Some(vec![so_processo])),
                cred(
                    "duas",
                    AccessRole::Reader,
                    Some(vec![orgao("saude"), orgao("obras")]),
                ),
                cred("geral", AccessRole::Reader, None),
                cred("auditor", AccessRole::Auditor, None),
            ],
            ..Default::default()
        };
        let mut plane = heraclitus_server::agent_plane::AgentPlane::default();
        plane.black_box.console.addr = consola;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tarefa = tokio::spawn(async move {
            heraclitus_server::serve_with_agent_plane(config, plane, async {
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
            _dir: dir,
            addr,
            fim: Some(tx),
            tarefa,
            rest,
        }
    }

    async fn como(&self, quem: &str) -> Client {
        Client::connect(format!("http://{}", self.addr))
            .await
            .unwrap()
            .with_bearer_token(&token(quem))
            .unwrap()
    }

    async fn parar(mut self) {
        let _ = self.fim.take().unwrap().send(());
        self.tarefa.await.unwrap();
    }
}

fn envio(orgao: &str, processo: &str, chave: &str) -> AppendOptions {
    AppendOptions {
        kind: "Envio".into(),
        attrs: [("orgao", orgao), ("processo", processo)]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into(),
        idempotency_key: chave.into(),
        ..Default::default()
    }
}

async fn contar(c: &mut Client, gql: &str) -> usize {
    c.query(gql).await.unwrap().as_array().unwrap().len()
}

#[tokio::test(flavor = "multi_thread")]
async fn cada_orgao_so_ve_e_so_grava_o_seu() {
    let s = Servidor::novo().await;
    let (mut saude, mut obras) = (s.como("saude").await, s.como("obras").await);
    let mut da_saude = None;
    for i in 0..6 {
        let processo = format!("2026-{i}");
        let texto = format!("saude {i}");
        let r = saude
            .append_with_result(
                "p",
                texto.as_bytes(),
                envio("saude", &processo, &format!("k{i}")),
            )
            .await
            .unwrap();
        da_saude.get_or_insert(r.event_id);
        // A mesma chave noutro órgão é outra chave: nem conflito, nem dica.
        let texto = format!("obras {i}");
        let r = obras
            .append_with_result(
                "p",
                texto.as_bytes(),
                envio("obras", &processo, &format!("k{i}")),
            )
            .await
            .unwrap();
        assert!(!r.deduplicated);
    }
    let da_saude = da_saude.unwrap();
    // E dentro do mesmo órgão continua a proteger o reenvio.
    let de_novo = saude
        .append_with_result("p", b"saude 0", envio("saude", "2026-0", "k0"))
        .await
        .unwrap();
    assert!(de_novo.deduplicated && de_novo.event_id == da_saude);
    let outro = saude
        .append_with_result("p", b"mudei", envio("saude", "2026-0", "k0"))
        .await
        .unwrap_err();
    assert_eq!(outro.code(), Code::AlreadyExists);
    assert!(outro.message().contains("k0"), "{outro}");

    // Leitura: o filtro vem antes do LIMIT, por rótulo, atributo e varrimento.
    const TODOS: &str = "MATCH (n:Envio) RETURN n LIMIT 100";
    assert_eq!(contar(&mut saude, TODOS).await, 6);
    assert_eq!(contar(&mut saude, "MATCH (n) RETURN n LIMIT 100").await, 6);
    assert_eq!(
        contar(&mut saude, "MATCH (n:Envio) RETURN n LIMIT 4").await,
        4
    );
    let por_atributo = "MATCH (n) WHERE n.orgao = \"obras\" RETURN n";
    assert_eq!(contar(&mut saude, por_atributo).await, 0);
    let por_sessao = "MATCH (n) WHERE n.agent_id = \"p\" RETURN n";
    assert_eq!(contar(&mut saude, por_sessao).await, 6);
    assert_eq!(contar(&mut s.como("analista").await, TODOS).await, 2);
    assert_eq!(contar(&mut s.como("duas").await, TODOS).await, 12);
    assert_eq!(contar(&mut s.como("geral").await, TODOS).await, 12);

    // Escrita: fora do alcance, sem os atributos, ou a apontar para fora.
    for opcoes in [envio("obras", "1", ""), AppendOptions::default()] {
        let e = saude.append("p", b"x", opcoes).await.unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied);
    }
    let gql = "CREATE (n:Envio {orgao: \"obras\"})";
    assert!(saude.query(gql).await.is_err());
    let mut aponta = envio("obras", "1", "");
    aponta.parents = vec![da_saude.clone()];
    let existe = obras.append("p", b"x", aponta.clone()).await.unwrap_err();
    aponta.parents = vec!["01ARZ3NDEKTSV4RRFFQ69G5FAV".into()];
    let nao_existe = obras.append("p", b"x", aponta).await.unwrap_err();
    assert_eq!(existe.code(), Code::PermissionDenied);
    assert_eq!(
        existe.message().replace(&da_saude, "X"),
        nao_existe
            .message()
            .replace("01ARZ3NDEKTSV4RRFFQ69G5FAV", "X"),
        "a recusa não pode dizer se o registo existe"
    );

    // Proveniência: a da saúde responde à saúde e, a obras, como se não houvesse.
    let mut filha = envio("saude", "2026-9", "");
    filha.parents = vec![da_saude.clone()];
    let filha = saude
        .append_with_result("p", b"corrige", filha)
        .await
        .unwrap()
        .event_id;
    let porque = format!("WHY(\"{filha}\")");
    assert_eq!(saude.query(&porque).await.unwrap()["roots"][0], da_saude);
    assert_eq!(
        obras.query(&porque).await.unwrap()["steps"],
        serde_json::json!([])
    );
    // A analista vê o processo 2026-1 mas não a 2026-9 nem a sua causa.
    let analista = s.como("analista").await.query(&porque).await.unwrap();
    assert_eq!(analista["steps"], serde_json::json!([]));

    // O que agrega ou não sabe filtrar recusa-se, em vez de responder a mais.
    for gql in [
        "RECALL(\"saude\", 5)",
        "NEIGHBORS(\"p\")",
        "MATCH (a)-[r]->(b) RETURN b",
        "METRICS(\"p\")",
        "DECIDE()",
    ] {
        let e = saude.query(gql).await.unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{gql}: {e}");
    }
    assert!(saude.recall("saude", 5).await.is_err());

    // Subscrição: só o seu, e o que chega depois também.
    let mut sub = obras.subscribe(0).await.unwrap();
    for _ in 0..6 {
        let m = sub.message().await.unwrap().unwrap();
        assert!(m.episode_json.contains("obras"), "{}", m.episode_json);
    }
    saude
        .append("p", b"nova da saude", envio("saude", "2026-1", ""))
        .await
        .unwrap();
    obras
        .append("p", b"nova de obras", envio("obras", "2026-1", ""))
        .await
        .unwrap();
    let m = tokio::time::timeout(Duration::from_secs(10), sub.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(m.episode_json.contains("nova de obras"));

    // Quem consultou o quê é para quem audita.
    const RASTO: &str = "MATCH (n:AuditQuery) RETURN n LIMIT 500";
    const RECUSAS: &str = "MATCH (n:AuditDenied) RETURN n LIMIT 500";
    for quem in ["geral", "duas", "saude"] {
        let mut c = s.como(quem).await;
        assert_eq!(contar(&mut c, RASTO).await, 0, "{quem}");
        assert_eq!(contar(&mut c, RECUSAS).await, 0, "{quem}");
    }
    let mut auditor = s.como("auditor").await;
    assert!(contar(&mut auditor, RASTO).await > 10);
    assert!(contar(&mut auditor, RECUSAS).await >= 9);

    // O REST não sabe filtrar: fica fechado a quem tem alcance.
    use std::io::{Read, Write};
    let mut t = std::net::TcpStream::connect(&s.rest).unwrap();
    let basic = {
        const AB: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        format!("saude:{}", token("saude"))
            .as_bytes()
            .chunks(3)
            .flat_map(|c| {
                let n = (0..3).fold(0u32, |n, i| n << 8 | *c.get(i).unwrap_or(&0) as u32);
                (0..4).map(move |i| match i <= c.len() {
                    true => AB[(n >> (18 - 6 * i) & 63) as usize] as char,
                    false => '=',
                })
            })
            .collect::<String>()
    };
    write!(
        t,
        "POST /content HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {basic}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut r = String::new();
    t.read_to_string(&mut r).unwrap();
    assert!(
        r.starts_with("HTTP/1.1 403") && r.contains("alcance"),
        "{r}"
    );

    drop(sub);
    s.parar().await;
}

#[test]
fn um_alcance_mal_escrito_impede_o_arranque() {
    let ler = |scopes: &str, papel: &str| {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("c.json");
        let hash = "a".repeat(64);
        std::fs::write(
            &f,
            format!(r#"[{{"principal":"x","token_blake3":"{hash}","roles":["{papel}"]{scopes}}}]"#),
        )
        .unwrap();
        heraclitus_core::config::ler_credenciais(&f)
    };
    assert!(ler("", "writer").is_ok());
    assert!(ler(
        r#","scopes":[{"orgao":"a","processo":["1","2"]}]"#,
        "writer"
    )
    .is_ok());
    for (scopes, papel) in [
        (r#","scopes":[]"#, "writer"),
        (r#","scopes":[{}]"#, "writer"),
        (r#","scopes":[{"orgao":[]}]"#, "reader"),
        (r#","scopes":[{"orgao":" "}]"#, "reader"),
        (r#","scopes":[{"orgao":"a"}]"#, "admin"),
        (r#","scopes":[{"orgao":"a"}]"#, "auditor"),
        (r#","scopes":{"orgao":"a"}"#, "reader"),
    ] {
        assert!(ler(scopes, papel).is_err(), "{scopes} {papel}");
    }
}
