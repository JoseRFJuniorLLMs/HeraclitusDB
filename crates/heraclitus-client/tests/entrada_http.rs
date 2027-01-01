//! Gravar, consultar e provar em JSON por HTTP, com as mesmas regras do gRPC.

mod comum;

use comum::{chave, cred, token, Servidor};
use heraclitus_core::{AccessRole, AccessScope, HeraclitusConfig};
use heraclitus_proof::{avancar, conferir};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Http {
    addr: String,
    quem: &'static str,
}

impl Http {
    async fn cru(&self, linha: &str, extra: &str, corpo: &str) -> (u16, Value) {
        let mut s = tokio::net::TcpStream::connect(&self.addr).await.unwrap();
        let auth = if self.quem.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {}\r\n", token(self.quem))
        };
        let pedido = format!(
            "{linha} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{auth}{extra}Content-Length: {}\r\n\r\n{corpo}",
            corpo.len()
        );
        s.write_all(pedido.as_bytes()).await.unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).await.unwrap();
        let corpo = r.split_once("\r\n\r\n").unwrap().1;
        (
            r[9..12].parse().unwrap(),
            serde_json::from_str(corpo).unwrap_or_else(|_| corpo.into()),
        )
    }

    async fn post(&self, rota: &str, corpo: Value) -> (u16, Value) {
        let json = "Content-Type: application/json\r\n";
        self.cru(&format!("POST {rota}"), json, &corpo.to_string())
            .await
    }
}

fn config() -> HeraclitusConfig {
    let alcance = vec![serde_json::from_value::<AccessScope>(json!({"orgao": "saude"})).unwrap()];
    HeraclitusConfig {
        access_credentials: vec![
            cred("autor", AccessRole::Writer, None),
            cred("leitor", AccessRole::Reader, None),
            cred("saude", AccessRole::Writer, Some(alcance)),
            cred("chefe", AccessRole::Admin, None),
        ],
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn grava_repete_consulta_e_prova() {
    let dir = tempfile::tempdir().unwrap();
    let s = Servidor::em(dir.path(), config()).await;
    let como = |quem| Http {
        addr: s.rest.clone(),
        quem,
    };
    let autor = como("autor");
    let k = chave(dir.path());
    let evento = json!({
        "agent_id": "protocolo", "kind": "Oficio", "content": "Ofício 12/2026",
        "attrs": {"doc_id": "of-12", "folhas": 3},
        "valid_from": "2026-03-10", "idempotency_key": "of-12-v1", "receipt": true,
    });
    let (c, r) = autor.post("/v1/events", evento.clone()).await;
    assert_eq!((c, &r["deduplicated"]), (201, &json!(false)), "{r}");
    let (_, provados) = conferir(&r["receipt"].to_string(), &k).unwrap();
    assert_eq!(provados[0].registo.lsn, r["lsn"].as_u64().unwrap());
    // Repetir não duplica; repetir com outro conteúdo é recusado.
    let (c, outra) = autor.post("/v1/events", evento.clone()).await;
    assert_eq!((c, &outra["lsn"]), (200, &r["lsn"]));
    let mut mudado = evento.clone();
    mudado["content"] = "outro".into();
    let (c, e) = autor.post("/v1/events", mudado).await;
    assert_eq!(
        (c, &e["error"]),
        (409, &json!("idempotency_conflict")),
        "{e}"
    );
    // A chave também pode vir no cabeçalho.
    let extra = "Content-Type: application/json\r\nIdempotency-Key: h1\r\n";
    let corpo = json!({"agent_id": "a", "content": {"n": 1}}).to_string();
    assert_eq!(autor.cru("POST /v1/events", extra, &corpo).await.0, 201);
    assert_eq!(autor.cru("POST /v1/events", extra, &corpo).await.0, 200);

    // Condição que já não é verdade, num lote: não entra nada.
    let lote = |ultimo: Value| {
        json!({"atomic": true, "events": [
            {"agent_id": "a", "content": "solto"},
            {"agent_id": "a", "content": "v2", "attrs": {"doc_id": "of-12"},
             "expect": {"value": "of-12", "last_lsn": ultimo}},
        ]})
    };
    let (c, e) = autor.post("/v1/events", lote(json!(99))).await;
    assert_eq!((c, &e["error"]), (412, &json!("condition_failed")), "{e}");
    let (c, r) = autor.post("/v1/events", lote(r["lsn"].clone())).await;
    assert_eq!(c, 201, "{r}");
    assert_eq!(r["results"].as_array().unwrap().len(), 2);

    let leitor = como("leitor");
    let q = json!({"gql": r#"HISTORY("of-12") WITH PROOF"#});
    let (c, h) = leitor.post("/v1/query", q).await;
    assert_eq!((c, &h["total_versions"]), (200, &json!(2)), "{h}");
    assert_eq!(h["versions"][0]["content"], "Ofício 12/2026");
    assert_eq!(conferir(&h["evidence"].to_string(), &k).unwrap().1.len(), 2);
    let (c, p) = leitor.post("/v1/prove", json!({"lsns": [0, 1]})).await;
    assert_eq!(c, 200);
    conferir(&p.to_string(), &k).unwrap();
    let (c, e) = leitor.cru("GET /v1/state", "", "").await;
    assert_eq!(c, 200);
    avancar(&k, None, &e.to_string()).unwrap();
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recusa_o_que_o_grpc_recusa() {
    let dir = tempfile::tempdir().unwrap();
    let s = Servidor::em(dir.path(), config()).await;
    let como = |quem| Http {
        addr: s.rest.clone(),
        quem,
    };
    let ev = |orgao: &str| json!({"agent_id": "a", "content": "x", "attrs": {"orgao": orgao}});
    assert_eq!(como("").post("/v1/events", ev("saude")).await.0, 401);
    assert_eq!(como("leitor").post("/v1/events", ev("saude")).await.0, 403);
    let cria = json!({"gql": r#"CREATE (n:X {a: "b"})"#});
    assert_eq!(como("leitor").post("/v1/query", cria).await.0, 403);
    // Uma credencial limitada só grava e só vê o que é dela.
    let saude = como("saude");
    assert_eq!(saude.post("/v1/events", ev("saude")).await.0, 201);
    assert_eq!(saude.post("/v1/events", ev("obras")).await.0, 403);
    assert_eq!(como("autor").post("/v1/events", ev("obras")).await.0, 201);
    let (c, v) = saude
        .post("/v1/query", json!({"gql": "MATCH (n) RETURN n"}))
        .await;
    assert_eq!((c, v.as_array().unwrap().len()), (200, 1), "{v}");
    assert_eq!(saude.cru("GET /stats", "", "").await.0, 403);
    // As recusas ficaram na base, a do alcance também.
    let q = json!({"gql": r#"MATCH (n:AuditDenied) WHERE n.principal = "saude" RETURN n"#});
    let (_, v) = como("chefe").post("/v1/query", q).await;
    assert_eq!(v.as_array().unwrap().len(), 2, "{v}");

    let autor = como("autor");
    for (corpo, diz) in [
        (json!({"content": "x"}), "agent_id"),
        (json!({"agent_id": "a", "kind_": "x"}), "kind_"),
        (
            json!({"agent_id": "a", "valid_from": "10/03/2026"}),
            "valid_from",
        ),
        (json!({"agent_id": "heraclitus-audit"}), "reservados"),
    ] {
        let (c, e) = autor.post("/v1/events", corpo).await;
        assert_eq!(c, 400, "{e}");
        assert!(e["message"].as_str().unwrap().contains(diz), "{e}");
    }
    // Sem o tipo certo, um formulário de outra página não grava.
    let (c, _) = autor
        .cru(
            "POST /v1/events",
            "Content-Type: text/plain\r\n",
            r#"{"agent_id":"a"}"#,
        )
        .await;
    assert_eq!(c, 400);
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn administra_e_segue_o_log() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config();
    cfg.access_credentials[3].databases = Some(vec!["*".into()]);
    let s = Servidor::em(dir.path(), cfg).await;
    let como = |quem| Http {
        addr: s.rest.clone(),
        quem,
    };
    let op = |op: &str, arg: Value| json!({"op": op, "arg": arg});
    let (c, _) = como("autor")
        .post("/v1/admin", op("users", json!(null)))
        .await;
    assert_eq!(c, 403);
    let chefe = como("chefe");
    let (c, r) = chefe
        .post("/v1/admin", op("database-create", json!("saude")))
        .await;
    assert_eq!((c, &r["ok"]), (200, &json!(true)), "{r}");
    let novo = json!({"principal": "ana", "roles": ["writer"], "databases": ["saude"]});
    let (_, r) = chefe.post("/v1/admin", op("user-create", novo)).await;
    assert!(
        r["message"]["token"].as_str().is_some_and(|t| t.len() > 20),
        "{r}"
    );

    for i in 0..3 {
        let e = json!({"agent_id": "a", "kind": "Nota", "content": format!("nota {i}")});
        assert_eq!(como("autor").post("/v1/events", e).await.0, 201);
    }
    let mut l = tokio::net::TcpStream::connect(&s.rest).await.unwrap();
    let pedido = format!(
        "GET /v1/events?from_lsn=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
        token("leitor")
    );
    l.write_all(pedido.as_bytes()).await.unwrap();
    let mut visto = String::new();
    let mut b = [0; 4096];
    let mut depois = false;
    while !visto.contains("nota viva") {
        let n = tokio::time::timeout(std::time::Duration::from_secs(20), l.read(&mut b));
        let n = n.await.expect("o log não chega").unwrap();
        assert!(n > 0, "acabou antes do tempo: {visto}");
        visto += &String::from_utf8_lossy(&b[..n]);
        if visto.contains("nota 2") && !depois {
            depois = true;
            let e = json!({"agent_id": "a", "content": "nota viva"});
            assert_eq!(como("autor").post("/v1/events", e).await.0, 201);
        }
    }
    assert!(
        visto.contains("application/x-ndjson") && visto.contains("\"lsn\":"),
        "{visto}"
    );
}

/// A documentação não promete nada que o servidor não tenha: cada operação, com os
/// exemplos dela, chega a uma rota e tem uma das respostas que lá estão.
#[tokio::test(flavor = "multi_thread")]
async fn a_documentacao_diz_a_verdade() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config();
    cfg.access_credentials[3].databases = Some(vec!["*".into()]);
    let s = Servidor::em(dir.path(), cfg).await;
    let como = |quem| Http {
        addr: s.rest.clone(),
        quem,
    };
    let (c, api) = como("").cru("GET /openapi.json", "", "").await;
    assert_eq!(c, 200);
    assert_eq!(como("").cru("GET /docs", "", "").await.0, 200);
    // Uma rota que não existe não diz isso a quem não tem credencial.
    assert_eq!(como("").cru("GET /nada", "", "").await.0, 401);
    let um = |r: &Value| {
        let nome = r["$ref"].as_str().and_then(|r| r.strip_prefix("#/"));
        nome.map_or(r.clone(), |n| {
            n.split('/').fold(api.clone(), |a, k| a[k].clone())
        })
    };
    let chefe = como("chefe");
    let primeiro = json!({"agent_id": "a", "content": "o registro 0"});
    assert_eq!(chefe.post("/v1/events", primeiro).await.0, 201);
    let mut n = 0;
    // Do fim para o princípio: as partes de um arquivo antes de o concluir.
    for (rota, ops) in api["paths"].as_object().unwrap().iter().rev() {
        for (metodo, op) in ops.as_object().unwrap() {
            if op["operationId"] == "seguir" {
                continue; // não acaba; tem o teste dela
            }
            let mut caminho = rota.clone();
            let mut busca = String::new();
            for p in op["parameters"].as_array().unwrap() {
                let p = um(p);
                assert!(p["name"].is_string(), "{rota}: {p}");
                let nome = p["name"].as_str().unwrap();
                let v = p["example"].to_string().replace('"', "");
                match p["in"].as_str().unwrap() {
                    "path" => caminho = caminho.replace(&format!("{{{nome}}}"), &v),
                    "query" => busca += &format!("&{nome}={v}"),
                    _ => {}
                }
            }
            let conteudo = op["requestBody"]["content"].as_object();
            let exemplos: Vec<(String, String)> = match conteudo.and_then(|c| c.iter().next()) {
                None => vec![(String::new(), String::new())],
                Some((tipo, c)) => match c["examples"].as_object() {
                    None => vec![(tipo.clone(), "abc".into())],
                    Some(e) => e
                        .values()
                        .map(|e| (tipo.clone(), e["value"].to_string()))
                        .collect(),
                },
            };
            for (tipo, corpo) in exemplos {
                let linha = format!("{} {caminho}?{busca}", metodo.to_uppercase());
                let tipo = format!("Content-Type: {tipo}\r\n");
                let (c, r) = chefe.cru(&linha, &tipo, &corpo).await;
                // O que está desligado responde a dizer o que o liga.
                if let Some(secao) = op["x-ligar"].as_str() {
                    let m = r["message"].as_str().unwrap_or_default();
                    assert!(m.contains(secao), "{linha}: {c} {r}");
                    continue;
                }
                assert!(
                    op["responses"][c.to_string()].is_object() && c != 400 && c != 403,
                    "{linha} {corpo}: {c} {r}"
                );
                if c == 404 {
                    assert_eq!(r["error"], "not_found", "{linha}: {r}");
                }
                n += 1;
            }
        }
    }
    assert!(n > 20);
}
