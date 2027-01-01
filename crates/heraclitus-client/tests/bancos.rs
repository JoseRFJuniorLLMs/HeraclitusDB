//! Vários bancos no mesmo servidor: um não vê o outro, e criam-se, suspendem-se e
//! mudam-se os utilizadores com o servidor ligado.

mod comum;

use comum::{cred, token, Servidor};
use heraclitus_client::{AppendOptions, Client};
use heraclitus_core::{AccessRole, HeraclitusConfig};
use std::path::Path;
use std::time::Duration;
use tonic::Code;

fn config(rest: AccessRole) -> HeraclitusConfig {
    let mut chefe = cred("chefe", AccessRole::Admin, None);
    chefe.databases = Some(vec!["*".into()]);
    HeraclitusConfig {
        access_credentials: vec![chefe, cred("antigo", rest, None)],
        ..Default::default()
    }
}

async fn admin(c: &mut Client, op: &str, arg: &str) -> serde_json::Value {
    let (ok, m) = c.admin(op, arg).await.unwrap();
    assert!(ok, "{op} {arg}: {m}");
    serde_json::from_str(&m).unwrap()
}

async fn recusado(c: &mut Client, op: &str, arg: &str) -> String {
    let (ok, m) = c.admin(op, arg).await.unwrap();
    assert!(!ok, "{op} {arg} passou: {m}");
    m
}

/// Cria o utilizador e liga-se com o token que o servidor lhe deu.
async fn novo(s: &Servidor, chefe: &mut Client, quem: &str, papel: &str, banco: &str) -> Client {
    let pedido = serde_json::json!({
        "principal": quem, "roles": [papel], "databases": [banco],
    });
    let r = admin(chefe, "user-create", &pedido.to_string()).await;
    let token = r["token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);
    s.cliente().await.with_bearer_token(&token).unwrap()
}

async fn conteudos(c: &mut Client) -> Vec<String> {
    let v = c.query("MATCH (e) RETURN e.content").await.unwrap();
    let texto = v.to_string();
    ["de saude", "de obras", "do principal"]
        .into_iter()
        .filter(|t| texto.contains(t))
        .map(String::from)
        .collect()
}

fn http(addr: &str, caminho: &str, token: &str, banco: Option<&str>) -> (u16, String) {
    use std::io::{Read, Write};
    let banco = banco.map_or(String::new(), |b| format!("X-Heraclitus-Database: {b}\r\n"));
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(
        s,
        "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Authorization: Bearer {token}\r\n{banco}\r\n"
    )
    .unwrap();
    let mut r = String::new();
    let _ = s.read_to_string(&mut r);
    let codigo = r.split(' ').nth(1).unwrap().parse().unwrap();
    (
        codigo,
        r.split("\r\n\r\n").nth(1).unwrap_or_default().into(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn um_banco_nao_ve_o_outro_e_tudo_muda_com_o_servidor_ligado() {
    let dir = tempfile::tempdir().unwrap();
    let s = Servidor::em(dir.path(), config(AccessRole::Admin)).await;
    let mut chefe = s.como("chefe").await;
    let nada = AppendOptions::default;
    chefe.append("p", b"do principal", nada()).await.unwrap();

    admin(&mut chefe, "database-create", "saude").await;
    admin(&mut chefe, "database-create", "obras").await;
    assert!(recusado(&mut chefe, "database-create", "saude")
        .await
        .contains("já existe"));
    recusado(&mut chefe, "database-create", "../fora").await;
    // Uma credencial de antes de haver bancos continua a ser só do principal.
    let mut antigo = s.como("antigo").await;
    assert!(recusado(&mut antigo, "database-create", "x")
        .await
        .contains("não administra"));

    let mut ana = novo(&s, &mut chefe, "ana", "writer", "saude").await;
    let mut rui = novo(&s, &mut chefe, "rui", "admin", "obras").await;
    ana.append("a", b"de saude", nada()).await.unwrap();
    rui.append("a", b"de obras", nada()).await.unwrap();
    let mut leitora = novo(&s, &mut chefe, "leitora", "reader", "saude").await;
    assert_eq!(conteudos(&mut leitora).await, ["de saude"]);
    assert_eq!(conteudos(&mut rui).await, ["de obras"]);
    assert_eq!(conteudos(&mut chefe).await, ["do principal"]);
    let mut na_saude = s.como("chefe").await.with_database("saude").unwrap();
    assert_eq!(conteudos(&mut na_saude).await, ["de saude"]);

    // Dizer o nome de outro banco não abre porta nenhuma, e a resposta não diz se
    // ele existe.
    for outro in ["obras", "principal", "nao-ha"] {
        let mut l = leitora.clone().with_database(outro).unwrap();
        let e = l.query("MATCH (e) RETURN e.id").await.unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{outro}: {e}");
        assert!(e
            .message()
            .contains(&format!("não entra no banco '{outro}'")));
    }
    let mut c = s.como("chefe").await.with_database("nao-ha").unwrap();
    assert_eq!(
        c.query("MATCH (e) RETURN e.id").await.unwrap_err().code(),
        Code::NotFound
    );

    // Quem administra um banco gere os utilizadores dele e de mais nenhum.
    let _ = novo(&s, &mut rui, "eva", "writer", "obras").await;
    for alheio in ["saude", "principal", "*"] {
        let p = serde_json::json!({"principal": "x", "roles": ["reader"], "databases": [alheio]});
        recusado(&mut rui, "user-create", &p.to_string()).await;
    }
    recusado(&mut rui, "user-block", "ana").await;
    let v = admin(&mut rui, "users", "").await;
    let nomes: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|u| &u["principal"])
        .collect();
    assert_eq!(nomes, ["eva", "rui"]);
    assert_eq!(
        admin(&mut rui, "databases", "")
            .await
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Bloquear tira o acesso já, e desbloquear devolve-o.
    admin(&mut chefe, "user-block", "ana").await;
    let e = ana.append("a", b"de saude", nada()).await.unwrap_err();
    assert_eq!(e.code(), Code::Unauthenticated);
    admin(&mut chefe, "user-unblock", "ana").await;
    ana.append("a", b"de saude", nada()).await.unwrap();
    let t = admin(&mut chefe, "user-token", "ana").await;
    assert!(ana.append("a", b"x", nada()).await.is_err());
    let mut ana = ana.with_bearer_token(t["token"].as_str().unwrap()).unwrap();
    ana.append("a", b"de saude", nada()).await.unwrap();

    // O HTTP segue as mesmas regras.
    let chefe_t = token("chefe");
    let stats = |b| http(&s.rest, "/stats", &chefe_t, b);
    let (c1, principal) = stats(None);
    let (c2, saude) = stats(Some("saude"));
    assert_eq!((c1, c2), (200, 200));
    assert_ne!(principal, saude);
    assert_eq!(stats(Some("nao-ha")).0, 404);
    let ana_t = t["token"].as_str().unwrap();
    assert_eq!(http(&s.rest, "/stats", ana_t, Some("obras")).0, 401);
    assert_eq!(http(&s.rest, "/stats", ana_t, Some("nao-ha")).0, 401);

    // Suspenso, nem quem administra lá entra; e uma subscrição aberta acaba.
    let mut sub = leitora.subscribe(0).await.unwrap();
    admin(&mut chefe, "database-suspend", "saude").await;
    let e = na_saude.snapshot().await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert_eq!(stats(Some("saude")).0, 503);
    let fim = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match sub.message().await {
                Ok(Some(_)) => {}
                fim => return fim.map(|_| ()),
            }
        }
    });
    assert!(fim.await.unwrap().is_err());
    admin(&mut chefe, "database-resume", "saude").await;
    assert_eq!(conteudos(&mut na_saude).await, ["de saude"]);

    // E tudo está lá depois de reiniciar.
    admin(&mut chefe, "database-suspend", "obras").await;
    s.parar().await;
    assert!(Path::new(&dir.path().join("data/bancos/saude/log")).is_dir());
    let s = Servidor::em(dir.path(), config(AccessRole::Admin)).await;
    let mut ana = s.cliente().await.with_bearer_token(ana_t).unwrap();
    let prazo = std::time::Instant::now() + Duration::from_secs(20);
    while let Err(e) = ana.append("a", b"de saude", nada()).await {
        assert_eq!(e.code(), Code::Unavailable, "{e}");
        assert!(std::time::Instant::now() < prazo, "{e}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut chefe = s.como("chefe").await;
    let bancos = admin(&mut chefe, "databases", "").await;
    let estado: Vec<_> = bancos
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b["name"].as_str().unwrap(), b["open"].as_bool().unwrap()))
        .collect();
    assert_eq!(
        estado,
        [("principal", true), ("obras", false), ("saude", true)]
    );
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sem_credenciais_nao_se_criam_utilizadores() {
    let dir = tempfile::tempdir().unwrap();
    let s = Servidor::em(dir.path(), HeraclitusConfig::default()).await;
    let mut c = s.cliente().await;
    admin(&mut c, "database-create", "saude").await;
    let p = r#"{"principal":"x","roles":["reader"]}"#;
    assert!(recusado(&mut c, "user-create", p)
        .await
        .contains("não pede credenciais"));
    let mut n = s.cliente().await.with_database("saude").unwrap();
    n.append("a", b"de saude", AppendOptions::default())
        .await
        .unwrap();
    assert!(conteudos(&mut c).await.is_empty());
    s.parar().await;
}
