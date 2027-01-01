//! O programa inteiro, com a base a parar, com ele próprio a ser morto, e com um
//! PostgreSQL de verdade quando a máquina o tem.

#[path = "../../heraclitus-client/tests/comum/mod.rs"]
mod comum;
#[path = "../../heraclitus-client/tests/fora/mod.rs"]
mod fora;

use comum::{cred, token, Servidor};
use fora::{ate, Pg, Repetidor};
use heraclitus_core::{AccessRole, HeraclitusConfig};
use serde_json::{json, Value};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

fn config() -> HeraclitusConfig {
    HeraclitusConfig {
        access_credentials: vec![
            cred("entrada", AccessRole::Writer, None),
            cred("chefe", AccessRole::Admin, None),
        ],
        // Apertado, para tudo o que estes testes fazem passar também pelo limite.
        client_limits: heraclitus_core::config::ClientLimits {
            requests_per_second: 30,
            burst: 1,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn intake(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_heraclitus-carontes"));
    c.args(args)
        .env("HERACLITUS_TOKEN", token("entrada"))
        .stdout(Stdio::null())
        .kill_on_drop(true);
    c
}

async fn http(addr: &str, linha: &str, corpo: &str) -> Option<(u16, Value)> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    let pedido = format!(
        "{linha} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{corpo}",
        "s".repeat(32),
        corpo.len()
    );
    s.write_all(pedido.as_bytes()).await.ok()?;
    let mut r = String::new();
    s.read_to_string(&mut r).await.ok()?;
    let c = r.split_once("\r\n\r\n")?.1;
    let c = serde_json::from_str(c).unwrap_or(Value::Null);
    Some((r.get(9..12)?.parse().ok()?, c))
}

async fn eventos(s: &Servidor, kind: &str) -> Vec<Value> {
    let q = format!("MATCH (n:{kind}) RETURN n");
    let v = s.como("chefe").await.query(&q).await.unwrap();
    v.as_array().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fila_http_aguenta_a_base_parada_e_o_programa_morto() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let porta = Repetidor::novo().await;
    let escuta = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    std::fs::write(dir.join("t"), "s".repeat(32)).unwrap();
    let (fila, t) = (dir.join("fila"), dir.join("t"));
    let ligar = || {
        let args = [
            "http",
            "--server",
            &porta.addr,
            "--listen",
            &escuta,
            "--queue",
            fila.to_str().unwrap(),
            "--accept-token-file",
            t.to_str().unwrap(),
        ];
        intake(&args).spawn().unwrap()
    };
    let mandar = |i: usize, chave: String| {
        let escuta = escuta.clone();
        async move {
            let e = json!({"agent_id": "a", "kind": "Pedido", "content": i.to_string(), "idempotency_key": chave});
            http(&escuta, "POST /v1/events", &e.to_string()).await
        }
    };
    // A base ainda nem existe.
    let mut p = ligar();
    ate("o programa responde", || async {
        http(&escuta, "GET /status", "").await.is_some()
    })
    .await;
    for i in 0..30 {
        assert_eq!(mandar(i, format!("k{i}")).await.unwrap().0, 202);
    }
    let (_, estado) = http(&escuta, "GET /status", "").await.unwrap();
    assert_eq!(estado["pending"], 30);
    // Morto sem aviso, com a fila cheia.
    p.kill().await.unwrap();
    let mut p = ligar();
    let s = Servidor::em(dir, config()).await;
    porta.para(Some(&s));
    ate("os 30 entraram", || async {
        eventos(&s, "Pedido").await.len() == 30
    })
    .await;

    // Quem envia repete o que não teve resposta, e o programa cai várias vezes.
    let mut aceites = 30;
    for volta in 0..6 {
        for j in 0..10 {
            let i = 30 + volta * 10 + j;
            while mandar(i, format!("k{i}")).await.is_none_or(|r| r.0 != 202) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            aceites += 1;
            if j == volta {
                p.kill().await.unwrap();
                p = ligar();
            }
        }
    }
    // Um que a base recusa não pára os outros, e guarda-se com o motivo.
    let mau = json!({"agent_id": "heraclitus-audit", "kind": "X"}).to_string();
    assert_eq!(http(&escuta, "POST /v1/events", &mau).await.unwrap().0, 202);
    mandar(90, "k90".into()).await.unwrap();
    aceites += 1;
    ate("a fila esvaziou", || async {
        let e = http(&escuta, "GET /status", "").await;
        e.is_some_and(|(_, e)| e["pending"] == 0 && e["rejected"] == 1)
    })
    .await;
    let v = eventos(&s, "Pedido").await;
    let conteudos: Vec<_> = v
        .iter()
        .map(|e| e["content"].as_str().unwrap().parse::<usize>().unwrap())
        .collect();
    let esperados: Vec<_> = (0..90).chain([90]).collect();
    assert_eq!(conteudos, esperados, "todos, uma vez, e por ordem");
    assert_eq!(aceites, 91);
    let r = std::fs::read_to_string(fila.join("rejeitados.jsonl")).unwrap();
    assert!(r.contains("reservados"), "{r}");
    // Erros de quem envia respondem-se na hora.
    let (c, e) = http(&escuta, "POST /v1/events", r#"{"agente": "a"}"#)
        .await
        .unwrap();
    assert_eq!((c, &e["error"]), (400, &json!("invalid_argument")));
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sem_token_so_se_escuta_o_proprio_computador() {
    let d = tempfile::tempdir().unwrap();
    let q = d.path().to_str().unwrap();
    let args = [
        "http",
        "--server",
        "http://x",
        "--listen",
        "0.0.0.0:0",
        "--queue",
        q,
    ];
    let o = intake(&args).stderr(Stdio::piped()).output().await.unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--accept-token-file"));
}

#[tokio::test(flavor = "multi_thread")]
async fn captura_do_postgresql() {
    let Some(pg) = Pg::novo().await else {
        eprintln!("SALTADO: esta máquina não tem o PostgreSQL");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let porta = Repetidor::novo().await;
    let ligar = |extra: &[&str]| {
        let mut args = vec!["postgres", "--server", &porta.addr, "--interval-ms", "20"];
        args.extend(["--attr", "orgao=orgao", "--attr", "valor=valor"]);
        args.extend(["--valid-from-column", "desde"]);
        args.extend(extra);
        intake(&args)
            .env("HERACLITUS_PG_DSN", pg.dsn("leitor"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    // Sem o SQL corrido, diz o que falta e sai.
    pg.sql("create role leitor login").await;
    let o = ligar(&[]).wait_with_output().await.unwrap();
    let texto = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && texto.contains("postgres-sql"),
        "{texto}"
    );

    pg.sql(
        "create schema vendas; create table vendas.notas (id int, serie text, orgao text, \
         valor numeric(30,2), desde timestamptz, primary key (id, serie)); \
         create table contas (id int primary key, saldo int);",
    )
    .await;
    let o = intake(&["postgres-sql", "vendas.notas:id,serie", "contas:id"])
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    let ddl = String::from_utf8(o.stdout).unwrap();
    // Correr duas vezes não estraga.
    pg.sql(&ddl).await;
    pg.sql(&ddl).await;
    pg.sql(
        "grant usage on schema heraclitus to leitor; \
         grant select, delete, update (error) on heraclitus.outbox to leitor;",
    )
    .await;

    // Antes de a base existir: uma transação de duas linhas, e uma desfeita.
    pg.sql(
        "begin; insert into vendas.notas values (1, 'A', 'saude', 12345678901234567890.12, \
         '2026-03-10 14:30:00.123456-03'); insert into contas values (1, 100); commit; \
         begin; insert into contas values (2, 5); rollback;",
    )
    .await;
    let mut p = ligar(&[]);
    pg.sql("update vendas.notas set valor = 1 where id = 1")
        .await;
    let s = Servidor::em(tmp.path(), config()).await;
    porta.para(Some(&s));
    ate("as três primeiras", || async {
        eventos(&s, "TableChange").await.len() == 3
    })
    .await;
    let v = eventos(&s, "TableChange").await;
    assert_eq!(v[0]["attrs"]["doc_id"], "vendas.notas:1:A");
    assert_eq!(v[0]["attrs"]["orgao"], "saude");
    assert_eq!(v[0]["attrs"]["valor"], "12345678901234567890.12");
    assert_eq!(v[0]["valid_from"], 1_773_163_800_123_u64);
    let c: Value = serde_json::from_str(v[2]["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        (&c["operation"], &c["by"]),
        (&json!("UPDATE"), &json!("dono"))
    );
    assert_eq!(c["old"]["id"], 1);
    // As duas da mesma transação entraram num lote só, e dizem qual foi.
    assert_eq!(v[0]["attrs"]["pg_tx"], v[1]["attrs"]["pg_tx"]);
    assert_ne!(v[0]["attrs"]["pg_tx"], v[2]["attrs"]["pg_tx"]);
    let lote = |e: &Value| {
        let l = e["attrs"]["__heraclitus_batch"].as_str()?;
        Some(l.split('/').next()?.to_string())
    };
    assert!(lote(&v[0]).is_some(), "{v:?}");
    assert_eq!(lote(&v[0]), lote(&v[1]));

    // Escrita sem parar, com a base e o programa a cair à vez.
    let escrever = tokio::spawn({
        let dsn = pg.dsn("dono");
        async move {
            let mut c = Command::new("psql");
            c.args(["-X", "-q", "-d", &dsn, "-c"]).arg(
                "do $$ begin for i in 1..600 loop \
                 update contas set saldo = i where id = 1; \
                 insert into vendas.notas values (i + 1000, 'B', 'obras', i, now()); \
                 commit; perform pg_sleep(0.005); end loop; end $$",
            );
            assert!(c.status().await.unwrap().success());
        }
    });
    let mut s = s;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        p.kill().await.unwrap();
        p = ligar(&[]);
        tokio::time::sleep(Duration::from_millis(400)).await;
        porta.para(None);
        s.parar().await;
        s = Servidor::em(tmp.path(), config()).await;
        porta.para(Some(&s));
    }
    escrever.await.unwrap();
    pg.sql("delete from vendas.notas where id = 1; truncate contas;")
        .await;
    ate("a tabela de saída esvaziou", || async {
        pg.sql("select count(*) from heraclitus.outbox").await == "0"
    })
    .await;
    let v = eventos(&s, "TableChange").await;
    assert_eq!(v.len(), 3 + 1200 + 2, "todos, e uma vez cada");
    // A história de uma linha, por ordem.
    let q = r#"HISTORY("public.contas:1")"#;
    let h = s.como("chefe").await.query(q).await.unwrap();
    let saldos: Vec<_> = h["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let c: Value = serde_json::from_str(e["content"].as_str().unwrap()).unwrap();
            c["new"]["saldo"].as_u64().unwrap()
        })
        .collect();
    let esperados: Vec<_> = [100].into_iter().chain(1..=600).collect();
    assert_eq!(saldos, esperados);

    // Uma linha que a base recusa fica marcada, e as outras seguem.
    p.kill().await.unwrap();
    p = ligar(&["--agent-column", "orgao"]);
    pg.sql(
        "insert into vendas.notas values (7, 'A', 'heraclitus-audit', 1, null); \
         insert into vendas.notas values (8, 'A', 'saude', 1, null);",
    )
    .await;
    ate("ficou só a recusada", || async {
        pg.sql("select count(*) from heraclitus.outbox where error is null")
            .await
            == "0"
    })
    .await;
    let motivo = pg.sql("select key, error from heraclitus.outbox").await;
    assert!(motivo.starts_with("7:A|InvalidArgument"), "{motivo}");
    assert_eq!(eventos(&s, "TableChange").await.len(), 1206);
    p.kill().await.unwrap();
    s.parar().await;
}

/// Transações que se cruzam na mesma linha, e uma maior do que um lote e do que a
/// janela de leitura, com o programa a cair a meio.
/// O que já tinha saído do plano quando a leitura falhou não pode ir depois do
/// que vinha atrás.
#[tokio::test(flavor = "multi_thread")]
async fn uma_leitura_que_falha_nao_troca_a_ordem() {
    let Some(pg) = Pg::novo().await else {
        eprintln!("SALTADO: esta máquina não tem o PostgreSQL");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    pg.sql(
        "create role leitor login; create table contas (id int primary key, saldo int); \
         insert into contas values (1, 0);",
    )
    .await;
    let o = intake(&["postgres-sql", "contas:id"])
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    pg.sql(&String::from_utf8(o.stdout).unwrap()).await;
    // Três lotes num plano só. A segunda leitura cai a meio, uma vez: a
    // sequência não volta atrás com a transação.
    const TOTAL: i64 = 2_500;
    let passos: String = (1..=TOTAL)
        .map(|i| format!("update contas set saldo = {i} where id = 1;\n"))
        .collect();
    pg.sql(&passos).await;
    pg.sql(
        "alter table heraclitus.outbox rename to fila; \
         create sequence heraclitus.leituras; \
         create function heraclitus.ler(t text) returns text language plpgsql \
             stable security definer as $$ begin \
             if nextval('heraclitus.leituras') = 1500 then raise exception 'caiu'; end if; \
             return t; end $$; \
         create view heraclitus.outbox as select id, uid, tx, at, heraclitus.ler(who) as who, \
             rel, op, key, new, old, error from heraclitus.fila; \
         grant usage on schema heraclitus to leitor; \
         grant select, delete, update (error) on heraclitus.outbox to leitor;",
    )
    .await;

    let s = Servidor::em(tmp.path(), config()).await;
    let addr = format!("http://{}", s.addr);
    let mut p = intake(&["postgres", "--server", &addr, "--interval-ms", "20"])
        .env("HERACLITUS_PG_DSN", pg.dsn("leitor"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    ate("a tabela de saída esvaziou", || async {
        pg.sql("select count(*) from heraclitus.fila").await == "0"
    })
    .await;
    assert_eq!(
        pg.sql("select last_value >= 1500 from heraclitus.leituras")
            .await,
        "t",
        "a leitura não chegou a falhar"
    );
    let mut c = s.como("chefe").await;
    let h = c.query(r#"HISTORY("public.contas:1")"#).await.unwrap();
    let saldos: Vec<_> = h["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let c: Value = serde_json::from_str(e["content"].as_str().unwrap()).unwrap();
            c["new"]["saldo"].as_i64().unwrap()
        })
        .collect();
    let fora = saldos.iter().zip(1..).find(|(a, b)| **a != *b);
    assert_eq!((saldos.len() as i64, fora), (TOTAL, None));
    p.kill().await.unwrap();
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn as_versoes_entram_pela_ordem_em_que_aconteceram() {
    let Some(pg) = Pg::novo().await else {
        eprintln!("SALTADO: esta máquina não tem o PostgreSQL");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    pg.sql(
        "create role leitor login; create table contas (id int primary key, saldo int); \
         create table outras (id int primary key, saldo int); \
         insert into contas select i, 0 from generate_series(0, 12000) i; \
         insert into outras values (1, 0);",
    )
    .await;
    let o = intake(&["postgres-sql", "contas:id", "outras:id"])
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    pg.sql(&String::from_utf8(o.stdout).unwrap()).await;
    pg.sql(
        "grant usage on schema heraclitus to leitor; \
         grant select, delete, update (error) on heraclitus.outbox to leitor;",
    )
    .await;
    // A começa primeiro e, noutra tabela, escreve primeiro. B muda a linha 1 e
    // confirma; só então A a muda. A última palavra é de A.
    let cruzar = |a: &'static str| async {
        let demorada = pg.sql(a);
        let curta = async {
            ate("A já escreveu", || async {
                pg.sql("select count(*) from pg_stat_activity where wait_event = 'PgSleep'")
                    .await
                    != "0"
            })
            .await;
            pg.sql("update contas set saldo = saldo + 10 where id = 1")
                .await
        };
        tokio::join!(demorada, curta);
    };
    cruzar(
        "begin; update outras set saldo = 1 where id = 1; select pg_sleep(1); \
         update contas set saldo = saldo * 2 where id = 1; commit;",
    )
    .await;
    // O mesmo, com 12 mil linhas antes: não cabem num lote nem numa janela.
    cruzar(
        "begin; update contas set saldo = -1 where id > 1; select pg_sleep(1); \
         update contas set saldo = saldo * 2 where id = 1; commit;",
    )
    .await;
    pg.sql("update contas set saldo = 7 where id = 1").await;
    const TOTAL: usize = 3 + 12_000 + 2;
    assert_eq!(
        pg.sql("select count(*) from heraclitus.outbox").await,
        TOTAL.to_string()
    );

    let s = Servidor::em(tmp.path(), config()).await;
    let addr = format!("http://{}", s.addr);
    let ligar = || {
        intake(&["postgres", "--server", &addr, "--interval-ms", "20"])
            .env("HERACLITUS_PG_DSN", pg.dsn("leitor"))
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut p = ligar();
    // Cai a meio da grande, e ela continua inteira no PostgreSQL até estar toda na
    // base: um resto dela parecia uma transação pequena.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(700)).await;
        p.kill().await.unwrap();
        let v = pg
            .sql("select count(*) from heraclitus.outbox where rel = 'public.contas' and new ->> 'saldo' = '-1'")
            .await;
        assert!(v == "11999" || v == "0", "ficou um resto: {v}");
        p = ligar();
    }
    ate("a tabela de saída esvaziou", || async {
        pg.sql("select count(*) from heraclitus.outbox").await == "0"
    })
    .await;
    let mut c = s.como("chefe").await;
    let topo = c.snapshot().await.unwrap();
    assert_eq!(topo, TOTAL as u64, "todas, e uma vez cada");
    let h = c.query(r#"HISTORY("public.contas:1")"#).await.unwrap();
    let saldos: Vec<_> = h["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let c: Value = serde_json::from_str(e["content"].as_str().unwrap()).unwrap();
            c["new"]["saldo"].as_i64().unwrap()
        })
        .collect();
    assert_eq!(saldos, [10, 20, 30, 60, 7]);
    p.kill().await.unwrap();
    s.parar().await;
}
