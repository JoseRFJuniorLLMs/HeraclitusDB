//! O programa inteiro, com tudo o que o rodeia a cair: a base, ele próprio, quem
//! recebe, e um PostgreSQL de verdade quando a máquina o tem.

#[path = "../../heraclitus-client/tests/comum/mod.rs"]
mod comum;
#[path = "../../heraclitus-client/tests/fora/mod.rs"]
mod fora;

use base64::{engine::general_purpose::STANDARD, Engine};
use comum::{chave, cred, refazer, token, Servidor};
use fora::{ate, Pg, Repetidor};
use heraclitus_client::{AppendOptions, Client};
use heraclitus_core::{AccessRole, AccessScope, HeraclitusConfig};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

/// Chave de teste, sem nada de secreto.
const CHAVE: &[u8] = b"chave publica, so para os testes";

fn segredo() -> String {
    format!("whsec_{}", STANDARD.encode(CHAVE))
}

/// Quantos registos a base já tem.
async fn total(s: &Servidor) -> u64 {
    s.como("chefe").await.snapshot().await.unwrap()
}

fn config() -> HeraclitusConfig {
    let so_saude: AccessScope = serde_json::from_str(r#"{"orgao": "saude"}"#).unwrap();
    HeraclitusConfig {
        access_credentials: vec![
            cred("chefe", AccessRole::Admin, None),
            cred("leitor", AccessRole::Reader, None),
            cred("saude", AccessRole::Reader, Some(vec![so_saude])),
        ],
        ..Default::default()
    }
}

/// Com poucos pedidos por segundo: ninguém pode perder nem repetir por passar do limite.
fn apertado() -> HeraclitusConfig {
    HeraclitusConfig {
        client_limits: heraclitus_core::config::ClientLimits {
            requests_per_second: 10,
            burst: 1,
            ..Default::default()
        },
        ..config()
    }
}

fn programa(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_heraclitus-delivery"));
    c.args(args)
        .env("HERACLITUS_TOKEN", token("leitor"))
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    c
}

/// Corre até parar por si, e diz porquê.
async fn parou(mut c: Command) -> (Option<i32>, String) {
    let o: Output =
        tokio::time::timeout(Duration::from_secs(30), c.stderr(Stdio::piped()).output())
            .await
            .expect("não parou")
            .unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

async fn gravar(c: &mut Client, kind: &str, conteudo: &[u8], orgao: &str) -> u64 {
    let a = AppendOptions {
        kind: kind.into(),
        attrs: [("orgao".into(), orgao.into())].into(),
        ..Default::default()
    };
    c.append_with_result("app", conteudo, a).await.unwrap().lsn
}

/// O que quem recebe faz com um pedido.
#[derive(Clone, Copy, PartialEq)]
enum Resposta {
    Estado(u16),
    /// Aceita, e a resposta perde-se.
    AceitaECala,
}

type Regra = Box<dyn FnMut(&Value) -> Resposta + Send>;

/// Quem recebe por HTTP: confere a assinatura e guarda os lotes que aceitou.
struct Recetor {
    url: String,
    lotes: Arc<Mutex<Vec<Value>>>,
    regra: Arc<Mutex<Regra>>,
}

fn conferir_assinatura(cabecalhos: &str, corpo: &str) {
    let h = |nome: &str| {
        cabecalhos
            .lines()
            .find_map(|l| l.strip_prefix(nome)?.strip_prefix(": "))
            .unwrap_or_else(|| panic!("falta {nome}: {cabecalhos}"))
    };
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, CHAVE);
    let texto = format!("{}.{}.{corpo}", h("webhook-id"), h("webhook-timestamp"));
    let mac = STANDARD
        .decode(h("webhook-signature").strip_prefix("v1,").unwrap())
        .unwrap();
    ring::hmac::verify(&k, texto.as_bytes(), &mac).unwrap();
}

async fn ler_pedido(s: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut b = Vec::new();
    loop {
        let mut p = [0; 65536];
        let n = s.read(&mut p).await.ok()?;
        if n == 0 {
            return None;
        }
        b.extend(&p[..n]);
        let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let cab = String::from_utf8(b[..i].to_vec()).ok()?.to_lowercase();
        let cab_real = String::from_utf8(b[..i].to_vec()).ok()?;
        let tamanho: usize = cab
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))?
            .parse()
            .ok()?;
        if b.len() >= i + 4 + tamanho {
            let corpo = String::from_utf8(b[i + 4..i + 4 + tamanho].to_vec()).ok()?;
            return Some((cab_real, corpo));
        }
    }
}

impl Recetor {
    async fn novo() -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/entrada", l.local_addr().unwrap());
        let lotes = Arc::new(Mutex::new(Vec::new()));
        let regra: Arc<Mutex<Regra>> = Arc::new(Mutex::new(Box::new(|_| Resposta::Estado(204))));
        let (g, r) = (lotes.clone(), regra.clone());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (g, r) = (g.clone(), r.clone());
                tokio::spawn(async move {
                    while let Some((cab, corpo)) = ler_pedido(&mut s).await {
                        let v: Value = serde_json::from_str(&corpo).unwrap();
                        if cab.contains("webhook-id") {
                            conferir_assinatura(&cab, &corpo);
                        }
                        let que = r.lock().unwrap()(&v);
                        if matches!(que, Resposta::Estado(200..=299) | Resposta::AceitaECala) {
                            g.lock().unwrap().push(v);
                        }
                        let Resposta::Estado(e) = que else { return };
                        let resposta = format!(
                            "HTTP/1.1 {e} x\r\nretry-after: 0\r\ncontent-length: 0\r\n\r\n"
                        );
                        if s.write_all(resposta.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self { url, lotes, regra }
    }

    fn quando(&self, f: impl FnMut(&Value) -> Resposta + Send + 'static) {
        *self.regra.lock().unwrap() = Box::new(f);
    }

    /// Os registos aceites, pela ordem em que chegaram.
    fn registos(&self) -> Vec<Value> {
        let l = self.lotes.lock().unwrap();
        l.iter()
            .flat_map(|l| l["data"]["records"].as_array().unwrap().clone())
            .collect()
    }

    fn conteudos(&self) -> Vec<String> {
        self.registos()
            .iter()
            .map(|r| r["content"].as_str().unwrap_or("?").to_string())
            .collect()
    }
}

struct Pasta(tempfile::TempDir);

impl Pasta {
    fn nova() -> Self {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("segredo"), segredo()).unwrap();
        Self(d)
    }

    fn em(&self, nome: &str) -> String {
        self.0.path().join(nome).to_str().unwrap().into()
    }

    fn webhook(&self, server: &str, r: &Recetor, extra: &[&str]) -> Command {
        let (s, st) = (self.em("segredo"), self.em("estado"));
        let mut a = vec!["webhook", "--server", server, "--to", &r.url];
        a.extend(["--secret-file", &s, "--state", &st]);
        a.extend(extra);
        programa(&a)
    }
}

/// Um gerador pequeno e repetível.
fn proximo(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

#[tokio::test(flavor = "multi_thread")]
async fn por_http_com_tudo_a_cair() {
    let (tmp, porta, r) = (
        Pasta::nova(),
        Repetidor::novo().await,
        Recetor::novo().await,
    );
    // Quem recebe falha em metade dos pedidos, de quatro maneiras.
    let mut x = 0x1234_5678_9abc_def1u64;
    r.quando(move |_| match proximo(&mut x) % 8 {
        0 => Resposta::Estado(500),
        1 => Resposta::Estado(429),
        2 => Resposta::Estado(401),
        3 => Resposta::AceitaECala,
        _ => Resposta::Estado(200),
    });
    let mut s = Servidor::em(tmp.0.path(), apertado()).await;
    porta.para(Some(&s));
    let ligar = || {
        tmp.webhook(&porta.addr, &r, &["--batch", "20"])
            .spawn()
            .unwrap()
    };
    let mut p = ligar();
    let mut n = 0;
    for volta in 0..5 {
        let mut c = s.como("chefe").await;
        for _ in 0..40 {
            gravar(&mut c, "Nota", n.to_string().as_bytes(), "x").await;
            n += 1;
        }
        // Morto sem aviso, a meio.
        p.kill().await.unwrap();
        p = ligar();
        for _ in 0..20 {
            gravar(&mut c, "Nota", n.to_string().as_bytes(), "x").await;
            n += 1;
        }
        if volta % 2 == 0 {
            porta.para(None);
            s.parar().await;
            s = Servidor::em(tmp.0.path(), apertado()).await;
            porta.para(Some(&s));
        }
    }
    let esperados: Vec<String> = (0..n).map(|i| i.to_string()).collect();
    ate("chegou o último", || async {
        r.conteudos().last() == esperados.last()
    })
    .await;
    let v = r.registos();
    // Repetidos pode haver; saltos não: cada um é o seguinte, ou já tinha vindo.
    let mut vistos: Vec<String> = Vec::new();
    for c in r.conteudos() {
        if !vistos.contains(&c) {
            vistos.push(c);
        }
    }
    assert_eq!(vistos, esperados, "todos, e por ordem");
    assert!(
        v.len() > n,
        "as respostas perdidas têm de ter dado repetidos"
    );
    // Pela base e pelo LSN conhecem-se os repetidos.
    let mut por_lsn = BTreeMap::new();
    for r in &v {
        let antes = por_lsn.insert(r["lsn"].as_u64().unwrap(), r);
        assert!(antes.is_none_or(|a| a == r));
    }
    assert_eq!(por_lsn.len(), n);

    // Outro programa com a mesma pasta não entra.
    let (c, m) = parou(tmp.webhook(&porta.addr, &r, &[])).await;
    assert!(c == Some(2) && m.contains("outra entrega"), "{m}");
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn o_que_se_recusa_se_filtra_e_se_prova() {
    let (tmp, r) = (Pasta::nova(), Recetor::novo().await);
    let s = Servidor::em(tmp.0.path(), config()).await;
    let server = format!("http://{}", s.addr);
    let mut c = s.como("chefe").await;
    for (k, t, o) in [
        ("Nota", "um", "saude"),
        ("Outro", "fora", "saude"),
        ("Nota", "mau", "saude"),
        ("Nota", "dois", "obras"),
        ("Nota", "três", "saude"),
    ] {
        gravar(&mut c, k, t.as_bytes(), o).await;
    }
    gravar(&mut c, "Nota", &[0xff, 0], "saude").await;
    r.quando(|v| {
        let registos = v["data"]["records"].as_array().unwrap();
        match registos.iter().any(|r| r["content"] == "mau") {
            true => Resposta::Estado(422),
            false => Resposta::Estado(200),
        }
    });
    // Sem licença para pôr de parte, nada passa à frente do que foi recusado.
    let filtro = ["--kind", "Nota", "--evidence"];
    let mut p = tmp.webhook(&server, &r, &filtro).spawn().unwrap();
    ate("chegou o que vinha antes", || async {
        r.conteudos() == ["um"]
    })
    .await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(r.conteudos(), ["um"]);
    p.kill().await.unwrap();

    let avisos = Recetor::novo().await;
    let mut args = filtro.to_vec();
    args.extend(["--park-after", "2", "--alert", &avisos.url]);
    let mut p = tmp.webhook(&server, &r, &args).spawn().unwrap();
    ate("seguiu", || async { r.conteudos().len() == 4 }).await;
    assert_eq!(r.conteudos(), ["um", "dois", "três", "?"]);
    let ultimo = r.registos().pop().unwrap();
    assert_eq!(ultimo["content_base64"], "/wA=");
    assert_eq!(ultimo["recorded_by"], "chefe");
    let postos = std::fs::read_to_string(tmp.em("estado/refused.jsonl")).unwrap();
    let posto: Value = serde_json::from_str(postos.trim()).unwrap();
    assert_eq!(posto["record"]["content"], "mau");
    ate("avisou", || async {
        !avisos.lotes.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(avisos.lotes.lock().unwrap()[0]["event"], "parked");
    p.kill().await.unwrap();

    // Quem recebe confere cada lote sem falar com a base.
    let k = chave(tmp.0.path());
    for l in r.lotes.lock().unwrap().iter() {
        let pacote = l["data"]["evidence"].to_string();
        let (_, provados) = heraclitus_proof::conferir(&pacote, &k).unwrap();
        assert_eq!(
            provados.len(),
            l["data"]["records"].as_array().unwrap().len()
        );
    }

    // O alcance da credencial vale aqui.
    let so = Recetor::novo().await;
    let outra = Pasta::nova();
    let mut p = outra
        .webhook(&server, &so, &["--attr", "orgao=saude"])
        .env("HERACLITUS_TOKEN", token("saude"))
        .spawn()
        .unwrap();
    ate("os da saúde", || async { so.conteudos().len() == 5 }).await;
    assert_eq!(so.conteudos(), ["um", "fora", "mau", "três", "?"]);
    p.kill().await.unwrap();

    // `now` só leva o que vem a seguir, também se cair antes da primeira entrega.
    let agora = Recetor::novo().await;
    let outra = Pasta::nova();
    let ligar = || outra.webhook(&server, &agora, &["--from", "now"]).spawn();
    let mut p = ligar().unwrap();
    ate("guardou o ponto de partida", || async {
        Path::new(&outra.em("estado/cursor.json")).exists()
    })
    .await;
    p.kill().await.unwrap();
    gravar(&mut c, "Nota", b"depois", "x").await;
    let mut p = ligar().unwrap();
    ate("chegou", || async { agora.conteudos() == ["depois"] }).await;
    p.kill().await.unwrap();
    s.parar().await;
}

/// Pedir uma prova fica auditado na base. Entregar também isso pedia outra prova, e
/// não acabava.
#[tokio::test(flavor = "multi_thread")]
async fn a_auditoria_de_consultas_nao_se_alimenta_a_si_propria() {
    let (tmp, r) = (Pasta::nova(), Recetor::novo().await);
    let config = HeraclitusConfig {
        audit_queries: true,
        ..config()
    };
    let s = Servidor::em(tmp.0.path(), config).await;
    let mut c = s.como("chefe").await;
    gravar(&mut c, "Nota", b"um", "x").await;
    let server = format!("http://{}", s.addr);
    let mut p = tmp.webhook(&server, &r, &["--evidence"]).spawn().unwrap();
    ate("chegou", || async { r.conteudos() == ["um"] }).await;
    let antes = total(&s).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(total(&s).await, antes, "a base cresce sem ninguém gravar");
    gravar(&mut c, "Nota", b"dois", "x").await;
    ate("chegou", || async { r.conteudos() == ["um", "dois"] }).await;
    p.kill().await.unwrap();
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn uma_base_restaurada_ou_trocada_para_a_entrega() {
    let (tmp, r) = (Pasta::nova(), Recetor::novo().await);
    let gravar_e_entregar = |n: usize| {
        let (tmp, r) = (&tmp, &r);
        async move {
            let s = Servidor::em(tmp.0.path(), config()).await;
            let mut c = s.como("chefe").await;
            for i in 0..n {
                gravar(&mut c, "Nota", i.to_string().as_bytes(), "x").await;
            }
            let antes = r.registos().len();
            let mut p = tmp
                .webhook(&format!("http://{}", s.addr), r, &[])
                .spawn()
                .unwrap();
            ate("entregou", || async { r.registos().len() == antes + n }).await;
            let marca = tmp.em("estado/cursor.json");
            ate("guardou", || async {
                let m: Value = serde_json::from_slice(&std::fs::read(&marca).unwrap()).unwrap();
                m["lsn"] == antes + n - 1
            })
            .await;
            p.kill().await.unwrap();
            s.parar().await;
        }
    };
    let avisos = Recetor::novo().await;
    let tentar = || async {
        let s = Servidor::em(tmp.0.path(), config()).await;
        let server = format!("http://{}", s.addr);
        let fim = parou(tmp.webhook(&server, &r, &["--alert", &avisos.url])).await;
        s.parar().await;
        fim
    };
    gravar_e_entregar(5).await;
    let log = tmp.0.path().join("data/log");
    // Restaurada de uma cópia mais antiga.
    refazer(&log, 3);
    let (c, m) = tentar().await;
    assert!(c == Some(1) && m.contains("a base só tem"), "{m}");
    // E que entretanto já cresceu.
    refazer(&log, 9);
    let (c, m) = tentar().await;
    assert!(
        c == Some(1) && m.contains("já não é o que se entregou"),
        "{m}"
    );
    // Outra base.
    std::fs::rename(tmp.0.path().join("data"), tmp.0.path().join("antiga")).unwrap();
    let (c, m) = tentar().await;
    assert!(c == Some(1) && m.contains("da base"), "{m}");
    assert_eq!(r.registos().len(), 5, "nada mais saiu");
    let avisos = avisos.lotes.lock().unwrap();
    assert!(avisos.len() == 3 && avisos.iter().all(|a| a["event"] == "stopped"));
}

#[tokio::test(flavor = "multi_thread")]
async fn numa_tabela_do_postgresql_uma_vez_cada() {
    let Some(pg) = Pg::novo().await else {
        eprintln!("SALTADO: esta máquina não tem o PostgreSQL");
        return;
    };
    let (tmp, porta) = (Pasta::nova(), Repetidor::novo().await);
    let programa_pg = |extra: &[&str]| {
        let mut a = vec!["postgres", "--server", &porta.addr, "--batch", "9"];
        a.extend(extra);
        let mut c = programa(&a);
        c.env("HERACLITUS_PG_DSN", pg.dsn("entrega"));
        c
    };
    let mut s = Servidor::em(tmp.0.path(), config()).await;
    porta.para(Some(&s));
    // Sem o SQL corrido, diz o que falta e sai.
    pg.sql("create role entrega login").await;
    let (c, m) = parou(programa_pg(&[])).await;
    assert!(c == Some(1) && m.contains("postgres-sql"), "{m}");
    let o = programa(&["postgres-sql"])
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    let ddl = String::from_utf8(o.stdout).unwrap();
    pg.sql(&ddl).await;
    pg.sql(&ddl).await;
    // As permissões que o próprio SQL diz chegarem.
    let contas: String = ddl
        .lines()
        .filter_map(|l| l.strip_prefix("--   "))
        .map(|l| l.replace("CONTA", "entrega"))
        .collect();
    assert_eq!(contas.matches("grant").count(), 3);
    pg.sql(&contas).await;

    let mut p = programa_pg(&[]).spawn().unwrap();
    // Um segundo, com o mesmo nome, espera que o primeiro saia.
    let mut q = programa_pg(&[]).spawn().unwrap();
    let mut n = 0;
    for volta in 0..5 {
        let mut c = s.como("chefe").await;
        for _ in 0..40 {
            gravar(&mut c, "Nota", format!("n{n}").as_bytes(), "x").await;
            n += 1;
        }
        pg.sql(
            "select pg_terminate_backend(pid) from pg_stat_activity \
             where application_name = 'heraclitus-delivery'",
        )
        .await;
        for _ in 0..20 {
            gravar(&mut c, "Nota", format!("n{n}").as_bytes(), "x").await;
            n += 1;
        }
        p.kill().await.unwrap();
        (p, q) = (q, programa_pg(&[]).spawn().unwrap());
        if volta % 2 == 0 {
            porta.para(None);
            s.parar().await;
            s = Servidor::em(tmp.0.path(), config()).await;
            porta.para(Some(&s));
        }
    }
    let total = || async { pg.sql("select count(*) from heraclitus.records").await };
    ate("chegaram todos", || async {
        total().await == n.to_string()
    })
    .await;
    let certos = pg
        .sql("select count(*) from heraclitus.records where content = 'n' || lsn")
        .await;
    assert_eq!(certos, n.to_string(), "cada um no seu lugar");
    for f in [&mut p, &mut q] {
        f.kill().await.unwrap();
    }

    // O que o PostgreSQL não guarda como texto vai como bytes; o que não guarda de
    // maneira nenhuma fica de parte.
    let mut c = s.como("chefe").await;
    gravar(&mut c, "Nota", b"a\0b", "x").await;
    gravar(&mut c, "Nota", &[0xff], "x").await;
    let mau = gravar(&mut c, "Nota", b"mau", "x\0y").await;
    gravar(&mut c, "Nota", b"fim", "saude").await;
    let mut p = programa_pg(&["--park-after", "1"]).spawn().unwrap();
    ate("mais três", || async {
        total().await == (n + 3).to_string()
    })
    .await;
    let v = pg
        .sql(
            "select coalesce(content, encode(content_bytes, 'hex')), attrs->>'orgao', recorded_by, \
             recorded_at > now() - interval '1 hour' from heraclitus.records order by lsn desc limit 3",
        )
        .await;
    assert_eq!(v, "fim|saude|chefe|t\nff|x|chefe|t\n610062|x|chefe|t");
    let v = pg.sql("select lsn, reason from heraclitus.refused").await;
    assert!(v.starts_with(&format!("{mau}|22P05")), "{v}");
    let v = pg.sql("select lsn from heraclitus.delivery").await;
    assert_eq!(v, (mau + 1).to_string());

    // Alguém mexeu na posição: não se adivinha.
    pg.sql("update heraclitus.delivery set lsn = lsn + 100")
        .await;
    gravar(&mut c, "Nota", b"mais", "x").await;
    let o = tokio::time::timeout(Duration::from_secs(20), p.wait()).await;
    assert_eq!(o.unwrap().unwrap().code(), Some(1));
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn o_que_a_configuracao_nao_deixa() {
    let d = tempfile::tempdir().unwrap();
    let e = d.path().join("estado");
    let e = e.to_str().unwrap();
    let base = ["webhook", "--server", "http://x", "--state", e, "--to"];
    for (resto, diz) in [
        (
            vec!["http://127.0.0.1:1", "--evidence", "--kind", "AuditQuery"],
            "AuditQuery",
        ),
        (vec!["https://exemplo.invalid/x"], "--secret-file"),
        (vec!["ftp://x"], "https://"),
        (vec!["http://127.0.0.1:1", "--from", "ontem"], "--from"),
    ] {
        let (c, m) = parou(programa(&[&base[..], &resto].concat())).await;
        assert!(c == Some(2) && m.contains(diz), "{m}");
    }
    let o = programa(&["status", "--state", e])
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    assert!(String::from_utf8(o.stdout).unwrap().contains("ainda não"));
}
