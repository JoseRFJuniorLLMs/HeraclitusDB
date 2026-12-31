//! O programa inteiro contra um servidor de verdade, com o histórico mexido por
//! baixo.

#[path = "../../heraclitus-client/tests/comum/mod.rs"]
mod comum;

use comum::{chave, cred, refazer, token, Servidor};
use heraclitus_core::{AccessRole, HeraclitusConfig};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

fn auditor(dir: &Path, s: &str, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_heraclitus-auditor"));
    c.current_dir(dir)
        .args(args)
        .args(["--server", &format!("http://{s}")])
        .arg("--key")
        .arg(format!("@{}", dir.join("chave.pub").display()))
        .env("HERACLITUS_TOKEN", token("fiscal"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
}

async fn correr(dir: &Path, s: &str, args: &[&str]) -> (i32, String) {
    let o = auditor(dir, s, args).output().await.unwrap();
    let texto = [o.stdout, o.stderr].concat();
    (o.status.code().unwrap(), String::from_utf8(texto).unwrap())
}

fn config() -> HeraclitusConfig {
    HeraclitusConfig {
        access_credentials: vec![
            cred("fiscal", AccessRole::Reader, None),
            cred("autor", AccessRole::Writer, None),
        ],
        ..Default::default()
    }
}

async fn gravar(s: &Servidor, n: usize) {
    let mut c = s.como("autor").await;
    for i in 0..n {
        c.append("a", format!("{i}").as_bytes(), Default::default())
            .await
            .unwrap();
    }
}

fn guardar_chave(dir: &Path) {
    std::fs::write(dir.join("chave.pub"), chave(dir).texto()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn segue_a_base_e_da_o_alarme_quando_ela_muda() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    guardar_chave(dir);
    gravar(&s, 4).await;
    let (c, t) = correr(dir, &s.addr, &["check"]).await;
    assert_eq!(c, 0, "{t}");
    assert!(
        t.contains("PRIMEIRO ESTADO guardado, com 4 registros"),
        "{t}"
    );
    gravar(&s, 3).await;
    let (c, t) = correr(dir, &s.addr, &["check"]).await;
    assert_eq!(c, 0, "{t}");
    assert!(
        t.contains("os 4 registros") && t.contains("agora são 7"),
        "{t}"
    );
    let addr = s.addr.clone();
    s.parar().await;
    let (c, t) = correr(dir, &addr, &["check"]).await;
    assert_eq!(c, 3, "{t}");

    let guardado = std::fs::read(dir.join("heraclitus-auditor.json")).unwrap();
    for (n, tipo) in [
        (3, "history_shrunk"),
        (7, "history_rewritten"),
        (9, "history_rewritten"),
    ] {
        refazer(&dir.join("data/log"), n);
        let s = Servidor::em(dir, config()).await;
        let (c, t) = correr(dir, &s.addr, &["check"]).await;
        assert_eq!(c, 1, "{t}");
        assert!(t.contains(tipo), "{t}");
        s.parar().await;
        // Continua a confiar no que confiava, por mais voltas que dê.
        assert_eq!(
            std::fs::read(dir.join("heraclitus-auditor.json")).unwrap(),
            guardado
        );
    }
    let prova = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().contains(".alert-"))
        .expect("a prova guardada");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(prova).unwrap()).unwrap();
    assert!(v["trusted_state"]
        .as_str()
        .unwrap()
        .starts_with("heraclitusdb/"));
}

#[tokio::test(flavor = "multi_thread")]
async fn configuracao_errada_nao_passa_por_certa() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    gravar(&s, 2).await;
    // Sem chave não há auditor.
    let (c, _) = correr(dir, &s.addr, &["check"]).await;
    assert_eq!(c, 2);
    // A chave de outra base.
    let outro = tempfile::tempdir().unwrap();
    let s2 = Servidor::em(outro.path(), config()).await;
    std::fs::write(dir.join("chave.pub"), chave(outro.path()).texto()).unwrap();
    let (c, t) = correr(dir, &s.addr, &["check"]).await;
    assert_eq!(c, 1, "{t}");
    assert!(t.contains("invalid_answer"), "{t}");
    assert!(!dir.join("heraclitus-auditor.json").exists());
    s2.parar().await;
    // Estado estragado ou começado com outra chave.
    guardar_chave(dir);
    assert_eq!(correr(dir, &s.addr, &["check"]).await.0, 0);
    std::fs::write(dir.join("chave.pub"), chave(outro.path()).texto()).unwrap();
    assert_eq!(correr(dir, &s.addr, &["check"]).await.0, 2);
    guardar_chave(dir);
    std::fs::write(dir.join("heraclitus-auditor.json"), "{}").unwrap();
    assert_eq!(correr(dir, &s.addr, &["check"]).await.0, 2);
    // Sem credencial, o servidor não responde: não é um alarme.
    let mut sem = auditor(dir, &s.addr, &["check", "--state", "novo.json"]);
    let o = sem.env_remove("HERACLITUS_TOKEN").output().await.unwrap();
    assert_eq!(o.status.code(), Some(3));
    s.parar().await;
}

/// O servidor mostra uma história a um e outra a outro, com a mesma chave.
#[tokio::test(flavor = "multi_thread")]
async fn duas_historias_descobrem_se_ao_comparar() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    guardar_chave(dir);
    gravar(&s, 5).await;
    let nota = |r: String| {
        let v: serde_json::Value = serde_json::from_str(&r).unwrap();
        std::fs::write(dir.join("dela.txt"), v["state"].as_str().unwrap()).unwrap();
    };
    nota(s.como("fiscal").await.signed_state(0).await.unwrap());
    gravar(&s, 2).await;
    let (c, t) = correr(dir, &s.addr, &["compare", "dela.txt"]).await;
    assert_eq!(c, 0, "{t}");
    s.parar().await;
    refazer(&dir.join("data/log"), 8);
    let s = Servidor::em(dir, config()).await;
    let (c, t) = correr(dir, &s.addr, &["compare", "dela.txt"]).await;
    assert_eq!(c, 1, "{t}");
    assert!(t.contains("history_rewritten"), "{t}");
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vigiar_avisa_pelo_webhook_e_sai() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    guardar_chave(dir);
    gravar(&s, 6).await;
    assert_eq!(correr(dir, &s.addr, &["check"]).await.0, 0);
    s.parar().await;
    refazer(&dir.join("data/log"), 6);
    let s = Servidor::em(dir, config()).await;

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/aviso", l.local_addr().unwrap());
    std::fs::write(dir.join("t"), "segredo-do-webhook\n").unwrap();
    let args = [
        "watch",
        "--interval",
        "1",
        "--webhook",
        &url,
        "--webhook-token-file",
        "t",
    ];
    let mut p = auditor(dir, &s.addr, &args).spawn().unwrap();
    // Da primeira vez quem recebe falha; o auditor insiste.
    let mut pedido = String::new();
    for resposta in ["HTTP/1.1 500 X\r\n\r\n", "HTTP/1.1 204 OK\r\n\r\n"] {
        let (mut t, _) = l.accept().await.unwrap();
        let mut b = vec![0u8; 4096];
        pedido.clear();
        while !pedido.ends_with('}') {
            let n = t.read(&mut b).await.unwrap();
            pedido.push_str(std::str::from_utf8(&b[..n]).unwrap());
        }
        t.write_all(resposta.as_bytes()).await.unwrap();
    }
    assert!(pedido.starts_with("POST /aviso HTTP/1.1\r\n"), "{pedido}");
    assert!(pedido.contains("Authorization: Bearer segredo-do-webhook\r\n"));
    let corpo = pedido.split_once("\r\n\r\n").unwrap().1;
    let v: serde_json::Value = serde_json::from_str(corpo).unwrap();
    assert_eq!(
        (&v["event"], &v["trusted_size"]),
        (&"history_rewritten".into(), &6.into())
    );
    assert_eq!(p.wait().await.unwrap().code(), Some(1));
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vigiar_avisa_do_silencio_uma_vez_e_de_quando_volta() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    guardar_chave(dir);
    // Um porto onde ninguém atende, até se pôr lá um repetidor.
    let morto = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = morto.local_addr().unwrap();
    drop(morto);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let args = [
        "watch",
        "--interval",
        "1",
        "--silence",
        "1",
        "--webhook",
        &url,
    ];
    let _p = auditor(dir, &addr.to_string(), &args).spawn().unwrap();
    let receber = || async {
        let (mut t, _) = l.accept().await.unwrap();
        let mut b = vec![0u8; 4096];
        let mut bytes = Vec::new();
        loop {
            let n = t.read(&mut b).await.unwrap();
            assert_ne!(n, 0, "conexão fechada antes do fim do JSON");
            bytes.extend_from_slice(&b[..n]);
            if bytes.last() == Some(&b'}') {
                break;
            }
        }
        let pedido = String::from_utf8(bytes).expect("pedido HTTP UTF-8 completo");
        t.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let corpo = pedido.split_once("\r\n\r\n").unwrap().1;
        serde_json::from_str::<serde_json::Value>(corpo).unwrap()["event"].clone()
    };
    assert_eq!(receber().await, "unreachable");
    let repetidor = tokio::net::TcpListener::bind(addr).await.unwrap();
    let destino = s.addr.clone();
    tokio::spawn(async move {
        while let Ok((mut de, _)) = repetidor.accept().await {
            let mut para = tokio::net::TcpStream::connect(&destino).await.unwrap();
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut de, &mut para).await;
            });
        }
    });
    assert_eq!(receber().await, "recovered");
    s.parar().await;
}

/// Trocar a chave com o comando não incomoda quem já confiava na antiga.
#[tokio::test(flavor = "multi_thread")]
async fn segue_a_troca_de_chave() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    guardar_chave(dir);
    gravar(&s, 3).await;
    assert_eq!(correr(dir, &s.addr, &["check"]).await.0, 0);
    let dados = dir.join("data");
    let trocar = || heraclitus_cli::trocar_chave_de_estado(&dados, None);
    assert!(trocar().unwrap_err().contains("já está aberto"));
    s.parar().await;
    let antiga = heraclitus_cli::chave_de_estado(&dados, None).unwrap();
    let texto = trocar().unwrap();
    let nova = heraclitus_cli::chave_de_estado(&dados, None).unwrap();
    assert!(texto.contains(&nova) && antiga != nova);
    trocar().unwrap();
    let s = Servidor::em(dir, config()).await;
    gravar(&s, 1).await;
    let (c, t) = correr(dir, &s.addr, &["check"]).await;
    assert_eq!(c, 0, "{t}");
    assert!(t.contains("agora são 4"), "{t}");
    // Quem começa agora com a chave antiga também a segue.
    let (c, t) = correr(dir, &s.addr, &["check", "--state", "novo.json"]).await;
    assert_eq!(c, 0, "{t}");
    s.parar().await;
}
