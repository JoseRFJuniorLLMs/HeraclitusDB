//! O programa tal como se distribui, contra um servidor de verdade com credenciais.

#[path = "../../heraclitus-client/tests/comum/mod.rs"]
mod comum;

use comum::{chave, cred, token, Servidor};
use heraclitus_author::{abrir_chave, agora_ms, assinar, criar_chave};
use heraclitus_client::tonic::Code;
use heraclitus_core::config::AuthorsConfig;
use heraclitus_core::{AccessRole, AccessScope, HeraclitusConfig};
use heraclitus_proof::{conferir, conferir_autoria, ChavePublica};
use heraclitus_proto::v1::AppendRequest;
use std::path::Path;
use std::process::Command;

struct Mesa<'a> {
    dir: &'a Path,
    server: String,
}

impl Mesa<'_> {
    fn corre(&self, quem: &str, args: &[&str]) -> (i32, String) {
        let precisa = !matches!(args[0], "new-key" | "sign");
        let ligacao = ["--server", &self.server];
        let o = Command::new(env!("CARGO_BIN_EXE_heraclitus-author"))
            .current_dir(self.dir)
            .env("HERACLITUS_TOKEN", token(quem))
            .args(args)
            .args(precisa.then_some(ligacao).iter().flatten())
            .output()
            .unwrap();
        let texto = String::from_utf8([o.stdout, o.stderr].concat()).unwrap();
        (o.status.code().unwrap(), texto)
    }
    fn certo(&self, quem: &str, args: &[&str]) -> String {
        let (codigo, texto) = self.corre(quem, args);
        assert_eq!(codigo, 0, "{args:?}: {texto}");
        texto
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn do_pedido_a_prova() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let registo = criar_chave(&dir.join("registo.key"), "orgao/registo").unwrap();
    let so_do_orgao = AccessScope::new([("orgao", vec!["a"])]);
    let s = Servidor::em(
        dir,
        HeraclitusConfig {
            authors: Some(AuthorsConfig {
                registrars: vec![registo.publica().to_string()],
                ..Default::default()
            }),
            access_credentials: vec![
                cred("sistema", AccessRole::Writer, None),
                cred("orgao-a", AccessRole::Writer, Some(vec![so_do_orgao])),
                cred("leitor", AccessRole::Reader, None),
            ],
            ..Default::default()
        },
    )
    .await;
    let mesa = Mesa {
        dir,
        server: format!("http://{}", s.addr),
    };
    let base = chave(dir);
    std::fs::write(dir.join("base.txt"), base.texto()).unwrap();

    let maria = mesa.certo("sistema", &["new-key", "maria.key", "--name", "maria"]);
    let id = maria.split('+').nth(1).unwrap();
    let pedido = mesa.certo("leitor", &["enroll", "--key", "maria.key"]);
    let corte = pedido.find("Entregue o pedido").unwrap();
    std::fs::write(dir.join("pedido.txt"), &pedido[..corte]).unwrap();
    let aprovar = ["approve", "pedido.txt", "--key", "registo.key", "--id", id];
    // Quem só lê pode pedir, e não consegue gravar a inscrição.
    assert_eq!(mesa.corre("leitor", &aprovar).0, 1);
    let mut errado = aprovar;
    errado[5] = "ffffffff";
    let (codigo, t) = mesa.corre("sistema", &errado);
    assert!(codigo == 2 && t.contains(id), "{t}");
    mesa.certo("sistema", &aprovar);
    // Aprovar outra vez o mesmo pedido não faz nada de novo.
    mesa.certo("sistema", &aprovar);

    std::fs::write(
        dir.join("e.json"),
        r#"{"agent_id":"p7","kind":"Despacho","content":"defiro","attrs":{"orgao":"a","n":3},
            "valid_from":"2026-03-10T00:00-03:00"}"#,
    )
    .unwrap();
    let assinado = [
        "e.json",
        "--key",
        "maria.key",
        "--database-key",
        "@base.txt",
    ];
    let enviar = [&["send"][..], &assinado].concat();
    assert!(mesa.certo("sistema", &enviar).starts_with("LSN "));
    // Com uma credencial limitada, o alcance continua a valer.
    mesa.certo("orgao-a", &enviar);
    std::fs::write(
        dir.join("fora.json"),
        r#"{"agent_id":"p7","content":"x","attrs":{"orgao":"b"}}"#,
    )
    .unwrap();
    let mut fora = enviar.clone();
    fora[1] = "fora.json";
    assert_eq!(mesa.corre("orgao-a", &fora).0, 1);
    std::fs::write(
        dir.join("sem-fuso.json"),
        r#"{"agent_id":"a","valid_to":"2026-03-10"}"#,
    )
    .unwrap();
    fora[1] = "sem-fuso.json";
    let (codigo, t) = mesa.corre("sistema", &fora);
    assert!(codigo == 2 && t.contains("fuso"), "{t}");

    // Assinado aqui e entregue por outra credencial, duas vezes: é um só registo.
    let j = mesa.certo("sistema", &[&["sign"][..], &assinado].concat());
    let evento = match heraclitus_proto::json::ler(serde_json::from_str(&j).unwrap()).unwrap() {
        heraclitus_proto::json::Corpo::Um(r) => *r,
        l => panic!("{l:?}"),
    };
    let (mut a, mut b) = (s.como("orgao-a").await, s.como("sistema").await);
    let um = a.append_request(evento.clone()).await.unwrap();
    let dois = b.append_request(evento.clone()).await.unwrap();
    assert_eq!((um.lsn, um.deduplicated), (dois.lsn, false));
    assert!(dois.deduplicated);
    let mexido = AppendRequest {
        content: b"indefiro".into(),
        idempotency_key: "outra".into(),
        ..evento
    };
    let e = b.append_request(mexido).await.unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");

    // Um vetor assina-se; um que o servidor teria de mudar para o guardar, não.
    let k = abrir_chave(&dir.join("maria.key")).unwrap();
    let com_vetor = |hyp: Vec<f32>| {
        let mut r = AppendRequest {
            agent_id: "a".into(),
            hyp,
            ..Default::default()
        };
        assinar(&mut r, &k, &base.nome, agora_ms()).unwrap();
        r
    };
    let v = b
        .append_request(com_vetor(vec![0.1, -0.0, 0.2]))
        .await
        .unwrap();
    let e = b
        .append_request(com_vetor(vec![3.0, 0.0, 4.0]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");

    // Quem recebe a prova.
    let prova = b.prove(&[um.lsn, v.lsn]).await.unwrap();
    let (estado, registos) = conferir(&prova, &base).unwrap();
    let registo = ChavePublica::ler(&registo.publica().to_string()).unwrap();
    let autores = conferir_autoria(&registos, &estado.origem, &[registo]).unwrap();
    assert_eq!(autores.len(), 3, "os dois registros e a inscrição");
    for a in &autores[..2] {
        assert_eq!(a.as_ref().unwrap().autor, "maria");
    }

    // A chave muda, e a antiga deixa de servir.
    let rodar = ["rotate", "--key", "maria.key", "--new-key", "m2.key"];
    mesa.certo("sistema", &rodar);
    assert_eq!(mesa.corre("sistema", &enviar).0, 1);
    // A própria pessoa cancela a que tem.
    let cancelar = [
        "revoke",
        "maria",
        "--key",
        "m2.key",
        "--since",
        "2026-01-01Z",
    ];
    mesa.certo("sistema", &cancelar);
    let t = mesa.certo("leitor", &["keys", "maria"]);
    assert!(t.contains("trocada") && t.contains("cancelada"), "{t}");
    assert_eq!(t.matches("DUVIDOSO").count(), 2, "{t}");
    s.parar().await;
}
