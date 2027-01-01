//! Testemunhas a sério, com os programas tal como se distribuem, contra um
//! servidor que às vezes mente.

#[path = "../../heraclitus-client/tests/comum/mod.rs"]
mod comum;

use comum::{chave, cred, refazer, token, Servidor};
use heraclitus_core::{AccessRole, HeraclitusConfig};
use heraclitus_proof::{conferir, ChaveDeTestemunha, Testemunhas};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

fn programa() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_heraclitus-witness"));
    c.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
}

async fn correr(mut c: Command) -> (i32, String) {
    let o = c.output().await.unwrap();
    let texto = [o.stdout, o.stderr].concat();
    (o.status.code().unwrap(), String::from_utf8(texto).unwrap())
}

struct Fora {
    dir: PathBuf,
    publica: String,
    url: String,
    processo: Option<Child>,
}

impl Fora {
    async fn nova(raiz: &Path, nome: &str, base: &str) -> Self {
        let dir = raiz.join(nome);
        let mut c = programa();
        c.args(["init", "--name", &format!("orgao.exemplo/{nome}"), "--dir"])
            .arg(&dir);
        let (codigo, publica) = correr(c).await;
        assert_eq!(codigo, 0, "{publica}");
        let mut t = Self {
            dir,
            publica: publica.trim().into(),
            url: String::new(),
            processo: None,
        };
        let (codigo, texto) = t.comando(&["trust", "--key", base]).await;
        assert_eq!(codigo, 0, "{texto}");
        t.ligar("127.0.0.1:0").await;
        t
    }

    async fn comando(&self, args: &[&str]) -> (i32, String) {
        let mut c = programa();
        c.args(args).arg("--dir").arg(&self.dir);
        correr(c).await
    }

    async fn ligar(&mut self, onde: &str) {
        let mut c = programa();
        c.args(["serve", "--listen", onde, "--dir"]).arg(&self.dir);
        let mut p = c.spawn().unwrap();
        let mut linhas = BufReader::new(p.stderr.take().unwrap()).lines();
        let endereco = loop {
            let l = linhas.next_line().await.unwrap().expect("não arrancou");
            // Sem cores: o texto pode trazer sequências de terminal.
            if let Some(i) = l.find("127.0.0.1:") {
                let porto: String = l[i + 10..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                break format!("127.0.0.1:{porto}");
            }
        };
        tokio::spawn(async move { while let Ok(Some(_)) = linhas.next_line().await {} });
        self.url = format!("http://{endereco}");
        self.processo = Some(p);
    }

    async fn desligar(&mut self) {
        self.processo.take().unwrap().kill().await.unwrap();
    }

    fn linha(&self) -> String {
        format!("{} {}\n", self.url, self.publica)
    }
}

fn config() -> HeraclitusConfig {
    HeraclitusConfig {
        access_credentials: vec![
            cred("fiscal", AccessRole::Auditor, None),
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

async fn recolher(s: &str, dir: &Path, lista: &[&Fora], mais: &[&str]) -> (i32, String) {
    let texto: String = lista.iter().map(|f| f.linha()).collect();
    std::fs::write(dir.join("lista.txt"), format!("# comentário\n\n{texto}")).unwrap();
    let mut c = programa();
    c.current_dir(dir)
        .args(["collect", "--once", "--witnesses", "lista.txt"])
        .args(["--server", &format!("http://{s}"), "--key", "@chave.pub"])
        .args(mais)
        .env("HERACLITUS_TOKEN", token("fiscal"));
    correr(c).await
}

fn quem(v: &[&Fora], minimo: usize) -> Testemunhas {
    let chaves = v
        .iter()
        .map(|f| ChaveDeTestemunha::ler(&f.publica).unwrap())
        .collect();
    Testemunhas::novas(chaves, Some(minimo)).unwrap()
}

fn estado(pacote: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(pacote).unwrap();
    v["state"].as_str().unwrap().into()
}

#[tokio::test(flavor = "multi_thread")]
async fn as_provas_trazem_quem_as_viu() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    let k = chave(dir);
    std::fs::write(dir.join("chave.pub"), k.texto()).unwrap();
    let mut a = Fora::nova(dir, "a", &k.texto()).await;
    let b = Fora::nova(dir, "b", &k.texto()).await;
    // Uma chave que não se lê não passa por aceite.
    let (codigo, _) = b
        .comando(&["trust", "--key", "heraclitusdb/x+00000000+AA"])
        .await;
    assert_eq!(codigo, 2);

    gravar(&s, 5).await;
    let mut c = s.como("fiscal").await;
    // Ninguém viu nada ainda.
    let e = c.prove_witnessed(&[1]).await.unwrap_err();
    assert_eq!(e.code(), heraclitus_client::tonic::Code::Unavailable);
    let (codigo, t) = recolher(&s.addr, dir, &[&a, &b], &["--out", "nota.txt"]).await;
    assert_eq!(codigo, 0, "{t}");
    assert!(t.contains("PRONTO: 5 registros"), "{t}");

    let pacote = c.prove_witnessed(&[0, 4]).await.unwrap();
    assert_eq!(conferir(&pacote, &k).unwrap().1.len(), 2);
    let viram = quem(&[&a, &b], 2).conferir(&estado(&pacote)).unwrap();
    assert_eq!(viram.len(), 2);
    assert!(viram
        .iter()
        .all(|t| t.hora.abs_diff(heraclitus_witness::agora()) < 60));
    assert_eq!(
        std::fs::read_to_string(dir.join("nota.txt")).unwrap(),
        estado(&pacote)
    );
    // Uma prova normal não as traz, e quem as exige não a aceita.
    let sem = c.prove(&[0]).await.unwrap();
    assert!(quem(&[&a], 1).conferir(&estado(&sem)).is_err());

    // O que elas ainda não viram não se prova com elas.
    gravar(&s, 4).await;
    let e = c.prove_witnessed(&[4, 7]).await.unwrap_err();
    assert_eq!(e.code(), heraclitus_client::tonic::Code::Unavailable);
    assert!(e.message().contains("até ao LSN 4"), "{e}");
    assert_eq!(
        c.prove_witnessed(&[99]).await.unwrap_err().code(),
        heraclitus_client::tonic::Code::InvalidArgument
    );

    // Uma em baixo: com duas exigidas não chega, com uma chega.
    a.desligar().await;
    let (codigo, t) = recolher(&s.addr, dir, &[&a, &b], &[]).await;
    assert_eq!(codigo, 3, "{t}");
    assert!(c.prove_witnessed(&[7]).await.is_err());
    let (codigo, t) = recolher(&s.addr, dir, &[&a, &b], &["--need", "1"]).await;
    assert_eq!(codigo, 0, "{t}");
    let pacote = c.prove_witnessed(&[7]).await.unwrap();
    assert!(quem(&[&a, &b], 1).conferir(&estado(&pacote)).is_ok());
    assert!(quem(&[&a, &b], 2).conferir(&estado(&pacote)).is_err());

    // Volta, atrasada em relação à outra, e apanha as duas o mesmo estado.
    gravar(&s, 90).await;
    a.ligar("127.0.0.1:0").await;
    let (codigo, t) = recolher(&s.addr, dir, &[&a, &b], &[]).await;
    assert_eq!(codigo, 0, "{t}");

    // O servidor guarda-o de um arranque para o outro.
    s.parar().await;
    let s = Servidor::em(dir, config()).await;
    let mut c = s.como("fiscal").await;
    let pacote = c.prove_witnessed(&[98]).await.unwrap();
    assert!(quem(&[&a, &b], 2).conferir(&estado(&pacote)).is_ok());

    // Quem só lê não pode trocar as assinaturas por outras.
    let e = s
        .como("autor")
        .await
        .submit_witnessed_state(&estado(&pacote))
        .await
        .unwrap_err();
    assert_eq!(e.code(), heraclitus_client::tonic::Code::PermissionDenied);
    for (mau, diz) in [
        (
            estado(&pacote).replace("\n99\n", "\n98\n"),
            "não está assinado",
        ),
        ("x".repeat(70_000), "grande demais"),
        (String::new(), "não está assinado"),
    ] {
        let e = c.submit_witnessed_state(&mau).await.unwrap_err();
        assert!(e.message().contains(diz), "{e}");
    }

    let (_, t) = b.comando(&["status"]).await;
    assert!(t.contains(": 99 registros, vistos em 20"), "{t}");
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nao_assinam_um_historico_que_contradiz_o_que_viram() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    let k = chave(dir);
    std::fs::write(dir.join("chave.pub"), k.texto()).unwrap();
    let a = Fora::nova(dir, "a", &k.texto()).await;
    gravar(&s, 7).await;
    assert_eq!(recolher(&s.addr, dir, &[&a], &[]).await.0, 0);
    s.parar().await;
    let guardado = || {
        let p = std::fs::read_dir(a.dir.join("logs")).unwrap().next();
        std::fs::read(p.unwrap().unwrap().path()).unwrap()
    };
    let antes = guardado();
    for (n, diz) in [
        (3, "já viu 7 registros, e a base só mostra 3"),
        (7, "não continua o último"),
        (12, "não continua o último"),
    ] {
        refazer(&dir.join("data/log"), n);
        let s = Servidor::em(dir, config()).await;
        let (codigo, t) = recolher(&s.addr, dir, &[&a], &[]).await;
        assert_eq!(codigo, 1, "{n}: {t}");
        assert!(t.contains(diz), "{t}");
        // Nem o servidor reescrito consegue provar com testemunhas o que tem agora.
        if let Ok(p) = s.como("fiscal").await.prove_witnessed(&[2]).await {
            assert!(conferir(&p, &k).is_err(), "{n}");
        }
        s.parar().await;
        assert_eq!(guardado(), antes, "{n}");
    }
    // Dois estados do mesmo tamanho contradizem-se sozinhos: ficam os dois.
    let pasta = std::fs::read_dir(a.dir.join("alerts")).unwrap().next();
    let provas: Vec<_> = std::fs::read_dir(pasta.unwrap().unwrap().path())
        .unwrap()
        .collect();
    assert_eq!(provas.len(), 1);
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(provas[0].as_ref().unwrap().path()).unwrap())
            .unwrap();
    for campo in ["seen", "received"] {
        let e = heraclitus_proof::Estado::abrir(v[campo].as_str().unwrap(), &k).unwrap();
        assert_eq!(e.tamanho, 7);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn seguem_a_troca_de_chave_da_base() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    std::fs::write(dir.join("chave.pub"), chave(dir).texto()).unwrap();
    let a = Fora::nova(dir, "a", &chave(dir).texto()).await;
    gravar(&s, 3).await;
    assert_eq!(recolher(&s.addr, dir, &[&a], &[]).await.0, 0);
    s.parar().await;
    for _ in 0..2 {
        heraclitus_cli::trocar_chave_de_estado(&dir.join("data"), None).unwrap();
    }
    let s = Servidor::em(dir, config()).await;
    // O estado com testemunhas era da chave antiga: deixa de servir até haver outro.
    assert!(s.como("fiscal").await.prove_witnessed(&[1]).await.is_err());
    gravar(&s, 2).await;
    let (codigo, t) = recolher(&s.addr, dir, &[&a], &[]).await;
    assert_eq!(codigo, 0, "{t}");
    let p = s
        .como("fiscal")
        .await
        .prove_witnessed(&[1, 4])
        .await
        .unwrap();
    assert_eq!(conferir(&p, &chave(dir)).unwrap().0.tamanho, 5);
    assert!(quem(&[&a], 1).conferir(&estado(&p)).is_ok());
    s.parar().await;
}

/// Quem audita e exige testemunhas não se contenta com um estado sem elas, nem com
/// um que elas viram há muito.
#[tokio::test(flavor = "multi_thread")]
async fn o_auditor_exige_as_testemunhas() {
    use heraclitus_auditor::{Caderno, Volta};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    let k = chave(dir);
    std::fs::write(dir.join("chave.pub"), k.texto()).unwrap();
    let a = Fora::nova(dir, "a", &k.texto()).await;
    gravar(&s, 3).await;
    let mut c = s.como("fiscal").await;
    let mut caderno = Caderno::abrir(&dir.join("auditor.json"), k.clone()).unwrap();
    caderno.exigir(quem(&[&a], 1), 600);
    let v = caderno.volta(&mut c).await;
    assert!(
        matches!(&v, Volta::SemResposta(m) if m.contains("nenhuma testemunha")),
        "{v:?}"
    );
    assert_eq!(recolher(&s.addr, dir, &[&a], &[]).await.0, 0);
    gravar(&s, 1).await;
    // Só segue o que a testemunha viu.
    assert_eq!(caderno.volta(&mut c).await, Volta::Primeira { tamanho: 3 });
    assert_eq!(recolher(&s.addr, dir, &[&a], &[]).await.0, 0);
    assert_eq!(caderno.volta(&mut c).await, Volta::Certo { de: 3, para: 4 });
    // Um servidor que responda com o estado sem ela está a esconder alguma coisa.
    let sem = c.signed_state(4).await.unwrap();
    let Volta::Alarme(alarme) = caderno.receber(&sem) else {
        panic!()
    };
    assert!(alarme.motivo.contains("0 das 1"), "{alarme:?}");
    let com = c.witnessed_state(4).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    caderno.exigir(quem(&[&a], 1), 1);
    let v = caderno.receber(&com);
    assert!(
        matches!(&v, Volta::SemResposta(m) if m.contains("segundos")),
        "{v:?}"
    );
    s.parar().await;
}

/// Muitos pedidos ao mesmo tempo, fora de ordem: o que fica guardado nunca recua.
#[tokio::test(flavor = "multi_thread")]
async fn pedidos_ao_mesmo_tempo_nunca_a_fazem_recuar() {
    use heraclitus_crypto::assinatura::ChaveDeEstado;
    use heraclitus_witness::{escrever_pedido, Recusa, Testemunha};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = Servidor::em(dir, config()).await;
    let k = chave(dir);
    let mut c = s.como("fiscal").await;
    let mut notas = Vec::new();
    for _ in 0..40 {
        gravar(&s, 1).await;
        notas.push(estado(&c.signed_state(0).await.unwrap()));
    }
    let mut pedidos = Vec::new();
    for (i, nota) in notas.iter().enumerate() {
        for de in [0, i as u64 / 2, i as u64] {
            let prova = c.consistency(de, i as u64 + 1).await.unwrap();
            pedidos.push(escrever_pedido(de, &prova, nota));
        }
    }
    s.parar().await;
    let t = Testemunha::criar(&dir.join("t"), "t").unwrap();
    t.confiar(&k).unwrap();
    let maximo = std::sync::Mutex::new(0u64);
    std::thread::scope(|sc| {
        for f in 0..8 {
            let (t, pedidos, maximo) = (&t, &pedidos, &maximo);
            sc.spawn(move || {
                for p in pedidos.iter().cycle().skip(f * 13).take(pedidos.len() * 3) {
                    match t.testemunhar(p) {
                        Ok(_) => {
                            let n = p.lines().skip_while(|l| !l.starts_with("heraclitusdb/"));
                            let n: u64 = n.clone().nth(1).unwrap().parse().unwrap();
                            let mut m = maximo.lock().unwrap();
                            *m = n.max(*m);
                        }
                        Err(Recusa::OutroTamanho(_)) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
            });
        }
    });
    let bases = t.bases().unwrap();
    assert_eq!(bases[0].ultimo.unwrap().0, *maximo.lock().unwrap());
    assert!(*maximo.lock().unwrap() > 1);

    // Pedidos que não se aproveitam, e com que código os recusa.
    let ultimo = bases[0].ultimo.unwrap().0;
    let nota = &notas[39];
    let mau = |p: &str| t.testemunhar(p).unwrap_err();
    assert!(matches!(mau("old 1\n"), Recusa::Ilegivel(_)));
    assert!(matches!(
        mau(&format!("old 01\n\n{nota}")),
        Recusa::Ilegivel(_)
    ));
    assert!(matches!(
        mau(&format!("old 0\nx\n\n{nota}")),
        Recusa::Ilegivel(_)
    ));
    assert!(matches!(
        mau(&format!("old 41\n\n{nota}")),
        Recusa::Ilegivel(_)
    ));
    let de_outra = nota.replacen("heraclitusdb/", "heraclitusdb/x", 1);
    assert_eq!(mau(&format!("old 0\n\n{de_outra}")), Recusa::Desconhecida);
    let outra = ChaveDeEstado::abrir_ou_criar(&dir.join("falsa"), &k.nome).unwrap();
    let falsa = outra.assinar_estado(99, &[0; 32], 0, "x").unwrap();
    assert!(matches!(
        mau(&format!("old 0\n\n{falsa}")),
        Recusa::NaoAssinado(_)
    ));
    if ultimo < 40 {
        let p = format!("old {ultimo}\n\n{nota}");
        assert!(matches!(mau(&p), Recusa::NaoContinua(_)));
    }

    // Um estado guardado e estragado não passa por "nunca vi esta base".
    let f = std::fs::read_dir(dir.join("t/logs")).unwrap().next();
    let f = f.unwrap().unwrap().path();
    let bom = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, bom.replacen("time 2", "time 3", 1)).unwrap();
    assert!(matches!(mau(&pedidos[0]), Recusa::Avaria(_)));
    std::fs::write(&f, &bom[..40]).unwrap();
    assert!(matches!(mau(&pedidos[0]), Recusa::Avaria(_)));
    std::fs::write(&f, bom).unwrap();
    assert!(t.testemunhar(&pedidos[0]).is_err());
    // Só um processo a servir de cada pasta.
    let _um = Testemunha::servir(&dir.join("t")).unwrap();
    assert!(Testemunha::servir(&dir.join("t")).is_err());
}
