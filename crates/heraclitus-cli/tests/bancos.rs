//! Os comandos que administram um servidor ligado, e a cópia de todos os bancos.

use heraclitus_core::{AccessCredential, AccessRole, Episode, EventKind, HeraclitusConfig};
use heraclitus_server::Engine;
use std::path::Path;
use std::process::Command;

const TOKEN: &str = "chefe-0123456789abcdef0123456789abcdef";

struct Servidor {
    addr: String,
    fim: Option<tokio::sync::oneshot::Sender<()>>,
    fio: Option<std::thread::JoinHandle<()>>,
}

impl Servidor {
    fn em(dados: &Path) -> Self {
        let l = [0; 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [addr, rest] = l.map(|l| l.local_addr().unwrap().to_string());
        let config = HeraclitusConfig {
            data_dir: dados.into(),
            grpc_addr: addr.clone(),
            rest_addr: rest,
            access_credentials: vec![AccessCredential {
                principal: "chefe".into(),
                token_blake3: blake3::hash(TOKEN.as_bytes()).to_hex().to_string(),
                roles: vec![AccessRole::Admin],
                scopes: None,
                databases: Some(vec!["*".into()]),
            }],
            ..Default::default()
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let fio = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(heraclitus_server::serve(config, async {
                let _ = rx.await;
            }))
            .unwrap();
        });
        for _ in 0..600 {
            if std::net::TcpStream::connect(&addr).is_ok() {
                break;
            }
            assert!(!fio.is_finished());
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Self {
            addr,
            fim: Some(tx),
            fio: Some(fio),
        }
    }

    fn mandar(&self, args: &[&str], bem: bool) -> String {
        let (grupo, resto) = args.split_first().unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_heraclitus"))
            .args([*grupo, "--server", &format!("http://{}", self.addr)])
            .args(resto)
            .env("HERACLITUS_TOKEN", TOKEN)
            .output()
            .unwrap();
        let sai = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let texto = sai(&o.stdout) + &sai(&o.stderr);
        assert_eq!(o.status.success(), bem, "{args:?}: {texto}");
        texto
    }

    fn parar(mut self) {
        let _ = self.fim.take().unwrap().send(());
        self.fio.take().unwrap().join().unwrap();
    }
}

fn gravar(dados: &Path, n: u64) {
    let e = Engine::open(&HeraclitusConfig {
        data_dir: dados.into(),
        ..Default::default()
    })
    .unwrap();
    for i in 0..n {
        let texto = format!("registro {i}").into_bytes();
        e.append(Episode::new("a", EventKind::Observation, texto))
            .unwrap();
    }
}

fn registos(dados: &Path) -> u64 {
    let e = Engine::open(&HeraclitusConfig {
        data_dir: dados.into(),
        ..Default::default()
    });
    e.unwrap().head()
}

#[test]
fn administra_se_pela_linha_de_comando_e_a_copia_leva_todos_os_bancos() {
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    let s = Servidor::em(&p("dados"));
    s.mandar(&["database", "create", "saude"], true);
    s.mandar(&["database", "create", "obras"], true);
    s.mandar(&["database", "create", "Obras"], false);
    s.mandar(&["database", "suspend", "obras"], true);
    let t = s.mandar(&["database", "list"], true);
    assert!(t.contains("saude") && t.contains("suspended"), "{t}");

    let token = p("ana.token");
    let ficheiro = token.to_str().unwrap();
    let criar = [
        "user",
        "create",
        "ana",
        "--role",
        "writer",
        "--in",
        "saude",
        "--only",
        "caso=1",
        "--token-to",
        ficheiro,
    ];
    let t = s.mandar(&criar, true);
    let segredo = std::fs::read_to_string(&token).unwrap();
    assert_eq!(segredo.len(), 64);
    assert!(!t.contains(&segredo));
    // O ficheiro já existe: não se troca o token de ninguém sem ter onde o guardar.
    s.mandar(&["user", "token", "ana", "--token-to", ficheiro], false);
    let outro = p("outro.token");
    let outro = outro.to_str().unwrap();
    s.mandar(&["user", "token", "rui", "--token-to", outro], false);
    assert!(!p("outro.token").exists());
    s.mandar(&["user", "block", "ana"], true);
    let t = s.mandar(&["user", "list"], true);
    assert!(t.contains("ana") && t.contains("blocked"), "{t}");

    let regra = [
        "retention",
        "--database",
        "saude",
        "set",
        "curto",
        "--days",
        "30",
        "--kind",
        "Leitura",
    ];
    s.mandar(&regra, true);
    let na_saude = |o| s.mandar(&["retention", "--database", "saude", o], true);
    assert!(na_saude("list").contains("curto"));
    assert!(!s.mandar(&["retention", "list"], true).contains("curto"));
    na_saude("preview");
    assert!(na_saude("run").contains("apagados do disco: 0"));

    // Um ficheiro grande vai e volta, e repetir o comando não o grava outra vez.
    let grande: Vec<u8> = (0..1_500_000u32).flat_map(u32::to_le_bytes).collect();
    std::fs::write(p("grande.bin"), &grande).unwrap();
    let em = |n: &str| p(n).to_str().unwrap().to_owned();
    let recibo = em("recibo.json");
    let caminho = em("grande.bin");
    let mandar = |extra: &[&str]| {
        let mut args = vec![
            "file",
            "--database",
            "saude",
            "send",
            &caminho,
            "--agent",
            "ana",
        ];
        args.extend(extra);
        s.mandar(&args, true)
    };
    let t = mandar(&["--attr", "doc_id=7", "--receipt-to", &recibo]);
    let lsn = t.trim().rsplit(' ').next().unwrap().to_string();
    assert!(mandar(&["--attr", "doc_id=7"]).contains("já estava"));
    let volta = em("volta.bin");
    let buscar = ["file", "--database", "saude", "get", &lsn, "--to", &volta];
    s.mandar(&buscar, true);
    assert!(std::fs::read(&volta).unwrap() == grande);
    s.mandar(&buscar, false);
    assert!(std::fs::read_to_string(&recibo)
        .unwrap()
        .contains("heraclitus"));
    if let Some(d) = std::env::var_os("GUARDAR_RECIBO") {
        for (de, para) in [
            ("recibo.json", "recibo.json"),
            ("grande.bin", "grande.bin"),
            ("dados/bancos/saude/signing/state.pub", "state.pub"),
        ] {
            std::fs::copy(p(de), Path::new(&d).join(para)).unwrap();
        }
    }
    s.parar();

    // A cópia, com um banco suspenso e tudo.
    gravar(&p("dados/bancos/saude"), 7);
    gravar(&p("dados/bancos/obras"), 3);
    use heraclitus_cli::backup;
    backup::criar(&p("dados"), &p("copias"), false).unwrap();
    backup::chaves(&p("dados"), &p("cofre")).unwrap();
    let so_uma = |d: &Path, prefixo: &str| {
        let nomes = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path());
        let mut v: Vec<_> = nomes
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(prefixo)
            })
            .collect();
        assert_eq!(v.len(), 1);
        v.remove(0)
    };
    let copia = so_uma(&p("copias"), "heraclitus-backup-");
    assert!(!copia.join("data/bancos").exists());
    assert!(backup::conferir(&copia).unwrap().contains("banco 'obras'"));
    let chaves = backup::Chaves {
        copia: Some(so_uma(&p("cofre"), "heraclitus-keys-")),
        apagamentos: vec![p("dados")],
        aceitar_antigas: false,
    };
    backup::restaurar(&copia, &p("volta"), &chaves, None).unwrap();
    for (banco, antes) in [("saude", "dados"), ("obras", "dados")] {
        let sub = format!("bancos/{banco}");
        let volta = registos(&p("volta").join(&sub));
        assert_eq!(volta, registos(&p(antes).join(&sub)));
        assert!(volta >= 3);
        // A chave que assina o estado do banco voltou com ele.
        let chave = |raiz: &str| std::fs::read(p(raiz).join(&sub).join("signing/state.pub"));
        assert_eq!(chave("volta").unwrap(), chave("dados").unwrap());
    }
    let t = heraclitus_cli::verify_target(&p("volta")).unwrap();
    assert!(t.contains("banco 'saude'"), "{t}");

    // Sem a cópia de um dos bancos, não se finge que está tudo.
    std::fs::remove_dir_all(p("copias/bancos/saude")).unwrap();
    assert!(backup::conferir(&copia).unwrap_err().contains("saude"));
    assert!(backup::restaurar(&copia, &p("outra"), &chaves, None).is_err());
    assert!(!p("outra").exists());

    // O registo voltou: os bancos e a utilizadora são os mesmos.
    let s = Servidor::em(&p("volta"));
    let t = s.mandar(&["user", "list"], true);
    assert!(t.contains("ana") && t.contains("blocked"), "{t}");
    let t = s.mandar(&["database", "list"], true);
    assert!(t.contains("suspended"), "{t}");
    s.parar();
}
