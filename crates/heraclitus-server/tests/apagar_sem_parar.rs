//! Apagar um titular não pode parar quem escreve, nem deixar nada dele para trás.
//!
//! Até à 6.0.0 o apagamento segurava as escritas enquanto relia a base inteira: duas
//! vezes para saber se podia, e outras duas para refazer os índices.
#![cfg(target_os = "linux")]

use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig};
use heraclitus_query::backend::QueryBackend;
use heraclitus_server::engine::Engine;
use std::io::Write;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const TITULARES: u64 = 97;
const DEMAIS: Duration = Duration::from_secs(20);

fn abrir(dir: &Path) -> Arc<Engine> {
    // Sela o índice de quatro em quatro mil registos.
    std::env::set_var("HERACLITUS_ATTR_RAM_MB", "1");
    abrir_como_vem(dir)
}

fn abrir_como_vem(dir: &Path) -> Arc<Engine> {
    let config = HeraclitusConfig {
        data_dir: dir.to_path_buf(),
        encryption_at_rest: true,
        fsync: FsyncPolicy::GroupCommit { interval_ms: 20 },
        ..heraclitus_server::modulos::configuracao_com_tudo()
    };
    Arc::new(Engine::open(&config).unwrap())
}

fn registo(n: u64) -> Episode {
    let quem = n % TITULARES;
    let mut e = Episode::new(
        format!("titular-{quem}"),
        EventKind::Custom("Atendimento".into()),
        format!("consulta de pessoa{quem:03}").into_bytes(),
    );
    e.attrs.insert("nome".into(), format!("nome-de-{quem}"));
    e.attrs.insert("protocolo".into(), format!("prot-{n}"));
    e.attrs.insert("valor".into(), format!("{}", n % 1000 + 2));
    e
}

fn escrever(e: &Engine, quais: std::ops::Range<u64>) {
    for n in quais {
        e.append(registo(n)).unwrap();
    }
}

fn lsns(e: &Engine, campo: &str, valor: &str) -> Vec<u64> {
    e.attr_lookup_lsns(campo, valor, None)
        .unwrap()
        .expect("o índice conhece o campo")
}

/// Dos registos em `0..n`, por ordem de LSN, só não se encontram os de `apagado` com
/// LSN abaixo de `ate`.
fn conferir(e: &Engine, n: u64, apagado: u64, ate: u64) {
    for i in 0..n {
        let achados = lsns(e, "protocolo", &format!("prot-{i}"));
        let saiu = i % TITULARES == apagado && i < ate;
        assert_eq!(achados.len(), usize::from(!saiu), "prot-{i}");
        assert!(saiu || achados == [i], "prot-{i}");
    }
    let todos = |de: u64, quem: u64| (de..n).filter(move |i| i % TITULARES == quem);
    let dele = format!("nome-de-{apagado}");
    assert_eq!(
        lsns(e, "nome", &dele),
        todos(ate, apagado).collect::<Vec<_>>()
    );
    let outro = apagado + 1;
    let nome = format!("nome-de-{outro}");
    assert_eq!(lsns(e, "nome", &nome), todos(0, outro).collect::<Vec<_>>());
}

fn segmentos(dir: &Path) -> usize {
    (std::fs::read_dir(dir.join("views")).unwrap().flatten())
        .filter(|f| f.file_name().to_string_lossy().starts_with("attr_seg_"))
        .count()
}

/// O disco tal como uma queda o deixava agora.
fn queda(de: &Path) -> tempfile::TempDir {
    fn copiar(de: &Path, para: &Path) {
        std::fs::create_dir_all(para).unwrap();
        for e in std::fs::read_dir(de).unwrap().flatten() {
            let (tipo, destino) = (e.file_type().unwrap(), para.join(e.file_name()));
            if tipo.is_dir() {
                copiar(&e.path(), &destino);
            } else if tipo.is_fifo() {
                std::fs::write(destino, b"a meio").unwrap();
            } else {
                std::fs::copy(e.path(), destino).unwrap();
            }
        }
    }
    let para = tempfile::tempdir().unwrap();
    copiar(de, para.path());
    para
}

/// Prende quem abrir `caminho` para escrever, até [`Preso::soltar`].
struct Preso(PathBuf);

impl Preso {
    fn novo(caminho: PathBuf) -> Self {
        let feito = std::process::Command::new("mkfifo").arg(&caminho).status();
        assert!(feito.unwrap().success());
        Self(caminho)
    }

    /// Quem estava preso falha: um FIFO não se sincroniza com o disco.
    fn soltar(self) {
        let mut f = std::fs::File::open(&self.0).unwrap();
        let _ = std::io::copy(&mut f, &mut std::io::sink());
        let _ = std::fs::remove_file(&self.0);
    }
}

/// O apagamento fica preso a gravar os índices novos. Entretanto a base funciona, e uma
/// queda nesse instante não deixa nada do titular.
#[test]
fn a_base_funciona_enquanto_se_apaga() {
    const N: u64 = 5000;
    const QUEM: u64 = 5;
    for temporario in ["attr_index.bin.tmp", "graph.ckpt.tmp"] {
        let dir = tempfile::tempdir().unwrap();
        let e = abrir(dir.path());
        escrever(&e, 0..N);
        e.checkpoint_views().unwrap();
        assert!(segmentos(dir.path()) > 0, "pressuposto: selou");
        let preso = Preso::novo(dir.path().join("views").join(temporario));
        let apagar = {
            let e = e.clone();
            std::thread::spawn(move || e.shred(&format!("titular-{QUEM}")))
        };
        while !dir.path().join("views/privacy-rebuild-required").exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(500));
        assert!(!apagar.is_finished(), "devia estar preso");

        // Nem espera quem escreve, nem quem escreve pelo próprio titular.
        let (feito, espera) = mpsc::channel();
        let outro = e.clone();
        std::thread::spawn(move || {
            escrever(&outro, N..N + 300);
            let _ = feito.send(());
        });
        if espera.recv_timeout(DEMAIS).is_err() {
            // Sem sair já, o processo ficava à espera do fio preso.
            let _ = writeln!(std::io::stderr(), "escritas à espera do apagamento");
            std::process::exit(101);
        }
        // O diário da administração também escreve no log.
        let primeiro = lsns(&e, "protocolo", &format!("prot-{N}"))[0];
        assert!(primeiro > N);

        let imagem = queda(dir.path());
        let depois = abrir(imagem.path());
        assert!(!imagem
            .path()
            .join("views/privacy-rebuild-required")
            .exists());
        assert_eq!(depois.log.head(), e.log.head());
        assert!(lsns(&depois, "protocolo", &format!("prot-{QUEM}")).is_empty());
        let dele = format!("nome-de-{QUEM}");
        assert!(lsns(&depois, "nome", &dele).iter().all(|l| *l >= primeiro));

        preso.soltar();
        assert!(apagar.join().unwrap().is_err(), "o FIFO faz falhar");
        // Repetir acaba o que ficou a meio, e dá o mesmo que a queda.
        assert!(e.shred(&format!("titular-{QUEM}")).unwrap());
        assert!(!dir.path().join("views/privacy-rebuild-required").exists());
    }
}

/// Com escritas sempre a entrar, o que fica é o que se teria refazendo tudo do log.
#[test]
fn com_escritas_a_entrar_fica_tudo_menos_o_apagado() {
    const QUEM: u64 = 7;
    let dir = tempfile::tempdir().unwrap();
    let e = abrir(dir.path());
    escrever(&e, 0..5000);
    e.checkpoint_views().unwrap();
    let parar = Arc::new(AtomicBool::new(false));
    let escritor = {
        let (e, parar) = (e.clone(), parar.clone());
        std::thread::spawn(move || {
            let mut n = 5000;
            while !parar.load(Ordering::SeqCst) {
                e.append(registo(n)).unwrap();
                n += 1;
            }
            n
        })
    };
    // Quem consulta encontra sempre o que é dos outros.
    let leitor = {
        let (e, parar) = (e.clone(), parar.clone());
        std::thread::spawn(move || {
            let mut i = 0;
            while !parar.load(Ordering::SeqCst) {
                i = (i + 1) % TITULARES;
                let achados = lsns(&e, "protocolo", &format!("prot-{i}"));
                assert!(i == QUEM || achados == [i], "prot-{i}: {achados:?}");
            }
        })
    };
    std::thread::sleep(Duration::from_millis(50));
    assert!(e.shred(&format!("titular-{QUEM}")).unwrap());
    parar.store(true, Ordering::SeqCst);
    leitor.join().unwrap();
    let n = escritor.join().unwrap();
    assert!(n > 5000);

    let ver = |e: &Engine| {
        let por = |campo: &str, valor: String| lsns(e, campo, &valor);
        let nomes: Vec<_> = (0..TITULARES)
            .map(|q| por("nome", format!("nome-de-{q}")))
            .collect();
        // Nem todos, que em debug decifrar é lento; o 7 apanha os de QUEM.
        let prots: Vec<_> = (0..n)
            .step_by(7)
            .map(|i| (i, por("protocolo", format!("prot-{i}"))))
            .collect();
        (nomes, prots, e.graph_state_hash(), e.log.head())
    };
    let vivo = ver(&e);
    for (i, achados) in &vivo.1 {
        let saiu = achados.is_empty() && i % TITULARES == QUEM;
        assert!(saiu || achados.len() == 1, "prot-{i}: {achados:?}");
    }
    assert!(vivo.1[1].1.is_empty());
    drop(e);
    // Dos snapshots que o apagamento gravou, e depois sem eles.
    assert_eq!(ver(&abrir(dir.path())), vivo);
    std::fs::remove_dir_all(dir.path().join("views")).unwrap();
    assert_eq!(ver(&abrir(dir.path())), vivo);
}

#[test]
fn sem_escritas_so_sai_o_apagado() {
    let dir = tempfile::tempdir().unwrap();
    let e = abrir(dir.path());
    escrever(&e, 0..400);
    conferir(&e, 400, 3, 0);
    assert!(e.shred("titular-3").unwrap());
    conferir(&e, 400, 3, 400);
    drop(e);
    let e = abrir(dir.path());
    conferir(&e, 400, 3, 400);
    assert!(!e.shred("titular-3").unwrap(), "já não há chave");
    assert!(!e.shred("ninguem").unwrap());
}

/// As medidas: `HERACLITUS_MEDIR=1000000 cargo test --release ... -- --ignored --nocapture`.
#[test]
#[ignore = "mede, não prova nada"]
fn medir() {
    let base = std::env::var("HERACLITUS_MEDIR").map_or(200_000, |v| v.parse().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let e = abrir_como_vem(dir.path());
    escrever(&e, 0..base);
    let parar = Arc::new(AtomicBool::new(false));
    let escritor = {
        let (e, parar) = (e.clone(), parar.clone());
        std::thread::spawn(move || {
            let mut esperas = Vec::new();
            while !parar.load(Ordering::SeqCst) {
                let inicio = Instant::now();
                e.append(registo(base + esperas.len() as u64)).unwrap();
                esperas.push(inicio.elapsed());
                std::thread::sleep(Duration::from_micros(200));
            }
            esperas
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    let inicio = Instant::now();
    assert!(e.shred("titular-5").unwrap());
    let levou = inicio.elapsed();
    parar.store(true, Ordering::SeqCst);
    let mut esperas = escritor.join().unwrap();
    esperas.sort_unstable();
    let piores: Vec<_> = esperas.iter().rev().take(5).collect();
    println!(
        "{base} registos: apagar levou {levou:?}; {} escritas, as piores esperaram {piores:?}",
        esperas.len()
    );
}
