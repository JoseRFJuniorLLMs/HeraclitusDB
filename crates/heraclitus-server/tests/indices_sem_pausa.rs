//! Gravar os índices não pode parar quem escreve, e uma queda a meio não pode
//! deixar o índice a dizer que cobre o que não cobre.
//!
//! Até à 4.1.0 a gravação do grafo, a do índice de atributos e a selagem dele
//! seguravam as escritas enquanto escreviam no disco. Na carga de 2 milhões de
//! registos, uma escrita chegou a esperar 6 segundos.
//!
//! Como se pára uma gravação a meio: no lugar do ficheiro temporário dela
//! põe-se um FIFO, que bloqueia quem o abre até alguém ler do outro lado.
#![cfg(target_os = "linux")]

use heraclitus_core::{Episode, EventKind, HeraclitusConfig};
use heraclitus_query::backend::QueryBackend;
use heraclitus_server::engine::Engine;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const DEMAIS: Duration = Duration::from_secs(20);
/// O índice só olha para o teto de quatro em quatro mil registos.
const ATE_SELAR: usize = 4096;

fn abrir(dir: &Path, cifrada: bool) -> Arc<Engine> {
    // 1 MB: sela na primeira verificação.
    std::env::set_var("HERACLITUS_ATTR_RAM_MB", "1");
    Arc::new(
        Engine::open(&HeraclitusConfig {
            data_dir: dir.to_path_buf(),
            encryption_at_rest: cifrada,
            ..Default::default()
        })
        .unwrap(),
    )
}

fn registo(i: usize) -> Episode {
    let mut e = Episode::new("portal", EventKind::Observation, vec![1]);
    e.attrs
        .insert("chave".into(), format!("registo-numero-{i}"));
    e.attrs.insert("orgao".into(), format!("orgao-{}", i % 10));
    e.attrs.insert("valor".into(), format!("{}", i + 1000));
    e
}

fn fifo(caminho: &Path) {
    let _ = std::fs::remove_file(caminho);
    let feito = std::process::Command::new("mkfifo").arg(caminho).status();
    assert!(feito.unwrap().success());
}

/// Lê tudo o que sair dos FIFOs de `dir` até `parar`: solta quem está preso.
fn soltar(dir: &Path, parar: &AtomicBool) {
    let fifos: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().unwrap().is_fifo())
        .map(|e| e.path())
        .collect();
    const O_NONBLOCK: i32 = 0o4000;
    let mut abertos: Vec<_> = fifos
        .iter()
        .map(|f| {
            let mut o = std::fs::OpenOptions::new();
            o.read(true).custom_flags(O_NONBLOCK).open(f).unwrap()
        })
        .collect();
    let mut lixo = vec![0u8; 1 << 16];
    while !parar.load(Ordering::SeqCst) {
        for f in &mut abertos {
            while f.read(&mut lixo).is_ok_and(|n| n > 0) {}
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    for f in fifos {
        let _ = std::fs::remove_file(f); // o checkpoint seguinte já pode ter limpo
    }
}

/// O disco tal como uma queda o deixava agora. Um temporário a meio fica com
/// lixo dentro.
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

/// Cada registo de `0..n` está no índice, no LSN dele e em mais nenhum. Com cifra
/// olha-se para um em cada 97: decifrar sem otimização é muito lento.
fn conferir(e: &Engine, cifrada: bool, n: usize) {
    let procurar = |campo: &str, valor: &str| {
        e.attr_lookup_lsns(campo, valor, None)
            .unwrap()
            .expect("o índice conhece o campo")
    };
    for i in (0..n).step_by(if cifrada { 97 } else { 1 }) {
        let chave = format!("registo-numero-{i}");
        assert_eq!(procurar("chave", &chave), [i as u64], "{chave}");
    }
    let dez: Vec<u64> = (3..n as u64).step_by(10).collect();
    assert_eq!(procurar("orgao", "orgao-3"), dez);
    assert_eq!(e.log.head(), n as u64);
}

/// Uma queda agora não perde nada do índice nem do grafo.
fn conferir_queda(dir: &Path, cifrada: bool, vivo: &Engine, n: usize) {
    let imagem = queda(dir);
    let e = abrir(imagem.path(), cifrada);
    conferir(&e, cifrada, n);
    assert_eq!(e.graph_state_hash(), vivo.graph_state_hash());
    // E continua a servir depois de gravar por cima do que a queda deixou.
    e.append(registo(n)).unwrap();
    e.checkpoint_views().unwrap();
    drop(e);
    conferir(&abrir(imagem.path(), cifrada), cifrada, n + 1);
}

/// Grava com `escrever` noutro fio e falha se não acabar a tempo.
fn sem_esperar(quem: &str, escrever: impl FnOnce() + Send + 'static) {
    let (feito, espera) = mpsc::channel();
    std::thread::spawn(move || {
        escrever();
        let _ = feito.send(());
    });
    if espera.recv_timeout(DEMAIS).is_err() {
        // Sem sair já, o processo ficava à espera do fio preso. E o que o
        // `eprintln!` escreve perdia-se com ele.
        let _ = writeln!(std::io::stderr(), "escritas à espera de {quem}");
        std::process::exit(101);
    }
}

#[test]
fn as_escritas_nao_esperam_pela_gravacao_dos_indices() {
    for (temporario, cifrada) in [
        ("graph.ckpt.tmp", false),
        ("attr_index.bin.tmp", false),
        ("attr_index.bin.tmp", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let views = dir.path().join("views");
        let e = abrir(dir.path(), cifrada);
        for i in 0..50 {
            e.append(registo(i)).unwrap();
        }
        fifo(&views.join(temporario));
        let gravacao = {
            let e = e.clone();
            std::thread::spawn(move || e.checkpoint_views())
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(!gravacao.is_finished(), "a gravação devia estar presa");

        let outro = e.clone();
        sem_esperar(temporario, move || {
            for i in 50..200 {
                outro.append(registo(i)).unwrap();
            }
        });
        // As consultas veem tudo enquanto a gravação não acaba, e uma queda
        // a meio dela não estraga o que já estava no disco.
        conferir(&e, cifrada, 200);
        conferir_queda(dir.path(), cifrada, &e, 200);

        let parar = Arc::new(AtomicBool::new(false));
        let leitor = {
            let (views, parar) = (views.clone(), parar.clone());
            std::thread::spawn(move || soltar(&views, &parar))
        };
        // Um FIFO não deixa voltar atrás para escrever o CRC: falha, e o que
        // estava por gravar continua por gravar.
        assert!(gravacao.join().unwrap().is_err());
        parar.store(true, Ordering::SeqCst);
        leitor.join().unwrap();
        conferir(&e, cifrada, 200);
        e.checkpoint_views().unwrap();
        drop(e);
        conferir(&abrir(dir.path(), cifrada), cifrada, 200);
    }
}

/// Espera que `n` passe de `ate` ou deixe de andar.
fn esperar(n: &AtomicUsize, ate: usize) {
    let (mut visto, mut desde) = (0, Instant::now());
    while visto < ate && desde.elapsed() < Duration::from_secs(2) {
        let agora = n.load(Ordering::SeqCst);
        if agora != visto {
            (visto, desde) = (agora, Instant::now());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn as_escritas_nao_esperam_pela_selagem() {
    // Presa a escrever o segmento, e depois já com ele escrito, no checkpoint
    // que o cita.
    for (no_segmento, cifrada) in [(true, false), (false, false), (true, true), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let views = dir.path().join("views");
        let e = abrir(dir.path(), cifrada);
        e.append(registo(0)).unwrap();
        e.checkpoint_views().unwrap();
        if no_segmento {
            for lsn in ATE_SELAR - 1..ATE_SELAR + 1500 {
                fifo(&views.join(format!("attr_seg_{lsn:020}_000001.bin.tmp")));
            }
        } else {
            fifo(&views.join("attr_index.bin.tmp"));
        }
        let total = ATE_SELAR + 1500;
        let outro = e.clone();
        sem_esperar("a selagem", move || {
            for i in 1..total {
                outro.append(registo(i)).unwrap();
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let segmentos = || {
            std::fs::read_dir(&views)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".bin"))
                .filter(|e| e.file_name().to_string_lossy().starts_with("attr_seg_"))
                .count()
        };
        assert_eq!(segmentos(), usize::from(!no_segmento));
        conferir(&e, cifrada, total);
        conferir_queda(dir.path(), cifrada, &e, total);

        let parar = Arc::new(AtomicBool::new(false));
        let leitor = {
            let (views, parar) = (views.clone(), parar.clone());
            std::thread::spawn(move || soltar(&views, &parar))
        };
        // Um FIFO não se sincroniza com o disco: a selagem falha e tudo volta
        // à memória. `checkpoint_attr` espera pela vez dele e tenta outra vez.
        let _ = e.checkpoint_attr();
        parar.store(true, Ordering::SeqCst);
        leitor.join().unwrap();
        conferir(&e, cifrada, total);
        e.checkpoint_views().unwrap();
        assert_eq!(segmentos(), 1, "agora sem nada a estorvar, sela");
        conferir(&e, cifrada, total);
        conferir_queda(dir.path(), cifrada, &e, total);
        drop(e);
        conferir(&abrir(dir.path(), cifrada), cifrada, total);
    }
}

/// O LSN é dado dentro do log e a indexação corre depois, fora de ordem. Um
/// segmento selado entre as duas coisas dizia cobrir um registo que não tinha,
/// e depois de uma queda ele nunca mais era indexado: sem a chave dele no
/// índice, o reenvio de um pedido já gravado entrava outra vez.
#[test]
fn nao_se_sela_com_uma_escrita_por_indexar() {
    let dir = tempfile::tempdir().unwrap();
    let e = abrir(dir.path(), false);
    for i in 0..10 {
        e.append(registo(i)).unwrap();
    }
    e.checkpoint_views().unwrap();

    // O registo 10 já está no log e ainda não chegou ao índice.
    let voo = e.begin_indexing();
    let atrasado = registo(10);
    let lsn = e.log.append(atrasado.clone()).unwrap();
    assert_eq!(lsn, 10);

    let gravados = Arc::new(AtomicUsize::new(0));
    let total = ATE_SELAR + 100;
    let fio = {
        let (e, gravados) = (e.clone(), gravados.clone());
        std::thread::spawn(move || {
            for i in 11..total {
                e.append(registo(i)).unwrap();
                gravados.store(i, Ordering::SeqCst);
            }
        })
    };
    esperar(&gravados, total - 1);
    let gravados_na_queda = gravados.load(Ordering::SeqCst) + 1;
    assert!(
        gravados_na_queda > ATE_SELAR,
        "a montagem não chegou a selar"
    );
    let imagem = queda(dir.path());

    e.index_applied(lsn, &atrasado);
    drop(voo);
    fio.join().unwrap();
    conferir(&e, false, total);

    let depois = abrir(imagem.path(), false);
    let no_log = depois.log.head() as usize;
    assert!(no_log >= gravados_na_queda);
    conferir(&depois, false, no_log);
}
