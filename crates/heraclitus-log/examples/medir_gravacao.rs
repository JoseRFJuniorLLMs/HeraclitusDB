//! Quanto custa gravar, por política de fsync e número de escritores, e quanto
//! custa o comprovante.
//!
//! `cargo run --release -p heraclitus-log --example medir_gravacao [pasta]`
//!
//! A pasta tem de estar no disco que se quer medir (um tmpfs não mede fsync).

use heraclitus_core::{Episode, EventKind, FsyncPolicy};
use heraclitus_log::v6::V6Log;
use std::time::{Duration, Instant};

fn main() {
    let raiz = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let conteudo = vec![b'x'; 400];
    println!("política         escritores  gravações/s   p50 µs   p99 µs");
    for (nome, politica) in [
        ("always", FsyncPolicy::Always),
        ("shared", FsyncPolicy::Shared),
        (
            "group_commit:5",
            FsyncPolicy::GroupCommit { interval_ms: 5 },
        ),
    ] {
        for escritores in [1, 8, 32] {
            let dir = tempfile::tempdir_in(&raiz).unwrap();
            let log = V6Log::open(dir.path(), 8 << 20, politica.clone()).unwrap();
            let fim = Instant::now() + Duration::from_secs(3);
            let mut tempos: Vec<Duration> = std::thread::scope(|s| {
                let v: Vec<_> = (0..escritores)
                    .map(|_| {
                        s.spawn(|| {
                            let mut t = Vec::new();
                            while Instant::now() < fim {
                                let e = Episode::new("a", EventKind::Observation, conteudo.clone());
                                let i = Instant::now();
                                log.append(e).unwrap();
                                t.push(i.elapsed());
                            }
                            t
                        })
                    })
                    .collect();
                v.into_iter().flat_map(|h| h.join().unwrap()).collect()
            });
            tempos.sort();
            let p = |q: usize| tempos[tempos.len() * q / 100].as_micros();
            println!(
                "{nome:<16} {escritores:>10} {:>12} {:>8} {:>8}",
                tempos.len() / 3,
                p(50),
                p(99)
            );
        }
    }

    let dir = tempfile::tempdir_in(&raiz).unwrap();
    let politica = FsyncPolicy::GroupCommit { interval_ms: 1000 };
    let log = V6Log::open(dir.path(), 8 << 20, politica).unwrap();
    let n = 300_000u64;
    let i = Instant::now();
    for _ in 0..n {
        let e = Episode::new("a", EventKind::Observation, conteudo.clone());
        log.append(e).unwrap();
    }
    println!("\n{n} registros em {:?}", i.elapsed());
    log.flush().unwrap();
    let i = Instant::now();
    let estado = log.estado_duravel().unwrap();
    println!("estado: {:?}", i.elapsed());
    let i = Instant::now();
    for k in 0..1000 {
        log.provar(&[k * (n / 1000)], &estado).unwrap();
    }
    println!("prova de um registro ao acaso: {:?}", i.elapsed() / 1000);
    let i = Instant::now();
    for k in 1..=1000 {
        log.prova_de_consistencia(k * (n / 1000), n).unwrap();
    }
    println!("prova de continuidade: {:?}", i.elapsed() / 1000);
    drop(log);
    let arvore = std::fs::metadata(dir.path().join("tree.hrkt")).unwrap();
    println!("árvore: {} bytes por registro", arvore.len() / n);
    for f in ["tree.hrkt", "tree.ckpt"] {
        std::fs::remove_file(dir.path().join(f)).unwrap();
    }
    let i = Instant::now();
    let log = V6Log::open(dir.path(), 8 << 20, FsyncPolicy::Always).unwrap();
    println!("abrir e refazer a árvore: {:?}", i.elapsed());
    drop(log);
    let i = Instant::now();
    V6Log::open(dir.path(), 8 << 20, FsyncPolicy::Always).unwrap();
    println!("abrir com a árvore guardada: {:?}", i.elapsed());
}
