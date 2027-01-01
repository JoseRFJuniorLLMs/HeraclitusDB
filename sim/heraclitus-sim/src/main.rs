//! `heraclitus-sim`: estraga máquinas inventadas até achar um defeito.

use heraclitus_sim::{cluster, log};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const AJUDA: &str = "\
heraclitus-sim [opções]

  --cluster      vários servidores em vez de um
  --semente N    corre só esta, a contar o que se passa
  --desde N      primeira semente (omissão: 1)
  --quantas N    quantas sementes (omissão: 1000)
  --minutos N    em vez de contar sementes, corre durante N minutos
  --passos N     operações por semente (omissão: 300)
  --fios N       sementes ao mesmo tempo (omissão: os processadores)
  --repetir      corre cada semente duas vezes e exige a mesma história
  --todas        não pára no primeiro defeito

Sai com 1 se achou um defeito. A semente que ele imprime reproduz-o.";

struct Opcoes {
    semente: Option<u64>,
    desde: u64,
    quantas: u64,
    minutos: Option<u64>,
    passos: u64,
    fios: usize,
    repetir: bool,
    todas: bool,
    cluster: bool,
}

fn ler_opcoes() -> Result<Opcoes, String> {
    let mut o = Opcoes {
        semente: None,
        desde: 1,
        quantas: 1000,
        minutos: None,
        passos: 300,
        fios: std::thread::available_parallelism().map_or(1, |n| n.get()),
        repetir: false,
        todas: false,
        cluster: false,
    };
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        let mut n = || -> Result<u64, String> {
            a.next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("{x} precisa de um número"))
        };
        match x.as_str() {
            "--semente" => o.semente = Some(n()?),
            "--desde" => o.desde = n()?,
            "--quantas" => o.quantas = n()?,
            "--minutos" => o.minutos = Some(n()?),
            "--passos" => o.passos = n()?,
            "--fios" => o.fios = n()?.max(1) as usize,
            "--repetir" => o.repetir = true,
            "--todas" => o.todas = true,
            "--cluster" => o.cluster = true,
            _ => return Err(AJUDA.into()),
        }
    }
    Ok(o)
}

fn uma(o: &Opcoes, semente: u64, contar: bool) -> Result<log::Relatorio, String> {
    let correr = if o.cluster {
        cluster::correr
    } else {
        log::correr
    };
    match catch_unwind(AssertUnwindSafe(|| correr(semente, o.passos, contar))) {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(d)) => Err(d.0),
        Err(p) => Err(format!(
            "pânico: {}",
            p.downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| p.downcast_ref::<&str>().copied())
                .unwrap_or("sem mensagem")
        )),
    }
}

fn main() {
    let o = match ler_opcoes() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if let Some(s) = o.semente {
        // RUST_LOG=openraft=info mostra também o que o consenso vai dizendo.
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .without_time()
            .init();
        match uma(&o, s, true) {
            Ok(r) => println!("semente {s}: sem defeitos. {r:?}"),
            Err(e) => {
                println!("semente {s}: DEFEITO: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // Os pânicos contam-se no fim, com a semente; aqui só faziam barulho.
    std::panic::set_hook(Box::new(|_| {}));
    let inicio = Instant::now();
    let fim = o.minutos.map(|m| Duration::from_secs(m * 60));
    let proxima = AtomicU64::new(o.desde);
    let parar = AtomicBool::new(false);
    let (feitas, confirmados, quedas, recusas, operacoes, mensagens, descartados, defeitos) = (
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    );
    std::thread::scope(|e| {
        for _ in 0..o.fios {
            e.spawn(|| {
                while !parar.load(Ordering::Relaxed) {
                    let s = proxima.fetch_add(1, Ordering::Relaxed);
                    let acabou = match fim {
                        Some(f) => inicio.elapsed() >= f,
                        None => s >= o.desde + o.quantas,
                    };
                    if acabou {
                        break;
                    }
                    let mut r = uma(&o, s, false);
                    if o.repetir {
                        if let Ok(a) = &r {
                            match uma(&o, s, false) {
                                Ok(b) if b.rasto == a.rasto => {}
                                Ok(_) => r = Err("não é determinística".into()),
                                Err(e) => r = Err(format!("só falhou à segunda: {e}")),
                            }
                        }
                    }
                    feitas.fetch_add(1, Ordering::Relaxed);
                    match r {
                        Ok(r) => {
                            confirmados.fetch_add(r.confirmados, Ordering::Relaxed);
                            quedas.fetch_add(r.quedas, Ordering::Relaxed);
                            recusas.fetch_add(r.recusas_justas, Ordering::Relaxed);
                            operacoes.fetch_add(r.operacoes, Ordering::Relaxed);
                            mensagens.fetch_add(r.mensagens, Ordering::Relaxed);
                            descartados.fetch_add(r.descartados, Ordering::Relaxed);
                        }
                        Err(e) => {
                            defeitos.fetch_add(1, Ordering::Relaxed);
                            println!("semente {s}: {e}");
                            if !o.todas {
                                parar.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                }
            });
        }
    });
    let d = defeitos.into_inner();
    println!(
        "{} sementes em {:.0?}: {} registos confirmados, {} quedas, {} operações de disco, {} mensagens, {} descartados, {} recusas por disco estragado, {d} defeitos",
        feitas.into_inner(),
        inicio.elapsed(),
        confirmados.into_inner(),
        quedas.into_inner(),
        operacoes.into_inner(),
        mensagens.into_inner(),
        descartados.into_inner(),
        recusas.into_inner(),
    );
    if d > 0 {
        println!(
            "para repetir um: heraclitus-sim{} --passos {} --semente N",
            if o.cluster { " --cluster" } else { "" },
            o.passos
        );
        std::process::exit(1);
    }
}
