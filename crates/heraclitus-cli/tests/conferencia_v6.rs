//! `verify`, `log-inspect`, `anchor` e `verify-receipts` sobre o formato por
//! omissão. Na 3.0.6 recusavam a raiz v6 e, apontados ao directório de dados
//! (como mandam os runbooks), criavam ali um log vazio e respondiam que tudo
//! passou. Corre-se o binário porque o contrato é o código de saída.

use heraclitus_core::{Episode, EventKind, FsyncPolicy};
use heraclitus_log::v6::{PackingProfile, V6Log};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Saida {
    ok: bool,
    texto: String,
}

fn cli(args: &[&Path]) -> Saida {
    let o = Command::new(env!("CARGO_BIN_EXE_heraclitus"))
        .args(args)
        .output()
        .unwrap();
    Saida {
        ok: o.status.success(),
        texto: format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    }
}

fn p(s: &str) -> &Path {
    Path::new(s)
}

fn escrever(dados: &Path, n: u32, marca: &str) -> V6Log {
    let log = V6Log::open(dados.join("log"), 1 << 20, FsyncPolicy::Always).unwrap();
    for i in 0..n {
        log.append(Episode::new(
            "a",
            EventKind::Observation,
            format!("{marca}-{i}").into_bytes(),
        ))
        .unwrap();
    }
    log
}

fn fotografia(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut fila = vec![dir.to_path_buf()];
    while let Some(d) = fila.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let c = e.unwrap().path();
            if c.is_dir() {
                out.insert(c.clone(), Vec::new());
                fila.push(c);
            } else {
                out.insert(c.clone(), std::fs::read(&c).unwrap());
            }
        }
    }
    out
}

#[test]
fn verify_le_a_base_inteira_pelos_dois_caminhos_e_nao_escreve_nada() {
    let temp = tempfile::tempdir().unwrap();
    let dados = temp.path();
    let log = escrever(dados, 20, "x");
    log.seal_active().unwrap();
    log.pack_pending(PackingProfile::Balanced).unwrap();
    for i in 0..3 {
        log.append(Episode::new("a", EventKind::Observation, vec![i]))
            .unwrap();
    }
    let antes = fotografia(dados);
    for alvo in [dados.to_path_buf(), dados.join("log")] {
        // Com o dono do log ainda vivo: conferir é ler, não disputa a trava.
        for args in [
            vec![p("verify"), &alvo],
            vec![p("verify"), &alvo, p("--logical")],
        ] {
            let s = cli(&args);
            assert!(s.ok, "{}", s.texto);
            assert!(s.texto.contains("registos lidos: 23"), "{}", s.texto);
            assert!(s.texto.contains("por selar: 3 registos"), "{}", s.texto);
        }
        let s = cli(&[p("log-inspect"), &alvo]);
        assert!(s.ok && s.texto.contains("head lsn: 23"), "{}", s.texto);
    }
    assert_eq!(antes, fotografia(dados), "a conferência escreveu na base");
}

#[test]
fn sem_log_ou_sem_registos_nunca_da_ok_nem_cria_ficheiros() {
    let temp = tempfile::tempdir().unwrap();
    let vazio = temp.path().join("vazio");
    std::fs::create_dir(&vazio).unwrap();
    let sem_registos = temp.path().join("sem-registos");
    drop(escrever(&sem_registos, 0, ""));
    // O resto deixado num directório de dados pelo `verify` antigo.
    let antigo = temp.path().join("antigo");
    std::fs::create_dir(&antigo).unwrap();
    drop(heraclitus_log::Log::open(&antigo, 1 << 20, FsyncPolicy::Always).unwrap());

    let antes = fotografia(&vazio);
    for dir in [&vazio, &sem_registos, &antigo] {
        for comando in ["verify", "verify-receipts"] {
            let s = cli(&[p(comando), dir]);
            assert!(!s.ok, "{comando} {}: {}", dir.display(), s.texto);
        }
        let s = cli(&[p("verify"), dir]);
        assert!(s.texto.contains("nada foi verificado"), "{}", s.texto);
    }
    assert_eq!(antes, fotografia(&vazio));
}

#[test]
fn um_byte_trocado_ou_um_segmento_removido_reprova() {
    let temp = tempfile::tempdir().unwrap();
    let dados = temp.path();
    let log = escrever(dados, 20, "x");
    log.seal_active().unwrap();
    drop(log);
    let selado = std::fs::read_dir(dados.join("log/segments"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|c| c.to_string_lossy().ends_with(".raw.hrkl"))
        .unwrap();
    let original = std::fs::read(&selado).unwrap();
    let mut mexido = original.clone();
    let meio = mexido.len() / 2;
    mexido[meio] ^= 1;
    std::fs::write(&selado, mexido).unwrap();
    assert!(!cli(&[p("verify"), dados]).ok);

    std::fs::write(&selado, original).unwrap();
    assert!(cli(&[p("verify"), dados]).ok);
    // Sem o catálogo, um segmento selado não pode passar por "ainda nada selado".
    std::fs::rename(dados.join("log/manifests"), dados.join("manifests-fora")).unwrap();
    assert!(!cli(&[p("verify"), dados]).ok);
    std::fs::rename(dados.join("manifests-fora"), dados.join("log/manifests")).unwrap();
    std::fs::remove_file(&selado).unwrap();
    assert!(!cli(&[p("verify"), dados]).ok);
}

#[test]
fn os_selos_guardados_fora_detectam_uma_reescrita_total() {
    let temp = tempfile::tempdir().unwrap();
    let dados = temp.path().join("dados");
    let fora = temp.path().join("selos");
    let log = escrever(&dados, 20, "original");
    log.seal_active().unwrap();
    drop(log);
    let s = cli(&[p("anchor"), &dados, p("--receipts"), &fora]);
    assert!(s.ok, "{}", s.texto);
    let conferir = || cli(&[p("verify-receipts"), &dados, p("--receipts"), &fora]);
    let s = conferir();
    assert!(s.ok, "{}", s.texto);

    // História que continua depois do selo não o invalida.
    let log = V6Log::open(dados.join("log"), 1 << 20, FsyncPolicy::Always).unwrap();
    log.append(Episode::new("a", EventKind::Observation, vec![9]))
        .unwrap();
    log.seal_active().unwrap();
    drop(log);
    assert!(conferir().ok);

    // Um administrador apaga tudo e regrava uma base internamente coerente.
    std::fs::remove_dir_all(dados.join("log")).unwrap();
    let log = escrever(&dados, 20, "reescrita");
    log.seal_active().unwrap();
    drop(log);
    assert!(cli(&[p("verify"), &dados]).ok, "a base nova é coerente");
    let s = conferir();
    assert!(!s.ok, "{}", s.texto);
    assert!(s.texto.contains("NÃO confere"), "{}", s.texto);
}
