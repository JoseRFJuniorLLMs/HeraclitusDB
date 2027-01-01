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
    codigo: Option<i32>,
    texto: String,
}

fn cli(args: &[&Path]) -> Saida {
    let o = Command::new(env!("CARGO_BIN_EXE_heraclitus"))
        .args(args)
        .output()
        .unwrap();
    Saida {
        ok: o.status.success(),
        codigo: o.status.code(),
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
            } else if c.file_name().is_some_and(|n| n == ".heraclitus.lock") {
                // Em Windows, enquanto a base está aberta, nem se consegue ler.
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
            assert!(s.texto.contains("registros lidos: 23"), "{}", s.texto);
            assert!(s.texto.contains("por selar: 3 registros"), "{}", s.texto);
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

/// Criar um banco não pode reprovar a conferência do servidor inteiro até ele ser usado.
#[test]
fn um_banco_acabado_de_criar_nao_reprova_os_outros() {
    let temp = tempfile::tempdir().unwrap();
    drop(escrever(temp.path(), 5, "x"));
    drop(escrever(&temp.path().join("bancos/novo"), 0, ""));
    let s = cli(&[p("verify"), temp.path()]);
    assert!(s.ok, "{}", s.texto);
    assert!(
        s.texto.contains("banco 'novo'\nsem registros"),
        "{}",
        s.texto
    );
}

/// Nem aprovar em silêncio nem reprovar: lê-se tudo, mas alguém mexeu na pasta.
#[test]
fn sem_current_sai_com_3_tambem_noutro_banco() {
    let temp = tempfile::tempdir().unwrap();
    let outro = temp.path().join("bancos/outro");
    for d in [temp.path(), &outro] {
        escrever(d, 5, "x").seal_active().unwrap();
    }
    let codigo = || cli(&[p("verify"), temp.path()]);
    assert_eq!(codigo().codigo, Some(0));
    for d in [temp.path(), &outro] {
        let current = d.join("log/manifests/CURRENT");
        let original = std::fs::read(&current).unwrap();
        std::fs::write(&current, b"mexido").unwrap();
        let s = codigo();
        assert_eq!(s.codigo, Some(3), "{}", s.texto);
        assert!(s.texto.contains("CURRENT"), "{}", s.texto);
        std::fs::write(&current, original).unwrap();
        assert_eq!(codigo().codigo, Some(0));
    }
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

/// A cópia só existia em PowerShell.
#[test]
fn copia_confere_se_restaura_se_e_nunca_leva_as_chaves() {
    let base = tempfile::tempdir().unwrap();
    let dados = base.path().join("dados");
    let copias = base.path().join("copias");
    let log = escrever(&dados, 40, "original");
    log.seal_active().unwrap();
    std::fs::create_dir_all(dados.join("keys")).unwrap();
    std::fs::write(dados.join("keys/61.key"), [7u8; 32]).unwrap();
    std::fs::create_dir_all(dados.join("views")).unwrap();
    std::fs::write(dados.join("views/text.ckpt"), b"derivado").unwrap();

    let criar = || cli(&[p("backup"), p("create"), &dados, p("--to"), &copias]);
    // Copia-se com o log aberto por outro.
    let feita = criar();
    assert!(feita.ok, "{}", feita.texto);
    assert!(feita.texto.contains("`keys` NÃO vai"), "{}", feita.texto);
    drop(log);
    let copia = std::fs::read_dir(&copias).unwrap().next().unwrap();
    let copia = copia.unwrap().path();
    let conteudo = fotografia(&copia);
    assert!(!conteudo
        .keys()
        .any(|c| c.ends_with("keys") || c.ends_with("views")));

    let destino = base.path().join("restaurada");
    let r = cli(&[p("backup"), p("restore"), &copia, p("--to"), &destino]);
    assert!(r.ok, "{}", r.texto);
    let antes = V6Log::open(dados.join("log"), 1 << 20, FsyncPolicy::Always).unwrap();
    let depois = V6Log::open(destino.join("log"), 1 << 20, FsyncPolicy::Always).unwrap();
    let ler = |l: &V6Log| {
        l.scan(0, l.head())
            .unwrap()
            .into_iter()
            .map(|(lsn, e)| (lsn, e.id, e.content))
            .collect::<Vec<_>>()
    };
    assert_eq!(ler(&antes), ler(&depois));
    drop((antes, depois));
    let outra_vez = cli(&[p("backup"), p("restore"), &copia, p("--to"), &destino]);
    assert!(outra_vez.texto.contains("já existe"), "{}", outra_vez.texto);

    // Um byte trocado, um ficheiro a mais e um a menos.
    let alvo = conteudo
        .iter()
        .find(|(c, b)| c.to_string_lossy().contains("segments") && !b.is_empty())
        .unwrap();
    let verificar = || cli(&[p("backup"), p("verify"), &copia]);
    assert!(verificar().ok);
    let mut b = alvo.1.clone();
    b[10] ^= 1;
    std::fs::write(alvo.0, b).unwrap();
    assert!(verificar().texto.contains("alterado"));
    std::fs::remove_file(alvo.0).unwrap();
    assert!(verificar().texto.contains("falta"));
    std::fs::write(alvo.0, alvo.1).unwrap();
    std::fs::write(copia.join("data/intruso"), b"x").unwrap();
    let r = verificar();
    assert!(!r.ok && r.texto.contains("a mais"), "{}", r.texto);
}

/// Sem a keystore, a exportação de uma base cifrada dizia "selecção vazia".
#[cfg(feature = "agent")]
#[test]
fn exporta_evidencia_de_uma_base_cifrada() {
    use heraclitus_agent::store::{AnyLogEvidenceStore, EvidenceLog};
    use heraclitus_core::StorageFormat;
    use heraclitus_log::AnyLog;
    use std::sync::Arc;

    let base = tempfile::tempdir().unwrap();
    let ks = heraclitus_crypto::KeyStore::open(base.path().join("keys")).unwrap();
    let log = Arc::new(
        AnyLog::open_with_keystore(
            StorageFormat::V6,
            base.path().join("log"),
            1 << 20,
            FsyncPolicy::Always,
            Some(ks),
        )
        .unwrap(),
    );
    let store = AnyLogEvidenceStore::new(log.clone());
    for e in &heraclitus_agent::demo::build_demo_run(1_757_800_000_000_000_000, "R").evidences {
        store.append_evidence(e).unwrap();
    }
    log.v6_arc().unwrap().seal_active().unwrap();
    drop((store, log));

    let zip = base.path().join("p.zip");
    let r = cli(&[
        p("agent"),
        p("export"),
        base.path(),
        p("--to"),
        &zip,
        p("--tenant"),
        p(heraclitus_agent::demo::DEMO_TENANT),
    ]);
    assert!(r.ok, "{}", r.texto);
    let v = cli(&[p("agent"), p("verify"), &zip]);
    assert!(v.ok && v.texto.contains("VERDICT: VERIFIED"), "{}", v.texto);
}
