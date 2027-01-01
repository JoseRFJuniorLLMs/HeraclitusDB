//! Auditoria 2026-09-05, A50 (retrabalho pós-revisão): num processo arrancado
//! com o replay saltado, o crypto-shred TEM de reescrever os snapshots das
//! views.
//!
//! `Engine::shred` (§3.10) destrói a chave da titular e a seguir reconstrói
//! TODO o estado derivado a partir do LSN 0 — `views.rebuild(&log, None)` +
//! `views.checkpoint()` — precisamente para que o plaintext que estava nas
//! views deixe de existir também em disco. Esse `views.checkpoint()` chama o
//! `ViewRegistry` DIRECTAMENTE, sem passar por `Engine::checkpoint_views`.
//!
//! Se a marca de "views não materializadas" (levantada no arranque com
//! `HERACLITUS_SKIP_VIEW_REPLAY` / `HERACLITUS_LOG_ONLY`, que é um modo que
//! ACEITA escritas e onde o shred está exposto por gRPC) continuasse de pé
//! depois do rebuild integral, esse checkpoint virava um no-op SILENCIOSO: os
//! snapshots PRÉ-shred ficavam em disco com o plaintext derivado da titular, e
//! logo a seguir o `shred` apaga o marcador `privacy-rebuild-required` — a
//! única pista que faria o arranque seguinte reconstruir. O boot normal a
//! seguir restaura esses snapshots e o plaintext RESSUSCITA depois de a chave
//! ter sido destruída. É por isso que `ViewRegistry::rebuild` com
//! `view_name == None` baixa a marca.
//!
//! Binário de teste próprio de propósito: mexe numa variável de ambiente, que é
//! global ao processo, por isso este é o ÚNICO teste do binário.

#![cfg(feature = "search")]

use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig};
use heraclitus_crypto::{stream::SealedReader, KeyStore};
use heraclitus_server::engine::Engine;
use std::io::Read;

/// O prefixo é o que o keystore por agente usa para derivar a chave da titular.
const TITULAR: &str = "titular:hmac-sha256:carlos";
/// Termo raro: procurá-lo nos bytes do snapshot não dá falsos positivos.
const SEGREDO: &str = "hipopotamo";

fn config(dir: &std::path::Path) -> HeraclitusConfig {
    HeraclitusConfig {
        data_dir: dir.to_path_buf(),
        fsync: FsyncPolicy::Always,
        encryption_at_rest: true,
        ..heraclitus_server::modulos::configuracao_com_tudo()
    }
}

/// Lê os bytes do snapshot canónico das views EXIGINDO que ele exista.
///
/// Auditoria 2026-09-05, vaga 2 (R124): a versão anterior fazia
/// `read(...).unwrap_or_default()`, e por isso um `views/text.ckpt` AUSENTE
/// era indistinguível de "snapshot sem plaintext". As duas asserções
/// NEGATIVAS deste teste (a do pós-shred e a do arranque seguinte) ficavam
/// verdes por VACUIDADE no dia em que o caminho de escrita pós-shred
/// divergisse do pré-shred e deixasse de produzir o ficheiro — verdes sem
/// observar nada sobre aquilo que o teste existe para provar. Um ficheiro
/// ausente NUNCA prova que o plaintext saiu do disco. `TextIndex::checkpoint`
/// chama `ckpt::save` incondicionalmente (mesmo com estado vazio), portanto o
/// snapshot existe em TODOS os pontos de observação: exigi-lo aqui não é uma
/// exigência a mais, é o invariante que dá sentido às asserções.
fn abrir_snapshot(dir: &std::path::Path, chave: &[u8; 32]) -> std::io::Result<Vec<u8>> {
    let p = dir.join("views").join("text.ckpt");
    let f = std::fs::File::open(&p)
        .unwrap_or_else(|e| panic!("{} tinha de existir neste ponto: {e}", p.display()));
    let mut claro = Vec::new();
    SealedReader::new(f, chave, "text")?.read_to_end(&mut claro)?;
    Ok(claro)
}

fn chave_derivada(dir: &std::path::Path) -> [u8; 32] {
    KeyStore::open(dir.join("keys"))
        .unwrap()
        .derived_state_key()
        .unwrap()
}

/// O que o crypto-shred promete é que o plaintext derivado deixa de se poder
/// LER do disco. Desde que os snapshots vão selados (auditoria 2026-12-30),
/// procurar os termos nos bytes crus passa sempre; procura-se no que a chave
/// guardada na pasta de dados abre, que é o que um perito com o disco teria.
fn plaintext_nas_views(dir: &std::path::Path) -> bool {
    let contem = |b: &[u8]| b.windows(SEGREDO.len()).any(|j| j == SEGREDO.as_bytes());
    for e in std::fs::read_dir(dir.join("views")).unwrap().flatten() {
        if e.path().is_file() {
            let cru = std::fs::read(e.path()).unwrap();
            assert!(!contem(&cru), "{} em claro", e.path().display());
        }
    }
    contem(&abrir_snapshot(dir, &chave_derivada(dir)).unwrap())
}

#[test]
fn shred_com_replay_saltado_reescreve_os_snapshots_das_views() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());

    // 1) Sessão normal: o plaintext da titular entra nas views e o checkpoint
    //    (periódico ou de shutdown) grava-o em disco.
    {
        let engine = Engine::open(&cfg).unwrap();
        engine
            .append(Episode::new(
                TITULAR,
                EventKind::Observation,
                format!("o {SEGREDO} bebeu do rio").into_bytes(),
            ))
            .unwrap();
        engine.checkpoint_views().unwrap();
    }
    assert!(
        plaintext_nas_views(dir.path()),
        "montagem: o snapshot das views tinha de conter o plaintext antes do shred"
    );

    let chave_antiga = chave_derivada(dir.path());

    // 2) Sessão com o replay SALTADO — o modo que este achado assume em uso, e
    //    onde o `crypto_shred` continua exposto por gRPC.
    {
        std::env::set_var("HERACLITUS_SKIP_VIEW_REPLAY", "1");
        let engine = Engine::open(&cfg).unwrap();
        std::env::remove_var("HERACLITUS_SKIP_VIEW_REPLAY");
        assert!(
            engine.shred(TITULAR).unwrap(),
            "montagem: o shred tinha de destruir a chave da titular"
        );
        assert!(
            !dir.path()
                .join("views")
                .join("privacy-rebuild-required")
                .exists(),
            "montagem: o shred apaga o marcador no fim — depois disto, o único \
             sítio onde o plaintext ainda pode estar é o snapshot"
        );
    }
    assert!(
        !plaintext_nas_views(dir.path()),
        "o crypto-shred não reescreveu o snapshot das views: o plaintext derivado \
         da titular continua em disco depois de a chave ter sido destruída"
    );

    // E uma cópia do snapshot PRÉ-shred também já não se abre com a pasta.
    assert_ne!(chave_antiga, chave_derivada(dir.path()));
    assert!(abrir_snapshot(dir.path(), &chave_antiga).is_err());

    // 3) Arranque NORMAL seguinte: `catch_up` restaura os snapshots do disco e
    //    volta a gravá-los (fast boot). O plaintext não pode reaparecer em
    //    nenhum dos dois passos.
    {
        let _engine = Engine::open(&cfg).unwrap();
    }
    assert!(
        !plaintext_nas_views(dir.path()),
        "o plaintext RESSUSCITOU no arranque seguinte: o snapshot PRÉ-shred foi \
         restaurado depois de a chave ter sido destruída"
    );
}
