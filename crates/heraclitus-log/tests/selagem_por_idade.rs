//! Um segmento só tinha prova depois de encher 8 MiB: uma base de pouco
//! movimento nunca emitia nenhuma.

use heraclitus_core::{Episode, EventKind, FsyncPolicy};
use heraclitus_log::v6::V6Log;
use std::time::Duration;

fn segmentos(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir.join("segments")).unwrap().count()
}

#[test]
fn a_idade_sela_uma_vez_e_um_segmento_vazio_nunca_gera_ficheiro() {
    let dir = tempfile::tempdir().unwrap();
    let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
    assert!(log.selar_se_mais_antigo(Duration::ZERO).unwrap().is_none());
    assert!(log.selar_agora().unwrap().is_none());
    assert_eq!(segmentos(dir.path()), 1, "só o activo");

    for i in 0..7u8 {
        log.append(Episode::new("a", EventKind::Observation, vec![i]))
            .unwrap();
    }
    assert!(log
        .selar_se_mais_antigo(Duration::from_secs(3_600))
        .unwrap()
        .is_none());
    std::thread::sleep(Duration::from_millis(60));
    let s = log
        .selar_se_mais_antigo(Duration::from_millis(50))
        .unwrap()
        .expect("o registro mais antigo passou a idade");
    assert_eq!((s.first_lsn, s.last_lsn, s.record_count), (0, 6, 7));
    assert!(log.selar_se_mais_antigo(Duration::ZERO).unwrap().is_none());
    assert_eq!(segmentos(dir.path()), 2);

    // A idade é do registo e não do processo: conta através de um reinício.
    log.append(Episode::new("a", EventKind::Observation, vec![9]))
        .unwrap();
    drop(log);
    std::thread::sleep(Duration::from_millis(60));
    let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
    let s = log
        .selar_se_mais_antigo(Duration::from_millis(50))
        .unwrap()
        .unwrap();
    assert_eq!((s.first_lsn, s.last_lsn), (7, 7));
}
