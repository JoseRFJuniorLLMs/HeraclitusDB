//! Dois escritores no mesmo directório perdiam registos já confirmados: cada um
//! atribuía os mesmos LSNs e os dois devolviam ACK.

use heraclitus_core::{Episode, EventKind, FsyncPolicy, StorageFormat};
use heraclitus_log::AnyLog;

fn abrir(formato: StorageFormat, dir: &std::path::Path) -> Result<AnyLog, String> {
    AnyLog::open(formato, dir, 1 << 20, FsyncPolicy::Always).map_err(|e| e.to_string())
}

fn episodio(i: u32) -> Episode {
    Episode::new("a", EventKind::Observation, format!("e{i}").into_bytes())
}

#[test]
fn a_segunda_abertura_e_recusada_nos_dois_formatos_e_nada_se_perde() {
    for formato in [StorageFormat::V6, StorageFormat::Legacy] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("log");
        let dono = abrir(formato, &dir).unwrap();
        for i in 0..5 {
            dono.append(episodio(i)).unwrap();
        }
        let erro = abrir(formato, &dir)
            .err()
            .unwrap_or_else(|| panic!("{formato:?}: dois escritores no mesmo directório"));
        assert!(erro.contains("já está aberto por outro processo"), "{erro}");
        // A recusa não pode ter tocado no que o dono está a escrever.
        for i in 5..10 {
            dono.append(episodio(i)).unwrap();
        }
        drop(dono);
        let reaberto = abrir(formato, &dir).expect("a trava cai com o dono");
        assert_eq!(reaberto.head(), 10, "{formato:?}");
    }
}
