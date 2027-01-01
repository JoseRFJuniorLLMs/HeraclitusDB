//! O que o disco devolve depois de um corte de energia não é só uma escrita
//! cortada: páginas nunca sincronizadas voltam a zeros, ou a segunda sem a
//! primeira. Encontrado com corte real do dispositivo (ext4 + `group_commit`):
//! o servidor recusava arrancar por "bit rot" sobre bytes que nenhum `fsync`
//! tinha confirmado.
//!
//! E o reverso: com o limite confirmado conhecido, a perda de registos já
//! confirmados deixa de passar por "cauda rasgada".

use heraclitus_core::{Episode, EventKind, FsyncPolicy};
use heraclitus_log::v6::duravel::{abandonar_cauda, analisar_cauda, FICHEIRO, QUARENTENA};
use heraclitus_log::v6::V6Log;
use std::path::{Path, PathBuf};

const NUNCA: FsyncPolicy = FsyncPolicy::GroupCommit {
    interval_ms: 3_600_000,
};

fn activo(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir.join("segments"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".active.hrkl"))
        .unwrap()
}

fn gravar(log: &V6Log, de: usize, ate: usize) {
    for i in de..ate {
        let texto = format!("evento {i} {}", "x".repeat(200));
        log.append(Episode::new(
            "a",
            EventKind::Observation,
            texto.into_bytes(),
        ))
        .unwrap();
    }
}

/// 10 registos confirmados e 10 que nenhum `fsync` cobriu, como ficariam num
/// corte de energia. Devolve o offset do primeiro não confirmado.
fn base(dir: &Path) -> u64 {
    let copia = tempfile::tempdir().unwrap();
    let log = V6Log::open(copia.path(), 1 << 20, NUNCA).unwrap();
    gravar(&log, 0, 10);
    log.flush().unwrap();
    let confirmado = std::fs::metadata(activo(copia.path())).unwrap().len();
    gravar(&log, 10, 20);
    // Fotografia com o processo vivo: fechar sincronizaria o resto.
    for sub in ["segments", "manifests"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
        for f in std::fs::read_dir(copia.path().join(sub)).unwrap().flatten() {
            std::fs::copy(f.path(), dir.join(sub).join(f.file_name())).unwrap();
        }
    }
    std::fs::copy(copia.path().join(FICHEIRO), dir.join(FICHEIRO)).unwrap();
    confirmado
}

fn editar(dir: &Path, f: impl FnOnce(&mut Vec<u8>)) {
    let p = activo(dir);
    let mut b = std::fs::read(&p).unwrap();
    f(&mut b);
    std::fs::write(p, b).unwrap();
}

fn quarentena(dir: &Path) -> Vec<Vec<u8>> {
    std::fs::read_dir(dir.join(QUARENTENA)).map_or_else(
        |_| Vec::new(),
        |d| {
            d.flatten()
                .map(|e| std::fs::read(e.path()).unwrap())
                .collect()
        },
    )
}

#[test]
fn paginas_nao_sincronizadas_nao_impedem_o_arranque() {
    type Dano = fn(&mut Vec<u8>, usize);
    let danos: [(&str, Dano); 4] = [
        ("tudo a zeros", |b, c| b[c..].fill(0)),
        ("primeira página a zeros, o resto inteiro", |b, c| {
            b[c..c + 300].fill(0)
        }),
        ("lixo no meio", |b, c| b[c + 40] ^= 0x10),
        ("cortado", |b, c| b.truncate(c + 100)),
    ];
    for (nome, danificar) in danos {
        let dir = tempfile::tempdir().unwrap();
        let c = base(dir.path()) as usize;
        editar(dir.path(), |b| danificar(b, c));
        let danificado = std::fs::read(activo(dir.path())).unwrap()[c..].to_vec();
        assert!(analisar_cauda(dir.path()).unwrap().is_none(), "{nome}");
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).expect(nome);
        assert_eq!(log.head(), 10, "{nome}: os confirmados ficam todos");
        assert_eq!(
            quarentena(dir.path()),
            [danificado],
            "{nome}: nada se deita fora"
        );
        gravar(&log, 10, 12);
        drop(log);
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(log.head(), 12, "{nome}");
        assert_eq!(quarentena(dir.path()).len(), 1, "{nome}: só uma vez");
    }
}

#[test]
fn sem_dano_o_que_nao_estava_confirmado_fica() {
    let dir = tempfile::tempdir().unwrap();
    base(dir.path());
    let log = V6Log::open(dir.path(), 1 << 20, NUNCA).unwrap();
    assert_eq!(log.head(), 20);
    assert!(quarentena(dir.path()).is_empty());
}

#[test]
fn perder_confirmados_recusa_o_arranque_ate_o_operador_decidir() {
    type Dano = fn(&mut Vec<u8>, usize);
    let danos: [(&str, Dano); 4] = [
        ("bit trocado", |b, c| b[c - 20] ^= 1),
        ("cortado a meio do último confirmado", |b, c| {
            b.truncate(c - 5)
        }),
        ("zeros por cima de um confirmado", |b, c| {
            b[c - 100..].fill(0)
        }),
        ("cortado numa fronteira de registro", |b, c| {
            let registo = (c - 64) / 10;
            b.truncate(c - registo)
        }),
    ];
    for (nome, danificar) in danos {
        let dir = tempfile::tempdir().unwrap();
        let c = base(dir.path()) as usize;
        editar(dir.path(), |b| danificar(b, c));
        let antes = std::fs::read(activo(dir.path())).unwrap();
        let abrir = || V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always);
        let erro = abrir().err().expect(nome).to_string();
        assert!(erro.contains("confirmed on disk"), "{nome}: {erro}");
        assert_eq!(std::fs::read(activo(dir.path())).unwrap(), antes, "{nome}");
        assert!(quarentena(dir.path()).is_empty(), "{nome}");

        let dano = analisar_cauda(dir.path()).unwrap().expect(nome);
        assert_eq!(dano.primeiro_lsn_perdido, 9, "{nome}");
        assert_eq!(std::fs::read(activo(dir.path())).unwrap(), antes, "{nome}");
        abandonar_cauda(dir.path()).unwrap().expect(nome);
        assert_eq!(abrir().unwrap().head(), 9, "{nome}");
    }
}

/// Uma base escrita por uma versão sem o limite publicado: não se sabe o que
/// estava confirmado, e zeros no fim continuam a pedir a decisão do operador.
#[test]
fn base_sem_limite_publicado() {
    let dir = tempfile::tempdir().unwrap();
    let c = base(dir.path()) as usize;
    std::fs::remove_file(dir.path().join(FICHEIRO)).unwrap();
    editar(dir.path(), |b| b[c..].fill(0));
    assert!(V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).is_err());
    let (dano, _) = abandonar_cauda(dir.path()).unwrap().unwrap();
    assert_eq!(dano.primeiro_lsn_perdido, 10);
    let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
    assert_eq!(log.head(), 10);
}

/// Cada segmento novo publica o seu limite antes da primeira gravação.
#[test]
fn o_limite_acompanha_a_troca_de_segmento() {
    let dir = tempfile::tempdir().unwrap();
    let log = V6Log::open(dir.path(), 2_000, NUNCA).unwrap();
    gravar(&log, 0, 30);
    drop(log);
    editar(dir.path(), |b| {
        let n = b.len();
        b[n - 3] ^= 1
    });
    assert!(V6Log::open(dir.path(), 2_000, NUNCA).is_err());
}
