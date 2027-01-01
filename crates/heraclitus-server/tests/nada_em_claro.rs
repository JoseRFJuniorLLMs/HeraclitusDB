//! Com cifra em repouso, nada do que um titular enviou pode estar legível no
//! disco: nem no log, nem no estado derivado que se grava ao lado dele.

use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig, HeraclitusError};
use heraclitus_server::Engine;
use std::path::Path;

const SEGREDOS: [&str; 4] = [
    "000.111.222-33",
    "Titular Ficticio de Teste",
    "chave-000111",
    "corpo-do-envio",
];

fn config(dir: &Path) -> HeraclitusConfig {
    HeraclitusConfig {
        data_dir: dir.to_path_buf(),
        fsync: FsyncPolicy::Always,
        encryption_at_rest: true,
        ..heraclitus_server::modulos::configuracao_com_tudo()
    }
}

fn envio(i: usize) -> Episode {
    let mut e = Episode::new(
        "agente-1",
        EventKind::Custom("Envio".into()),
        format!("corpo-do-envio {i}").into_bytes(),
    );
    e.attrs.insert("cpf".into(), "000.111.222-33".into());
    e.attrs
        .insert("nome".into(), "Titular Ficticio de Teste".into());
    e
}

fn legiveis(dir: &Path) -> Vec<String> {
    let mut achados = Vec::new();
    let mut pilha = vec![dir.to_path_buf()];
    while let Some(d) = pilha.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                pilha.push(p);
                continue;
            }
            // Em Windows a trava não se lê enquanto a base está aberta.
            if p.ends_with(".heraclitus.lock") {
                continue;
            }
            let b = std::fs::read(&p).unwrap().to_ascii_lowercase();
            for s in SEGREDOS {
                let s = s.to_ascii_lowercase();
                if b.windows(s.len()).any(|w| w == s.as_bytes()) {
                    achados.push(format!("{}: {s}", p.display()));
                }
            }
        }
    }
    achados
}

#[test]
fn nem_o_log_nem_os_checkpoints_guardam_texto_legivel() {
    let dir = tempfile::tempdir().unwrap();
    {
        let e = Engine::open(&config(dir.path())).unwrap();
        for i in 0..20 {
            e.append_idempotent(envio(i), &format!("chave-000111-{i}"))
                .unwrap();
        }
        e.checkpoint_views().unwrap();
    }
    assert!(dir.path().join("views/graph.ckpt").exists());
    assert!(dir.path().join("views/attr_index.bin").exists());
    assert_eq!(legiveis(dir.path()), Vec::<String>::new());

    // E os checkpoints cifrados servem: o arranque seguinte restaura-os e a
    // deduplicação continua a reconhecer o que já lá está.
    let e = Engine::open(&config(dir.path())).unwrap();
    let (lsn, repetido, _) = e.append_idempotent(envio(3), "chave-000111-3").unwrap();
    assert_eq!((lsn, repetido), (3, true));
    let r = heraclitus_query::execute(
        "MATCH (n) WHERE n.cpf = \"000.111.222-33\" RETURN n LIMIT 100",
        &e,
    )
    .unwrap();
    assert_eq!(r.as_array().unwrap().len(), 20);
}

#[test]
fn checkpoints_em_claro_de_uma_versao_anterior_sao_regravados() {
    let dir = tempfile::tempdir().unwrap();
    let views = dir.path().join("views");
    {
        let e = Engine::open(&config(dir.path())).unwrap();
        for i in 0..5 {
            e.append(envio(i)).unwrap();
        }
        // Como a 3.1 os deixava: a chave retirada, gravam-se em claro.
        heraclitus_views::ckpt::definir_chave(&views, None);
        e.checkpoint_views().unwrap();
    }
    assert!(!legiveis(&views).is_empty(), "pressuposto do teste");
    drop(Engine::open(&config(dir.path())).unwrap());
    assert_eq!(legiveis(dir.path()), Vec::<String>::new());
}

#[test]
fn depois_do_apagamento_a_chave_de_idempotencia_tambem_desaparece() {
    let dir = tempfile::tempdir().unwrap();
    let e = Engine::open(&config(dir.path())).unwrap();
    let (lsn, _, _) = e.append_idempotent(envio(0), "chave-000111-0").unwrap();
    let chave_antes = std::fs::read(dir.path().join("keys/derived-state.k1")).unwrap();
    assert!(e.shred("agente-1").unwrap());
    let (_, ep) = e.log.read(lsn).unwrap().unwrap();
    assert_eq!(ep.content, heraclitus_crypto::SHREDDED);
    assert!(
        ep.attrs
            .keys()
            .all(|k| !k.contains("idempotency") && k != "cpf"),
        "{:?}",
        ep.attrs
    );
    assert_ne!(
        std::fs::read(dir.path().join("keys/derived-state.k1")).unwrap(),
        chave_antes,
        "a chave dos checkpoints antigos tem de deixar de existir"
    );
    assert_eq!(legiveis(dir.path()), Vec::<String>::new());
}

#[test]
fn restaurar_sem_a_pasta_das_chaves_e_recusado_e_nao_parece_apagamento() {
    let dir = tempfile::tempdir().unwrap();
    {
        let e = Engine::open(&config(dir.path())).unwrap();
        for i in 0..3 {
            e.append(envio(i)).unwrap();
        }
    }
    let chaves = dir.path().join("keys");
    let guardadas = dir.path().join("guardadas");
    std::fs::rename(&chaves, &guardadas).unwrap();
    let Err(HeraclitusError::Config(erro)) = Engine::open(&config(dir.path())) else {
        panic!("tinha de recusar");
    };
    assert!(erro.contains("`keys` está vazia"), "{erro}");
    // Nada foi estragado: repostas as chaves, lê-se tudo.
    std::fs::remove_dir_all(&chaves).unwrap();
    std::fs::rename(&guardadas, &chaves).unwrap();
    let e = Engine::open(&config(dir.path())).unwrap();
    assert_eq!(
        e.log.read(0).unwrap().unwrap().1.content,
        b"corpo-do-envio 0"
    );
    drop(e);

    // Faltar a chave de UM titular não impede o arranque, e diz-se o que é.
    for f in std::fs::read_dir(&chaves).unwrap().flatten() {
        if f.path().extension().is_some_and(|x| x == "key") {
            std::fs::remove_file(f.path()).unwrap();
        }
    }
    std::fs::write(chaves.join("6f7574726f.key"), [9u8; 32]).unwrap();
    let e = Engine::open(&config(dir.path())).unwrap();
    let ep = e.log.read(0).unwrap().unwrap().1;
    assert_eq!(ep.content, heraclitus_crypto::KEY_MISSING);
    assert!(!ep.attrs.contains_key("__heraclitus_shredded"));
}

#[test]
fn o_reenvio_por_outra_credencial_e_o_mesmo_envio() {
    let dir = tempfile::tempdir().unwrap();
    let e = Engine::open(&config(dir.path())).unwrap();
    let por = |quem: &str| {
        let mut ep = envio(0);
        ep.attrs.insert(
            heraclitus_server::engine::PRINCIPAL_ATTR.into(),
            quem.into(),
        );
        ep
    };
    let (lsn, novo, _) = e.append_idempotent(por("portal-1"), "k").unwrap();
    assert!(!novo);
    assert_eq!(e.append_idempotent(por("portal-2"), "k").unwrap().0, lsn);
    let mut outro = por("portal-1");
    outro.content = b"outro conteudo".to_vec();
    assert!(matches!(
        e.append_idempotent(outro, "k"),
        Err(HeraclitusError::IdempotencyConflict { .. })
    ));
}
/// O índice que passou do teto vai para o disco também numa base que cifra:
/// cifrado, e sem o que depois se apaga.
#[test]
fn os_segmentos_do_indice_vao_cifrados_e_o_apagamento_leva_os() {
    // Sela de quatro em quatro mil registos.
    std::env::set_var("HERACLITUS_ATTR_RAM_MB", "1");
    let dir = tempfile::tempdir().unwrap();
    let views = dir.path().join("views");
    let segmentos = || {
        let mut v: Vec<_> = std::fs::read_dir(&views)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("attr_seg_"))
            .collect();
        v.sort();
        v
    };
    let conf = || HeraclitusConfig {
        fsync: FsyncPolicy::GroupCommit { interval_ms: 50 },
        ..config(dir.path())
    };
    let mais_velho = |e: &Engine, cpf: &str| {
        let q = format!("MATCH (n) WHERE n.cpf = \"{cpf}\" RETURN n LIMIT 1");
        let r = heraclitus_query::execute(&q, e).unwrap();
        r.as_array().unwrap().len()
    };
    {
        let e = Engine::open(&conf()).unwrap();
        e.append(envio(0)).unwrap();
        for i in 1..9_000 {
            let mut outro = Episode::new("agente-2", EventKind::Custom("Envio".into()), vec![]);
            outro.attrs.insert("cpf".into(), format!("outro-{i}"));
            e.append_idempotent(outro, &format!("chave-000111-{i}"))
                .unwrap();
        }
        e.checkpoint_attr().unwrap();
        assert!(!segmentos().is_empty(), "pressuposto: selou");
        assert_eq!(legiveis(dir.path()), Vec::<String>::new());
    }
    let e = Engine::open(&conf()).unwrap();
    for cpf in ["000.111.222-33", "outro-1", "outro-8999"] {
        assert_eq!(mais_velho(&e, cpf), 1, "{cpf}");
    }
    let (_, repetido, _) = {
        let mut outro = Episode::new("agente-2", EventKind::Custom("Envio".into()), vec![]);
        outro.attrs.insert("cpf".into(), "outro-5".into());
        e.append_idempotent(outro, "chave-000111-5").unwrap()
    };
    assert!(repetido);

    let antes = segmentos();
    assert!(e.shred("agente-1").unwrap());
    let depois = segmentos();
    assert!(!depois.is_empty(), "refaz-se sem caber todo na memória");
    assert!(depois.iter().all(|s| !antes.contains(s)));
    assert_eq!(mais_velho(&e, "000.111.222-33"), 0);
    assert_eq!(mais_velho(&e, "outro-1"), 1);
    drop(e);
    let e = Engine::open(&conf()).unwrap();
    assert_eq!(mais_velho(&e, "000.111.222-33"), 0);
    assert_eq!(mais_velho(&e, "outro-8999"), 1);
}

/// Uma queda a meio do apagamento, já sem a chave do titular: o arranque acaba-o. O
/// que o índice tinha em disco sai, e a chave com que estava cifrado também.
#[test]
fn o_arranque_acaba_um_apagamento_e_leva_os_segmentos() {
    std::env::set_var("HERACLITUS_ATTR_RAM_MB", "1");
    let dir = tempfile::tempdir().unwrap();
    let views = dir.path().join("views");
    let conf = HeraclitusConfig {
        fsync: FsyncPolicy::GroupCommit { interval_ms: 50 },
        ..config(dir.path())
    };
    {
        let e = Engine::open(&conf).unwrap();
        for i in 0..9_000 {
            let mut ep = Episode::new("agente-2", EventKind::Custom("Envio".into()), vec![]);
            ep.attrs.insert("cpf".into(), format!("outro-{i}"));
            e.append(if i % 100 == 0 { envio(i) } else { ep }).unwrap();
        }
        e.checkpoint_views().unwrap();
        e.checkpoint_attr().unwrap();
    }
    let segmentos = || -> Vec<_> {
        std::fs::read_dir(&views)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().starts_with("attr_seg_"))
            .collect()
    };
    let (antes, chave) = (
        segmentos(),
        std::fs::read(dir.path().join("keys/derived-state.k1")).unwrap(),
    );
    assert!(!antes.is_empty(), "pressuposto: selou");
    std::fs::write(views.join("privacy-rebuild-required"), "").unwrap();
    heraclitus_crypto::KeyStore::open(dir.path().join("keys"))
        .unwrap()
        .shred("agente-1")
        .unwrap();

    let e = Engine::open(&conf).unwrap();
    assert!(segmentos().iter().all(|s| !antes.contains(s)));
    assert!(!views.join("privacy-rebuild-required").exists());
    assert_ne!(
        std::fs::read(dir.path().join("keys/derived-state.k1")).unwrap(),
        chave
    );
    let quantos = |cpf: &str| {
        let q = format!("MATCH (n) WHERE n.cpf = \"{cpf}\" RETURN n LIMIT 5");
        let r = heraclitus_query::execute(&q, &e).unwrap();
        r.as_array().unwrap().len()
    };
    assert_eq!((quantos("000.111.222-33"), quantos("outro-7")), (0, 1));
}
