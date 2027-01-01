//! A árvore de histórico no motor, conferida pelo conferidor independente.

use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusError};
use heraclitus_crypto::{assinatura::ChaveDeEstado, KeyStore};
use heraclitus_log::v6::{EstadoDaArvore, Passagem, V6Log};
use heraclitus_log::{posicao_no_lote, COMPROMISSO_ATTR, LOTE_ATTR};
use heraclitus_proof::{arvore, registo, Estado};
use std::sync::Arc;

fn ev(i: u64) -> Episode {
    let mut e = Episode::new(
        format!("agente-{}", i % 3),
        EventKind::Custom("nota".into()),
        format!("conteúdo {i}").into_bytes(),
    );
    e.attrs.insert("doc_id".into(), format!("doc-{i}"));
    e.valid_from = i.is_multiple_of(2).then_some(i);
    e
}

fn abrir(dir: &std::path::Path, seg: u64, cifra: bool, fsync: FsyncPolicy) -> V6Log {
    let ks = cifra.then(|| KeyStore::open(dir.join("chaves")).unwrap());
    V6Log::open_with_keystore(dir.join("log"), seg, fsync, ks).unwrap()
}

/// Todos os registos provam-se contra o estado, pelo conferidor de fora.
fn conferir_tudo(log: &V6Log) -> EstadoDaArvore {
    let e = log.estado_duravel().unwrap();
    assert_eq!(e.base + e.tamanho, log.head());
    let lsns: Vec<_> = (e.base..log.head()).collect();
    for p in log.provar(&lsns, &e).unwrap() {
        let r = &p.registo;
        assert!(arvore::verificar_inclusao(
            &registo::resumo(&r.canonico),
            r.lsn - e.base,
            e.tamanho,
            &p.caminho,
            &e.raiz
        ));
        let lido = registo::ler(&r.canonico).unwrap();
        let (_, original) = log.read(r.lsn).unwrap().unwrap();
        let claro = match &r.abertura {
            None => lido,
            Some(a) => {
                let sal: [u8; 16] = a.sal.clone().try_into().unwrap();
                assert_eq!(
                    heraclitus_proof::hex(&registo::compromisso(&sal, &a.canonico)),
                    lido.atributos[COMPROMISSO_ATTR]
                );
                registo::ler(&a.canonico).unwrap()
            }
        };
        assert_eq!(claro.conteudo, original.content);
        assert_eq!(claro.atributos, original.attrs);
        assert_eq!(claro.valido_de, original.valid_from);
        assert_eq!(registo::ulid(&claro.id), original.id.to_string());
    }
    e
}

#[test]
fn prova_em_cauda_selado_e_empacotado_com_e_sem_cifra() {
    for cifra in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let log = abrir(dir.path(), 4096, cifra, FsyncPolicy::Always);
        (0..60).for_each(|i| {
            log.append(ev(i)).unwrap();
        });
        let antes = conferir_tudo(&log);
        log.pack_pending(heraclitus_log::v6::PackingProfile::Balanced)
            .unwrap();
        assert_eq!(conferir_tudo(&log), antes);
        (60..90).for_each(|i| {
            log.append(ev(i)).unwrap();
        });
        let depois = conferir_tudo(&log);
        assert!(arvore::verificar_consistencia(
            antes.tamanho,
            depois.tamanho,
            &antes.raiz,
            &depois.raiz,
            &log.prova_de_consistencia(antes.tamanho, depois.tamanho)
                .unwrap()
        ));
        drop(log);
        let log = abrir(dir.path(), 4096, cifra, FsyncPolicy::Always);
        assert_eq!(conferir_tudo(&log), depois);
        // Sem os ficheiros da árvore ela refaz-se igual: é a primeira abertura de
        // uma base de uma versão anterior.
        drop(log);
        for f in ["tree.hrkt", "tree.ckpt"] {
            std::fs::remove_file(dir.path().join("log").join(f)).unwrap();
        }
        let log = abrir(dir.path(), 4096, cifra, FsyncPolicy::Always);
        assert_eq!(conferir_tudo(&log), depois);
    }
}

#[test]
fn destruir_a_chave_nao_mexe_na_prova_e_fecha_o_conteudo() {
    let dir = tempfile::tempdir().unwrap();
    let ks = KeyStore::open(dir.path().join("chaves")).unwrap();
    let log = V6Log::open_with_keystore(
        dir.path().join("log"),
        1 << 20,
        FsyncPolicy::Always,
        Some(ks.clone()),
    )
    .unwrap();
    (0..6).for_each(|i| {
        log.append(ev(i)).unwrap();
    });
    let e = log.estado_duravel().unwrap();
    let antes = log.provar(&[0], &e).unwrap().remove(0);
    assert!(antes.registo.abertura.is_some());
    ks.shred("agente-0").unwrap();
    let depois = log.provar(&[0], &e).unwrap().remove(0);
    assert_eq!(antes.registo.canonico, depois.registo.canonico);
    assert_eq!(antes.caminho, depois.caminho);
    assert!(depois.registo.abertura.is_none());
    // Nem o sal nem o texto ficam em claro no registo.
    let sal = heraclitus_proof::hex(&antes.registo.abertura.unwrap().sal);
    let bytes = String::from_utf8_lossy(&depois.registo.canonico).into_owned();
    assert!(!bytes.contains(&sal) && !bytes.contains("doc-0") && !bytes.contains("conteúdo"));
    let (_, lido) = log.read(0).unwrap().unwrap();
    assert!(!lido.attrs.contains_key(COMPROMISSO_ATTR));
}

#[test]
fn o_estado_nunca_vai_a_frente_do_disco() {
    let dir = tempfile::tempdir().unwrap();
    let log = abrir(
        dir.path(),
        1 << 20,
        false,
        FsyncPolicy::GroupCommit {
            interval_ms: 3_600_000,
        },
    );
    (0..5).for_each(|i| {
        log.append(ev(i)).unwrap();
    });
    assert_eq!(log.estado_duravel().unwrap().tamanho, 0);
    log.persistir_ate(2).unwrap();
    // O fsync leva tudo o que já lá está.
    assert_eq!(log.estado_duravel().unwrap().tamanho, 5);
    assert!(log.persistir_ate(5).is_err());
}

#[test]
fn escritores_ao_mesmo_tempo_com_fsync_partilhado() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(abrir(dir.path(), 32 << 10, true, FsyncPolicy::Shared));
    std::thread::scope(|s| {
        for t in 0..8 {
            let log = &log;
            s.spawn(move || {
                for i in 0..60 {
                    let lsn = log.append(ev(t * 1000 + i)).unwrap();
                    assert!(log.estado_duravel().unwrap().tamanho > lsn);
                }
            });
        }
    });
    assert_eq!(conferir_tudo(&log).tamanho, 480);
}

#[test]
fn lote_inteiro_ou_nada_mesmo_cortado_em_qualquer_byte() {
    let dir = tempfile::tempdir().unwrap();
    let log = abrir(dir.path(), 1 << 20, true, FsyncPolicy::Always);
    (0..3).for_each(|i| {
        log.append(ev(i)).unwrap();
    });
    let raiz = dir.path().join("log");
    let ativo = raiz.join("segments").join(format!("{:020}.active.hrkl", 0));
    let antes = std::fs::metadata(&ativo).unwrap().len();
    let limite = std::fs::read(raiz.join("durable.hrkd")).unwrap();
    let r = log.append_lote((10..15).map(ev).collect()).unwrap();
    assert_eq!(r.iter().map(|x| x.0).collect::<Vec<_>>(), [3, 4, 5, 6, 7]);
    for (i, (lsn, _)) in r.iter().enumerate() {
        let (_, e) = log.read(*lsn).unwrap().unwrap();
        assert_eq!(posicao_no_lote(&e), Some((i + 1, 5)));
    }
    conferir_tudo(&log);
    drop(log);
    let inteiro = std::fs::read(&ativo).unwrap();
    // O corte de energia: o ficheiro acaba em qualquer ponto do lote, e o limite
    // confirmado ainda é o de antes dele.
    for fim in (antes as usize..inteiro.len())
        .step_by(37)
        .chain([inteiro.len() - 1])
    {
        std::fs::write(&ativo, &inteiro[..fim]).unwrap();
        std::fs::write(raiz.join("durable.hrkd"), &limite).unwrap();
        let log = abrir(dir.path(), 1 << 20, true, FsyncPolicy::Always);
        assert_eq!(log.head(), 3, "cortado em {fim}");
        assert_eq!(conferir_tudo(&log).tamanho, 3);
    }
    // Inteiro, fica. E um lote a meio dentro do que já estava confirmado não é
    // uma queda.
    std::fs::write(&ativo, &inteiro).unwrap();
    std::fs::write(raiz.join("durable.hrkd"), &limite).unwrap();
    drop(abrir(dir.path(), 1 << 20, true, FsyncPolicy::Always));
    let confirmado = std::fs::read(raiz.join("durable.hrkd")).unwrap();
    std::fs::write(&ativo, &inteiro[..inteiro.len() - 1]).unwrap();
    std::fs::write(raiz.join("durable.hrkd"), confirmado).unwrap();
    assert!(V6Log::open(&raiz, 1 << 20, FsyncPolicy::Always).is_err());
}

#[test]
fn lote_nao_atravessa_segmentos_e_o_reservado_nao_vaza_para_um_so() {
    let dir = tempfile::tempdir().unwrap();
    let log = abrir(dir.path(), 2048, false, FsyncPolicy::Always);
    for n in 1..8 {
        log.append_lote((0..n * 3).map(ev).collect()).unwrap();
    }
    log.selar_agora().unwrap();
    let mut abertos = std::collections::BTreeMap::new();
    for s in log.manifest().segments_v2 {
        for (_, e) in log.scan(s.first_lsn, s.first_lsn + s.record_count).unwrap() {
            let id = e.attrs[LOTE_ATTR].split('/').next().unwrap().to_string();
            assert_eq!(*abertos.entry(id).or_insert(s.segment_id), s.segment_id);
        }
    }
    assert_eq!(abertos.len(), 7);
    let r = log.append_lote(vec![ev(1)]).unwrap();
    assert!(!r[0].1.attrs.contains_key(LOTE_ATTR));
    assert!(log.append_lote(vec![]).unwrap().is_empty());
}

#[test]
fn registo_trocado_no_disco_nao_se_prova() {
    let dir = tempfile::tempdir().unwrap();
    let log = abrir(dir.path(), 1 << 20, false, FsyncPolicy::Always);
    (0..4).for_each(|i| {
        log.append(ev(i)).unwrap();
    });
    let e = log.estado_duravel().unwrap();
    let mut p = Passagem::nova(e.base);
    assert_eq!(log.conferir_com_a_arvore(&mut p, 3).unwrap(), 3);
    assert_eq!(log.conferir_com_a_arvore(&mut p, 99).unwrap(), 1);
    assert_eq!(log.conferir_com_a_arvore(&mut p, 99).unwrap(), 0);
    assert!(p.trocados().is_empty());
    assert_eq!(p.raiz(), Some(e.raiz));
    assert!(matches!(
        log.provar(&[4], &e),
        Err(HeraclitusError::Query(_))
    ));
    drop(log);
    // Quem reescreve o segmento com checksums certos não consegue refazer a
    // árvore que alguém já viu: o estado muda.
    let outro = tempfile::tempdir().unwrap();
    let falso = abrir(outro.path(), 1 << 20, false, FsyncPolicy::Always);
    for i in 0..4 {
        falso.append(ev(i)).unwrap();
    }
    assert_ne!(falso.estado_duravel().unwrap().raiz, e.raiz);
}

#[test]
fn estado_assinado_le_se_de_fora() {
    let dir = tempfile::tempdir().unwrap();
    let k = ChaveDeEstado::abrir_ou_criar(dir.path(), "heraclitusdb/teste").unwrap();
    let publica = heraclitus_proof::ChavePublica::ler(&k.publica()).unwrap();
    assert_eq!(publica.texto(), k.publica());
    let nota = k
        .assinar_estado(7, &[9; 32], 2, "2026-01-02T03:04:05Z")
        .unwrap();
    let e = Estado::abrir(&nota, &publica).unwrap();
    assert_eq!((e.tamanho, e.raiz, e.base_lsn), (7, [9; 32], 2));
    assert_eq!(e.hora, "2026-01-02T03:04:05Z");
    assert!(Estado::abrir(&nota.replace("\n7\n", "\n8\n"), &publica).is_err());
}
