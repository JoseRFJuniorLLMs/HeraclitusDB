//! Cópia com o banco a gravar, incremental, chaves à parte e apagamentos que
//! sobrevivem ao restauro.

use heraclitus_cli::backup::{chaves, conferir, criar, restaurar, Chaves};
use heraclitus_core::{Episode, EventKind, FsyncPolicy};
use heraclitus_crypto::assinatura::ChaveDeEstado;
use heraclitus_crypto::KeyStore;
use heraclitus_log::v6::{GcRunOptions, PackingProfile, V6Log};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

fn ev(agente: &str, i: u64) -> Episode {
    let mut e = Episode::new(
        agente,
        EventKind::Observation,
        format!("conteúdo fictício {i} {}", "x".repeat(200)).into_bytes(),
    );
    e.attrs.insert("n".into(), i.to_string());
    e
}

fn copias(em: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(em)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v
}

/// Bytes no disco, contando uma vez cada ficheiro que as cópias partilham.
#[cfg(unix)]
fn ocupado(dir: &Path, vistos: &mut std::collections::BTreeSet<u64>) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let m = p.metadata().unwrap();
        if m.is_dir() {
            n += ocupado(&p, vistos);
        } else if vistos.insert(m.ino()) {
            n += m.len();
        }
    }
    n
}

/// Quatro escritores, selagens a cada 32 KiB, empacotamento e recolha de lixo sem
/// tolerância, e cópias umas atrás das outras. Cada uma tem de abrir, conferir e
/// trazer tudo o que já estava confirmado quando começou.
#[test]
fn copias_seguidas_com_o_banco_a_gravar() {
    let base = tempfile::tempdir().unwrap();
    let dados = base.path().join("dados");
    let destino = base.path().join("copias");
    let log = Arc::new(V6Log::open(dados.join("log"), 32 << 10, FsyncPolicy::Shared).unwrap());
    let fim = Arc::new(AtomicBool::new(false));
    let confirmado = Arc::new(AtomicU64::new(0));
    let mut fios = Vec::new();
    for t in 0..4u64 {
        let (log, fim, confirmado) = (log.clone(), fim.clone(), confirmado.clone());
        fios.push(std::thread::spawn(move || {
            for i in 0.. {
                if fim.load(Ordering::Relaxed) {
                    break;
                }
                let lsn = log.append(ev("a", t * 1_000_000 + i)).unwrap();
                confirmado.fetch_max(lsn + 1, Ordering::SeqCst);
            }
        }));
    }
    let (l, f) = (log.clone(), fim.clone());
    fios.push(std::thread::spawn(move || {
        while !f.load(Ordering::Relaxed) {
            l.pack_pending(PackingProfile::Fast).unwrap();
            for s in l.manifest().segments_v2 {
                let mut r = s.retention;
                r.gc_grace_seconds = 0;
                r.min_verified_copies = 0;
                l.set_retention(s.segment_id, r).unwrap();
            }
            l.collect_garbage(GcRunOptions {
                keep_manifests: 1,
                ..Default::default()
            })
            .unwrap();
        }
    }));

    let mut garantidos = Vec::new();
    for i in 0..12 {
        std::thread::sleep(std::time::Duration::from_millis(60));
        garantidos.push(confirmado.load(Ordering::SeqCst));
        criar(&dados, &destino, i % 3 != 0).unwrap_or_else(|e| panic!("cópia {i}: {e}"));
        // O nome tem a resolução do segundo.
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
    fim.store(true, Ordering::Relaxed);
    fios.into_iter().for_each(|f| f.join().unwrap());

    let feitas = copias(&destino);
    assert_eq!(feitas.len(), garantidos.len());
    for (i, (copia, garantido)) in feitas.iter().zip(garantidos).enumerate() {
        conferir(copia).unwrap_or_else(|e| panic!("cópia {i}: {e}"));
        let r = base.path().join(format!("r{i}"));
        restaurar(copia, &r, &Chaves::default(), None).unwrap();
        let aqui = V6Log::open(r.join("log"), 32 << 10, FsyncPolicy::Always).unwrap();
        assert!(aqui.head() >= garantido, "{} < {garantido}", aqui.head());
        // São os mesmos registos, e não só o mesmo número.
        let e = aqui.estado_duravel().unwrap();
        assert_eq!(e.raiz, log.raiz_com(e.tamanho).unwrap(), "cópia {i}");
        drop(aqui);
        std::fs::remove_dir_all(r).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_incremental_so_ocupa_a_diferenca_e_nao_depende_da_anterior() {
    let base = tempfile::tempdir().unwrap();
    let dados = base.path().join("dados");
    let destino = base.path().join("copias");
    let log = V6Log::open(dados.join("log"), 64 << 10, FsyncPolicy::Shared).unwrap();
    (0..3000).for_each(|i| {
        log.append(ev("a", i)).unwrap();
    });
    // Sem anterior, sai completa.
    assert!(criar(&dados, &destino, true).unwrap().contains("completa"));
    (0..50).for_each(|i| {
        log.append(ev("a", i)).unwrap();
    });
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let texto = criar(&dados, &destino, true).unwrap();
    assert!(texto.contains("incremental sobre"), "{texto}");
    let v = copias(&destino);
    #[cfg(unix)]
    {
        let mut vistos = Default::default();
        let primeira = ocupado(&v[0], &mut vistos);
        let segunda = ocupado(&v[1], &mut vistos);
        assert!(segunda * 5 < primeira, "{segunda} de {primeira}");
    }
    std::fs::remove_dir_all(&v[0]).unwrap();
    conferir(&v[1]).unwrap();
    let r = base.path().join("r");
    restaurar(&v[1], &r, &Chaves::default(), None).unwrap();
    assert_eq!(
        V6Log::open(r.join("log"), 1 << 20, FsyncPolicy::Always)
            .unwrap()
            .head(),
        3050
    );

    // Uma cópia de outra base não serve de anterior.
    let outra = base.path().join("outra");
    let log = V6Log::open(outra.join("log"), 1 << 10, FsyncPolicy::Shared).unwrap();
    (0..20).for_each(|i| {
        log.append(ev("b", i)).unwrap();
    });
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(criar(&outra, &destino, true).unwrap().contains("completa"));
}

fn ler(base: &Path, lsn: u64) -> String {
    let ks = KeyStore::open(base.join("keys")).unwrap();
    let log = V6Log::open_with_keystore(base.join("log"), 1 << 20, FsyncPolicy::Always, Some(ks))
        .unwrap();
    let (_, e) = log.read(lsn).unwrap().unwrap();
    String::from_utf8_lossy(&e.content).into_owned()
}

#[test]
fn quem_foi_apagado_continua_apagado_depois_do_restauro() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    let dados = p("dados");
    let ks = KeyStore::open(dados.join("keys")).unwrap();
    let log = V6Log::open_with_keystore(
        dados.join("log"),
        1 << 20,
        FsyncPolicy::Always,
        Some(ks.clone()),
    )
    .unwrap();
    for (i, quem) in ["ana", "bia", "caio"].iter().enumerate() {
        log.append(ev(quem, i as u64)).unwrap();
    }
    let apagar = |quem: &str| {
        assert!(ks.shred(quem).unwrap());
        let mut r = Episode::new(
            "heraclitus-privacy",
            EventKind::Custom("PrivacyErasureReceipt".into()),
            b"x".to_vec(),
        );
        let h = blake3::hash(quem.as_bytes()).to_hex().to_string();
        r.attrs.insert("subject_key_hash".into(), h);
        log.append(r).unwrap();
    };
    // Um apagamento antigo, já nas duas cópias.
    log.append(ev("zeca", 3)).unwrap();
    apagar("zeca");
    // As chaves copiam-se primeiro; a Ana é apagada antes da cópia dos dados e a
    // Bia depois.
    chaves(&dados, &p("cofre")).unwrap();
    let cofre = copias(&p("cofre")).remove(0);
    apagar("ana");
    criar(&dados, &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);
    apagar("bia");
    log.append(ev("bia", 9)).unwrap();

    // Juntar as duas metades é recusado, nos dois sentidos.
    assert!(chaves(&dados, &p("copias"))
        .unwrap_err()
        .contains("mesmo sítio"));
    assert!(criar(&dados, &p("cofre"), false)
        .unwrap_err()
        .contains("mesmo sítio"));

    let com = |apagamentos: Vec<PathBuf>, aceitar_antigas| Chaves {
        copia: Some(cofre.clone()),
        apagamentos,
        aceitar_antigas,
    };
    let e = restaurar(&copia, &p("r0"), &com(vec![], false), None).unwrap_err();
    assert!(e.contains("voltariam a ler-se"), "{e}");
    assert!(!p("r0").exists());

    // Aceitando as antigas, a Bia volta, e foi dito. A Ana não: o log sabe dela.
    let t = restaurar(&copia, &p("r1"), &com(vec![], true), None).unwrap();
    assert!(t.contains("1 de titulares já apagados"), "{t}");
    assert_eq!(ler(&p("r1"), 0), "[shredded]");
    assert!(ler(&p("r1"), 1).contains("fictício 1"));
    // Com a pasta de chaves de hoje, nem a Ana nem a Bia; o Caio lê-se.
    let t = restaurar(
        &copia,
        &p("r2"),
        &com(vec![dados.join("keys")], false),
        None,
    )
    .unwrap();
    assert!(t.contains("2 de titulares já apagados"), "{t}");
    assert_eq!(ler(&p("r2"), 0), "[shredded]");
    assert_eq!(ler(&p("r2"), 1), "[shredded]");
    assert!(ler(&p("r2"), 2).contains("fictício 2"));
    // A cópia das chaves guardada não foi tocada.
    assert_eq!(
        copias(&cofre.join("data/keys"))
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "shredded"))
            .count(),
        1
    );
}

/// Uma cópia e um restauro não abrem a outras contas do servidor o que a base fechava.
#[cfg(unix)]
#[test]
fn o_restauro_guarda_as_chaves_so_para_o_dono() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    let dados = p("dados");
    let ks = KeyStore::open(dados.join("keys")).unwrap();
    ChaveDeEstado::abrir_ou_criar(&dados.join("signing"), "heraclitusdb/teste").unwrap();
    let log = V6Log::open_with_keystore(
        dados.join("log"),
        1 << 20,
        FsyncPolicy::Always,
        Some(ks.clone()),
    )
    .unwrap();
    log.append(ev("ana", 0)).unwrap();
    chaves(&dados, &p("cofre")).unwrap();
    criar(&dados, &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);
    let com = Chaves {
        copia: Some(copias(&p("cofre")).remove(0)),
        aceitar_antigas: true,
        ..Default::default()
    };
    restaurar(&copia, &p("r"), &com, None).unwrap();

    let modo = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(modo(&copia), 0o700);
    assert_eq!(modo(&p("r")), 0o700);
    for pasta in ["keys", "signing"] {
        let pasta = p("r").join(pasta);
        assert_eq!(modo(&pasta), 0o700, "{}", pasta.display());
        let ficheiros = copias(&pasta);
        assert!(!ficheiros.is_empty());
        for f in ficheiros {
            assert_eq!(modo(&f), 0o600, "{}", f.display());
        }
    }
    assert!(ler(&p("r"), 0).contains("fictício 0"));
}

/// O recibo do primeiro apagamento é escrito com uma chave que ainda não existia
/// quando se copiaram as chaves.
#[test]
fn chaves_mais_velhas_do_que_o_primeiro_apagamento() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    let ks = KeyStore::open(p("d/keys")).unwrap();
    let log = V6Log::open_with_keystore(p("d/log"), 1 << 20, FsyncPolicy::Always, Some(ks.clone()))
        .unwrap();
    log.append(ev("ana", 0)).unwrap();
    chaves(&p("d"), &p("cofre")).unwrap();
    ks.shred("ana").unwrap();
    let kind = EventKind::Custom("PrivacyErasureReceipt".into());
    log.append(Episode::new("heraclitus-privacy", kind, b"x".to_vec()))
        .unwrap();
    criar(&p("d"), &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);
    let mut c = Chaves {
        copia: Some(copias(&p("cofre")).remove(0)),
        apagamentos: vec![],
        aceitar_antigas: true,
    };
    let t = restaurar(&copia, &p("r1"), &c, None).unwrap();
    assert!(t.contains("ATENÇÃO: a base registrou 1 apagamentos"), "{t}");
    c.apagamentos.push(p("d"));
    let t = restaurar(&copia, &p("r2"), &c, None).unwrap();
    assert!(!t.contains("ATENÇÃO"), "{t}");
    assert_eq!(ler(&p("r2"), 0), "[shredded]");
}

#[test]
fn a_copia_tem_de_conter_o_estado_que_alguem_guardou() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    let log = V6Log::open(p("d").join("log"), 1 << 20, FsyncPolicy::Always).unwrap();
    let k = ChaveDeEstado::abrir_ou_criar(&p("d").join("signing"), "heraclitusdb/teste").unwrap();
    let assinar = |ficheiro: &str| {
        let e = log.estado_duravel().unwrap();
        let nota = k
            .assinar_estado(e.tamanho, &e.raiz, e.base, "2026-01-01T00:00:00Z")
            .unwrap();
        std::fs::write(p(ficheiro), nota).unwrap();
    };
    (0..5).for_each(|i| {
        log.append(ev("a", i)).unwrap();
    });
    assinar("antes");
    log.append(ev("a", 5)).unwrap();
    criar(&p("d"), &p("copias"), false).unwrap();
    log.append(ev("a", 6)).unwrap();
    assinar("depois");
    let copia = copias(&p("copias")).remove(0);
    assert!(!copia.join("data/signing").exists());
    let chave = k.publica();
    let r = |para: &str, estado: &str| {
        restaurar(
            &copia,
            &p(para),
            &Chaves::default(),
            Some((&p(estado), &chave)),
        )
    };
    let t = r("r1", "antes").unwrap();
    assert!(t.contains("os 5 registros dele são estes"), "{t}");
    assert!(r("r2", "depois").unwrap_err().contains("é anterior a ele"));
}

/// Um segmento que o disco estragou volta a partir de uma cópia de segurança, mesmo com
/// a cifra ligada e a cópia feita antes de se gravar mais.
#[test]
fn reparar_com_uma_copia_de_seguranca() {
    let base = tempfile::tempdir().unwrap();
    let (dados, destino) = (base.path().join("dados"), base.path().join("copias"));
    let ks = KeyStore::open(dados.join("keys")).unwrap();
    let abrir = || {
        V6Log::open_with_keystore(
            dados.join("log"),
            16 << 10,
            FsyncPolicy::Always,
            Some(ks.clone()),
        )
    };
    let log = abrir().unwrap();
    for i in 0..200 {
        log.append(ev("a", i)).unwrap();
    }
    log.pack_pending(PackingProfile::Balanced).unwrap();
    criar(&dados, &destino, false).unwrap();
    for i in 200..260 {
        log.append(ev("a", i)).unwrap();
    }
    let certo = log.registos_brutos(0, 260).unwrap();
    let segmento = log.manifest().segments_v2[1].clone();
    drop(log);
    for g in &segmento.generations {
        let f = dados.join("log").join(&g.location);
        let mut b = std::fs::read(&f).unwrap();
        let fim = b.len() - 1;
        b[fim] ^= 1;
        b[fim / 2] ^= 1;
        std::fs::write(&f, b).unwrap();
    }
    assert!(abrir().is_err());
    let e = heraclitus_cli::reparar(&dados, &[])
        .unwrap_err()
        .to_string();
    assert!(e.contains("POR REPARAR"), "{e}");
    let copia = copias(&destino);
    let r = heraclitus_cli::reparar(&dados, &copia).unwrap();
    assert!(r.contains("reparado"), "{r}");
    let r = heraclitus_cli::reparar(&dados, &copia).unwrap();
    assert!(r.contains("nenhum"), "{r}");
    assert_eq!(abrir().unwrap().registos_brutos(0, 260).unwrap(), certo);
}
