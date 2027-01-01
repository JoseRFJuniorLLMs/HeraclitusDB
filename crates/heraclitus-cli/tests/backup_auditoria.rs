//! Auditoria recursiva 2027-01-01, achado alto #10 (backup/restore/migração):
//! reprodução de cada sub-achado antes da correção.

use heraclitus_cli::backup::{chaves, conferir, criar, restaurar, Chaves};
use heraclitus_core::{Episode, EventKind, FsyncPolicy};
use heraclitus_crypto::KeyStore;
use heraclitus_log::v6::V6Log;
use heraclitus_log::Log;
use std::path::{Path, PathBuf};

fn ev(agente: &str, i: u64) -> Episode {
    Episode::new(
        agente,
        EventKind::Observation,
        format!("conteúdo fictício {i}").into_bytes(),
    )
}

fn copias(em: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(em)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v
}

fn base_v6(dados: &Path, n: u64) {
    let log = V6Log::open(dados.join("log"), 1 << 20, FsyncPolicy::Always).unwrap();
    for i in 0..n {
        log.append(ev("a", i)).unwrap();
    }
}

fn adulterar_manifesto(copia: &Path, campo: &str, valor: serde_json::Value) {
    let caminho = copia.join("manifest.json");
    let mut m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&caminho).unwrap()).unwrap();
    m[campo] = valor;
    std::fs::write(&caminho, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
}

/// `head_lsn=0` no manifesto fazia `conferir` saltar a verificação do log
/// inteiro ("a base ainda não tinha registros"), mesmo com registos lá
/// dentro — e um head inventado também não era confrontado com o log.
#[test]
fn head_lsn_adulterado_nao_salta_a_verificacao_do_log() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    base_v6(&p("dados"), 5);
    criar(&p("dados"), &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);
    conferir(&copia).unwrap();

    adulterar_manifesto(&copia, "head_lsn", serde_json::json!(0));
    let e = conferir(&copia).unwrap_err();
    assert!(e.contains("head"), "head_lsn=0 passou: {e}");

    adulterar_manifesto(&copia, "head_lsn", serde_json::json!(999));
    let e = conferir(&copia).unwrap_err();
    assert!(e.contains("head"), "head_lsn=999 passou: {e}");

    // E o restauro, que confere primeiro, também recusa.
    adulterar_manifesto(&copia, "head_lsn", serde_json::json!(0));
    assert!(restaurar(&copia, &p("r"), &Chaves::default(), None).is_err());
    assert!(!p("r").exists());
}

/// Um restauro que falha a meio deixava a pasta `<destino>.restauro` com
/// estado parcial, e a repetição esbarrava nela para sempre.
#[test]
fn restauro_que_falha_nao_deixa_estado_parcial_nem_encrava() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    base_v6(&p("dados"), 3);
    criar(&p("dados"), &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);

    // Estado assinado ilegível: falha já depois de copiar para o provisório.
    std::fs::write(p("estado"), "isto nao e um estado assinado").unwrap();
    let chave = "heraclitusdb/teste:AAAA";
    let e = restaurar(
        &copia,
        &p("r"),
        &Chaves::default(),
        Some((&p("estado"), chave)),
    )
    .unwrap_err();
    assert!(!p("r").exists(), "{e}");
    assert!(
        !p("r.restauro").exists(),
        "ficou estado parcial em r.restauro"
    );
    // Repetir sem o estado tem de funcionar.
    restaurar(&copia, &p("r"), &Chaves::default(), None).unwrap();
}

/// Numa base legada (v1–v5), o restauro não varria os recibos de apagamento
/// do próprio log: com uma cópia de chaves anterior ao apagamento, o titular
/// voltava a ler-se mesmo com o recibo dentro da cópia dos dados.
#[test]
fn apagamento_legado_sobrevive_ao_restauro() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    let dados = p("dados");
    let ks = KeyStore::open(dados.join("keys")).unwrap();
    {
        let log = Log::open_with_keystore(
            dados.join("log"),
            1 << 20,
            FsyncPolicy::Always,
            Some(ks.clone()),
        )
        .unwrap();
        log.append(ev("ana", 0)).unwrap();
        log.append(ev("bia", 1)).unwrap();
        // A chave do agente de privacidade já existe (um apagamento anterior),
        // para o recibo ser legível com a cópia antiga das chaves.
        log.append(ev("heraclitus-privacy", 2)).unwrap();
    }
    // Chaves copiadas ANTES do apagamento da Ana.
    chaves(&dados, &p("cofre")).unwrap();
    let cofre = copias(&p("cofre")).remove(0);
    {
        let log = Log::open_with_keystore(
            dados.join("log"),
            1 << 20,
            FsyncPolicy::Always,
            Some(ks.clone()),
        )
        .unwrap();
        assert!(ks.shred("ana").unwrap());
        let mut r = Episode::new(
            "heraclitus-privacy",
            EventKind::Custom("PrivacyErasureReceipt".into()),
            b"x".to_vec(),
        );
        r.attrs.insert(
            "subject_key_hash".into(),
            blake3::hash(b"ana").to_hex().to_string(),
        );
        log.append(r).unwrap();
    }
    criar(&dados, &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);

    let c = Chaves {
        copia: Some(cofre),
        apagamentos: vec![],
        aceitar_antigas: true,
    };
    let t = restaurar(&copia, &p("r"), &c, None).unwrap();
    assert!(
        t.contains("1 de titulares já apagados"),
        "recibo legado ignorado: {t}"
    );
    let ks2 = KeyStore::open(p("r/keys")).unwrap();
    let log = Log::open_with_keystore(p("r/log"), 1 << 20, FsyncPolicy::Always, Some(ks2)).unwrap();
    let lote = log.scan_capped(0, log.head(), 10).unwrap();
    assert_eq!(lote[0].1.content, b"[shredded]", "a Ana ressuscitou");
    assert!(String::from_utf8_lossy(&lote[1].1.content).contains("fictício 1"));
}

/// O manifesto não é assinado: trocar o log inteiro pelo de outra base e
/// recalcular os sha256 do manifesto passa na conferência. A mitigação
/// existente é o `--state` assinado no restauro; assinar o manifesto é
/// decisão de desenho (custódia da chave de verificação) — provado-pendente.
#[test]
#[ignore = "provado-pendente: manifesto sem assinatura (auditoria 2027-01-01 #10)"]
fn manifesto_trocado_com_hashes_recalculados_passa() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    base_v6(&p("dados"), 3);
    criar(&p("dados"), &p("copias"), false).unwrap();
    let copia = copias(&p("copias")).remove(0);

    // Outra base, outro histórico.
    base_v6(&p("outra"), 7);
    criar(&p("outra"), &p("copias2"), false).unwrap();
    let outra = copias(&p("copias2")).remove(0);

    // Substitui o payload e recalcula o manifesto a partir do da outra.
    std::fs::remove_dir_all(copia.join("data")).unwrap();
    copiar_pasta(&outra.join("data"), &copia.join("data"));
    std::fs::copy(outra.join("manifest.json"), copia.join("manifest.json")).unwrap();

    // Sem assinatura nem âncora externa, isto confere — é o defeito.
    conferir(&copia).unwrap();
}

fn copiar_pasta(de: &Path, para: &Path) {
    std::fs::create_dir_all(para).unwrap();
    for e in std::fs::read_dir(de).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copiar_pasta(&e.path(), &para.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), para.join(e.file_name())).unwrap();
        }
    }
}

/// A incremental liga (hardlink) os segmentos selados da cópia anterior sem
/// reler os bytes: corrupção posterior na anterior é herdada em silêncio, e
/// `criar` não confere a incremental. Corrigir é reler/hashar o que se liga
/// (anula o ganho de tempo da incremental) ou conferir a anterior — decisão
/// do Júnior; o aviso "confira de vez em quando" já sai no output.
#[test]
#[ignore = "provado-pendente: incremental herda corrupção via hardlink (auditoria 2027-01-01 #10)"]
fn incremental_herda_corrupcao_da_anterior_sem_avisar() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    // Segmentos pequenos para haver selados que a incremental ligue.
    let log = V6Log::open(p("dados/log"), 8 << 10, FsyncPolicy::Always).unwrap();
    for i in 0..200u64 {
        let mut e = ev("a", i);
        e.content = vec![b'x'; 500];
        log.append(e).unwrap();
    }
    drop(log);
    criar(&p("dados"), &p("copias"), false).unwrap();
    let primeira = copias(&p("copias")).remove(0);

    // Uma incremental para descobrir que ficheiros são ligados (mesmo inode).
    std::thread::sleep(std::time::Duration::from_millis(1100));
    criar(&p("dados"), &p("copias"), true).unwrap();
    let segunda = copias(&p("copias")).remove(1);
    #[cfg(unix)]
    let alvo = {
        use std::os::unix::fs::MetadataExt;
        let mut alvo = None;
        for e in std::fs::read_dir(primeira.join("data/log/segments")).unwrap() {
            let caminho = e.unwrap().path();
            let gemeo = segunda
                .join("data/log/segments")
                .join(caminho.file_name().unwrap());
            if gemeo.exists()
                && caminho.metadata().unwrap().ino() == gemeo.metadata().unwrap().ino()
                && caminho.metadata().unwrap().len() > 1024
            {
                alvo = Some(caminho);
                break;
            }
        }
        alvo.expect("ficheiro ligado entre cópias")
    };
    #[cfg(not(unix))]
    let alvo = primeira.join("data/log/segments");
    std::fs::remove_dir_all(&segunda).unwrap();

    // Corrompe esse ficheiro na primeira cópia, mesmo tamanho.
    let mut bytes = std::fs::read(&alvo).unwrap();
    bytes[512] ^= 0xFF;
    std::fs::write(&alvo, &bytes).unwrap();
    assert!(
        conferir(&primeira).is_err(),
        "a corrupção tem de ser visível"
    );

    std::thread::sleep(std::time::Duration::from_millis(1100));
    criar(&p("dados"), &p("copias"), true).unwrap();
    let terceira = copias(&p("copias")).remove(1);
    // É o defeito: criou em silêncio uma cópia que não confere.
    assert!(conferir(&terceira).is_err());
}

/// `migrate_encrypt` fixa o head e copia até lá. Com um escritor legado
/// aberto, a trava do log recusa a migração — appends posteriores não são
/// omitidos em silêncio, a operação nem arranca.
#[test]
fn migrate_encrypt_com_escritor_aberto_e_recusado_pela_trava() {
    let base = tempfile::tempdir().unwrap();
    let p = |s: &str| base.path().join(s);
    let log = Log::open(p("dados/log"), 1 << 20, FsyncPolicy::Always).unwrap();
    log.append(ev("a", 0)).unwrap();
    let e = heraclitus_cli::migrate_encrypt(&p("dados"), &p("destino")).unwrap_err();
    assert!(
        e.to_string().contains("já está aberto"),
        "erro inesperado: {e}"
    );
    drop(log);
    let t = heraclitus_cli::migrate_encrypt(&p("dados"), &p("destino")).unwrap();
    assert!(t.contains("1 evento"), "{t}");
}
