//! Comprovante, estado assinado, lote e condição pela rede, conferidos pelo
//! conferidor independente.

mod comum;

use comum::{cred, Servidor};
use heraclitus_client::{AppendOptions, Expect};
use heraclitus_core::{AccessRole, AccessScope, FsyncPolicy, HeraclitusConfig};
use heraclitus_proof::{avancar, conferir, ChavePublica, Conteudo, Erro};
use std::path::Path;
use tonic::Code;

fn chave(dir: &Path) -> ChavePublica {
    ChavePublica::ler(&std::fs::read_to_string(dir.join("data/signing/state.pub")).unwrap())
        .unwrap()
}

fn doc(id: &str, ultimo: Option<Option<u64>>) -> AppendOptions {
    AppendOptions {
        kind: "Versao".into(),
        attrs: [("doc_id".to_string(), id.to_string())].into(),
        expect: ultimo.map(|u| Expect::document(id, u)),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn comprovante_na_hora_com_e_sem_cifra() {
    for (cifra, fsync) in [
        (false, FsyncPolicy::Shared),
        (true, FsyncPolicy::Always),
        // Mesmo sem fsync por gravação, o comprovante espera pelo disco.
        (
            true,
            FsyncPolicy::GroupCommit {
                interval_ms: 60_000,
            },
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let s = Servidor::em(
            dir.path(),
            HeraclitusConfig {
                encryption_at_rest: cifra,
                fsync,
                ..Default::default()
            },
        )
        .await;
        let mut c = s.cliente().await;
        let k = chave(dir.path());
        for i in 0..20 {
            let texto = format!("ofício {i}");
            let r = c
                .append_with_result(
                    "protocolo",
                    texto.as_bytes(),
                    AppendOptions {
                        receipt: true,
                        valid_from: "2026-03-10".into(),
                        valid_to: "2026-03-11T00:00:00-03:00".into(),
                        ..doc("d-1", None)
                    },
                )
                .await
                .unwrap();
            let (estado, registos) = conferir(&r.receipt.unwrap(), &k).unwrap();
            assert!(estado.tamanho > r.lsn);
            let [c] = &registos[..] else { panic!() };
            assert_eq!(matches!(c.conteudo, Conteudo::Aberto(_)), cifra);
            let claro = c.legivel().unwrap();
            assert_eq!(claro.conteudo, texto.as_bytes());
            assert_eq!(claro.atributos["doc_id"], "d-1");
            assert_eq!(claro.valido_de, Some(1_773_100_800_000));
            assert_eq!(claro.valido_ate, Some(1_773_198_000_000));
            assert_eq!(heraclitus_proof::registo::ulid(&c.registo.id), r.event_id);
        }
        // Sem pedir, não vem; e pede-se depois.
        let r = c
            .append_with_result("protocolo", b"x", Default::default())
            .await
            .unwrap();
        assert_eq!(r.receipt, None);
        let p = c.prove(&[3, r.lsn, 0]).await.unwrap();
        assert_eq!(conferir(&p, &k).unwrap().1.len(), 3);
        assert_eq!(
            c.prove(&[r.lsn, 9999]).await.unwrap_err().code(),
            Code::InvalidArgument
        );
        assert!(c.prove(&[]).await.is_err());
        s.parar().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn quem_guarda_o_estado_percebe_se_o_historico_mudou() {
    let dir = tempfile::tempdir().unwrap();
    let gravar = |s: Servidor, n: u32, v: &'static str| async move {
        let mut c = s.cliente().await;
        for i in 0..n {
            c.append("a", format!("{v}{i}").as_bytes(), Default::default())
                .await
                .unwrap();
        }
        (c, s)
    };
    let s = Servidor::em(dir.path(), Default::default()).await;
    let k = chave(dir.path());
    let (mut c, s) = gravar(s, 5, "a").await;
    let inicio = avancar(&k, None, &c.signed_state(0).await.unwrap()).unwrap();
    assert_eq!(inicio.estado.tamanho, 5);
    let (mut c, s) = gravar(s, 7, "b").await;
    let meio = avancar(&k, Some(&inicio), &c.signed_state(5).await.unwrap()).unwrap();
    assert_eq!(meio.estado.tamanho, 12);
    s.parar().await;

    // Depois de reiniciar e de trocar a chave, continua a ser a mesma história.
    let nome = k.nome.clone();
    let (antiga, _) = heraclitus_crypto_trocar(&dir.path().join("data/signing"), &nome);
    assert_eq!(antiga, k.texto());
    let s = Servidor::em(dir.path(), Default::default()).await;
    let (mut c, s) = gravar(s, 1, "c").await;
    let resposta = c.signed_state(12).await.unwrap();
    let agora = avancar(&k, Some(&meio), &resposta).unwrap();
    assert_eq!(agora.estado.tamanho, 13);
    assert_ne!(agora.chave.texto(), k.texto());
    assert_eq!(agora.chave, chave(dir.path()));
    // Uma prova pedida para outro ponto de partida não serve.
    assert!(avancar(&k, Some(&inicio), &resposta).is_err());
    s.parar().await;

    // Alguém com acesso à máquina refaz a base do zero, com a mesma chave e o
    // mesmo identificador: menos registos, os mesmos, ou mais.
    let segmentos = dir.path().join("data/log");
    for (n, esperado) in [
        (3, Erro::Encolheu { de: 13, para: 3 }),
        (13, Erro::Reescrito { tamanho: 13 }),
        (20, Erro::Reescrito { tamanho: 13 }),
    ] {
        refazer(&segmentos, n);
        let s = Servidor::em(dir.path(), Default::default()).await;
        let r = s.cliente().await.signed_state(13).await.unwrap();
        assert_eq!(avancar(&k, Some(&agora), &r).unwrap_err(), esperado);
        s.parar().await;
    }
}

fn heraclitus_crypto_trocar(dir: &Path, nome: &str) -> (String, String) {
    heraclitus_crypto::assinatura::ChaveDeEstado::trocar(dir, nome, "2026-01-01T00:00:00Z").unwrap()
}

/// Troca os registos todos mantendo o identificador da base: guarda o catálogo e
/// substitui o resto por um log novo com esse identificador.
fn refazer(log: &Path, n: u32) {
    use heraclitus_log::v6::V6Log;
    let ns = V6Log::open(log, 1 << 20, FsyncPolicy::Always)
        .unwrap()
        .manifest()
        .storage_namespace_id;
    std::fs::remove_dir_all(log).unwrap();
    std::fs::create_dir_all(log.join("segments")).unwrap();
    heraclitus_log::v6::RawSegmentWriter::create(
        &log.join("segments/00000000000000000000.active.hrkl"),
        heraclitus_log::v6::SegmentInit {
            segment_id: 0,
            created_hlc: 1,
            first_lsn: 0,
            writer_epoch: 1,
            storage_namespace_id: ns,
        },
    )
    .unwrap();
    let novo = V6Log::open(log, 1 << 20, FsyncPolicy::Always).unwrap();
    assert_eq!(novo.manifest().storage_namespace_id, ns);
    for i in 0..n {
        novo.append(heraclitus_core::Episode::new(
            "a",
            heraclitus_core::EventKind::Observation,
            format!("falso {i}").into_bytes(),
        ))
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn gravacao_com_condicao() {
    let dir = tempfile::tempdir().unwrap();
    let s = Servidor::em(dir.path(), Default::default()).await;
    let mut c = s.cliente().await;
    let v1 = c.append("a", b"v1", doc("d", Some(None))).await.unwrap();
    // Já existe.
    let e = c
        .append("a", b"v1", doc("d", Some(None)))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert!(e.message().contains(&format!("LSN {v1}")), "{e}");
    let v2 = c
        .append("a", b"v2", doc("d", Some(Some(v1))))
        .await
        .unwrap();
    let e = c
        .append("a", b"v2'", doc("d", Some(Some(v1))))
        .await
        .unwrap_err();
    assert!(e.message().contains(&format!("LSN {v2}")), "{e}");
    // Um valor que o índice não guarda não se finge que se conferiu.
    for valor in ["", " d", "true"] {
        let e = c
            .append("a", b"x", doc(valor, Some(None)))
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::InvalidArgument, "{valor:?}");
    }
    // Um reenvio devolve o original em vez de falhar na condição que ele próprio
    // fez mudar.
    let envio = || AppendOptions {
        idempotency_key: "k-1".into(),
        ..doc("e", Some(None))
    };
    let r1 = c.append_with_result("a", b"e", envio()).await.unwrap();
    let r2 = c.append_with_result("a", b"e", envio()).await.unwrap();
    assert!(!r1.deduplicated && r2.deduplicated && r1.lsn == r2.lsn);

    // Trinta ao mesmo tempo contra a mesma versão: ganha um.
    let tarefas: Vec<_> = (0..30)
        .map(|i| {
            let mut c = c.clone();
            tokio::spawn(async move {
                c.append("a", format!("{i}").as_bytes(), doc("d", Some(Some(v2))))
                    .await
            })
        })
        .collect();
    let mut ganharam = 0;
    for t in tarefas {
        match t.await.unwrap() {
            Ok(_) => ganharam += 1,
            Err(e) => assert_eq!(e.code(), Code::FailedPrecondition, "{e}"),
        }
    }
    assert_eq!(ganharam, 1);

    // Um contador só com condições, com gravações soltas pelo meio: nenhuma
    // actualização se perde.
    let tarefas: Vec<_> = (0..6)
        .map(|_| {
            let mut c = c.clone();
            tokio::spawn(async move {
                let mut feitos = 0;
                while feitos < 10 {
                    c.append("ruido", b"r", Default::default()).await.unwrap();
                    let v = c
                        .query(r#"MATCH (n) WHERE n.doc_id = "conta" RETURN n"#)
                        .await
                        .unwrap();
                    let ultimo = v
                        .as_array()
                        .unwrap()
                        .iter()
                        .max_by_key(|n| n["lsn"].as_u64())
                        .cloned();
                    let valor: u64 = ultimo
                        .as_ref()
                        .map_or(0, |n| n["content"].as_str().unwrap().parse().unwrap());
                    let lsn = ultimo.and_then(|n| n["lsn"].as_u64());
                    let novo = (valor + 1).to_string();
                    if c.append("a", novo.as_bytes(), doc("conta", Some(lsn)))
                        .await
                        .is_ok()
                    {
                        feitos += 1;
                    }
                }
            })
        })
        .collect();
    for t in tarefas {
        t.await.unwrap();
    }
    let v = c
        .query(r#"MATCH (n) WHERE n.doc_id = "conta" RETURN n LIMIT 1000"#)
        .await
        .unwrap();
    assert_eq!(v.as_array().unwrap().len(), 60);
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lote_todo_ou_nada() {
    let dir = tempfile::tempdir().unwrap();
    let s = Servidor::em(dir.path(), Default::default()).await;
    let mut c = s.cliente().await;
    let k = chave(dir.path());
    let itens = |p: &str| {
        (0..4)
            .map(|i| {
                let o = AppendOptions {
                    idempotency_key: format!("{p}-{i}"),
                    ..doc(&format!("{p}{i}"), Some(None))
                };
                ("a", b"x".as_slice(), o)
            })
            .collect::<Vec<_>>()
    };
    let (r, comprovante) = c.append_atomic(itens("p"), true).await.unwrap();
    assert_eq!(r.iter().map(|r| r.lsn).collect::<Vec<_>>(), [0, 1, 2, 3]);
    let (_, provados) = conferir(&comprovante.unwrap(), &k).unwrap();
    assert_eq!(provados.len(), 4);
    // Reenviado, é o mesmo.
    let (r2, _) = c.append_atomic(itens("p"), false).await.unwrap();
    assert!(r2
        .iter()
        .zip(&r)
        .all(|(a, b)| a.deduplicated && a.lsn == b.lsn));
    // Uma condição que falha no último não deixa os outros.
    let mut maus = itens("q");
    maus[3].2.expect = Some(Expect::document("p0", None));
    let e = c.append_atomic(maus, false).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    // Um item inválido também não.
    let mut maus = itens("q");
    maus[2].2.valid_from = "2026-02-30".into();
    assert!(c.append_atomic(maus, false).await.is_err());
    // Metade já gravada por outro pedido: não é o mesmo lote.
    let mut meio = itens("p");
    meio.truncate(2);
    meio.extend(itens("q").into_iter().skip(2));
    let e = c.append_atomic(meio, false).await.unwrap_err();
    assert!(e.message().contains("2 dos 4"), "{e}");
    assert_eq!(c.append("a", b"y", Default::default()).await.unwrap(), 4);
    assert!(c.append_atomic([], true).await.unwrap().0.is_empty());
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn provas_e_condicoes_respeitam_o_alcance() {
    let dir = tempfile::tempdir().unwrap();
    let so = |o: &str| Some(vec![AccessScope::new([("orgao", vec![o])])]);
    let s = Servidor::em(
        dir.path(),
        HeraclitusConfig {
            access_credentials: vec![
                cred("saude", AccessRole::Writer, so("saude")),
                cred("obras", AccessRole::Writer, so("obras")),
            ],
            ..Default::default()
        },
    )
    .await;
    let (mut saude, mut obras) = (s.como("saude").await, s.como("obras").await);
    let de = |o: &str, u| {
        let mut d = doc("2026-1", Some(u));
        d.attrs.insert("orgao".into(), o.into());
        d
    };
    let a = saude.append("s", b"1", de("saude", None)).await.unwrap();
    // O outro órgão usa o mesmo número e não fica a saber que já existe.
    let b = obras.append("o", b"1", de("obras", None)).await.unwrap();
    let e = saude
        .append("s", b"2", de("saude", Some(b)))
        .await
        .unwrap_err();
    assert!(e.message().contains(&format!("LSN {a}")), "{e}");
    assert!(saude.prove(&[a]).await.is_ok());
    let fora = saude.prove(&[a, b]).await.unwrap_err();
    let nada = saude.prove(&[a, 9_999]).await.unwrap_err();
    assert_eq!(fora.code(), nada.code());
    assert_eq!(
        fora.message().replace(&b.to_string(), "N"),
        nada.message().replace("9999", "N")
    );
    assert_eq!(
        s.cliente().await.signed_state(0).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    s.parar().await;
}
