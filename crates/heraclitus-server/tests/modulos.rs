//! Módulos opcionais: o que está desligado diz-se, nunca devolve vazio, e ligar
//! depois reconstrói os índices a partir do log.

use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig, HeraclitusError, Module};
use heraclitus_server::modulos::Presenca;
use heraclitus_server::Engine;
use std::path::Path;

fn config(dir: &Path, modules: Vec<Module>) -> HeraclitusConfig {
    HeraclitusConfig {
        data_dir: dir.to_path_buf(),
        fsync: FsyncPolicy::Always,
        modules,
        ..Default::default()
    }
}

fn gravar(e: &Engine, texto: &str) {
    let mut ep = Episode::new("a", EventKind::Observation, texto.as_bytes().to_vec());
    ep.attrs.insert("processo".into(), "p1".into());
    e.append(ep).unwrap();
}

fn consulta(e: &Engine, gql: &str) -> Result<usize, HeraclitusError> {
    Ok(heraclitus_query::execute(gql, e)?
        .as_array()
        .map_or(1, Vec::len))
}

#[test]
fn por_omissao_so_o_nucleo_e_os_outros_dizem_como_se_ligam() {
    let dir = tempfile::tempdir().unwrap();
    let e = Engine::open(&config(dir.path(), vec![])).unwrap();
    gravar(&e, "licitação aberta");
    assert_eq!(e.stats()["modules"], serde_json::json!([]));
    assert_eq!(e.stats()["views"], serde_json::json!(["graph"]));

    // O núcleo: consulta por atributo, AS OF, proveniência.
    assert_eq!(
        consulta(&e, r#"MATCH (n) WHERE n.processo = "p1" RETURN n"#).unwrap(),
        1
    );
    assert_eq!(consulta(&e, "MATCH (n) AS OF LSN 0 RETURN n").unwrap(), 0);
    let id = heraclitus_query::execute("MATCH (n) RETURN n", &e).unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(consulta(&e, &format!(r#"WHY("{id}")"#)).unwrap(), 1);

    for (gql, modulo) in [
        (r#"RECALL("licitação", 5)"#, Module::Search),
        ("NEAREST([0.1, 0.2], 5)", Module::Search),
        (r#"NEIGHBORS("x")"#, Module::Graph),
        (r#"TRAVERSE("x", 2)"#, Module::Graph),
        ("MATCH (a)-[r]->(b) RETURN r", Module::Graph),
        (r#"RESOLVE("x")"#, Module::Graph),
        (r#"CLUSTER("x")"#, Module::Graph),
        (r#"COMMUNITY("x")"#, Module::Graph),
        (r#"METRICS("x")"#, Module::Graph),
        (r#"HYPOTHESES("a", "b", "t")"#, Module::Graph),
        ("DECIDE()", Module::Graph),
    ] {
        match consulta(&e, gql) {
            Err(HeraclitusError::ModuleDisabled { module, installed }) => {
                assert_eq!(module, modulo.as_str(), "{gql}");
                assert_eq!(installed, modulo.compilado(), "{gql}");
            }
            outro => panic!("{gql}: esperava o módulo desligado, veio {outro:?}"),
        }
    }
}

#[test]
fn ligar_o_que_esta_edicao_nao_traz_e_erro_de_arranque() {
    let dir = tempfile::tempdir().unwrap();
    for m in Module::ALL {
        let aberto = Engine::open(&config(&dir.path().join(m.as_str()), vec![m]));
        match aberto {
            Ok(_) => assert!(m.compilado(), "{m} não está nesta edição e abriu"),
            Err(HeraclitusError::Config(e)) => {
                assert!(!m.compilado() && e.contains(m.as_str()), "{m}: {e}")
            }
            Err(e) => panic!("{m}: {e}"),
        }
    }
}

#[test]
fn nomes_e_recusas_na_configuracao() {
    assert_eq!("Search".parse::<Module>().unwrap(), Module::Search);
    assert!("vetor".parse::<Module>().is_err());
    let mut c = HeraclitusConfig::default();
    assert!(c.modules.is_empty());
    c.sentinel.enabled = true;
    c.sentinel.mode = heraclitus_core::SentinelMode::Observe;
    let erro = c.validate_security().unwrap_err().to_string();
    assert!(erro.contains("soc"), "{erro}");
}

/// Uma base usada com tudo ligado abre só com o núcleo e volta a ligar, sem
/// perder nada do que foi gravado no intervalo.
#[cfg(all(feature = "search", feature = "graph"))]
#[test]
fn ligar_depois_apanha_o_que_ficou_para_tras() {
    let dir = tempfile::tempdir().unwrap();
    let tudo = || {
        config(
            dir.path(),
            heraclitus_server::modulos::configuracao_com_tudo().modules,
        )
    };
    let recall = r#"RECALL("licitação", 10)"#;
    let e = Engine::open(&tudo()).unwrap();
    gravar(&e, "licitação um");
    e.checkpoint_views().unwrap();
    drop(e);
    let e = Engine::open(&config(dir.path(), vec![])).unwrap();
    gravar(&e, "licitação dois");
    e.checkpoint_views().unwrap();
    assert!(consulta(&e, recall).is_err());
    drop(e);
    let e = Engine::open(&tudo()).unwrap();
    assert_eq!(consulta(&e, recall).unwrap(), 2);
}
