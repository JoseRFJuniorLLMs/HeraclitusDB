//! As duas datas: quando se soube (`AS OF`) e quando valeu (`VALID AT`), escritas
//! como datas, e o histórico de um documento.

use heraclitus_core::data::{ler_iso, Fuso};
use heraclitus_core::{Episode, EventId, EventKind, FsyncPolicy, HeraclitusError, StorageFormat};
use heraclitus_log::AnyLog;
use heraclitus_query::backend::LogBackend;
use heraclitus_query::execute;
use serde_json::Value;
use std::sync::Arc;

struct Base {
    _dir: tempfile::TempDir,
    log: Arc<AnyLog>,
}

fn ms(s: &str) -> u64 {
    ler_iso(s).unwrap().inicio(Fuso::UTC) as u64
}

impl Base {
    fn nova() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let log = AnyLog::open(StorageFormat::V6, dir.path(), 1 << 20, FsyncPolicy::Always);
        Self {
            log: Arc::new(log.unwrap()),
            _dir: dir,
        }
    }

    /// Grava com a hora de gravação escolhida, como faz o consenso.
    fn grava(&self, quando: &str, texto: &str, f: impl FnOnce(&mut Episode)) -> EventId {
        let mut e = Episode::new("a", EventKind::Observation, texto.as_bytes().to_vec());
        e.ts_hlc = ms(quando) << 16;
        f(&mut e);
        let id = e.id;
        self.log.append_replicated(self.log.head(), e).unwrap();
        id
    }

    fn pergunta(&self, q: &str) -> Result<Value, HeraclitusError> {
        execute(q, &LogBackend::new(self.log.clone()))
    }

    fn textos(&self, q: &str) -> Vec<String> {
        let v = self.pergunta(q).unwrap();
        v.as_array()
            .unwrap_or_else(|| v["versions"].as_array().unwrap())
            .iter()
            .map(|n| n["content"].as_str().unwrap().to_string())
            .collect()
    }
}

fn tarifa(de: &str, ate: Option<&str>) -> impl FnOnce(&mut Episode) {
    let (de, ate) = (ms(de), ate.map(ms));
    move |e| {
        e.attrs.insert("doc_id".into(), "tarifa".into());
        e.valid_from = Some(de);
        e.valid_to = ate;
    }
}

/// A correção retroativa: em Março descobre-se que a tarifa de Fevereiro era
/// outra. As duas perguntas têm respostas diferentes e ambas certas.
#[test]
fn correcao_retroativa() {
    let b = Base::nova();
    b.grava("2026-01-05T10:00", "10", tarifa("2026-01-01", None));
    b.grava(
        "2026-03-20T09:00",
        "12",
        tarifa("2026-02-01", Some("2026-03-01")),
    );
    b.grava("2026-03-20T09:00:01", "10", tarifa("2026-03-01", None));
    let em_vigor = |q: &str| {
        let v = b.pergunta(q).unwrap();
        let lsn = v["in_force"].clone();
        v["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["lsn"] == lsn)
            .map(|n| n["content"].as_str().unwrap().to_string())
    };
    // Que tarifa valia a 10 de Fevereiro? A de hoje, corrigida...
    let q = r#"HISTORY("tarifa") VALID AT "2026-02-10""#;
    assert_eq!(em_vigor(q).as_deref(), Some("12"));
    // ... e o que se respondia a 15 de Março, antes da correção.
    let q = r#"HISTORY("tarifa") VALID AT "2026-02-10" AS OF TIMESTAMP "2026-03-15""#;
    assert_eq!(em_vigor(q).as_deref(), Some("10"));
    let q = r#"HISTORY("tarifa") VALID AT "2026-03-10""#;
    assert_eq!(em_vigor(q).as_deref(), Some("10"));
    assert_eq!(em_vigor(r#"HISTORY("tarifa") VALID AT "2025-12-31""#), None);
    // O mesmo com MATCH, que lista em vez de escolher.
    let q = r#"MATCH (n) WHERE n.doc_id = "tarifa" VALID AT "2026-02-10" RETURN n"#;
    assert_eq!(b.textos(q), ["10", "12"]);
}

#[test]
fn um_dia_sem_hora_e_o_dia_inteiro_no_as_of() {
    let b = Base::nova();
    b.grava("2026-03-09T23:59:59.999", "a", |_| ());
    b.grava("2026-03-10T00:00", "b", |_| ());
    b.grava("2026-03-10T23:59:59.999", "c", |_| ());
    b.grava("2026-03-11", "d", |_| ());
    let ate = |t: &str| {
        b.textos(&format!("MATCH (n) AS OF TIMESTAMP {t} RETURN n"))
            .len()
    };
    assert_eq!(ate(r#""2026-03-08""#), 0);
    assert_eq!(ate(r#""2026-03-09""#), 1);
    assert_eq!(ate(r#""2026-03-10""#), 3);
    assert_eq!(ate(r#""2026-03-10T00:00""#), 2);
    assert_eq!(ate(r#""2026-03-10T21:00-03:00""#), 4);
    assert_eq!(ate(r#""2026-03-10-03:00""#), 4);
    assert_eq!(ate(r#""2026-03-10+03:00""#), 1 + 1);
    // Os números continuam a ser milissegundos, e o instante conta.
    assert_eq!(ate(&ms("2026-03-10").to_string()), 2);
    assert_eq!(ate(&(ms("2026-03-10") - 1).to_string()), 1);
    assert_eq!(ate(r#""1950-01-01""#), 0);
}

#[test]
fn as_fronteiras_da_validade() {
    let b = Base::nova();
    b.grava("2026-01-01", "marco", |e| {
        e.valid_from = Some(ms("2026-03-01"));
        e.valid_to = Some(ms("2026-04-01"));
    });
    b.grava("2026-01-01", "sempre", |_| ());
    // Os atributos de sempre, com número ou com data.
    b.grava("2026-01-01", "atributo", |e| {
        e.attrs.insert("valid_from".into(), "2026-03-01".into());
        e.attrs
            .insert("valid_to".into(), ms("2026-04-01").to_string());
    });
    let em = |t: &str| b.textos(&format!(r#"MATCH (n) VALID AT "{t}" RETURN n"#));
    assert_eq!(em("2026-02-28T23:59:59.999"), ["sempre"]);
    assert_eq!(em("2026-03-01"), ["marco", "sempre", "atributo"]);
    assert_eq!(
        em("2026-03-31T23:59:59.999"),
        ["marco", "sempre", "atributo"]
    );
    assert_eq!(em("2026-04-01"), ["sempre"]);
    // Meia-noite em Brasília é 03:00 em UTC.
    assert_eq!(em("2026-03-31-03:00").len(), 3);
    assert_eq!(em("2026-04-01T00:00-03:00"), ["sempre"]);
}

/// 23:30 de 17/02/2018 aconteceu duas vezes em São Paulo.
#[test]
fn a_hora_repetida_do_fim_do_horario_de_verao() {
    let b = Base::nova();
    b.grava("2018-02-17T23:30-02:00", "primeira", |_| ());
    b.grava("2018-02-17T23:30-03:00", "segunda", |_| ());
    let ate = |t: &str| b.textos(&format!(r#"MATCH (n) AS OF TIMESTAMP "{t}" RETURN n"#));
    assert_eq!(ate("2018-02-17T23:30-02:00"), ["primeira"]);
    assert_eq!(ate("2018-02-17T23:30-03:00"), ["primeira", "segunda"]);
}

#[test]
fn why_so_com_as_causas_validas() {
    let b = Base::nova();
    let lei = b.grava("2026-01-01", "lei", |e| e.valid_to = Some(ms("2026-02-01")));
    let norma = b.grava("2026-01-02", "norma", |_| ());
    let ato = b.grava("2026-01-03", "ato", |e| e.parents = vec![lei, norma]);
    let causas = |q: &str| {
        b.pergunta(q).unwrap()["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap().to_string())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let todos = [ato, lei, norma].map(|i| i.to_string());
    let conj = |i: &[usize]| i.iter().map(|&i| todos[i].clone()).collect();
    assert_eq!(causas(&format!(r#"WHY("{ato}")"#)), conj(&[0, 1, 2]));
    let q = format!(r#"WHY("{ato}") VALID AT "2026-01-15""#);
    assert_eq!(causas(&q), conj(&[0, 1, 2]));
    let q = format!(r#"WHY("{ato}") VALID AT "2026-02-01" AS OF TIMESTAMP "2026-01-03""#);
    assert_eq!(causas(&q), conj(&[0, 2]));
    // Quem pergunta pelo ato vê-o, mesmo fora da validade dele.
    let q = format!(r#"WHY("{lei}") VALID AT "2027-01-01""#);
    assert_eq!(causas(&q), conj(&[1]));
    let q = format!(r#"WHY("{ato}") UNTIL "{lei}" VALID AT "2026-03-01""#);
    assert_eq!(b.pergunta(&q).unwrap()["linked"], false);
}

#[test]
fn historico_de_um_documento() {
    let b = Base::nova();
    let doc =
        |id: &'static str| move |e: &mut Episode| drop(e.attrs.insert("doc_id".into(), id.into()));
    b.grava("2026-01-01", "v1", doc("d"));
    b.grava("2026-01-02", "outro", doc("e"));
    b.grava("2026-01-03", "v2", doc("d"));
    b.grava("2026-01-04", "v3", doc("d"));
    let v = b.pergunta(r#"HISTORY("d")"#).unwrap();
    assert_eq!(v["total_versions"], 3);
    assert_eq!(v["in_force"], 3);
    let campo = |c: &str| -> Vec<Value> {
        let v = v["versions"].as_array().unwrap();
        v.iter().map(|n| n[c].clone()).collect()
    };
    assert_eq!(campo("content"), ["v1", "v2", "v3"]);
    assert_eq!(campo("version"), [1, 2, 3]);
    assert_eq!(campo("replaces"), [Value::Null, 0.into(), 2.into()]);
    assert_eq!(campo("replaced_by"), [2.into(), 3.into(), Value::Null]);
    assert_eq!(campo("in_force"), [false, false, true]);
    assert_eq!(campo("recorded_at")[0], "2026-01-01T00:00:00.000Z");
    // Como era a 3 de Janeiro.
    let q = r#"HISTORY("d") AS OF TIMESTAMP "2026-01-03""#;
    assert_eq!(b.textos(q), ["v1", "v2"]);
    assert_eq!(b.pergunta(q).unwrap()["in_force"], 2);
    assert_eq!(b.textos(r#"HISTORY("d") AS OF LSN 1"#), ["v1"]);
    assert!(b.textos(r#"HISTORY("não existe")"#).is_empty());
    // Outro atributo.
    b.grava("2026-01-05", "n1", |e| {
        drop(e.attrs.insert("nota".into(), "7".into()))
    });
    assert_eq!(b.textos(r#"HISTORY("7", "nota")"#), ["n1"]);
    // Este motor não assina.
    assert!(b.pergunta(r#"HISTORY("d") WITH PROOF"#).is_err());
}

#[test]
fn datas_erradas_dizem_o_que_esta_errado() {
    let b = Base::nova();
    for q in [
        r#"MATCH (n) VALID AT "2026-02-30" RETURN n"#,
        r#"MATCH (n) AS OF TIMESTAMP "10/03/2026" RETURN n"#,
        r#"HISTORY("d") VALID AT "amanhã""#,
    ] {
        let e = b.pergunta(q).unwrap_err().to_string();
        assert!(e.contains("is not a date"), "{q}: {e}");
    }
    for q in [
        r#"HISTORY("")"#,
        r#"HISTORY("d", "")"#,
        r#"MATCH (n) AS OF LSN "2026-01-01" RETURN n"#,
        "MATCH (n) VALID AT 99999999999999999999999 RETURN n",
    ] {
        assert!(b.pergunta(q).is_err(), "{q}");
    }
}
