//! O adulterador que conhece o formato: refaz digests, manifesto, resumos e o
//! que mais puder dentro do ZIP. O verificador só pode apoiar-se no que ele não
//! consegue refazer, que é a folha de Merkle do registo gravado.

use heraclitus_agent::bundle::{self, BundleSelectionV1, ExportOptions};
use heraclitus_agent::canonical::{canonical_evidence_hash, hex32};
use heraclitus_agent::projection;
use heraclitus_agent::store::{AnyLogEvidenceStore, EvidenceLog, StoredEvidence};
use heraclitus_agent::verifier::{
    verify_bundle_bytes, verify_bundle_bytes_with, RootTrust, VerifyExit, VerifyOptions,
};
use heraclitus_agent::{demo, zip};
use heraclitus_core::{FsyncPolicy, StorageFormat};
use heraclitus_crypto::KeyStore;
use heraclitus_log::AnyLog;
use std::collections::BTreeMap;
use std::sync::Arc;

type Ficheiros = BTreeMap<String, Vec<u8>>;
const RUN: &str = "01RUNADULTERA";

/// Uma base nova com a demonstração gravada e selada, e o pacote dela.
fn pacote(cifrada: bool) -> Ficheiros {
    let dir = tempfile::tempdir().unwrap();
    let ks = cifrada.then(|| KeyStore::open(dir.path().join("keys")).unwrap());
    let log = Arc::new(
        AnyLog::open_with_keystore(
            StorageFormat::V6,
            dir.path().join("log"),
            64 * 1024,
            FsyncPolicy::Always,
            ks,
        )
        .unwrap(),
    );
    let store = AnyLogEvidenceStore::new(log.clone());
    for e in &demo::build_demo_run(1_757_800_000_000_000_000, RUN).evidences {
        store.append_evidence(e).unwrap();
    }
    log.v6_arc().unwrap().seal_active().unwrap();
    let destino = dir.path().join("p.zip");
    bundle::build_bundle(
        &store,
        &destino,
        &ExportOptions {
            tenant_id: String::new(),
            selection: BundleSelectionV1::Everything,
            ..Default::default()
        },
    )
    .unwrap();
    zip::read_all(&std::fs::read(destino).unwrap())
        .unwrap()
        .into_iter()
        .collect()
}

fn json<T: serde::de::DeserializeOwned>(f: &Ficheiros, nome: &str) -> T {
    serde_json::from_slice(&f[nome]).unwrap()
}

fn linhas(f: &Ficheiros) -> Vec<StoredEvidence> {
    f[bundle::FILE_TIMELINE]
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect()
}

/// Grava a timeline e refaz todos os resumos que dela dependem.
fn gravar_linhas(f: &mut Ficheiros, rows: &[StoredEvidence]) {
    let mut t = Vec::new();
    for r in rows {
        t.extend(serde_json::to_vec(r).unwrap());
        t.push(b'\n');
    }
    f.insert(bundle::FILE_TIMELINE.into(), t);
    f.insert(
        bundle::FILE_IDENTITIES.into(),
        serde_json::to_vec(&projection::project_identities(rows)).unwrap(),
    );
    f.insert(
        bundle::FILE_TOOL_CALLS.into(),
        serde_json::to_vec(&projection::project_tool_calls(rows)).unwrap(),
    );
    f.insert(
        bundle::FILE_APPROVALS.into(),
        serde_json::to_vec(&projection::project_approvals(rows)).unwrap(),
    );
    f.insert(
        bundle::FILE_POLICY.into(),
        serde_json::to_vec(&projection::project_policy_decisions(rows)).unwrap(),
    );
}

/// Refaz digests, `SHA256SUMS` e a contagem do manifesto, e devolve o ZIP.
fn fechar(mut f: Ficheiros) -> Vec<u8> {
    let mut m: serde_json::Value = json(&f, bundle::FILE_MANIFEST);
    f.remove(bundle::FILE_SUMS);
    f.remove(bundle::FILE_MANIFEST);
    m["record_count"] = linhas(&f).len().into();
    m["files"] = f
        .iter()
        .map(|(p, d)| {
            serde_json::json!({"path": p, "bytes": d.len(), "sha256": bundle::sha256_hex(d)})
        })
        .collect();
    let sums: String = f
        .iter()
        .map(|(p, d)| format!("{}  {p}\n", bundle::sha256_hex(d)))
        .collect();
    f.insert(bundle::FILE_SUMS.into(), sums.into_bytes());
    f.insert(
        bundle::FILE_MANIFEST.into(),
        serde_json::to_vec(&m).unwrap(),
    );
    let mut w = zip::ZipWriter::new(Vec::new());
    for (n, d) in &f {
        w.add(n, d).unwrap();
    }
    w.finish().unwrap()
}

/// Troca o texto de um registo e devolve o nome do ficheiro da prova dele.
fn adulterar_texto(f: &mut Ficheiros) -> (String, StoredEvidence) {
    let mut rows = linhas(f);
    let r = rows
        .iter_mut()
        .find(|r| r.evidence.content.policy.is_some())
        .unwrap();
    r.evidence.content.policy.as_mut().unwrap().decision = "adulterada".into();
    r.evidence.observed_at_unix_nanos -= 86_400_000_000_000;
    let r = r.clone();
    gravar_linhas(f, &rows);
    (format!("proofs/{}.json", r.evidence.evidence_id), r)
}

fn editar_prova(f: &mut Ficheiros, nome: &str, editar: impl Fn(&mut serde_json::Value)) {
    let mut p: serde_json::Value = json(f, nome);
    editar(&mut p);
    f.insert(nome.into(), serde_json::to_vec(&p).unwrap());
}

fn provas(f: &Ficheiros) -> Vec<String> {
    f.keys()
        .filter(|k| k.starts_with("proofs/"))
        .cloned()
        .collect()
}

#[test]
fn o_pacote_intacto_verifica_com_e_sem_cifra() {
    for cifrada in [false, true] {
        let r = verify_bundle_bytes(&fechar(pacote(cifrada)));
        assert_eq!(r.exit, VerifyExit::Verified, "{}", r.to_human());
        assert_eq!(r.content_bound, r.records, "{}", r.to_human());
        assert_eq!(r.root_trust, RootTrust::SelfDeclared);
    }
}

#[test]
fn texto_trocado_nao_passa_por_mais_que_se_refaca_a_volta() {
    for cifrada in [false, true] {
        // O hash da prova esvaziado era o caso que passava.
        let mut vazio = pacote(cifrada);
        let (prova, _) = adulterar_texto(&mut vazio);
        editar_prova(&mut vazio, &prova, |p| {
            p["canonical_evidence_hash"] = "".into();
        });

        // O hash da prova recalculado sobre o texto novo.
        let mut recalculado = pacote(cifrada);
        let (prova, novo) = adulterar_texto(&mut recalculado);
        let hash = hex32(&canonical_evidence_hash(&novo.evidence));
        editar_prova(&mut recalculado, &prova, |p| {
            p["canonical_evidence_hash"] = hash.clone().into();
        });

        // Idem, trocando também o registo gravado pelo de outra evidência.
        let mut trocado = pacote(cifrada);
        let (prova, novo) = adulterar_texto(&mut trocado);
        let outra = provas(&trocado).into_iter().find(|p| *p != prova).unwrap();
        let outra: serde_json::Value = json(&trocado, &outra);
        editar_prova(&mut trocado, &prova, |p| {
            p["canonical_evidence_hash"] = hex32(&canonical_evidence_hash(&novo.evidence)).into();
            p["record_payload"] = outra["record_payload"].clone();
            p["record_hlc"] = outra["record_hlc"].clone();
        });

        for f in [vazio, recalculado, trocado] {
            let r = verify_bundle_bytes(&fechar(f));
            assert_eq!(r.exit, VerifyExit::ProofFailure, "{}", r.to_human());
        }
    }
}

#[test]
fn registo_a_mais_ou_repetido_nao_passa() {
    let mut a_mais = pacote(false);
    let mut rows = linhas(&a_mais);
    let mut extra = rows[0].clone();
    extra.evidence.evidence_id = "01INVENTADA".into();
    rows.push(extra);
    gravar_linhas(&mut a_mais, &rows);
    assert_ne!(
        verify_bundle_bytes(&fechar(a_mais)).exit,
        VerifyExit::Verified
    );

    let mut repetido = pacote(false);
    let mut rows = linhas(&repetido);
    let mut extra = rows[0].clone();
    extra.evidence.observed_at_unix_nanos += 1;
    rows.insert(0, extra);
    gravar_linhas(&mut repetido, &rows);
    let r = verify_bundle_bytes(&fechar(repetido));
    assert_eq!(r.exit, VerifyExit::ProofFailure, "{}", r.to_human());
}

#[test]
fn resumo_que_contradiz_a_timeline_nao_passa() {
    let mut f = pacote(false);
    let mut a: serde_json::Value = json(&f, bundle::FILE_APPROVALS);
    a[0]["approver_subject"] = "outra-pessoa@example".into();
    f.insert(
        bundle::FILE_APPROVALS.into(),
        serde_json::to_vec(&a).unwrap(),
    );
    let r = verify_bundle_bytes(&fechar(f));
    assert_eq!(r.exit, VerifyExit::InvalidBundle, "{}", r.to_human());

    let mut f = pacote(false);
    f.remove(bundle::FILE_POLICY);
    assert_eq!(
        verify_bundle_bytes(&fechar(f)).exit,
        VerifyExit::InvalidBundle
    );
}

#[test]
fn pacote_sem_o_registo_gravado_e_parcial_e_nao_verificado() {
    // É assim que saem os pacotes da 3.0.6 e anteriores.
    let mut f = pacote(false);
    for p in provas(&f) {
        editar_prova(&mut f, &p, |p| {
            p.as_object_mut().unwrap().remove("record_payload");
        });
    }
    let r = verify_bundle_bytes(&fechar(f));
    assert_eq!(r.verdict, "PARTIAL", "{}", r.to_human());
    assert_eq!(r.exit, VerifyExit::IncompleteSelection);
}

#[test]
fn com_cifra_o_pacote_nao_entrega_a_chave_nem_o_texto_do_registo() {
    let mut f = pacote(true);
    for p in provas(&f) {
        let v: serde_json::Value = json(&f, &p);
        let hex = v["record_payload"].as_str().unwrap();
        let texto: String = "evidence_id".bytes().map(|b| format!("{b:02x}")).collect();
        assert!(!hex.contains(&texto), "o registro devia ir cifrado");
        editar_prova(&mut f, &p, |p| {
            p.as_object_mut().unwrap().remove("commitment_salt");
        });
    }
    let r = verify_bundle_bytes(&fechar(f));
    assert_eq!(r.verdict, "PARTIAL", "{}", r.to_human());
}

#[test]
fn recibo_de_tempo_por_validar_nao_conta_como_valido() {
    let mut f = pacote(false);
    let p = provas(&f).remove(0);
    editar_prova(&mut f, &p, |p| p["timestamp_receipt"] = "inventado".into());
    let r = verify_bundle_bytes(&fechar(f));
    assert_eq!(r.timestamp_proofs_valid, 0);
    assert_eq!(r.timestamp_receipts_unchecked, 1);
}

#[test]
fn so_a_raiz_de_fora_denuncia_um_pacote_todo_fabricado() {
    let verdadeiro = pacote(false);
    let m: serde_json::Value = json(&verdadeiro, bundle::FILE_MANIFEST);
    let opts = VerifyOptions {
        expected_roots: vec![m["logical_roots"][0].as_str().unwrap().to_uppercase()],
    };
    let r = verify_bundle_bytes_with(&fechar(verdadeiro), &opts);
    assert_eq!(r.exit, VerifyExit::Verified, "{}", r.to_human());
    assert_eq!(r.root_trust, RootTrust::External);

    // Outra base, com outra história, coerente de ponta a ponta.
    let r = verify_bundle_bytes_with(&fechar(pacote(false)), &opts);
    assert_eq!(r.exit, VerifyExit::ProofFailure, "{}", r.to_human());
    assert_eq!(r.root_trust, RootTrust::Mismatch);
}

#[test]
fn o_tecto_da_exportacao_declara_se_e_torna_o_pacote_parcial() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(
        AnyLog::open(
            StorageFormat::V6,
            dir.path().join("log"),
            64 * 1024,
            FsyncPolicy::Always,
        )
        .unwrap(),
    );
    let store = AnyLogEvidenceStore::new(log.clone());
    let run = demo::build_demo_run(1_757_800_000_000_000_000, RUN);
    // Só registos sem pais, para o corte não partir a proveniência.
    let soltas: Vec<_> = run
        .evidences
        .into_iter()
        .map(|mut e| {
            e.parents.clear();
            e
        })
        .collect();
    for e in &soltas {
        store.append_evidence(e).unwrap();
    }
    log.v6_arc().unwrap().seal_active().unwrap();
    let destino = dir.path().join("p.zip");
    let feito = bundle::build_bundle(
        &store,
        &destino,
        &ExportOptions {
            tenant_id: String::new(),
            max_records: 3,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(feito.omitted_by_limit, soltas.len() as u64 - 3);
    let r = verify_bundle_bytes(&std::fs::read(&destino).unwrap());
    assert_eq!(r.verdict, "PARTIAL", "{}", r.to_human());
    assert!(r.to_human().contains("deixado(s) de fora"));
}
