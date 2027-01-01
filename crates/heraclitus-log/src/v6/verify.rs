//! SPEC-0050 §124, §160–§161 — níveis de integridade e o scrubber.
//!
//! ```text
//! FAST      header/footer/catálogo
//! PHYSICAL  + CRC de todos os blocos
//! LOGICAL   + decode canónico + raiz de Merkle lógica
//! FORENSIC  + recibos, carimbos, réplicas/cópias em objecto
//! ```
//!
//! §159: verificação integral **não** faz parte de todo o boot. Arrancar com um
//! manifesto válido não pode exigir varrer cada segmento selado; a verificação
//! integral é background, explícita ou por amostragem.

use std::path::Path;

use heraclitus_core::Lsn;

use super::error::{corrupt, V6Result};
use super::footer::FooterV6;
use super::header::PhysicalLayout;
use super::merkle::{InclusionProof, MerkleAccumulatorV1};
use super::packed::{open_packed, BlockSource, PackedSegmentReader, ScanCounters};
use super::packer::CanonicalHasher;
use super::raw::{parece_selado, rasgo_corrompido, scan_raw_segment, RawScan};
use super::receipts::{attestation_for, AttestationEnvelopeV1};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntegrityLevel {
    Fast,
    Physical,
    Logical,
    Forensic,
}

/// O que uma verificação apurou.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub level: IntegrityLevel,
    pub layout: PhysicalLayout,
    pub segment_id: u64,
    pub record_count: u64,
    pub min_lsn: Lsn,
    pub max_lsn: Lsn,
    pub block_count: u32,
    pub declared_root: [u8; 32],
    /// `Some` apenas em `LOGICAL`/`FORENSIC`.
    pub recomputed_root: Option<[u8; 32]>,
    pub physical_ok: bool,
    pub logical_ok: Option<bool>,
    pub counters: ScanCounters,
    pub notes: Vec<String>,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.physical_ok && self.logical_ok.unwrap_or(true)
    }
}

/// Verifica um segmento `.hrkl` v6, RAW ou PACKED.
///
/// `hasher` só é necessário a partir de `LOGICAL`; passar `None` num nível que
/// o exige é erro de programação e devolve erro, não um "verificado" optimista.
pub fn verify_segment(
    path: &Path,
    level: IntegrityLevel,
    max_block_bytes: usize,
    hasher: Option<CanonicalHasher<'_>>,
) -> V6Result<VerifyReport> {
    const CTX: &str = "hrkl v6 verify";
    let head = read_head(path)?;
    match head {
        PhysicalLayout::Raw => verify_raw(path, level, hasher),
        PhysicalLayout::Packed => {
            if level >= IntegrityLevel::Logical && hasher.is_none() {
                return Err(corrupt(
                    CTX,
                    "LOGICAL verification requires a canonical hasher",
                ));
            }
            verify_packed(path, level, max_block_bytes, hasher)
        }
    }
}

fn read_head(path: &Path) -> V6Result<PhysicalLayout> {
    use std::io::Read;
    let mut f = heraclitus_core::mundo::fs::File::open(path)?;
    let mut buf = [0u8; super::header::FILE_HEADER_LEN];
    f.read_exact(&mut buf)?;
    Ok(super::header::FileHeaderV6::decode(&buf)?.physical_layout)
}

fn verify_raw(
    path: &Path,
    level: IntegrityLevel,
    hasher: Option<CanonicalHasher<'_>>,
) -> V6Result<VerifyReport> {
    const CTX: &str = "hrkl v6 verify raw";
    // O scan já valida o CRC-32C de cada registo: no RAW, físico e estrutural
    // são o mesmo percurso.
    let scan = scan_raw_segment(path)?;
    // Auditoria recursiva 2026-10-03, iteração 1: um bit rodado no registo k
    // de um RAW SELADO faz a varredura parar em k (`torn_at`) sem nunca chegar
    // ao footer que continua válido no EOF. Sem esta verificação o relatório
    // chamava-lhe "cauda activa" e devolvia `physical_ok = true` — o
    // `heraclitus verify` (nível Physical) dava "passed" e saía com 0 num
    // segmento adulterado cujos registos depois de k nunca foram lidos. É o
    // mesmo predicado que `repair_active_tail` usa para recusar truncar — e,
    // desde a auditoria 2026-10-16 (B1), apanha também o registo corrompido a
    // meio de uma cauda activa SEM footer, que antes passava por "torn tail".
    let corrupcao = rasgo_corrompido(path, &scan)?;
    let RawScan {
        header,
        records,
        footer,
        torn_at,
    } = scan;
    let mut notes = Vec::new();
    let footer = match footer {
        Some(f) => f,
        None => {
            match (&corrupcao, torn_at) {
                (Some(motivo), Some(at)) if parece_selado(path)? => notes.push(format!(
                    "sealed segment has a corrupt record at offset {at}; the records after \
                     it and the footer were not verified ({motivo})"
                )),
                (Some(motivo), Some(at)) => notes.push(format!(
                    "unsealed segment has a corrupt record at offset {at}, not a torn tail; \
                     the records after it were not verified ({motivo})"
                )),
                _ => notes.push("segment is not sealed (active tail)".into()),
            }
            FooterV6 {
                record_count: records.len() as u64,
                min_lsn: records.first().map(|r| r.lsn).unwrap_or(0),
                max_lsn: records.last().map(|r| r.lsn).unwrap_or(0),
                min_hlc: records.iter().map(|r| r.hlc).min().unwrap_or(0),
                max_hlc: records.iter().map(|r| r.hlc).max().unwrap_or(0),
                block_count: 0,
                flags: 0,
                block_directory_offset: 0,
                block_directory_len: 0,
                logical_root: [0u8; 32],
            }
        }
    };
    if let (Some(at), None) = (torn_at, &corrupcao) {
        notes.push(format!("torn tail at offset {at}"));
    }

    let mut report = VerifyReport {
        level,
        layout: PhysicalLayout::Raw,
        segment_id: header.segment_id,
        record_count: records.len() as u64,
        min_lsn: footer.min_lsn,
        max_lsn: footer.max_lsn,
        block_count: 0,
        declared_root: footer.logical_root,
        recomputed_root: None,
        physical_ok: corrupcao.is_none(),
        logical_ok: None,
        counters: ScanCounters::default(),
        notes,
    };

    if level >= IntegrityLevel::Logical {
        let hasher = hasher
            .ok_or_else(|| corrupt(CTX, "LOGICAL verification requires a canonical hasher"))?;
        let mut acc = MerkleAccumulatorV1::new();
        for r in &records {
            acc.push_record_hash(&hasher(r.lsn, r.hlc, &r.payload)?);
        }
        let root = acc.finalize();
        report.recomputed_root = Some(root);
        report.logical_ok = Some(root == footer.logical_root);
    }
    Ok(report)
}

fn verify_packed(
    path: &Path,
    level: IntegrityLevel,
    max_block_bytes: usize,
    hasher: Option<CanonicalHasher<'_>>,
) -> V6Result<VerifyReport> {
    // §124: um PACKED válido exige header, footer, directório e ranges
    // coerentes — tudo verificado já no `open`.
    let reader = open_packed(path, max_block_bytes)?;
    verify_packed_reader(&reader, level, hasher)
}

/// Verifica um segmento PACKED ja aberto, seja qual for a origem dos bytes.
///
/// E a mesma verificacao de [`verify_segment`] sem o pressuposto de que o
/// segmento vive num caminho local: um [`PackedSegmentReader`] sobre object
/// storage (SPEC-0050 §85) passa por este mesmo codigo, e e isso que impede
/// que a autoridade de §84 — `logical_root`/`physical_digest` calculados pelo
/// Heraclitus, nunca o `ETag` — degenere numa segunda implementacao so para o
/// tier frio.
pub fn verify_packed_reader<S: BlockSource>(
    reader: &PackedSegmentReader<S>,
    level: IntegrityLevel,
    hasher: Option<CanonicalHasher<'_>>,
) -> V6Result<VerifyReport> {
    if level >= IntegrityLevel::Logical && hasher.is_none() {
        return Err(corrupt(
            "hrkl v6 verify",
            "LOGICAL verification requires a canonical hasher",
        ));
    }
    let mut counters = ScanCounters::default();
    let mut notes = Vec::new();
    let mut logical_ok = None;
    let mut recomputed_root = None;
    let mut physical_ok = true;

    if level >= IntegrityLevel::Physical {
        // Ler cada bloco valida o CRC de §48 (header + payload comprimido).
        for i in 0..reader.block_count() {
            match reader.read_block(i, &mut counters) {
                Ok(_) => {}
                Err(e) => {
                    physical_ok = false;
                    notes.push(format!("block {i}: {e}"));
                }
            }
        }
    }

    if level >= IntegrityLevel::Logical && physical_ok {
        let hasher = hasher.expect("checked by the caller");
        let mut acc = MerkleAccumulatorV1::new();
        let mut n = 0u64;
        reader.for_each_record(&mut counters, |r| {
            acc.push_record_hash(&hasher(r.lsn, r.hlc, r.payload)?);
            n += 1;
            Ok(())
        })?;
        let root = acc.finalize();
        recomputed_root = Some(root);
        logical_ok = Some(root == reader.footer.logical_root && n == reader.footer.record_count);
    }

    if level >= IntegrityLevel::Forensic {
        // O envelope existe sempre; carimbos e réplicas são responsabilidade do
        // módulo de compliance (§98) e do de replicação (§184).
        notes.push(format!(
            "attestation imprint {}",
            hex32(
                &attestation_for(
                    reader.header.storage_namespace_id,
                    reader.header.segment_id,
                    &reader.footer
                )
                .imprint()
            )
        ));
    }

    Ok(VerifyReport {
        level,
        layout: PhysicalLayout::Packed,
        segment_id: reader.header.segment_id,
        record_count: reader.footer.record_count,
        min_lsn: reader.footer.min_lsn,
        max_lsn: reader.footer.max_lsn,
        block_count: reader.footer.block_count,
        declared_root: reader.footer.logical_root,
        recomputed_root,
        physical_ok,
        logical_ok,
        counters,
        notes,
    })
}

/// Prova pericial de um LSN (SPEC-0050 §122).
pub struct LsnProof {
    pub lsn: Lsn,
    pub canonical_record_hash: [u8; 32],
    /// HLC e payload persistido (cifrado, se a base cifra): o que é preciso
    /// para recalcular `canonical_record_hash` sem acreditar nele.
    pub record_hlc: u64,
    pub payload: Vec<u8>,
    pub proof: InclusionProof,
    pub logical_root: [u8; 32],
    pub envelope: AttestationEnvelopeV1,
}

/// `heraclitus prove --lsn X`.
///
/// Devolve o hash canónico do registo, a prova de inclusão, a raiz lógica do
/// segmento e o envelope de atestação — que é o que uma perícia precisa para
/// ligar o registo ao carimbo do tempo.
pub fn prove_lsn(
    path: &Path,
    lsn: Lsn,
    max_block_bytes: usize,
    hasher: CanonicalHasher<'_>,
) -> V6Result<Option<LsnProof>> {
    SegmentoProvavel::abrir(path, max_block_bytes, hasher)?.provar(lsn)
}

/// Um segmento selado lido uma vez, para provar vários dos seus registos.
///
/// [`prove_lsn`] relê o ficheiro e refaz a árvore em cada chamada, e um pacote
/// com mil registos do mesmo segmento fazia-o mil vezes. Fica em memória do
/// tamanho do segmento: guarde um de cada vez.
pub struct SegmentoProvavel {
    registos: Vec<(Lsn, u64, Vec<u8>)>,
    hashes: Vec<[u8; 32]>,
    arvore: super::merkle::MerkleTreeV1,
    logical_root: [u8; 32],
    envelope: AttestationEnvelopeV1,
}

impl SegmentoProvavel {
    pub fn abrir(
        path: &Path,
        max_block_bytes: usize,
        hasher: CanonicalHasher<'_>,
    ) -> V6Result<Self> {
        const CTX: &str = "hrkl v6 prove";
        let mut registos = Vec::new();
        let (footer, segment_id, namespace) = match read_head(path)? {
            PhysicalLayout::Raw => {
                let scan = scan_raw_segment(path)?;
                let footer = scan
                    .footer
                    .ok_or_else(|| corrupt(CTX, "cannot prove against an unsealed segment"))?;
                registos.extend(scan.records.into_iter().map(|r| (r.lsn, r.hlc, r.payload)));
                (
                    footer,
                    scan.header.segment_id,
                    scan.header.storage_namespace_id,
                )
            }
            PhysicalLayout::Packed => {
                let reader = open_packed(path, max_block_bytes)?;
                reader.for_each_record(&mut ScanCounters::default(), |r| {
                    registos.push((r.lsn, r.hlc, r.payload.to_vec()));
                    Ok(())
                })?;
                (
                    reader.footer,
                    reader.header.segment_id,
                    reader.header.storage_namespace_id,
                )
            }
        };
        let hashes = registos
            .iter()
            .map(|(lsn, hlc, payload)| hasher(*lsn, *hlc, payload))
            .collect::<V6Result<Vec<_>>>()?;
        Ok(Self {
            arvore: super::merkle::MerkleTreeV1::new(&hashes),
            hashes,
            registos,
            logical_root: footer.logical_root,
            envelope: attestation_for(namespace, segment_id, &footer),
        })
    }

    /// `None` se o segmento não tem este LSN.
    pub fn provar(&self, lsn: Lsn) -> V6Result<Option<LsnProof>> {
        let Ok(index) = self.registos.binary_search_by_key(&lsn, |r| r.0) else {
            return Ok(None);
        };
        let proof = self
            .arvore
            .prove(index)
            .ok_or_else(|| corrupt("hrkl v6 prove", "inclusion proof index out of range"))?;
        let (_, record_hlc, payload) = &self.registos[index];
        Ok(Some(LsnProof {
            lsn,
            canonical_record_hash: self.hashes[index],
            record_hlc: *record_hlc,
            payload: payload.clone(),
            proof,
            logical_root: self.logical_root,
            envelope: self.envelope,
        }))
    }
}

impl LsnProof {
    /// Fecha a prova contra a raiz declarada.
    pub fn verify(&self) -> bool {
        super::merkle::verify_inclusion_proof(
            &self.canonical_record_hash,
            &self.proof,
            &self.logical_root,
        ) && self.envelope.logical_root == self.logical_root
    }
}

/// Hex de 32 bytes, para relatórios de operação.
pub fn hex32(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Resumo humano de um segmento — o `heraclitus inspect` de §119.
pub fn inspect(path: &Path, max_block_bytes: usize) -> V6Result<String> {
    let layout = read_head(path)?;
    let physical_size = heraclitus_core::mundo::fs::metadata(path)?.len();
    let mut out = String::new();
    out.push_str("HRKL Segment\n\n");
    match layout {
        PhysicalLayout::Raw => {
            let scan = scan_raw_segment(path)?;
            let logical: u64 = scan.records.iter().map(|r| r.payload.len() as u64).sum();
            out.push_str(&format!(
                "Format               v6\nPhysical Layout      RAW\nCanonical Codec      v{}\n\n",
                scan.header.canonical_codec
            ));
            out.push_str(&format!(
                "Segment ID           {}\n",
                scan.header.segment_id
            ));
            out.push_str(&format!("Records              {}\n", scan.records.len()));
            if let Some(f) = &scan.footer {
                out.push_str(&format!(
                    "LSN                  {}..{}\n",
                    f.min_lsn, f.max_lsn
                ));
                out.push_str(&format!(
                    "Logical Root         {}\n",
                    hex32(&f.logical_root)
                ));
                out.push_str("Sealed               yes\n");
            } else {
                out.push_str("Sealed               no (active)\n");
            }
            out.push_str(&format!(
                "Physical             {physical_size} B\nLogical/Raw          {logical} B\n"
            ));
            if let Some(at) = scan.torn_at {
                out.push_str(&format!("Torn tail at         {at}\n"));
            }
        }
        PhysicalLayout::Packed => {
            let r = open_packed(path, max_block_bytes)?;
            let stored = r.directory.total_stored_bytes();
            let uncompressed = r.directory.total_uncompressed_bytes();
            out.push_str(&format!("Format               v6\nPhysical Layout      PACKED\nCanonical Codec      v{}\n\n", r.header.canonical_codec));
            out.push_str(&format!("Segment ID           {}\n", r.header.segment_id));
            out.push_str(&format!("Records              {}\n", r.footer.record_count));
            out.push_str(&format!(
                "LSN                  {}..{}\n",
                r.footer.min_lsn, r.footer.max_lsn
            ));
            out.push_str(&format!(
                "HLC                  {}..{}\n\n",
                r.footer.min_hlc, r.footer.max_hlc
            ));
            out.push_str(&format!("Blocks               {}\n", r.footer.block_count));
            out.push_str(&format!(
                "Compressed           {stored} B\nLogical/Raw          {uncompressed} B\n"
            ));
            let ratio = if uncompressed == 0 {
                1.0
            } else {
                stored as f64 / uncompressed as f64
            };
            out.push_str(&format!("Ratio                {ratio:.3}\n\n"));
            out.push_str(&format!(
                "Logical Root         {}\n",
                hex32(&r.footer.logical_root)
            ));
            out.push_str(&format!(
                "Contiguous LSN       {}\n",
                r.footer.is_contiguous_lsn()
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v6::packed::PackOptions;
    use crate::v6::packer::pack_segment;
    use crate::v6::raw::{RawSegmentWriter, SegmentInit};

    fn hasher(lsn: Lsn, hlc: u64, payload: &[u8]) -> V6Result<[u8; 32]> {
        let mut h = blake3::Hasher::new();
        h.update(b"TEST:OPAQUE");
        h.update(&lsn.to_le_bytes());
        h.update(&hlc.to_le_bytes());
        h.update(payload);
        Ok(*h.finalize().as_bytes())
    }

    fn dir_teste(nome: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("hrkl6-verify-{}-{nome}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn escreve_raw(path: &Path, n: u64) -> FooterV6 {
        let init = SegmentInit {
            segment_id: 5,
            created_hlc: 1,
            first_lsn: 500,
            writer_epoch: 1,
            storage_namespace_id: [0x9A; 16],
        };
        let mut w = RawSegmentWriter::create(path, init).unwrap();
        for i in 0..n {
            let p = format!("registro {i} com conteudo").into_bytes();
            w.append(500 + i, 10 + i, &p, &hasher(500 + i, 10 + i, &p).unwrap())
                .unwrap();
        }
        w.seal().unwrap()
    }

    #[test]
    fn verificacao_logica_fecha_em_raw_e_packed() {
        let d = dir_teste("niveis");
        let raw = d.join("s.hrkl");
        let packed = d.join("s.g1.hrkl");
        escreve_raw(&raw, 1_500);
        pack_segment(&raw, &packed, PackOptions::default(), 0, 1, &hasher).unwrap();

        for p in [&raw, &packed] {
            let r = verify_segment(p, IntegrityLevel::Logical, 1 << 26, Some(&hasher)).unwrap();
            assert!(r.is_ok(), "{:?} falhou: {:?}", p, r.notes);
            assert_eq!(r.recomputed_root, Some(r.declared_root));
            assert_eq!(r.record_count, 1_500);
        }
    }

    #[test]
    fn verificacao_logica_sem_hasher_e_erro_e_nao_um_ok_optimista() {
        let d = dir_teste("sem-hasher");
        let raw = d.join("s.hrkl");
        let packed = d.join("s.g1.hrkl");
        escreve_raw(&raw, 50);
        pack_segment(&raw, &packed, PackOptions::default(), 0, 1, &hasher).unwrap();
        assert!(verify_segment(&packed, IntegrityLevel::Logical, 1 << 26, None).is_err());
        // FAST/PHYSICAL não precisam de hasher.
        assert!(
            verify_segment(&packed, IntegrityLevel::Physical, 1 << 26, None)
                .unwrap()
                .is_ok()
        );
    }

    #[test]
    fn corrupcao_num_bloco_e_reportada_e_nao_escondida() {
        let d = dir_teste("corrupto");
        let raw = d.join("s.hrkl");
        let packed = d.join("s.g1.hrkl");
        escreve_raw(&raw, 400);
        pack_segment(&raw, &packed, PackOptions::default(), 0, 1, &hasher).unwrap();

        let mut bytes = std::fs::read(&packed).unwrap();
        let at = super::super::header::FILE_HEADER_LEN + super::super::block::BLOCK_HEADER_LEN + 3;
        bytes[at] ^= 0xff;
        std::fs::write(&packed, &bytes).unwrap();

        let r = verify_segment(&packed, IntegrityLevel::Physical, 1 << 26, None).unwrap();
        assert!(!r.physical_ok);
        assert!(!r.notes.is_empty());
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: um registo corrompido a
    /// meio de um RAW selado não pode passar por "cauda activa que acaba
    /// cedo". Antes, Fast e Physical davam `is_ok()` porque a varredura parava
    /// no registo estragado e nunca via o footer válido no EOF.
    #[test]
    fn raw_selado_com_registo_corrompido_a_meio_falha_a_verificacao_fisica() {
        let d = dir_teste("raw-selado-corrompido");
        let raw = d.join("s.hrkl");
        escreve_raw(&raw, 50);

        let mut bytes = std::fs::read(&raw).unwrap();
        let meio = bytes.len() / 2;
        bytes[meio] ^= 0xff;
        std::fs::write(&raw, &bytes).unwrap();

        for nivel in [IntegrityLevel::Fast, IntegrityLevel::Physical] {
            let r = verify_segment(&raw, nivel, 1 << 26, None).unwrap();
            assert!(!r.physical_ok, "{nivel:?}: {:?}", r.notes);
            assert!(!r.is_ok());
            assert!(r.record_count < 50);
            assert!(
                r.notes.iter().any(|n| n.contains("sealed segment")),
                "{:?}",
                r.notes
            );
            assert!(!r.notes.iter().any(|n| n.contains("active tail")));
        }
    }

    /// Contraprova: uma cauda activa genuinamente rasgada (sem footer) continua
    /// a ser fisicamente válida até ao rasgo — o rasgo é esperado (§123).
    #[test]
    fn cauda_activa_rasgada_continua_fisicamente_valida() {
        let d = dir_teste("cauda-rasgada");
        let raw = d.join("s.active.hrkl");
        let init = SegmentInit {
            segment_id: 5,
            created_hlc: 1,
            first_lsn: 500,
            writer_epoch: 1,
            storage_namespace_id: [0x9A; 16],
        };
        let mut w = RawSegmentWriter::create(&raw, init).unwrap();
        for i in 0..20u64 {
            let p = format!("registro {i} com conteudo").into_bytes();
            w.append(500 + i, 10 + i, &p, &hasher(500 + i, 10 + i, &p).unwrap())
                .unwrap();
        }
        w.sync().unwrap();
        drop(w);
        let mut bytes = std::fs::read(&raw).unwrap();
        bytes.extend_from_slice(&[0x5Au8; 300]);
        std::fs::write(&raw, &bytes).unwrap();

        let r = verify_segment(&raw, IntegrityLevel::Physical, 1 << 26, None).unwrap();
        assert!(r.is_ok(), "{:?}", r.notes);
        assert_eq!(r.record_count, 20);
        assert!(r.notes.iter().any(|n| n.contains("active tail")));
        assert!(r.notes.iter().any(|n| n.contains("torn tail")));
    }

    #[test]
    fn prove_lsn_fecha_contra_a_raiz_em_ambos_os_layouts() {
        let d = dir_teste("prove");
        let raw = d.join("s.hrkl");
        let packed = d.join("s.g1.hrkl");
        let footer = escreve_raw(&raw, 777);
        pack_segment(&raw, &packed, PackOptions::default(), 0, 1, &hasher).unwrap();

        for p in [&raw, &packed] {
            for lsn in [500u64, 900, 1276] {
                let proof = prove_lsn(p, lsn, 1 << 26, &hasher).unwrap().unwrap();
                assert!(proof.verify(), "prova do lsn {lsn} não fecha em {p:?}");
                assert_eq!(proof.logical_root, footer.logical_root);
            }
            assert!(prove_lsn(p, 1, 1 << 26, &hasher).unwrap().is_none());
        }
    }

    #[test]
    fn inspect_produz_relatorio_para_os_dois_layouts() {
        let d = dir_teste("inspect");
        let raw = d.join("s.hrkl");
        let packed = d.join("s.g1.hrkl");
        escreve_raw(&raw, 300);
        pack_segment(&raw, &packed, PackOptions::default(), 0, 1, &hasher).unwrap();

        let a = inspect(&raw, 1 << 26).unwrap();
        assert!(a.contains("RAW") && a.contains("Logical Root"));
        let b = inspect(&packed, 1 << 26).unwrap();
        assert!(b.contains("PACKED") && b.contains("Blocks") && b.contains("Ratio"));
    }
}
