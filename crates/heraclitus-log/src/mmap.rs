//! CPM-600 — Memory-Mapping Model. A read-only, zero-copy `mmap` view over a
//! sealed `.hrkl` segment, for analytical / query-time scans.
//!
//! CPM-600-DIR-001 (MUST): analytical segment maps are instantiated read-only
//! (`PROT_READ` + `MAP_SHARED`). CPM-600-DIR-002 (SHALL NOT): no write ever
//! touches an active read map — the map borrows an immutable, sealed segment,
//! so I-001 (the log is the single source of truth) cannot be corrupted by a
//! wild user-space pointer.
//!
//! This is **additive and isolated**: it does not touch the append or recovery
//! paths. It gives the read side a zero-copy alternative to the
//! `File`/`seek`/`read_exact` loop — records are yielded as slices straight out
//! of the page cache, with no per-record allocation or copy.
//!
//! # NÃO LIGAR AO SCAN SEM MEDIR PRIMEIRO
//!
//! Zero-copy **não é** automaticamente mais rápido, e neste caso não é. Medido
//! em 2026-08-15 com `benches/mmap_vs_read.rs` — mesmo nível de trabalho dos
//! dois lados, mapa reutilizado (o uso realista de um segmento selado):
//!
//! ```text
//! registos pequenos  200000x   64B | read  18.4ms | mmap 0.87x
//! registos medios     50000x 1024B | read  19.7ms | mmap 0.24x
//! registos grandes     5000x16384B | read  33.3ms | mmap 0.26x
//! ```
//!
//! **Perde em todas as configurações**, e mais quanto maiores os registos — a
//! assinatura de faltas de página a dominar. O `BufReader` beneficia do
//! read-ahead sequencial do kernel; o `mmap` paga uma falta suave por página.
//!
//! O módulo fica porque a medição é **estreita**, não porque o código esteja
//! errado. Não foi medido: Linux (falta de página mais barata), os `madvise`
//! abaixo (que **não estão implementados** — o módulo corre sem a afinação que a
//! sua própria spec prevê), cache frio, e sobretudo **acesso parcial** a um
//! segmento grande, que é onde o zero-copy tem hipóteses reais e onde o
//! `SkipScanner` naturalmente vai a seguir.
//!
//! Antes de promover isto ao caminho vivo, **volte a correr o benchmark na
//! plataforma de destino e com o padrão de acesso real.** Ligá-lo hoje, aqui,
//! para varredura sequencial, seria uma regressão medida.
//!
//! ## Kernel hints (CPM-600 "Granularidade" / "NUMA")
//! `madvise` hints — `MADV_SEQUENTIAL`/`MADV_WILLNEED` for cache residency and
//! the spec's **Huge Pages** (`MADV_HUGEPAGE`, 2 MB/1 GB) — plus **NUMA**
//! affinity (binding scan threads to the node backing the file cache) are
//! Linux-only runtime tuning. They need either a newer `memmap2` `advise` API
//! or raw `libc`, so they are left as a documented deployment step rather than
//! pulled into this dependency-light, cross-platform crate. The core CPM-600
//! contract realized here is the read-only (`PROT_READ`/`MAP_SHARED`) zero-copy
//! mapping itself.

use crate::format::{self, Decoded, SegmentHeader, HEADER_LEN};
use heraclitus_core::mundo::fs::File;
use heraclitus_core::{HeraclitusError, Lsn};
use memmap2::Mmap;
use std::path::Path;

/// A read-only memory-mapped sealed segment (CPM-600).
pub struct MappedSegment {
    mmap: Mmap,
    /// `format_version` from the segment header — drives per-version decode.
    pub version: u16,
}

impl MappedSegment {
    /// Map a sealed segment read-only and validate its header.
    ///
    /// # Safety
    /// The caller must guarantee the file is **sealed** (immutable) and will
    /// not be truncated or mutated by any process while the map lives.
    /// Truncating a file under a live map is UB (SIGBUS / invalid reads);
    /// a doc-comment contract on a safe fn cannot enforce that (auditoria
    /// 2027-01-01), so this is `unsafe fn` — the obligation is the caller's.
    pub unsafe fn open(path: &Path) -> Result<Self, HeraclitusError> {
        let file = File::open(path).map_err(|e| HeraclitusError::Corruption {
            context: format!("mmap open {}", path.display()),
            detail: e.to_string(),
        })?;
        // SAFETY: sealed segment, opened read-only, never mutated in place.
        let mmap = match heraclitus_core::mundo::fs::de_verdade(&file) {
            Some(file) => unsafe { Mmap::map(file) },
            None => Err(std::io::ErrorKind::Unsupported.into()),
        }
        .map_err(|e| HeraclitusError::Corruption {
            context: format!("mmap map {}", path.display()),
            detail: e.to_string(),
        })?;
        // NOTE: madvise (SEQUENTIAL/WILLNEED/HUGEPAGE) + NUMA affinity are the
        // Linux runtime tuning of CPM-600 — see the module docs; not wired here.
        let hdr = SegmentHeader::decode(&mmap[..])?;
        Ok(Self {
            mmap,
            version: hdr.version,
        })
    }

    /// The raw mapped bytes (including header/footer).
    pub fn as_bytes(&self) -> &[u8] {
        &self.mmap
    }

    /// Zero-copy iterator over the records after the segment header, stopping at
    /// the footer or the first torn boundary. Each payload slice borrows the
    /// mapped pages directly — no copy.
    pub fn records(&self) -> RecordIter<'_> {
        RecordIter {
            buf: &self.mmap[HEADER_LEN.min(self.mmap.len())..],
            version: self.version,
            finished: false,
        }
    }
}

/// Zero-copy record cursor over a mapped segment body.
pub struct RecordIter<'a> {
    buf: &'a [u8],
    version: u16,
    finished: bool,
}

impl<'a> Iterator for RecordIter<'a> {
    /// `Result<(lsn, hlc, payload), HeraclitusError>` — `payload` borrows the mmap.
    /// Auditoria B6: distingue fim limpo (EOF / Footer) de corrupção ou escrita incompleta.
    type Item = Result<(Lsn, u64, &'a [u8]), HeraclitusError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished || self.buf.is_empty() {
            return None;
        }
        match format::decode_record(self.version, self.buf) {
            Decoded::Record(lsn, hlc, payload, consumed) => {
                self.buf = &self.buf[consumed..];
                Some(Ok((lsn, hlc, payload)))
            }
            Decoded::Footer(_) => {
                // Fim legítimo do segmento selado
                self.finished = true;
                self.buf = &[];
                None
            }
            Decoded::Torn => {
                // Buffer não-vazio que falhou no decode é corrupção/escrita rasgada
                self.finished = true;
                self.buf = &[];
                Some(Err(HeraclitusError::Corruption {
                    context: "mmap segment record scan".into(),
                    detail: "registro corrompido, CRC inválido ou escrita incompleta".into(),
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{encode_record, SegmentFooter};
    use std::io::Write;

    /// Hand-build a sealed v5 segment (header + records + footer), byte-exact to
    /// what the writer produces, then map it and iterate zero-copy.
    #[test]
    fn maps_and_iterates_sealed_v5_segment() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{:020}.hrkl", 7));

        let payloads: [&[u8]; 3] = [b"alpha", b"bravo-payload", b"charlie"];
        let mut hashes = Vec::new();
        {
            let mut f = File::create(&path).unwrap();
            let hdr = SegmentHeader {
                version: format::FORMAT_VERSION,
                segment_id: 7,
                created_hlc: 1,
            };
            f.write_all(&hdr.encode()).unwrap();
            for (i, p) in payloads.iter().enumerate() {
                let rec = encode_record(format::FORMAT_VERSION, 100 + i as u64, 500 + i as u64, p)
                    .unwrap();
                hashes.push(format::record_leaf(format::FORMAT_VERSION, &rec));
                f.write_all(&rec).unwrap();
            }
            // Seal with a footer so records() must stop exactly at it.
            let footer = SegmentFooter {
                record_count: 3,
                min_lsn: 100,
                max_lsn: 102,
                blake3_root: [0u8; 32],
            };
            f.write_all(&footer.encode()).unwrap();
            f.sync_all().unwrap();
        }

        let seg = unsafe { MappedSegment::open(&path) }.unwrap();
        assert_eq!(seg.version, format::FORMAT_VERSION);

        let got: Vec<(Lsn, u64, Vec<u8>)> = seg
            .records()
            .map(|r| {
                let (l, h, p) = r.expect("registro integro");
                (l, h, p.to_vec())
            })
            .collect();
        assert_eq!(
            got.len(),
            3,
            "iteration must stop at the footer, not read it"
        );
        assert_eq!(got[0], (100, 500, b"alpha".to_vec()));
        assert_eq!(got[1], (101, 501, b"bravo-payload".to_vec()));
        assert_eq!(got[2], (102, 502, b"charlie".to_vec()));

        // The mapped bytes are the whole file (header + 3 records + footer).
        assert!(seg.as_bytes().len() > HEADER_LEN + format::FOOTER_LEN);
    }

    /// A tampered byte in a mapped record yields Corruption error instead of silently stopping.
    #[test]
    fn tampered_record_halts_iteration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{:020}.hrkl", 0));
        {
            let mut f = File::create(&path).unwrap();
            let hdr = SegmentHeader {
                version: format::FORMAT_VERSION,
                segment_id: 0,
                created_hlc: 1,
            };
            f.write_all(&hdr.encode()).unwrap();
            let rec0 = encode_record(format::FORMAT_VERSION, 0, 0, b"good").unwrap();
            let mut rec1 = encode_record(format::FORMAT_VERSION, 1, 0, b"tampered").unwrap();
            let n = rec1.len();
            rec1[n - 1] ^= 0x01; // flip a payload byte; CRC no longer matches
            f.write_all(&rec0).unwrap();
            f.write_all(&rec1).unwrap();
            f.sync_all().unwrap();
        }
        let seg = unsafe { MappedSegment::open(&path) }.unwrap();
        let got: Vec<Result<Lsn, _>> = seg.records().map(|r| r.map(|(l, _, _)| l)).collect();
        assert_eq!(
            got.len(),
            2,
            "deve retornar o primeiro OK e o segundo Err(Corruption)"
        );
        assert_eq!(got[0].as_ref().unwrap(), &0);
        assert!(matches!(got[1], Err(HeraclitusError::Corruption { .. })));
    }
}
