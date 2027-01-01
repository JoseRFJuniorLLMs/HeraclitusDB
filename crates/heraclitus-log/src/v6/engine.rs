//! Caminho vivo e explícito do HRKL v6.
//!
//! O [`V6Log`] é deliberadamente um motor separado de [`crate::Log`]. O log
//! legado tem uma API concorrente, um catálogo próprio e segmentos v1--v5; fazer
//! `Log::open` mudar silenciosamente de backend colocaria uma migração de disco
//! no caminho de arranque de bases existentes. Em vez disso este tipo abre um
//! directório v6 novo, com layout próprio e um protocolo de recovery que pode
//! ser exercitado isoladamente.
//!
//! ```text
//! <root>/segments/00000000000000000000.active.hrkl
//! <root>/segments/00000000000000000000.g0000.raw.hrkl
//! <root>/segments/00000000000000000000.g0001.packed.hrkl
//! <root>/manifests/CURRENT
//! <root>/manifests/manifest-0000000001.hrkm
//! ```
//!
//! O nome `.active` é parte da garantia de recovery: só ele pode sofrer
//! `repair_active_tail`. Um `.raw` final é uma geração selada mesmo se o seu
//! footer estiver danificado; nesse caso o motor falha alto em vez de truncar
//! história.

use heraclitus_core::mundo::fs::Caminho as _;
use heraclitus_core::mundo::relogio::Instant;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use heraclitus_core::partes::parte;
use heraclitus_core::runtime::{
    DatabaseManifest, DerivedArtifactRef, PhysicalLayout, SegmentDescriptorV2,
};
use heraclitus_core::{Episode, FsyncPolicy, HeraclitusError, Hlc, Lsn, SegmentId};
use heraclitus_crypto::KeyStore;
use tokio::sync::broadcast;

use super::arvore::Arvore;
use super::canonical::CANONICAL_CODEC_V1;
use super::compress::PackingProfile;
use super::error::{corrupt, V6Result, HARD_MAX_BLOCK_BYTES};
use super::header::FileHeaderV6;
use super::hrki::{caminho_sidecar, construir_para_packed, Hrki, IndexPolicy, IndexPolicySet};
use super::manifest::{
    attach_parquet, attach_sidecar, quarantine_generation as quarantine_manifest_generation,
    record_pack, register_sealed_raw, set_legal_hold, ManifestStore, HRKM_MAGIC,
};
use super::packed::{open_packed, PackOptions, ScanCounters};
use super::packer::{pack_segment, PackOutcome};
use super::raw::{
    find_raw_record, percorrer_raw_segmento, percorrer_raw_segmento_desde, read_footer,
    read_sealing_footer, repair_active_tail, scan_raw_segment, ControloVarredura, FimPercurso,
    RawSegmentWriter, SegmentInit,
};
use super::receipts::{persist_pack_receipt, physical_digest_of_file};
use super::verify::{verify_segment as verify_segment_file, IntegrityLevel, VerifyReport};

mod descarte;
mod historico;
pub use descarte::Descartado;
pub(crate) use historico::bytes_canonicos;
pub use historico::{Abertura, Passagem, Provado, RegistoPersistido};
mod reparo;
pub use reparo::{reparar_parado, Fontes, RegistoBruto, Reparo, Tentativa, Trazer};

const SEGMENTS_DIR: &str = "segments";
const MANIFESTS_DIR: &str = "manifests";
const RAW_GENERATION: u32 = 0;

/// Built-ins que [`V6Log::scan_builtin_eq_capped`] poda pelo Bloom do HRKI,
/// sondando o filtro com o valor EM CLARO.
///
/// Auditoria recursiva 2026-10-03, iteração 1: o sidecar só grava o hash da
/// política, não a política de cada campo, por isso o leitor não consegue saber
/// se o filtro de `agent_id` guarda o valor ou `keyed_blake3(index_key, valor)`.
/// Um sidecar `HashedEquality` destes campos fazia a sonda em claro falhar em
/// quase todos os PACKED, que eram podados em silêncio — o falso negativo que o
/// HRKI nunca pode produzir. [`V6Log::build_pending_hrki`] recusa, por isso,
/// publicar tal sidecar no manifest.
const BUILTINS_PODADOS_EM_CLARO: [&str; 2] = ["agent_id", "session_id"];
type SharedPackedReader = Arc<super::packed::PackedSegmentReader<super::packed::PathSource>>;

/// Offsets dos registos de cada RAW selado, guardados no seal até ao pack.
///
/// Auditoria 2026-10-16, O8: uma leitura pontual num RAW selado ainda não
/// empacotado percorria o ficheiro desde o cabeçalho — O(posição) — porque os
/// offsets só existiam no writer da cauda activa. O writer já os tem no seal;
/// guardá-los torna a leitura um `seek` até o pack publicar a geração PACKED.
/// Limitado a [`OFFSETS_RAW_SELADOS_MAX`] segmentos (FIFO): com o packing
/// atrasado não cresce sem fim, e o que sai cai no percurso completo, que é a
/// definição. Depois de um restart também: os offsets não são persistidos.
#[derive(Default)]
struct OffsetsRawSelados {
    por_caminho: std::collections::HashMap<PathBuf, (Lsn, Arc<Vec<u64>>)>,
    ordem: std::collections::VecDeque<PathBuf>,
}

const OFFSETS_RAW_SELADOS_MAX: usize = 64;

impl OffsetsRawSelados {
    fn guardar(&mut self, caminho: PathBuf, primeiro: Lsn, offsets: Vec<u64>) {
        if self
            .por_caminho
            .insert(caminho.clone(), (primeiro, Arc::new(offsets)))
            .is_none()
        {
            self.ordem.push_back(caminho);
        }
        while self.ordem.len() > OFFSETS_RAW_SELADOS_MAX {
            if let Some(velho) = self.ordem.pop_front() {
                self.por_caminho.remove(&velho);
            }
        }
    }

    fn offset(&self, caminho: &Path, lsn: Lsn) -> Option<u64> {
        let (primeiro, offsets) = self.por_caminho.get(caminho)?;
        offsets
            .get(usize::try_from(lsn.checked_sub(*primeiro)?).ok()?)
            .copied()
    }
}

/// Escritor/reader v6 com manifesto `.hrkm` persistente.
///
/// A implementação prioriza a semântica de armazenamento e recuperação. O
/// writer é serializado por mutex e faz I/O síncrono; o motor legado permanece
/// a opção de throughput até a substituição do pipeline ser medida e aprovada
/// pelo gate de desempenho da SPEC.
/// Opções de uma passagem de GC (SPEC-0050 §90, §127).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcRunOptions {
    /// Quantas gerações do manifesto manter (§90).
    pub keep_manifests: usize,
    /// §127 — uma geração em quarentena é evidência de um problema. Coletá-la
    /// exige um pedido explícito, para que um scrub automático não destrua o
    /// ficheiro que a perícia quer ver. **Nunca ligar isto numa task de fundo.**
    pub collect_quarantined: bool,
}

impl Default for GcRunOptions {
    fn default() -> Self {
        Self {
            keep_manifests: 3,
            collect_quarantined: false,
        }
    }
}

pub struct V6Log {
    root: PathBuf,
    segments_dir: PathBuf,
    manifest_store: ManifestStore,
    state: Arc<Mutex<V6State>>,
    sync_stop: Option<std::sync::mpsc::Sender<()>>,
    sync_worker: Option<std::thread::JoinHandle<()>>,
    /// Serializa workers de packing sem tomar o mutex do writer. O trabalho
    /// pesado (leitura+Zstd+fsync) nunca bloqueia append; só o publish curto do
    /// HRKM volta a tomar `state`.
    packing_lock: Mutex<()>,
    /// Serializa a reconstrução/publicação de sidecars derivados.
    sidecar_lock: Mutex<()>,
    /// `block_count` por geração PACKED, lido do rodapé UMA vez.
    ///
    /// O `/metrics` é chamado por um scraper de quinze em quinze segundos, para
    /// sempre, e cada chamada abria o rodapé de TODAS as gerações empacotadas
    /// do manifesto só para somar os blocos. Uma geração publicada é imutável
    /// — o caminho identifica-a e o valor nunca muda — portanto ler duas vezes
    /// é ler uma vez a mais. A cache é por caminho e nunca precisa de
    /// invalidação: uma geração recolhida pelo GC simplesmente deixa de estar
    /// no manifesto e a sua entrada fica órfã, o que custa bytes e não erros.
    blocos_por_geracao: Mutex<std::collections::HashMap<PathBuf, u64>>,
    packed_readers: Mutex<std::collections::HashMap<PathBuf, SharedPackedReader>>,
    offsets_raw_selados: Mutex<OffsetsRawSelados>,
    /// Quem espera por um `fsync` partilhado. Ver [`V6Log::persistir_ate`].
    fila_do_disco: (Mutex<FilaDoDisco>, std::sync::Condvar),
    /// A árvore de histórico. Tranca-se sempre DEPOIS do `state`, nunca antes.
    arvore: Arc<Mutex<Arvore>>,
    arvore_stop: Option<std::sync::mpsc::Sender<()>>,
    arvore_worker: Option<std::thread::JoinHandle<()>>,
    hlc: Arc<Hlc>,
    fsync: FsyncPolicy,
    segment_max_bytes: u64,
    keystore: Option<Arc<KeyStore>>,
    tail_tx: broadcast::Sender<(Lsn, Arc<Episode>)>,
    metrics: V6Metrics,
    /// SPEC-0050 §92 — leitores pinados que o GC tem de respeitar.
    pins: super::gc::PinRegistry,
    /// Posse exclusiva do directório entre processos. É o último campo de
    /// propósito: os campos caem por ordem de declaração, e a trava só pode
    /// cair depois de fechado tudo o que escreve.
    _trava: crate::trava::TravaDoLog,
}

#[derive(Default)]
struct V6Metrics {
    append_bytes: AtomicU64,
    pack_nanos: AtomicU64,
    pack_source_bytes: AtomicU64,
    pack_target_bytes: AtomicU64,
    blocks_read: AtomicU64,
    blocks_pruned: AtomicU64,
    bytes_pruned: AtomicU64,
    decompressed_bytes: AtomicU64,
    hrki_hits: AtomicU64,
    hrki_misses: AtomicU64,
    hrki_rebuilds: AtomicU64,
    canonical_verify_failures: AtomicU64,
    physical_crc_failures: AtomicU64,
}

/// Snapshot operacional da SPEC-0050 §150. Gauges de bytes/filas são
/// derivados do HRKM atual; contadores representam a vida deste processo.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct V6MetricsSnapshot {
    pub hrkl_append_bytes_total: u64,
    pub hrkl_raw_bytes: u64,
    pub hrkl_packed_bytes: u64,
    pub hrkl_compression_ratio: f64,
    pub hrkl_pack_queue_depth: u64,
    pub hrkl_pack_seconds: f64,
    pub hrkl_pack_throughput_bytes_sec: f64,
    pub hrkl_blocks_total: u64,
    pub hrkl_blocks_read: u64,
    pub hrkl_blocks_pruned: u64,
    pub hrkl_bytes_pruned: u64,
    pub hrkl_decompressed_bytes: u64,
    pub hrki_hits: u64,
    pub hrki_misses: u64,
    pub hrki_rebuilds: u64,
    pub cold_range_reads: u64,
    pub cold_bytes_downloaded: u64,
    pub parquet_export_lag_lsn: u64,
    pub canonical_verify_failures: u64,
    pub physical_crc_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrkiBuildOutcome {
    pub segment_id: SegmentId,
    pub generation: u32,
    pub path: PathBuf,
    pub size: u64,
    pub digest: [u8; 32],
}

/// Os cinco parâmetros de um scan por igualdade em campo built-in.
///
/// Agrupados num tipo porque viajam sempre juntos e sempre na mesma ordem —
/// cinco argumentos posicionais do mesmo par de tipos (`&str`, `&str`, `u64`,
/// `u64`, `usize`) são um convite a trocar `from` com `to` sem o compilador
/// dizer nada.
#[derive(Debug, Clone, Copy)]
struct BuiltinEqCriteria<'a> {
    field: &'a str,
    value: &'a str,
    from: Lsn,
    to: Lsn,
    max: usize,
}

/// SPEC-0050 §146/§203 — um segmento canónico à espera de projecção lakehouse.
///
/// Só a **fronteira** vive aqui. O `heraclitus-log` não conhece Parquet,
/// Iceberg, Delta nem `object_store`: entrega o caminho do PACKED activo e a
/// identidade lógica que a projecção tem de preservar, e é o `heraclitus-tier`
/// que materializa. É a mesma divisão da Fase 5 — o log expõe
/// [`crate::v6::BlockSource`], o tier implementa-a sobre range GETs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LakehousePending {
    pub segment_id: SegmentId,
    pub generation: u32,
    pub logical_root: [u8; 32],
    pub first_lsn: Lsn,
    pub last_lsn: Lsn,
    /// Caminho local do `.hrkl` PACKED activo desta geração.
    pub packed: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedGenerationSource {
    pub segment_id: SegmentId,
    pub generation: u32,
    pub source_generation: Option<u32>,
    pub created_hlc: u64,
    pub path: PathBuf,
}

struct V6State {
    manifest: DatabaseManifest,
    active: Option<ActiveSegment>,
    next_lsn: Lsn,
    last_sync: Instant,
    /// Até onde um `fsync` já confirmou a cauda activa (ver `duravel`).
    marcador: super::duravel::Marcador,
    /// O primeiro LSN que ainda não passou por um `fsync`.
    duravel: Lsn,
    dirty: bool,
    sync_error: Option<String>,
    /// Um seal CHEGOU a ser publicado no manifesto mas a criação do segmento
    /// seguinte falhou: o estado em disco é coerente e o próximo append
    /// volta a tentar criar este id. Ver `V6Log::repor_ativo`.
    ativo_pendente: Option<SegmentId>,
    /// Um seal falhou ANTES de o manifesto o registar (I/O ao selar, rename,
    /// reconcile, commit): o directório e o manifesto podem divergir e só o
    /// arranque os reconcilia. Os appends recusam com este motivo.
    degradado: Option<String>,
}

impl V6State {
    /// `fsync` da cauda activa e, só depois de ele voltar, o limite confirmado.
    ///
    /// Uma falha envenena o motor até ao arranque: depois dela não se sabe o que
    /// ficou no disco, e um segundo `fsync` pode responder que sim sem ter
    /// escrito nada.
    fn sincronizar(&mut self) -> V6Result<()> {
        let r = self.tentar_sincronizar();
        if let (Err(erro), Some(_)) = (&r, &self.active) {
            tracing::error!(%erro, "V6 fsync failed; writes disabled");
            self.sync_error = Some(erro.to_string());
        }
        r
    }

    fn tentar_sincronizar(&mut self) -> V6Result<()> {
        let active = self
            .active
            .as_mut()
            .ok_or_else(|| HeraclitusError::StorageEngine("V6Log sem segmento ativo".into()))?;
        active.writer.sync()?;
        self.marcador
            .publicar(active.id, active.writer.bytes_written());
        self.duravel = active.writer.next_expected_lsn();
        self.last_sync = Instant::now();
        self.dirty = false;
        Ok(())
    }
}

#[derive(Default)]
struct FilaDoDisco {
    a_correr: bool,
    /// Tudo o que é menor do que isto já está no disco.
    duravel: Lsn,
}

struct ActiveSegment {
    id: SegmentId,
    path: PathBuf,
    writer: RawSegmentWriter,
}

/// A geração activa de um candidato tal como estava no instantâneo, **ainda
/// por resolver** em caminho de disco.
struct GeracaoCandidata {
    layout: PhysicalLayout,
    location: String,
    physical_size: u64,
}

/// Um segmento candidato a uma varredura: leva os metadados de janela e a
/// geração activa por resolver, sem reter nada do manifesto.
///
/// Auditoria 2026-09-05, A55: as varreduras clonavam o `DatabaseManifest`
/// INTEIRO — `Vec<SegmentDescriptorV2>`, cada um com o seu `Vec` de gerações e
/// as `String` de localização — dentro do mutex do writer, para logo a seguir
/// ficarem com um ou dois candidatos. O escritor esperava por O(nº total de
/// segmentos) alocações a cada varredura. Aqui só sai do lock o que se vai
/// mesmo ler.
struct CandidatoVarredura {
    segment_id: SegmentId,
    /// `None` quando o descritor não tinha geração activa no instantâneo. O
    /// erro só nasce em [`CandidatoVarredura::resolver`] — ver lá porquê.
    geracao: Option<GeracaoCandidata>,
    first_lsn: Lsn,
    last_lsn: Lsn,
    record_count: u64,
    logical_root: [u8; 32],
    hrki: Option<DerivedArtifactRef>,
}

impl CandidatoVarredura {
    /// Resolve a geração activa no que o I/O precisa: caminho, layout e
    /// tamanho físico.
    ///
    /// Auditoria 2026-09-05, A55 (retrabalho pós-revisão): isto era feito para
    /// TODOS os candidatos do intervalo, dentro do lock, ao construir o
    /// instantâneo. `Corruption("segmento N sem geração ativa")` e os erros de
    /// `resolve_location` passavam a ser levantados avidamente, também para
    /// candidatos que uma varredura limitada por `max` nunca chegaria a abrir:
    /// para o mesmo estado em disco, o motor errava onde antes devolvia linhas.
    /// Preguiçoso, o erro volta a nascer só de um segmento que se leu mesmo.
    fn resolver(
        &self,
        root: &Path,
        contexto: &'static str,
    ) -> V6Result<(PathBuf, PhysicalLayout, u64)> {
        let geracao = self
            .geracao
            .as_ref()
            .ok_or_else(|| HeraclitusError::Corruption {
                context: contexto.into(),
                detail: format!("segmento {} sem geração ativa", self.segment_id),
            })?;
        Ok((
            resolve_location(root, &geracao.location)?,
            geracao.layout,
            geracao.physical_size,
        ))
    }
}

/// Tudo o que uma varredura precisa do estado, capturado num **único**
/// `lock_state()`.
///
/// Auditoria 2026-09-05, A55: o catálogo e a cauda activa eram lidos em dois
/// lockings distintos, e um `seal` concorrente entre eles movia os registos da
/// cauda para um segmento que o catálogo já capturado não continha — a
/// varredura devolvia `Ok` com um buraco no meio. Um instante só fecha a
/// janela.
struct InstantaneoVarredura<'a> {
    _pins: Vec<super::gc::PinGuard<'a>>,
    candidatos: Vec<CandidatoVarredura>,
    /// Caminho e primeiro LSN da cauda activa, no mesmo instante.
    cauda: Option<(PathBuf, Lsn)>,
    /// Offset, na cauda activa, do primeiro registo da janela (`from`, ou o
    /// primeiro LSN da cauda se a janela começar antes dela), se o writer o
    /// conhecer. O percurso da cauda começa aqui em vez de no cabeçalho.
    offset_cauda: Option<u64>,
    /// `next_lsn` no mesmo instante — o tecto de qualquer varredura.
    head: Lsn,
    /// Total de segmentos catalogados (estatística de poda).
    segmentos_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentFile {
    Active(SegmentId),
    Raw(SegmentId),
    Packed(SegmentId, u32),
}

#[derive(Default)]
pub(super) struct Inventory {
    pub(super) active: Vec<(SegmentId, PathBuf)>,
    pub(super) raw: Vec<(SegmentId, PathBuf)>,
    pub(super) packed: Vec<(SegmentId, u32, PathBuf)>,
}

impl V6Log {
    /// Abre um directório exclusivo do v6. Um directório legado com ficheiros
    /// `000...hrkl` na raiz é recusado para que a migração nunca seja implícita.
    pub fn open(
        root: impl Into<PathBuf>,
        segment_max_bytes: u64,
        fsync: FsyncPolicy,
    ) -> Result<Self, HeraclitusError> {
        Self::open_with_keystore(root, segment_max_bytes, fsync, None)
    }

    /// Variante que mantém a mesma cifra-at-rest do log legado. O hash
    /// canónico é calculado sobre o `StoragePayload` já cifrado, para que
    /// packing/verificação nunca dependam de plaintext.
    pub fn open_with_keystore(
        root: impl Into<PathBuf>,
        segment_max_bytes: u64,
        fsync: FsyncPolicy,
        keystore: Option<Arc<KeyStore>>,
    ) -> Result<Self, HeraclitusError> {
        if segment_max_bytes == 0 {
            return Err(HeraclitusError::Config(
                "segment_max_bytes do V6Log não pode ser zero".into(),
            ));
        }
        let root = root.into();
        heraclitus_core::ficheiros::criar_pastas(&root)?;
        reject_legacy_root(&root)?;
        // Antes de qualquer recuperação: tudo abaixo renomeia, trunca ou apaga.
        let trava = crate::trava::TravaDoLog::adquirir(&root)?;
        let segments_dir = root.join(SEGMENTS_DIR);
        heraclitus_core::ficheiros::criar_pastas(&segments_dir)?;
        let manifest_store = ManifestStore::open(root.join(MANIFESTS_DIR))?;
        // O processo anterior pode ter morrido entre um `rename` e o `fsync` da
        // pasta. Os nomes que daqui se vêem ainda podiam sumir num corte de
        // energia, e o arranque vai publicar um catálogo que conta com eles.
        for pasta in [&root, &segments_dir, manifest_store.dir()] {
            heraclitus_core::ficheiros::sincronizar_pasta(pasta)?;
        }
        // `.tmp` nunca é apontado por CURRENT, portanto é seguro varrê-lo
        // antes de decidir quais gerações são visíveis.
        let _ = manifest_store.sweep_orphan_temps()?;
        let _ = super::packer::sweep_orphan_temps(&segments_dir)?;

        let hlc = Arc::new(Hlc::new());
        let loaded = manifest_store.load()?;
        let loaded_manifest = loaded.as_ref().map(|l| l.manifest.clone());
        let mut inventory = discover(&segments_dir)?;

        // Um ficheiro activo demasiado curto para conter um header é um toco de
        // crash, não um segmento: os registos vêm DEPOIS do header, portanto um
        // ficheiro sem header completo não pode conter um único registo
        // committed. Removê-lo não perde nada; não o remover para o arranque.
        //
        // Isto TEM de acontecer aqui — antes da guarda de ambiguidade e antes
        // da primeira leitura de cabeçalho — por duas razões que a primeira
        // versão desta correcção falhou, por a ter posto 40 linhas abaixo:
        //
        //  1. Um toco não é uma cauda activa, logo não pode contar para o
        //     "more than one active RAW tail". A contar, um toco ao lado de um
        //     activo legítimo fazia o arranque recusar por ambiguidade.
        //  2. Quando não há manifesto — uma base nova antes do primeiro seal,
        //     ou uma cujas gerações se perderam — o `discover_namespace` logo
        //     a seguir lê o header de cada segmento do inventário, e num
        //     ficheiro de zero bytes o `read_exact` devolve `UnexpectedEof` e
        //     aborta o arranque. O sintoma era o de sempre (a base não abre)
        //     com diagnóstico pior: um erro de I/O cru, sem o "short header".
        //     É o caminho onde o `reconcile_raw` reconstrói o catálogo a partir
        //     dos RAW selados, portanto era também onde se perdia acesso a
        //     dados duráveis.
        //
        // A condição é deliberadamente só o comprimento. Um header completo com
        // bytes errados NÃO entra aqui: isso é corrupção e tem de falhar alto.
        let mut tocos = Vec::new();
        for (id, path) in &inventory.active {
            if super::raw::is_crash_stub(path).unwrap_or(false) {
                tocos.push((*id, path.clone()));
            }
        }
        for (id, path) in &tocos {
            tracing::warn!(
                segment = id,
                path = %path.display(),
                "segmento activo sem header completo: toco de um crash durante a criação; removido"
            );
            heraclitus_core::mundo::fs::remove_file(path)?;
        }
        if !tocos.is_empty() {
            inventory
                .active
                .retain(|(id, _)| !tocos.iter().any(|(toco, _)| toco == id));
        }

        if inventory.active.len() > 1 {
            return Err(corrupt(
                "hrkl v6 boot",
                "more than one active RAW tail; refusing ambiguous recovery",
            ));
        }

        // Auditoria 2027-01-01: manifestos perdidos com só PACKED em disco.
        // A reconciliação de órfãos só sabe reconstruir a partir de RAW
        // selados; sem manifesto e sem RAW, o catálogo nascia vazio, o head
        // voltava a 0 e os LSNs eram reutilizados sobre dados duráveis —
        // bifurcação silenciosa. Recusar é a única resposta honesta.
        if loaded_manifest.is_none() && !inventory.packed.is_empty() && inventory.raw.is_empty() {
            return Err(corrupt(
                "hrkl v6 boot",
                "manifests missing but PACKED segments exist and no RAW generation \
                 to reconcile from; refusing to open an empty database over durable data",
            ));
        }

        let namespace = match &loaded_manifest {
            Some(m) => m.storage_namespace_id,
            None => discover_namespace(&inventory)?.unwrap_or_else(|| new_namespace(&root)),
        };
        let mut manifest = loaded_manifest.unwrap_or_else(|| empty_manifest(namespace));
        if manifest.storage_namespace_id != namespace {
            return Err(corrupt(
                "hrkl v6 boot",
                "manifest namespace disagrees with storage",
            ));
        }

        // RAW final é sempre selado. Se um crash aconteceu depois do rename e
        // antes do commit do HRKM, este passo o torna visível sem perder a
        // geração que já estava fsync'd.
        let mut manifest_changed = false;
        for (id, path) in &inventory.raw {
            if manifest.segment(*id).is_some() {
                // Um RAW já apontado pelo HRKM não é revarrido no boot. Um
                // RAW que deixou de ser apontado pode ser o órfão seguro de um
                // crash entre o commit metadata-first do GC e o unlink; nesse
                // caso só é tolerado se houver PACKED activa e autoritativa.
                // O catálogo, header, footer e tamanho da autoridade activa
                // são validados abaixo; CRCs e hash físico pertencem ao
                // scrubber ou a `verify_sealed`.
                ensure_catalogued_raw_generation(&manifest, *id, path)?;
            } else {
                // Este é o único RAW que precisa de varrimento: foi selado e
                // renomeado antes de o processo conseguir publicar o HRKM.
                // A reconciliação é recovery de órfão, não o caminho normal.
                manifest_changed |= reconcile_raw(&mut manifest, &root, *id, path, namespace)?;
            }
        }
        validate_manifest_ranges(&manifest)?;
        validate_catalogued_generations(&root, &manifest, namespace)?;

        // Um active com footer válido caiu entre seal e rename. Promovê-lo
        // para RAW final antes do manifesto fecha essa janela sem truncamento.
        // O toco de crash já saiu do inventário lá em cima, antes da primeira
        // leitura de cabeçalho; aqui o activo, se existir, tem header completo.
        let mut active_from_disk = inventory.active.into_iter().next();
        if let Some((id, path)) = active_from_disk.as_ref() {
            super::raw::reescrever_por_confirmar(path, *id)?;
            let header = read_v6_header(path)?;
            check_header_identity(&header, *id, namespace, PhysicalLayout::Raw)?;
            // `read_sealing_footer` e não `read_footer`: os últimos 128 bytes de
            // uma cauda activa podem ser payload do cliente com uma imagem de
            // footer válida lá dentro. Renomear nesse caso deixava um RAW que
            // nenhum arranque seguinte consegue reconciliar (auditoria
            // recursiva 2026-10-03, iteração 1).
            if read_sealing_footer(path)?.is_some() {
                let final_path = raw_path(&segments_dir, *id);
                if final_path.existe() {
                    return Err(corrupt(
                        "hrkl v6 boot",
                        "active file with footer collides with an existing RAW generation",
                    ));
                }
                heraclitus_core::ficheiros::substituir(path, &final_path)?;
                super::raw::sync_parent_dir(&final_path)?;
                manifest_changed |=
                    reconcile_raw(&mut manifest, &root, *id, &final_path, namespace)?;
                active_from_disk = None;
            }
        }

        if manifest_changed {
            manifest_store.commit(&mut manifest)?;
        }
        validate_manifest_ranges(&manifest)?;

        // O HLC do processo novo nunca pode arrancar atrás do histórico já
        // selado. Isto é especialmente importante quando `seal_active` deixou
        // uma cauda nova mas vazia: não há records activos cujo timestamp possa
        // ser observado abaixo, porém `AS OF TIMESTAMP` continua a depender de
        // `ts_hlc` não-decrescente por LSN em todo o histórico.
        if let Some(max_hlc) = manifest.segments_v2.iter().map(|s| s.max_hlc).max() {
            hlc.observe(max_hlc);
        }

        let mut next_lsn = next_lsn_from_manifest(&manifest)?;
        let active = match active_from_disk {
            Some((id, path)) => {
                // A extensão `.active` é a autorização explícita para reparar.
                // Um footer com magic completo mas CRC inválido é recusado pelo
                // helper; ele é possível bit rot de uma geração selada.
                repair_active_tail(&path)?;
                super::raw::cortar_lote_incompleto(&path, |payload| {
                    Ok(crate::posicao_no_lote(&crate::decode_episode_payload(
                        crate::format::FORMAT_VERSION,
                        payload,
                    )?))
                })?;
                let scan = scan_raw_segment(&path)?;
                check_header_identity(&scan.header, id, namespace, PhysicalLayout::Raw)?;
                validate_active_records(&scan, next_lsn)?;
                if let Some(max_hlc) = scan.records.iter().map(|r| r.hlc).max() {
                    hlc.observe(max_hlc);
                }
                let writer = RawSegmentWriter::resume(&path, &persisted_hasher)?;
                if writer.next_expected_lsn() < next_lsn {
                    return Err(corrupt(
                        "hrkl v6 boot",
                        "active tail ends before catalogued history",
                    ));
                }
                next_lsn = writer.next_expected_lsn();
                ActiveSegment { id, path, writer }
            }
            None => create_active(
                &segments_dir,
                next_segment_id(&manifest),
                next_lsn,
                namespace,
                &hlc,
                manifest.manifest_generation,
            )?,
        };

        // Tudo o que sobreviveu ao arranque passa a confirmado: o que a cache de
        // páginas ainda tivesse vai agora ao disco, e o limite com ele.
        let mut active = active;
        active.writer.sync()?;
        let mut marcador = super::duravel::Marcador::abrir(&root)?;
        marcador.publicar_segmento_novo(active.id, active.writer.bytes_written())?;

        let base = manifest
            .segments_v2
            .iter()
            .map(|s| s.first_lsn)
            .min()
            .unwrap_or(active.writer.header().first_lsn);
        let arvore = Arc::new(Mutex::new(Arvore::abrir(&root, base, next_lsn, namespace)?));

        let (tail_tx, _) = broadcast::channel(4096);
        let state = Arc::new(Mutex::new(V6State {
            manifest,
            active: Some(active),
            next_lsn,
            last_sync: Instant::now(),
            marcador,
            duravel: next_lsn,
            dirty: false,
            sync_error: None,
            ativo_pendente: None,
            degradado: None,
        }));
        // Numa simulação não há fios de fundo: quem simula chama `flush` e
        // `guardar_a_arvore`, na ordem que a semente manda.
        let sem_fios = heraclitus_core::mundo::simulado();
        let (sync_stop, sync_worker) = match &fsync {
            _ if sem_fios => (None, None),
            FsyncPolicy::Always | FsyncPolicy::Shared => (None, None),
            FsyncPolicy::GroupCommit { interval_ms } => {
                let (stop, wake) = std::sync::mpsc::channel();
                let weak = Arc::downgrade(&state);
                let period = Duration::from_millis(*interval_ms);
                let worker = std::thread::Builder::new()
                    .name("hrkl-v6-fsync".into())
                    .spawn(move || {
                        let mut wait =
                            period.clamp(Duration::from_millis(1), Duration::from_secs(60));
                        loop {
                            let stopping = match wake.recv_timeout(wait) {
                                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                    true
                                }
                                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
                            };
                            let Some(state) = weak.upgrade() else {
                                break;
                            };
                            let Ok(mut state) = state.lock() else {
                                break;
                            };
                            if state.sync_error.is_some() {
                                break;
                            }
                            // Sem segmento activo (seal falhado: pendente ou degradado)
                            // não há writer para sincronizar. Não é uma falha de fsync:
                            // o estado próprio desse caso já recusa as escritas e deixa
                            // as leituras de LSN selado funcionar. Envenenar aqui com
                            // `sync_error` bloqueava também as leituras, para sempre.
                            if state.dirty
                                && state.active.is_none()
                                && (state.ativo_pendente.is_some() || state.degradado.is_some())
                            {
                                state.dirty = false;
                            }
                            if state.dirty
                                && (stopping || state.last_sync.elapsed() >= period)
                                && state.sincronizar().is_err()
                            {
                                break;
                            }
                            if stopping {
                                break;
                            }
                            wait = if state.dirty {
                                period.saturating_sub(state.last_sync.elapsed())
                            } else {
                                period
                            }
                            .clamp(Duration::from_millis(1), Duration::from_secs(60));
                        }
                    })?;
                (Some(stop), Some(worker))
            }
        };
        let (arvore_stop, arvore_worker) = if sem_fios {
            (None, None)
        } else {
            let (stop, worker) = historico::guardar_de_vez_em_quando(&state, &arvore)?;
            (Some(stop), Some(worker))
        };
        let mut log = Self {
            root,
            segments_dir,
            manifest_store,
            state,
            sync_stop,
            sync_worker,
            packing_lock: Mutex::new(()),
            sidecar_lock: Mutex::new(()),
            blocos_por_geracao: Mutex::new(std::collections::HashMap::new()),
            packed_readers: Mutex::new(std::collections::HashMap::new()),
            offsets_raw_selados: Mutex::new(OffsetsRawSelados::default()),
            fila_do_disco: Default::default(),
            arvore,
            arvore_stop,
            arvore_worker,
            hlc,
            fsync,
            segment_max_bytes,
            keystore: None,
            tail_tx,
            metrics: V6Metrics::default(),
            pins: super::gc::PinRegistry::new(),
            _trava: trava,
        };
        crate::initialize_legacy_policy_from_log(keystore.as_deref(), log.head(), |from, to| {
            log.scan(from, to)
        })?;
        log.keystore = keystore;
        log.adiantar_arvore(historico::ADIANTAR_NO_ARRANQUE)?;
        Ok(log)
    }

    /// Apensa um episódio e devolve o LSN. O HLC é carimbado dentro da secção
    /// crítica que também decide o LSN, mantendo a ordem monotónica por LSN.
    pub fn append(&self, episode: Episode) -> Result<Lsn, HeraclitusError> {
        self.append_stamped(episode).map(|(lsn, _)| lsn)
    }

    /// Como [`V6Log::append`], devolvendo também o episódio exacto que foi
    /// persistido. O carimbo acontece sob o mesmo mutex que atribui o LSN:
    /// appends concorrentes não conseguem inverter a ordem HLC/LSN.
    ///
    /// A cópia só acontece se um subscritor do `tail_subscribe` ainda segurar
    /// o mesmo `Arc`; o caminho quente usa [`V6Log::append_shared`].
    pub fn append_stamped(&self, episode: Episode) -> Result<(Lsn, Episode), HeraclitusError> {
        let (lsn, partilhado) = self.append_shared(episode)?;
        Ok((lsn, Arc::unwrap_or_clone(partilhado)))
    }

    /// Como [`V6Log::append_stamped`], devolvendo o episódio carimbado como o
    /// MESMO `Arc` que é publicado no `tail_subscribe`. Antes clonava-se o
    /// episódio inteiro sob o mutex de estado só para o devolver ao chamador,
    /// e o broadcast embrulhava o original num `Arc` à parte.
    pub fn append_shared(&self, episode: Episode) -> Result<(Lsn, Arc<Episode>), HeraclitusError> {
        let gravado = self.append_por_confirmar(episode)?;
        self.confirmar(gravado.0)?;
        Ok(gravado)
    }

    /// Como [`Self::append_shared`], mas com [`FsyncPolicy::Shared`] o registo
    /// ainda pode não estar no disco: falta [`Self::confirmar`]. Existe para quem
    /// tem de largar uma tranca sua antes de esperar pelo disco.
    pub fn append_por_confirmar(
        &self,
        mut episode: Episode,
    ) -> Result<(Lsn, Arc<Episode>), HeraclitusError> {
        let mut state = self.lock_state()?;
        episode.ts_hlc = self.hlc.now();
        self.append_um(&mut state, episode, None)
    }

    /// Com [`FsyncPolicy::Shared`], só devolve quando `lsn` está no disco. Com as
    /// outras políticas já aconteceu o que elas prometem.
    pub fn confirmar(&self, lsn: Lsn) -> Result<(), HeraclitusError> {
        match self.fsync {
            FsyncPolicy::Shared => self.persistir_ate(lsn),
            _ => Ok(()),
        }
    }

    /// Grava todos os episódios ou nenhum, seguidos e no mesmo segmento.
    ///
    /// Ninguém vê o lote a meio, e um corte a meio da escrita não deixa metade: o
    /// arranque reconhece-o pelo [`crate::LOTE_ATTR`] e retira o que ficou.
    pub fn append_lote(
        &self,
        episodios: Vec<Episode>,
    ) -> Result<Vec<(Lsn, Arc<Episode>)>, HeraclitusError> {
        let gravados = self.append_lote_por_confirmar(episodios)?;
        if let Some((lsn, _)) = gravados.last() {
            self.confirmar(*lsn)?;
        }
        Ok(gravados)
    }

    /// [`Self::append_lote`] sem esperar pelo disco: ver
    /// [`Self::append_por_confirmar`].
    pub fn append_lote_por_confirmar(
        &self,
        mut episodios: Vec<Episode>,
    ) -> Result<Vec<(Lsn, Arc<Episode>)>, HeraclitusError> {
        let Some(primeiro) = episodios.first() else {
            return Ok(Vec::new());
        };
        crate::marcar_lote(&primeiro.id.to_string(), &mut episodios);
        let mut state = self.lock_state()?;
        for e in &mut episodios {
            e.ts_hlc = self.hlc.now();
        }
        self.append_inner_locked(&mut state, episodios, None)
    }

    /// Um lote que já vem carimbado pelo consenso, a partir de `lsn`. Não espera
    /// pelo disco, como o [`Self::append_replicados`].
    pub fn append_lote_replicado(
        &self,
        lsn: Lsn,
        mut episodios: Vec<Episode>,
    ) -> Result<Vec<(Lsn, Arc<Episode>)>, HeraclitusError> {
        if let Some(primeiro) = episodios.first() {
            crate::marcar_lote(&primeiro.id.to_string(), &mut episodios);
        }
        self.append_replicados(lsn, episodios)
    }

    /// Registos seguidos que vêm de outro nó, já carimbados, a partir de `lsn`.
    ///
    /// **Não espera pelo disco**: quem chama tem estes registos guardados noutro
    /// sítio (o log do consenso) e confirma tudo de uma vez com
    /// [`Self::persistir_ate`] antes de se esquecer deles.
    pub fn append_replicados(
        &self,
        lsn: Lsn,
        episodios: Vec<Episode>,
    ) -> Result<Vec<(Lsn, Arc<Episode>)>, HeraclitusError> {
        let Some(ultimo) = episodios.last() else {
            return Ok(Vec::new());
        };
        self.hlc.observe(ultimo.ts_hlc);
        self.append_inner_locked(&mut *self.lock_state()?, episodios, Some(lsn))
    }

    /// Só devolve com êxito quando o registo `lsn` está no disco.
    ///
    /// Vários escritores pagam um `fsync` só: enquanto um corre, os que chegam
    /// gravam (a tranca do motor está livre) e esperam; quando ele acaba, um
    /// deles faz o seguinte por todos.
    pub fn persistir_ate(&self, lsn: Lsn) -> Result<(), HeraclitusError> {
        let (tranca, sinal) = &self.fila_do_disco;
        let mut fila = tranca.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if lsn < fila.duravel {
                return Ok(());
            }
            if !fila.a_correr {
                break;
            }
            fila = sinal.wait(fila).unwrap_or_else(|e| e.into_inner());
        }
        fila.a_correr = true;
        drop(fila);
        let feito = self.sincronizar_sem_parar_a_escrita(lsn);
        let mut fila = tranca.lock().unwrap_or_else(|e| e.into_inner());
        fila.a_correr = false;
        if let Ok(duravel) = &feito {
            fila.duravel = fila.duravel.max(*duravel);
        }
        sinal.notify_all();
        feito.map(|_| ())
    }

    /// Um `fsync` da cauda feito fora da tranca do motor. Devolve o primeiro LSN
    /// por confirmar.
    fn sincronizar_sem_parar_a_escrita(&self, lsn: Lsn) -> Result<Lsn, HeraclitusError> {
        let (ficheiro, id, bytes, ate) = {
            let mut state = self.lock_state()?;
            if lsn < state.duravel {
                return Ok(state.duravel);
            }
            if lsn >= state.next_lsn {
                return Err(HeraclitusError::Query(format!(
                    "o LSN {lsn} ainda não existe"
                )));
            }
            self.repor_ativo(&mut state)?;
            let Some(active) = state.active.as_ref() else {
                return Err(HeraclitusError::StorageEngine(
                    "V6Log sem segmento ativo".into(),
                ));
            };
            (
                active.writer.outro_punho()?,
                active.id,
                active.writer.bytes_written(),
                state.next_lsn,
            )
        };
        let sincronizado = ficheiro.sync_data();
        let mut state = self
            .state
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("mutex do V6Log envenenado".into()))?;
        if let Err(erro) = sincronizado {
            tracing::error!(%erro, "V6 fsync failed; writes disabled");
            state.sync_error = Some(erro.to_string());
            return Err(erro.into());
        }
        // Se entretanto o segmento fechou, foi com um `fsync` dele, e `duravel`
        // já vai mais à frente do que isto.
        if state.active.as_ref().is_some_and(|a| a.id == id) && ate > state.duravel {
            state.marcador.publicar(id, bytes);
            state.duravel = ate;
            state.last_sync = Instant::now();
            state.dirty = state.next_lsn > ate;
        }
        Ok(state.duravel)
    }

    /// Apêndice replicado: preserva LSN e HLC do líder. Repetir o mesmo evento
    /// já gravado é idempotente; tentar outro evento no mesmo LSN é divergência.
    pub fn append_replicated(&self, lsn: Lsn, episode: Episode) -> Result<Lsn, HeraclitusError> {
        self.hlc.observe(episode.ts_hlc);
        let head = self.head();
        if lsn < head {
            return match self.read(lsn)? {
                Some((_, existing)) if crate::same_replicated_episode(&existing, &episode)? => {
                    Ok(lsn)
                }
                _ => Err(HeraclitusError::CasConflict {
                    expected: lsn,
                    head,
                }),
            };
        }
        let mut state = self.lock_state()?;
        self.append_um(&mut state, episode, Some(lsn))?;
        drop(state);
        self.confirmar(lsn)?;
        Ok(lsn)
    }

    /// Força a barreira física do segmento activo.
    pub fn flush(&self) -> Result<(), HeraclitusError> {
        let mut state = self.lock_state()?;
        self.repor_ativo(&mut state)?;
        state.sincronizar()
    }

    /// Sela o segmento activo, publica a geração RAW no HRKM e abre um novo
    /// tail. Um segmento vazio é descartado: não representa história alguma.
    pub fn seal_active(&self) -> Result<(), HeraclitusError> {
        let mut state = self.lock_state()?;
        self.seal_active_locked(&mut state)
    }

    /// Como [`Self::seal_active`], devolvendo o segmento que ficou selado.
    /// `None` se não havia registos: nesse caso nenhum segmento é criado.
    pub fn selar_agora(&self) -> Result<Option<SegmentDescriptorV2>, HeraclitusError> {
        let mut state = self.lock_state()?;
        self.selar_com_descritor(&mut state)
    }

    /// Sela o segmento activo se o registo mais antigo dele já lá estiver há
    /// `idade` ou mais.
    ///
    /// Só um segmento selado tem raiz, e portanto prova de inclusão e selo
    /// externo. Selar só por tamanho deixava uma base de pouco movimento sem
    /// prova nenhuma por tempo indeterminado. A idade sai do HLC do primeiro
    /// registo, e não de um relógio do processo, para sobreviver a reinícios.
    pub fn selar_se_mais_antigo(
        &self,
        idade: Duration,
    ) -> Result<Option<SegmentDescriptorV2>, HeraclitusError> {
        let mut state = self.lock_state()?;
        let Some(primeiro) = state.active.as_ref().and_then(|a| a.writer.min_hlc()) else {
            return Ok(None);
        };
        let agora_ms = heraclitus_core::mundo::relogio::agora()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if u128::from(agora_ms.saturating_sub(primeiro >> 16)) < idade.as_millis() {
            return Ok(None);
        }
        self.selar_com_descritor(&mut state)
    }

    fn selar_com_descritor(
        &self,
        state: &mut V6State,
    ) -> Result<Option<SegmentDescriptorV2>, HeraclitusError> {
        let antes = state.manifest.segments_v2.len();
        self.seal_active_locked(state)?;
        Ok((state.manifest.segments_v2.len() > antes)
            .then(|| state.manifest.segments_v2.last().cloned())
            .flatten())
    }

    pub fn head(&self) -> Lsn {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_lsn
    }

    pub fn tail_subscribe(&self) -> broadcast::Receiver<(Lsn, Arc<Episode>)> {
        self.tail_tx.subscribe()
    }

    /// Uma cópia consistente do catálogo persistido. O tail ainda activo não
    /// entra nele até ser selado — exactamente para o boot não precisar tratar
    /// bytes mutáveis como geração canónica.
    pub fn manifest(&self) -> DatabaseManifest {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .manifest
            .clone()
    }

    pub fn dir(&self) -> &Path {
        &self.root
    }

    /// Quantos ms o HLC deste log está à frente do relógio de parede (0 se
    /// alinhado). BUGS.md:2311 (conferido em 2026-10-02): o tecto de skew foi
    /// recusado por desenho (hlc.rs), e a alternativa era OBSERVAR o skew —
    /// mas `Hlc::skew_ms` não tinha nenhum chamador.
    pub fn hlc_skew_ms(&self) -> u64 {
        self.hlc.skew_ms()
    }

    pub fn metrics_snapshot(&self) -> Result<V6MetricsSnapshot, HeraclitusError> {
        let manifest = self.manifest();
        let mut raw_bytes = 0u64;
        let mut packed_bytes = 0u64;
        let mut blocks_total = 0u64;
        for segment in &manifest.segments_v2 {
            for generation in &segment.generations {
                match generation.layout {
                    PhysicalLayout::Raw => {
                        raw_bytes = raw_bytes.saturating_add(generation.physical_size)
                    }
                    PhysicalLayout::Packed => {
                        packed_bytes = packed_bytes.saturating_add(generation.physical_size)
                    }
                }
            }
            if let Some(active) = segment
                .active()
                .filter(|generation| generation.layout == PhysicalLayout::Packed)
            {
                let path = resolve_location(&self.root, &active.location)?;
                let ja_lido = self
                    .blocos_por_geracao
                    .lock()
                    .unwrap_or_else(|erro| erro.into_inner())
                    .get(&path)
                    .copied();
                let blocos = match ja_lido {
                    Some(n) => Some(n),
                    None => match read_footer(&path) {
                        Ok(Some(footer)) => {
                            let n = footer.block_count as u64;
                            self.blocos_por_geracao
                                .lock()
                                .unwrap_or_else(|erro| erro.into_inner())
                                .insert(path, n);
                            Some(n)
                        }
                        _ => None,
                    },
                };
                if let Some(n) = blocos {
                    blocks_total = blocks_total.saturating_add(n);
                }
            }
        }
        if let Some(active_path) = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .active
            .as_ref()
            .map(|active| active.path.clone())
        {
            raw_bytes =
                raw_bytes.saturating_add(heraclitus_core::mundo::fs::metadata(active_path)?.len());
        }

        let pack_nanos = self.metrics.pack_nanos.load(Ordering::Relaxed);
        let pack_source = self.metrics.pack_source_bytes.load(Ordering::Relaxed);
        let pack_target = self.metrics.pack_target_bytes.load(Ordering::Relaxed);
        let pack_seconds = pack_nanos as f64 / 1_000_000_000.0;
        Ok(V6MetricsSnapshot {
            hrkl_append_bytes_total: self.metrics.append_bytes.load(Ordering::Relaxed),
            hrkl_raw_bytes: raw_bytes,
            hrkl_packed_bytes: packed_bytes,
            hrkl_compression_ratio: if pack_source == 0 {
                if raw_bytes == 0 {
                    1.0
                } else {
                    packed_bytes as f64 / raw_bytes as f64
                }
            } else {
                pack_target as f64 / pack_source as f64
            },
            hrkl_pack_queue_depth: manifest.packing_queue().len() as u64,
            hrkl_pack_seconds: pack_seconds,
            hrkl_pack_throughput_bytes_sec: if pack_seconds > 0.0 {
                pack_source as f64 / pack_seconds
            } else {
                0.0
            },
            hrkl_blocks_total: blocks_total,
            hrkl_blocks_read: self.metrics.blocks_read.load(Ordering::Relaxed),
            hrkl_blocks_pruned: self.metrics.blocks_pruned.load(Ordering::Relaxed),
            hrkl_bytes_pruned: self.metrics.bytes_pruned.load(Ordering::Relaxed),
            hrkl_decompressed_bytes: self.metrics.decompressed_bytes.load(Ordering::Relaxed),
            hrki_hits: self.metrics.hrki_hits.load(Ordering::Relaxed),
            hrki_misses: self.metrics.hrki_misses.load(Ordering::Relaxed),
            hrki_rebuilds: self.metrics.hrki_rebuilds.load(Ordering::Relaxed),
            // O tier adiciona estes dois contadores ao endpoint do servidor;
            // o log local não executa range GETs.
            cold_range_reads: 0,
            cold_bytes_downloaded: 0,
            parquet_export_lag_lsn: manifest
                .cumulative_watermark
                .saturating_sub(manifest.exported_through_lsn),
            canonical_verify_failures: self
                .metrics
                .canonical_verify_failures
                .load(Ordering::Relaxed),
            physical_crc_failures: self.metrics.physical_crc_failures.load(Ordering::Relaxed),
        })
    }

    fn observe_pruned_scan(&self, stats: &crate::store::PrunedScanStats) {
        self.metrics
            .blocks_read
            .fetch_add(stats.blocks_read, Ordering::Relaxed);
        self.metrics
            .blocks_pruned
            .fetch_add(stats.blocks_pruned, Ordering::Relaxed);
        self.metrics
            .bytes_pruned
            .fetch_add(stats.bytes_pruned, Ordering::Relaxed);
        self.metrics
            .decompressed_bytes
            .fetch_add(stats.bytes_decompressed, Ordering::Relaxed);
        self.metrics
            .hrki_hits
            .fetch_add(stats.hrki_used, Ordering::Relaxed);
        self.metrics
            .hrki_misses
            .fetch_add(stats.hrki_misses, Ordering::Relaxed);
    }

    /// Lê um único episódio v6, de RAW ou PACKED, usando o HRKM como primeiro
    /// nível de localização. O path activo só é consultado para LSNs ainda não
    /// selados.
    pub fn read(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, HeraclitusError> {
        // O caminho e resolvido sob o lock e o ficheiro so e aberto DEPOIS de o
        // largar. Isso e deliberado — ler o segmento activo com o lock na mao
        // serializaria as leituras com os appends — mas abre uma janela: um
        // append concorrente que role o segmento renomeia
        // `<id>.active.hrkl` para `<id>.g0000.raw.hrkl`, e a nossa abertura
        // falha com NotFound sobre um LSN JA COMITADO. O `Engine::titular`
        // engolia esse erro e o evento desaparecia da resposta ao titular sem
        // aviso nenhum; o `append_idempotent` devolvia 500 a um retry legitimo.
        //
        // Manter o handle aberto por cima do rename nao e portavel (no Windows
        // o rename falharia e partiria o append). A resposta certa e
        // reresolver: depois do rolo, o mesmo LSN esta no manifesto como
        // SELADO, portanto a tentativa seguinte encontra-o no sitio novo. O
        // sinal de que houve rolo e o proprio ficheiro ter deixado de existir —
        // mais directo do que inspeccionar a cadeia de erros.
        //
        // Tres tentativas cobrem rolos consecutivos. A partir dai o erro sobe,
        // porque ja nao e uma corrida: e um ficheiro que falta mesmo.
        const TENTATIVAS: usize = 3;
        for tentativa in 1..=TENTATIVAS {
            match self.tentar_ler(lsn) {
                Ok(saida) => return Ok(saida),
                Err(TentativaFalhou::Rolou) if tentativa < TENTATIVAS => continue,
                Err(TentativaFalhou::Rolou) => {
                    return Err(HeraclitusError::StorageEngine(format!(
                        "LSN {lsn}: o segmento activo rolou {TENTATIVAS} vezes durante a leitura"
                    )))
                }
                Err(TentativaFalhou::Erro(e)) => return Err(e),
            }
        }
        unreachable!("o laco devolve sempre dentro de TENTATIVAS")
    }

    fn tentar_ler(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, TentativaFalhou> {
        let (source, head, _pin) = {
            let state = self.lock_state()?;
            let head = state.next_lsn;
            if lsn >= head {
                return Ok(None);
            }
            // Sem segmento activo (seal falhado, à espera de o repor) os LSNs
            // já selados continuam no manifesto: as leituras não podem cair
            // com a escrita. Antes, uma falha de escrita tornava também todas
            // as leituras impossíveis ("V6Log sem segmento ativo").
            let activo = state
                .active
                .as_ref()
                .filter(|active| lsn >= active.writer.header().first_lsn);
            let mut pin = None;
            let source = if let Some(active) = activo {
                ReadSource::Active(active.path.clone(), active.writer.offset_of(lsn))
            } else {
                let desc = state.manifest.find_segment_for_lsn(lsn).ok_or_else(|| {
                    HeraclitusError::Corruption {
                        context: "hrkl v6 read".into(),
                        detail: format!("LSN {lsn} não está presente no manifesto"),
                    }
                })?;
                let generation = desc.active().ok_or_else(|| HeraclitusError::Corruption {
                    context: "hrkl v6 read".into(),
                    detail: format!("segmento {} sem geração ativa", desc.segment_id),
                })?;
                pin = Some(self.pins.pin(desc.segment_id, generation.generation));
                ReadSource::Sealed(
                    resolve_location(&self.root, &generation.location)?,
                    generation.layout,
                )
            };
            (source, head, pin)
        };

        // Auditoria 2026-10-16, B2: daqui para baixo `lsn < head`, isto é, o
        // registo foi confirmado e escrito antes de o `head` avançar. Se o
        // segmento que o contém não o entrega, é corrupção — nunca `Ok(None)`,
        // que para quem chama significa "não existe" (era o que acontecia com
        // um bit trocado antes dele num RAW selado: 13 LSN confirmados davam
        // `Ok(None)`).
        //
        // Auditoria 2026-09-05, A04: os dois ramos RAW faziam
        // `scan_raw_segment(..).records.into_iter().find(|r| r.lsn == lsn)` —
        // ou seja, liam o ficheiro TODO e alocavam um `Vec<u8>` por registo
        // para devolver um e deitar fora os outros. Com os defaults (segmento
        // activo até 8 MiB, registos de ~500 B) isso são ~16 000 alocações
        // descartadas e até 8 MiB de memcpy por leitura pontual, e o motor faz
        // uma destas por LSN ao hidratar uma posting list de índice. O percurso
        // em streaming pára no registo alvo e copia só esse payload; o ramo
        // PACKED ao lado já fazia o equivalente (descomprime um bloco, não o
        // segmento).
        let (found_lsn, payload) = match source {
            ReadSource::Active(path, offset) => match offset
                .map(|o| super::raw::read_raw_record_at(&path, o, lsn))
                .transpose()
                .map(Option::flatten)
                .and_then(|directo| match directo {
                    Some(r) => Ok(Ok(r)),
                    // Sem offset, ou o offset não confere: o percurso
                    // completo, que é a definição.
                    None => find_raw_record(&path, lsn).map(|a| a.record.ok_or(a.percurso)),
                }) {
                Ok(Ok(r)) => (r.lsn, r.payload),
                Ok(Err(percurso)) => {
                    return Err(TentativaFalhou::Erro(lsn_em_falta(
                        lsn,
                        head,
                        &path,
                        &percurso.descrever(),
                    )))
                }
                // O ficheiro deixou de existir: alguem selou o segmento entre a
                // resolucao do caminho e a abertura. Nao e erro — e a corrida.
                Err(_) if !path.existe() => return Err(TentativaFalhou::Rolou),
                Err(e) => return Err(TentativaFalhou::Erro(e)),
            },
            ReadSource::Sealed(path, PhysicalLayout::Raw) => {
                // O8: com os offsets guardados no seal, um `seek`. O
                // `read_raw_record_at` confere o LSN no offset; se não conferir,
                // ou se não houver offsets (restart, cache cheia), o percurso
                // completo, que é a definição.
                let offset = self.offset_em_raw_selado(&path, lsn);
                let directo = match offset {
                    Some(o) => super::raw::read_raw_record_at(&path, o, lsn)?,
                    None => None,
                };
                match directo {
                    Some(r) => (r.lsn, r.payload),
                    None => {
                        #[cfg(test)]
                        PERCURSOS_RAW_SELADO.with(|c| c.set(c.get() + 1));
                        let achado = find_raw_record(&path, lsn)?;
                        match achado.record {
                            Some(r) => (r.lsn, r.payload),
                            None => {
                                return Err(lsn_em_falta(
                                    lsn,
                                    head,
                                    &path,
                                    &achado.percurso.descrever(),
                                )
                                .into())
                            }
                        }
                    }
                }
            }
            ReadSource::Sealed(path, PhysicalLayout::Packed) => {
                let reader = self.packed_reader(&path)?;
                let mut counters = ScanCounters::default();
                match reader.get(lsn, &mut counters)? {
                    Some((_, payload)) => (lsn, payload),
                    None => {
                        return Err(lsn_em_falta(
                            lsn,
                            head,
                            &path,
                            "the PACKED generation has no such record",
                        )
                        .into())
                    }
                }
            }
        };
        let mut episode =
            crate::decode_episode_payload_with_meta(crate::format::FORMAT_VERSION, &payload)?
                .episode;
        crate::decrypt_storage_episode_in_place(&mut episode, self.keystore.as_deref())?;
        Ok(Some((found_lsn, episode)))
    }

    pub fn scan(&self, from: Lsn, to: Lsn) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        self.scan_capped(from, to, usize::MAX)
    }

    /// O offset de `lsn` num RAW selado. Depois de um restart a cache está
    /// vazia: a primeira leitura percorre o segmento uma vez e guarda os
    /// offsets, em vez de cada leitura o percorrer de novo (medido: 0,36 ms por
    /// linha com segmentos de 8 MiB, contra 20 µs com o offset).
    fn offset_em_raw_selado(&self, path: &Path, lsn: Lsn) -> Option<u64> {
        {
            let cache = self.offsets_raw_selados.lock().ok()?;
            if cache.por_caminho.contains_key(path) {
                return cache.offset(path, lsn);
            }
        }
        // Fora do lock: outro leitor pode fazer o mesmo trabalho, e é inócuo.
        #[cfg(test)]
        PERCURSOS_RAW_SELADO.with(|c| c.set(c.get() + 1));
        let mut primeiro = None;
        let mut offsets = Vec::new();
        let mut aqui = super::header::FILE_HEADER_LEN as u64;
        let percurso = super::raw::percorrer_raw_segmento(path, |l, _, payload| {
            let base = *primeiro.get_or_insert(l);
            if l != base + offsets.len() as u64 {
                return Ok(ControloVarredura::Parar);
            }
            offsets.push(aqui);
            aqui += super::raw::RAW_RECORD_HEADER_LEN as u64 + payload.len() as u64;
            Ok(ControloVarredura::Continuar)
        })
        .ok()?;
        // Um segmento danificado não entra na cache: cada leitura volta ao
        // percurso completo, que é quem sabe dizer o que falta.
        if !matches!(percurso.fim, FimPercurso::Footer { .. }) {
            return None;
        }
        let mut cache = self.offsets_raw_selados.lock().ok()?;
        cache.guardar(path.to_path_buf(), primeiro?, offsets);
        cache.offset(path, lsn)
    }

    fn packed_reader(&self, path: &Path) -> V6Result<SharedPackedReader> {
        let mut cache = self
            .packed_readers
            .lock()
            .map_err(|_| corrupt("hrkl v6 reader cache", "lock poisoned"))?;
        if let Some(reader) = cache.get(path) {
            return Ok(Arc::clone(reader));
        }
        let reader = Arc::new(super::packed::PackedSegmentReader::open(
            super::packed::PathSource::new(path)?,
            HARD_MAX_BLOCK_BYTES,
        )?);
        // Metadata has an explicit bound, and no descriptor stays open. Generations
        // are immutable; a read pins its selected generation independently.
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(path.to_path_buf(), Arc::clone(&reader));
        Ok(reader)
    }

    /// Captura, num **único** locking, tudo o que uma varredura de `[from, to)`
    /// precisa: os candidatos, a cauda activa e o `head`.
    ///
    /// Auditoria 2026-09-05, A55. Duas coisas de uma vez, e as duas
    /// importantes:
    ///
    /// 1. **Consistência.** O catálogo e a cauda deixam de vir de dois
    ///    instantes diferentes. Um `seal` concorrente entre eles selava a cauda
    ///    para um segmento ausente do catálogo já capturado, enquanto o
    ///    `active` novo passava a começar num LSN maior — os registos pelo meio
    ///    não eram lidos por ramo nenhum e a varredura devolvia `Ok` com um
    ///    buraco. Silencioso e permanente para quem avança cursor por linha.
    /// 2. **Tempo de posse do mutex.** Filtrar os candidatos aqui, dentro do
    ///    lock, em vez de clonar o manifesto inteiro e filtrar a cópia lá fora,
    ///    troca O(nº total de segmentos) alocações por O(nº de candidatos).
    ///
    /// O que aqui NÃO se faz (retrabalho pós-revisão): resolver a geração
    /// activa de cada candidato. Fazê-lo aqui era gratuito em tempo de lock
    /// (`resolve_location` é uma junção de caminhos pura) mas mudava a
    /// semântica dos ERROS — passavam a nascer para candidatos que uma
    /// varredura limitada por `max` nunca abriria. Ver
    /// [`CandidatoVarredura::resolver`].
    fn instantaneo_varredura(
        &self,
        from: Lsn,
        to: Lsn,
    ) -> Result<InstantaneoVarredura<'_>, HeraclitusError> {
        let state = self.lock_state()?;
        let head = state.next_lsn;
        let end = to.min(head);
        // Sem segmento activo, os LSN confirmados que não chegaram ao manifesto
        // (seal falhado ANTES do commit: estado degradado) não estão em lado
        // nenhum que a varredura saiba ler. Devolver Ok sem eles era omitir
        // dados confirmados em silêncio (revisão de 2026-10-03, segunda
        // ronda); falha-se alto. No estado pendente (seal publicado) o
        // manifesto cobre tudo até `next_lsn` e nada é recusado.
        if state.active.is_none() && from < end {
            let catalogado = next_lsn_from_manifest(&state.manifest)?;
            if end > catalogado {
                return Err(HeraclitusError::StorageEngine(format!(
                    "HRKL v6 sem segmento activo{}: os LSN {}..{end} confirmados não estão \
                     catalogados; reinicie o processo para os reconciliar",
                    state
                        .degradado
                        .as_deref()
                        .map(|m| format!(" ({m})"))
                        .unwrap_or_default(),
                    catalogado.max(from)
                )));
            }
        }
        let mut candidatos = Vec::new();
        let mut pins = Vec::new();
        if from < end {
            for desc in state
                .manifest
                .segments_for_lsn_range(from, end.saturating_sub(1))
            {
                if let Some(generation) = desc.active() {
                    pins.push(self.pins.pin(desc.segment_id, generation.generation));
                }
                candidatos.push(CandidatoVarredura {
                    segment_id: desc.segment_id,
                    geracao: desc.active().map(|generation| GeracaoCandidata {
                        layout: generation.layout,
                        location: generation.location.clone(),
                        physical_size: generation.physical_size,
                    }),
                    first_lsn: desc.first_lsn,
                    last_lsn: desc.last_lsn,
                    record_count: desc.record_count,
                    logical_root: desc.logical_root,
                    hrki: desc.hrki.clone(),
                });
            }
        }
        let cauda = state
            .active
            .as_ref()
            .map(|active| (active.path.clone(), active.writer.header().first_lsn));
        // Release v3.0.2: uma janela pequena na cauda (o `MATCH (n) WHERE
        // n.lsn = X` que o crash-loop do qualifier faz por cada append
        // confirmado) lia a cauda inteira, desde o cabeçalho até ao EOF — até
        // 8 MiB por consulta pontual, ~47 ms com 20 000 registos, e o gate de
        // release a passar de ~1,5 para mais de 60 minutos. O writer sabe o
        // offset de cada registo que escreveu; tirado aqui, sob o mesmo lock,
        // o percurso começa no primeiro registo da janela.
        let offset_cauda = state.active.as_ref().and_then(|active| {
            active
                .writer
                .offset_of(from.max(active.writer.header().first_lsn))
        });
        Ok(InstantaneoVarredura {
            _pins: pins,
            candidatos,
            cauda,
            offset_cauda,
            head,
            segmentos_total: state.manifest.segments_v2.len() as u64,
        })
    }

    /// Varredura sequencial otimizada por lote de segmentos; lê blocos sequencialmente
    /// sem transformar a faixa de LSNs em point lookups individuais.
    pub fn scan_capped(
        &self,
        from: Lsn,
        to: Lsn,
        max: usize,
    ) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        self.varrer_com_contadores(from, to, max)
            .map(|(linhas, _)| linhas)
    }

    /// Como [`Self::scan_capped`], mas devolve também os contadores de I/O da
    /// varredura.
    ///
    /// Auditoria 2026-09-05, A13: o ramo RAW não alimentava o `ScanCounters`
    /// que o ramo PACKED já usava, e por isso o desperdício de I/O da janela
    /// era invisível — não havia como escrever um teste que o observasse. Com
    /// os bytes percorridos contados dos dois lados, "esta varredura leu o
    /// segmento inteiro" passa a ser uma afirmação verificável.
    fn varrer_com_contadores(
        &self,
        from: Lsn,
        to: Lsn,
        max: impl Into<Tecto>,
    ) -> Result<(Vec<(Lsn, Episode)>, ScanCounters), HeraclitusError> {
        self.varrer(from, to, max, |_, _, payload| {
            let mut episode =
                crate::decode_episode_payload_with_meta(crate::format::FORMAT_VERSION, payload)?
                    .episode;
            crate::decrypt_storage_episode_in_place(&mut episode, self.keystore.as_deref())?;
            Ok(episode)
        })
    }

    /// Como [`Self::scan_capped`], mas pára também depois de ler `bytes`. Dá sempre
    /// pelo menos um registo, se o houver.
    pub fn scan_ate(
        &self,
        from: Lsn,
        to: Lsn,
        max: usize,
        bytes: usize,
    ) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        let tecto = Tecto {
            registos: max,
            bytes,
        };
        self.varrer_com_contadores(from, to, tecto)
            .map(|(linhas, _)| linhas)
    }

    /// Como [`Self::scan_capped`], com as partes de ficheiros sem conteúdo: quem
    /// percorre o log à procura de outra coisa não tem de as ter em memória.
    pub fn scan_leve(
        &self,
        from: Lsn,
        to: Lsn,
        max: usize,
    ) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        self.varrer(from, to, max, |_, _, payload| {
            let mut e =
                crate::decode_episode_payload_with_meta(crate::format::FORMAT_VERSION, payload)?
                    .episode;
            crate::decrypt_storage_episode_in_place(&mut e, self.keystore.as_deref())?;
            if parte(&e) {
                e.content = Vec::new();
            }
            Ok(e)
        })
        .map(|(linhas, _)| linhas)
    }

    /// Varre `[from, to)` entregando a `ler` o `(lsn, hlc, payload)` persistido.
    fn varrer<T>(
        &self,
        from: Lsn,
        to: Lsn,
        max: impl Into<Tecto>,
        ler: impl Fn(Lsn, u64, &[u8]) -> Result<T, HeraclitusError>,
    ) -> Result<(Vec<(Lsn, T)>, ScanCounters), HeraclitusError> {
        let max = max.into();
        // Auditoria 2026-09-05, A55: com um instantâneo único, a corrida que
        // sobra é a inversa — o ficheiro da cauda pode ter sido RENOMEADO por
        // um `seal` antes de chegarmos ao I/O. Isso não é erro nem buraco: é o
        // sinal de que o instantâneo envelheceu, e a resposta é repetir com
        // estado fresco, exactamente como `read` já faz. Três tentativas
        // cobrem rolos consecutivos; a partir daí é um ficheiro que falta
        // mesmo.
        const TENTATIVAS: usize = 3;
        for tentativa in 1..=TENTATIVAS {
            match self.tentar_varrer(from, to, max, &ler) {
                Ok(saida) => return Ok(saida),
                Err(TentativaFalhou::Rolou) if tentativa < TENTATIVAS => continue,
                Err(TentativaFalhou::Rolou) => {
                    return Err(HeraclitusError::StorageEngine(format!(
                        "varredura [{from}, {to}): o segmento activo rolou {TENTATIVAS} vezes"
                    )))
                }
                Err(TentativaFalhou::Erro(e)) => return Err(e),
            }
        }
        unreachable!("o laço devolve sempre dentro de TENTATIVAS")
    }

    fn tentar_varrer<T>(
        &self,
        from: Lsn,
        to: Lsn,
        tecto: Tecto,
        ler: &impl Fn(Lsn, u64, &[u8]) -> Result<T, HeraclitusError>,
    ) -> Result<(Vec<(Lsn, T)>, ScanCounters), TentativaFalhou> {
        let mut max = tecto.registos;
        // Passado o tecto de bytes, os registos que já lá estão são os que cabem.
        let mut bytes = 0usize;
        let mut contar = |max: &mut usize, lidos: usize, n: usize| {
            bytes = bytes.saturating_add(n);
            if bytes >= tecto.bytes {
                *max = lidos;
            }
        };
        if max == 0 {
            return Ok((Vec::new(), ScanCounters::default()));
        }
        let instantaneo = self.instantaneo_varredura(from, to)?;
        disparar_gancho_pos_instantaneo();
        let end = to.min(instantaneo.head);
        if from >= end {
            return Ok((Vec::new(), ScanCounters::default()));
        }
        let mut out = Vec::with_capacity(max.min(1024));
        let mut counters = ScanCounters::default();
        let mut pista_cauda = None;

        for desc in &instantaneo.candidatos {
            if out.len() >= max {
                break;
            }
            // A55 (retrabalho pós-revisão): a resolução acontece DEPOIS do
            // corte por `max`, para que um candidato que nunca se abre nunca
            // possa fazer a varredura errar.
            let (caminho, layout, _bytes) = desc.resolver(&self.root, "hrkl v6 scan_capped")?;
            let path = caminho.as_path();
            let seg_from = from.max(desc.first_lsn);
            let seg_to = end.min(desc.first_lsn.saturating_add(desc.record_count));

            match layout {
                PhysicalLayout::Raw => {
                    // Auditoria 2026-09-05, A13: era `scan_raw_segment` — o
                    // ficheiro TODO em memória e um `Vec<u8>` por registo —
                    // seguido de um filtro que deitava fora o que estava fora
                    // da janela. Com streaming só se copia o que entra no
                    // resultado, e o ficheiro deixa de ser lido além da janela.
                    // Release v3.0.2: o percurso pára no primeiro LSN `>= seg_to`.
                    // Antes continuava até ao fim do ficheiro (só `max` o parava),
                    // para não depender da ordem dos registos num segmento
                    // esparso; mas o motor só escreve LSN contíguos e crescentes,
                    // e um segmento fora de ordem já não passa em silêncio: a
                    // janela tem de sair contígua (`exigir_janela_completa`), ou
                    // a varredura falha alto. Cada consulta pontual lia o resto
                    // do segmento.
                    //
                    // O que A13 não escreveu, e a revisão de A55 obrigou a
                    // escrever: com esta troca a VARREDURA passa também a perder
                    // a validação incidental do footer que `scan_raw_segment`
                    // fazia de passagem (`validate_raw_footer`), que fica
                    // exclusiva de `verify_sealed`/`verify_active_tail` e do
                    // boot — a mesma troca que A04 declarou para as leituras
                    // pontuais.
                    //
                    // O que A13/A55 afirmavam a seguir — "não se perde nenhuma
                    // linha" — era falso (auditoria 2026-10-16, B2): o percurso
                    // parava no primeiro CRC falhado sem o distinguir do fim, e
                    // a varredura devolvia `Ok` sem todas as linhas a partir
                    // dele (187 de 200). Agora o percurso diz porque parou, e um
                    // RAW selado que não chega ao footer com `record_count`
                    // registos é corrupção.
                    let percurso = percorrer_raw_segmento(path, |lsn, hlc, payload| {
                        if lsn >= seg_to {
                            return Ok(ControloVarredura::Parar);
                        }
                        if lsn < seg_from {
                            return Ok(ControloVarredura::Continuar);
                        }
                        out.push((lsn, ler(lsn, hlc, payload)?));
                        contar(&mut max, out.len(), payload.len());
                        Ok(if out.len() >= max {
                            ControloVarredura::Parar
                        } else {
                            ControloVarredura::Continuar
                        })
                    })?;
                    counters.bytes_physical_read += percurso.bytes;
                    percurso.exigir_selado_completo(path)?;
                }
                PhysicalLayout::Packed => {
                    let reader = open_packed(path, HARD_MAX_BLOCK_BYTES)?;
                    // `seg_to` e EXCLUSIVO — e o que o ramo RAW acima aplica
                    // (`r.lsn < seg_to`). `scan_lsn_range` varre `[lo, hi]`
                    // INCLUSIVO (`r.lsn <= hi`). Entregar-lhe `seg_to` tal e qual
                    // devolvia um registo a mais: `AS OF LSN n` via o evento n num
                    // segmento PACKED — o estado de producao — e nao num RAW.
                    // Um registo do "futuro" numa consulta temporal, em silencio,
                    // dependente do layout fisico. Corroborado por dois agentes
                    // independentes na auditoria.
                    if seg_to <= seg_from {
                        continue;
                    }
                    // Auditoria 2027-01-01, achado #2: `max` também limita
                    // este ramo. LSNs são contíguos dentro do segmento
                    // (`exigir_janela_completa` impõe-no), logo os próximos
                    // `restam` registos são `[seg_from, seg_from+restam)`.
                    // Sem isto, cada janela de replay descomprimia o resto
                    // do segmento inteiro — quadrático no boot.
                    let restam = (max - out.len()) as u64;
                    let hi = (seg_to - 1).min(seg_from.saturating_add(restam - 1));
                    let rows = reader.scan_lsn_range(seg_from, hi, &mut counters)?;
                    for (lsn, hlc, payload) in rows {
                        out.push((lsn, ler(lsn, hlc, &payload)?));
                        contar(&mut max, out.len(), payload.len());
                        if out.len() >= max {
                            break;
                        }
                    }
                }
            }
        }

        // Se ainda não atingiu o limite max e o intervalo se estende para o segmento ativo (raw)
        if out.len() < max {
            // Auditoria 2026-09-05, A55: a cauda vem do MESMO instantâneo dos
            // candidatos, não de um segundo locking. Ver `instantaneo_varredura`.
            if let Some((path, active_first_lsn)) = instantaneo.cauda.as_ref() {
                let (path, active_first_lsn) = (path.as_path(), *active_first_lsn);
                if janela_toca_a_cauda(Some(active_first_lsn), end) {
                    let seg_from = from.max(active_first_lsn);
                    // Auditoria 2026-09-05, A13: a cauda activa é o segmento
                    // mais varrido de todos (é sempre RAW e é onde o replay
                    // acaba sempre por bater) e era relida por inteiro a cada
                    // janela. Mesmo percurso em streaming dos selados.
                    // Começa no offset do primeiro registo da janela (tirado no
                    // instantâneo) e pára no primeiro LSN `>= end`: uma janela
                    // pequena custa os seus registos, não a cauda inteira.
                    let desde = instantaneo.offset_cauda;
                    let percurso =
                        match percorrer_raw_segmento_desde(path, desde, |lsn, hlc, payload| {
                            if lsn >= end {
                                return Ok(ControloVarredura::Parar);
                            }
                            if lsn < seg_from {
                                return Ok(ControloVarredura::Continuar);
                            }
                            // Evitar duplicados caso já tenha sido incluído por um candidato selado
                            if out.last().map(|(l, _)| *l >= lsn).unwrap_or(false) {
                                return Ok(ControloVarredura::Continuar);
                            }
                            out.push((lsn, ler(lsn, hlc, payload)?));
                            contar(&mut max, out.len(), payload.len());
                            Ok(if out.len() >= max {
                                ControloVarredura::Parar
                            } else {
                                ControloVarredura::Continuar
                            })
                        }) {
                            Ok(percurso) => percurso,
                            // O ficheiro deixou de existir: alguém selou a cauda
                            // depois do instantâneo. Repetir com estado fresco — o
                            // segmento está agora no catálogo, e é lá que os
                            // registos aparecem.
                            Err(_) if !path.existe() => return Err(TentativaFalhou::Rolou),
                            Err(e) => return Err(TentativaFalhou::Erro(e)),
                        };
                    // `percurso.bytes` é o offset onde o percurso acabou; o que
                    // foi lido de facto começa em `desde`.
                    counters.bytes_physical_read +=
                        percurso.bytes.saturating_sub(desde.unwrap_or(0));
                    // Na cauda um `Rasgo` no fim é normal — pode ser o registo
                    // que outro append está a escrever agora, acima do `head`
                    // deste instantâneo. O que não pode faltar é nenhum LSN
                    // abaixo dele: isso confere-se a seguir, para a janela
                    // inteira, e esta pista diz onde a cauda parou.
                    if percurso.fim == FimPercurso::Rasgo {
                        pista_cauda = Some(format!(
                            "active tail {}: {}",
                            path.display(),
                            percurso.descrever()
                        ));
                    }
                }
            }
        }

        exigir_janela_completa(
            "hrkl v6 scan",
            out.iter().map(|(lsn, _)| *lsn),
            from,
            end,
            instantaneo.head,
            max,
            pista_cauda.as_deref(),
        )?;
        Ok((out, counters))
    }

    /// Fonte local exacta que pode ser publicada no cold tier v6.
    pub fn active_packed_generation(
        &self,
        segment_id: SegmentId,
    ) -> Result<Option<PackedGenerationSource>, HeraclitusError> {
        let state = self.lock_state()?;
        let Some(desc) = state.manifest.segment(segment_id) else {
            return Ok(None);
        };
        let active = desc.active().ok_or_else(|| HeraclitusError::Corruption {
            context: "hrkl v6 demotion source".into(),
            detail: format!("segmento {segment_id} sem geração ativa"),
        })?;
        if active.layout != PhysicalLayout::Packed {
            return Ok(None);
        }
        let source_generation = desc
            .generations
            .iter()
            .filter(|g| g.layout == PhysicalLayout::Raw && g.generation < active.generation)
            .map(|g| g.generation)
            .max();
        Ok(Some(PackedGenerationSource {
            segment_id,
            generation: active.generation,
            source_generation,
            created_hlc: active.created_hlc,
            path: resolve_location(&self.root, &active.location)?,
        }))
    }

    /// Igualdade exacta sobre built-ins com pruning conservador por HRKI.
    ///
    /// O Bloom só elimina um segmento quando prova ausência. Sidecar ausente,
    /// corrompido ou construído sob uma política sem o campo cai no scan do
    /// `.hrkl`; por isso a optimização nunca participa da correcção.
    pub fn scan_builtin_eq_capped(
        &self,
        field: &str,
        value: &str,
        from: Lsn,
        to: Lsn,
        max: usize,
    ) -> Result<crate::store::PrunedScan, HeraclitusError> {
        // Auditoria 2026-09-05, A55: mesma janela de `scan_capped` — catálogo
        // capturado num locking, cauda noutro — e por isso o mesmo laço de
        // repetição quando o instantâneo envelhece.
        const TENTATIVAS: usize = 3;
        for tentativa in 1..=TENTATIVAS {
            match self.tentar_varrer_builtin_eq(field, value, from, to, max) {
                Ok(saida) => return Ok(saida),
                Err(TentativaFalhou::Rolou) if tentativa < TENTATIVAS => continue,
                Err(TentativaFalhou::Rolou) => {
                    return Err(HeraclitusError::StorageEngine(format!(
                        "varredura podada [{from}, {to}): o segmento activo rolou {TENTATIVAS} vezes"
                    )))
                }
                Err(TentativaFalhou::Erro(e)) => return Err(e),
            }
        }
        unreachable!("o laço devolve sempre dentro de TENTATIVAS")
    }

    fn tentar_varrer_builtin_eq(
        &self,
        field: &str,
        value: &str,
        from: Lsn,
        to: Lsn,
        max: usize,
    ) -> Result<crate::store::PrunedScan, TentativaFalhou> {
        if !BUILTINS_PODADOS_EM_CLARO.contains(&field) {
            return Ok(None);
        }
        if max == 0 {
            return Ok(Some((Vec::new(), Default::default())));
        }
        let instantaneo = self.instantaneo_varredura(from, to)?;
        disparar_gancho_pos_instantaneo();
        let end = to.min(instantaneo.head);
        if from >= end {
            return Ok(Some((Vec::new(), Default::default())));
        }

        let criterio = BuiltinEqCriteria {
            field,
            value,
            from,
            to: end,
            max,
        };
        let mut stats = crate::store::PrunedScanStats {
            segments_total: instantaneo.segmentos_total,
            ..Default::default()
        };
        let mut out = Vec::with_capacity(max.min(1024));
        stats.manifest_pruned = stats
            .segments_total
            .saturating_sub(instantaneo.candidatos.len() as u64);
        for desc in &instantaneo.candidatos {
            if out.len() >= max {
                break;
            }
            // A55 (retrabalho pós-revisão): resolver só o candidato que se vai
            // mesmo abrir — ver `CandidatoVarredura::resolver`.
            let (caminho, layout, tamanho_fisico) =
                desc.resolver(&self.root, "hrkl v6 pruned scan")?;
            stats.segments_candidate += 1;
            let path = caminho.as_path();
            stats.bytes_candidate += tamanho_fisico;
            match layout {
                PhysicalLayout::Raw => {
                    let scan = scan_raw_segment(path)?;
                    // Auditoria 2026-10-16, B2: sem footer, a varredura parou num
                    // registo ilegível de um segmento selado, e os registos
                    // depois dele não entravam nos candidatos — o diário
                    // administrativo (`trusted_admin::recover`) era recuperado
                    // sem eles. Com footer, `scan_raw_bytes` já conferiu a
                    // contagem contra os registos lidos.
                    if scan.footer.is_none() {
                        return Err(corrupt(
                            "hrkl v6 pruned scan",
                            format!(
                                "{}: sealed RAW stops at offset {} after {} records without \
                                 reaching its footer",
                                path.display(),
                                scan.torn_at.unwrap_or(0),
                                scan.records.len()
                            ),
                        )
                        .into());
                    }
                    stats.segments_read += 1;
                    stats.blocks_candidate += 1;
                    stats.blocks_read += 1;
                    stats.bytes_physical_read += heraclitus_core::mundo::fs::metadata(path)
                        .map_err(|e| TentativaFalhou::Erro(HeraclitusError::from(e)))?
                        .len();
                    self.collect_builtin_matches(
                        scan.records.iter().map(|r| (r.lsn, r.payload.as_slice())),
                        &criterio,
                        &mut out,
                    )?;
                }
                PhysicalLayout::Packed => {
                    let reader = open_packed(path, HARD_MAX_BLOCK_BYTES)?;
                    let sidecar_path = caminho_sidecar(path);
                    let sidecar_declared = desc.hrki.as_ref();
                    let sidecar = sidecar_declared.and_then(|artifact| {
                        let catalog_path = resolve_location(&self.root, &artifact.location).ok()?;
                        if catalog_path != sidecar_path
                            || artifact.logical_root != desc.logical_root
                            || physical_digest_of_file(&sidecar_path).ok()? != artifact.digest
                        {
                            return None;
                        }
                        Hrki::ler_validado(path, desc.segment_id, &desc.logical_root)
                    });
                    if let Some(hrki) = sidecar {
                        stats.hrki_used += 1;
                        if !hrki.talvez_contenha(field, value.as_bytes()) {
                            stats.segments_pruned += 1;
                            stats.hrki_pruned += 1;
                            stats.blocks_candidate += reader.block_count() as u64;
                            stats.blocks_pruned += reader.block_count() as u64;
                            stats.bytes_pruned += tamanho_fisico;
                            continue;
                        }
                    } else if sidecar_declared.is_some() || sidecar_path.e_ficheiro() {
                        stats.hrki_ignored += 1;
                        stats.hrki_misses += 1;
                    } else {
                        stats.hrki_misses += 1;
                    }

                    let mut packed = ScanCounters::default();
                    let rows = reader.scan_lsn_range(
                        from.max(desc.first_lsn),
                        end.saturating_sub(1).min(desc.last_lsn),
                        &mut packed,
                    )?;
                    stats.segments_read += 1;
                    stats.blocks_candidate += packed.blocks_candidate;
                    stats.blocks_pruned += packed.blocks_pruned;
                    stats.blocks_read += packed.blocks_read;
                    stats.bytes_pruned += packed.bytes_pruned;
                    stats.bytes_physical_read += packed.bytes_physical_read;
                    stats.bytes_decompressed += packed.bytes_decompressed;
                    self.collect_builtin_matches(
                        rows.iter()
                            .map(|(lsn, _, payload)| (*lsn, payload.as_slice())),
                        &criterio,
                        &mut out,
                    )?;
                }
            }
        }

        if out.len() < max {
            // O tail é mutável: lê-se sob o mesmo mutex do writer para nunca
            // interpretar um frame parcialmente escrito.
            let state = self.lock_state()?;
            // Auditoria 2026-09-05, A55: aqui a cauda continua a ser lida sob o
            // lock (é a defesa contra um frame a meio da escrita), mas os
            // candidatos vieram de um instante ANTERIOR. Se entretanto houve um
            // `seal`, os registos que estavam na cauda foram para um segmento
            // que os candidatos deste instantâneo não têm e a nova cauda começa
            // mais à frente: ninguém os leria e a resposta sairia com um buraco.
            // O `first_lsn` da cauda é a assinatura desse instante — se mudou,
            // repete-se com estado fresco.
            //
            // A55 (retrabalho pós-revisão): mas SÓ quando a janela pedida
            // intersecta mesmo a cauda. Se `end <= first_lsn` da cauda, tudo o
            // que se pediu vive em segmentos que o instantâneo já catalogou, e
            // um `seal` — que só acrescenta segmentos ACIMA do `first_lsn` da
            // cauda — não lhe pode abrir buraco nenhum. Comparar
            // incondicionalmente fazia um rolo IRRELEVANTE para a janela deitar
            // fora todo o I/O já feito e, ao terceiro, devolver erro duro sobre
            // uma resposta que estava correcta. É a mesma condição que o ramo
            // da cauda de `tentar_varrer` já aplica (`end > active_first_lsn`).
            // O ramo sem cauda está documentado em `janela_toca_a_cauda`.
            if janela_toca_a_cauda(instantaneo.cauda.as_ref().map(|(_, lsn)| *lsn), end) {
                let cauda_actual = state
                    .active
                    .as_ref()
                    .map(|active| active.writer.header().first_lsn);
                if cauda_actual != instantaneo.cauda.as_ref().map(|(_, lsn)| *lsn) {
                    return Err(TentativaFalhou::Rolou);
                }
            }
            let tail = state.active.as_ref().map(|active| {
                let first = active.writer.header().first_lsn;
                (
                    active.path.clone(),
                    first,
                    active.writer.offset_of(from.max(first)),
                )
            });
            drop(state);
            if let Some((path, first, offset)) = tail {
                if first < end && instantaneo.head > from {
                    stats.segments_total += 1;
                    stats.segments_candidate += 1;
                    stats.segments_read += 1;
                    stats.blocks_candidate += 1;
                    stats.blocks_read += 1;
                    // Capture the committed ceiling under the writer lock,
                    // then stream only that window outside it. Concurrent
                    // appends cannot extend this query into an unfinished row.
                    let mut reached = from.max(first);
                    let result = percorrer_raw_segmento_desde(&path, offset, |lsn, _, payload| {
                        if lsn < from {
                            return Ok(ControloVarredura::Continuar);
                        }
                        if lsn >= end {
                            return Ok(ControloVarredura::Parar);
                        }
                        if lsn != reached {
                            return Err(corrupt(
                                "hrkl v6 pruned scan",
                                "non-contiguous committed tail",
                            ));
                        }
                        reached = lsn.saturating_add(1);
                        self.collect_builtin_matches(
                            std::iter::once((lsn, payload)),
                            &criterio,
                            &mut out,
                        )?;
                        Ok(if reached >= end || out.len() >= max {
                            ControloVarredura::Parar
                        } else {
                            ControloVarredura::Continuar
                        })
                    });
                    let traversal = match result {
                        Ok(value) => value,
                        Err(_) if !path.existe() => return Err(TentativaFalhou::Rolou),
                        Err(error) => return Err(error.into()),
                    };
                    stats.bytes_candidate += traversal.bytes;
                    stats.bytes_physical_read += traversal.bytes;
                    if out.len() < max && reached < end {
                        return Err(lsn_em_falta(
                            reached,
                            instantaneo.head,
                            &path,
                            &traversal.descrever(),
                        )
                        .into());
                    }
                }
            }
        }
        self.observe_pruned_scan(&stats);
        Ok(Some((out, stats)))
    }

    /// Verifica a cauda RAW activa sob o mutex do writer.
    ///
    /// A cauda ainda não possui footer/Merkle por definição, mas não pode ser
    /// omitida por uma verificação operacional do banco: validamos header,
    /// CRC/framing, continuidade de LSN, HLC do frame versus payload e o número
    /// exacto de records esperado pelo estado em memória. Uma cauda rasgada só
    /// é reparada no boot; enquanto o processo está vivo ela é corrupção.
    pub fn verify_active_tail(&self) -> Result<u64, HeraclitusError> {
        let result: Result<u64, HeraclitusError> = (|| {
            let state = self.lock_state()?;
            let active = state
                .active
                .as_ref()
                .ok_or_else(|| HeraclitusError::StorageEngine("V6Log sem segmento ativo".into()))?;
            let expected_first = next_lsn_from_manifest(&state.manifest)?;
            let scan = scan_raw_segment(&active.path)?;
            check_header_identity(
                &scan.header,
                active.id,
                state.manifest.storage_namespace_id,
                PhysicalLayout::Raw,
            )?;
            validate_active_records(&scan, expected_first)?;
            let scanned_next = expected_first
                .checked_add(scan.records.len() as u64)
                .ok_or_else(|| corrupt("hrkl v6 verify active", "record count overflows LSN"))?;
            if scanned_next != state.next_lsn {
                return Err(corrupt(
                    "hrkl v6 verify active",
                    format!(
                        "active tail reaches LSN {scanned_next}, in-memory head is {}",
                        state.next_lsn
                    ),
                ));
            }
            for record in &scan.records {
                let decoded = crate::decode_episode_payload_with_meta(
                    crate::format::FORMAT_VERSION,
                    &record.payload,
                )?;
                if decoded.episode.ts_hlc != record.hlc {
                    return Err(corrupt(
                        "hrkl v6 verify active",
                        format!(
                            "LSN {} has frame HLC {} but payload HLC {}",
                            record.lsn, record.hlc, decoded.episode.ts_hlc
                        ),
                    ));
                }
            }
            Ok(scan.records.len() as u64)
        })();
        if result.is_err() {
            self.metrics
                .physical_crc_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// Executa verificação física/lógica sobre todas as gerações seladas
    /// catalogadas. A cauda activa não entra porque ainda não tem
    /// footer/manifesto; chama-se `seal_active` antes de uma auditoria final.
    ///
    /// Isso inclui RAW `Superseded`: continua a ser uma autoridade canónica
    /// até ao GC, logo o seu digest não pode deixar de ser confrontado apenas
    /// porque uma PACKED mais nova passou a ser a geração de leitura.
    pub fn verify_sealed(
        &self,
        level: IntegrityLevel,
    ) -> Result<Vec<VerifyReport>, HeraclitusError> {
        let manifest = self.manifest();
        let generation_count = manifest
            .segments_v2
            .iter()
            .map(|desc| desc.canonical_authorities().count())
            .sum();
        let mut reports = Vec::with_capacity(generation_count);
        for desc in &manifest.segments_v2 {
            if desc.active().is_none() {
                return Err(HeraclitusError::Corruption {
                    context: "hrkl v6 verify".into(),
                    detail: format!("segmento {} sem geração ativa", desc.segment_id),
                });
            }
            for generation in desc.canonical_authorities() {
                let path = resolve_location(&self.root, &generation.location)?;
                if level >= IntegrityLevel::Physical
                    && physical_digest_of_file(&path)? != generation.physical_digest
                {
                    self.metrics
                        .physical_crc_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(HeraclitusError::Corruption {
                        context: format!(
                            "hrkl v6 verify segmento {} geração {}",
                            desc.segment_id, generation.generation
                        ),
                        detail: "catalogued physical digest mismatch".into(),
                    });
                }
                let report = match verify_segment_file(
                    &path,
                    level,
                    HARD_MAX_BLOCK_BYTES,
                    (level >= IntegrityLevel::Logical).then_some(&persisted_hasher),
                ) {
                    Ok(report) => report,
                    Err(error) => {
                        if level >= IntegrityLevel::Physical {
                            self.metrics
                                .physical_crc_failures
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Err(error);
                    }
                };
                if !report.is_ok() {
                    if !report.physical_ok {
                        self.metrics
                            .physical_crc_failures
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    if report.logical_ok == Some(false) {
                        self.metrics
                            .canonical_verify_failures
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(HeraclitusError::Corruption {
                        context: format!(
                            "hrkl v6 verify segmento {} geração {}",
                            desc.segment_id, generation.generation
                        ),
                        detail: report.notes.join("; "),
                    });
                }
                reports.push(report);
            }
        }
        Ok(reports)
    }

    /// Verifica somente o segmento lógico solicitado, uma entrada por geração
    /// física ainda catalogada. `None` distingue "segmento desconhecido" de um
    /// segmento conhecido com relatório vazio; a cauda activa não é
    /// catalogada nem verificável como geração selada.
    pub fn verify_segment(
        &self,
        id: SegmentId,
        level: IntegrityLevel,
    ) -> Result<Option<Vec<VerifyReport>>, HeraclitusError> {
        let manifest = self.manifest();
        let Some(desc) = manifest.segment(id) else {
            return Ok(None);
        };
        if desc.active().is_none() {
            return Err(HeraclitusError::Corruption {
                context: "hrkl v6 verify".into(),
                detail: format!("segmento {id} sem geração ativa"),
            });
        }

        let mut reports = Vec::with_capacity(desc.canonical_authorities().count());
        for generation in desc.canonical_authorities() {
            let path = resolve_location(&self.root, &generation.location)?;
            if level >= IntegrityLevel::Physical
                && physical_digest_of_file(&path)? != generation.physical_digest
            {
                self.metrics
                    .physical_crc_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(HeraclitusError::Corruption {
                    context: format!(
                        "hrkl v6 verify segmento {id} geração {}",
                        generation.generation
                    ),
                    detail: "catalogued physical digest mismatch".into(),
                });
            }
            let report = match verify_segment_file(
                &path,
                level,
                HARD_MAX_BLOCK_BYTES,
                (level >= IntegrityLevel::Logical).then_some(&persisted_hasher),
            ) {
                Ok(report) => report,
                Err(error) => {
                    if level >= IntegrityLevel::Physical {
                        self.metrics
                            .physical_crc_failures
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(error);
                }
            };
            if !report.is_ok() {
                if !report.physical_ok {
                    self.metrics
                        .physical_crc_failures
                        .fetch_add(1, Ordering::Relaxed);
                }
                if report.logical_ok == Some(false) {
                    self.metrics
                        .canonical_verify_failures
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Err(HeraclitusError::Corruption {
                    context: format!(
                        "hrkl v6 verify segmento {id} geração {}",
                        generation.generation
                    ),
                    detail: report.notes.join("; "),
                });
            }
            reports.push(report);
        }
        Ok(Some(reports))
    }

    /// Marca uma geração física conhecida como corrompida e publica no HRKM
    /// a melhor autoridade restante. A geração não é apagada: fica auditável
    /// e só o GC, sob política explícita, poderá recolhê-la.
    pub fn quarantine_generation(
        &self,
        segment_id: SegmentId,
        generation: u32,
    ) -> Result<u32, HeraclitusError> {
        let mut state = self.lock_state()?;
        let before = state.manifest.clone();
        let reactivated = match quarantine_manifest_generation(
            &mut state.manifest,
            segment_id,
            generation,
            self.hlc.now(),
        ) {
            Ok(generation) => generation,
            Err(err) => {
                state.manifest = before;
                return Err(err);
            }
        };
        if let Err(err) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(err);
        }
        Ok(reactivated)
    }

    /// Fluxo operacional de §127: quarentena o PACKED mau, reactiva o RAW
    /// equivalente e cria uma nova geração PACKED sem tocar no histórico
    /// lógico. O retorno inclui todos os jobs que estavam pendentes na fila.
    pub fn quarantine_and_repack(
        &self,
        segment_id: SegmentId,
        generation: u32,
        profile: PackingProfile,
    ) -> Result<Vec<PackOutcome>, HeraclitusError> {
        self.quarantine_generation(segment_id, generation)?;
        self.pack_pending(profile)
    }

    /// Processa a fila persistida de RAW selados fora do hot path de append.
    ///
    /// O mutex `state` é mantido apenas para fotografar um job e para publicar
    /// a nova geração no HRKM. Compressão, hashes e fsync acontecem sem ele;
    /// portanto appends continuam enquanto o PACKED é produzido.
    ///
    /// Auditoria 2026-10-16, B6: a falha de um segmento já não aborta a fila.
    /// Um único RAW selado corrompido (um CRC a meio) devolvia `Err` no `?` do
    /// `pack_segment` e nenhum segmento a seguir voltava a ser empacotado — nem,
    /// por arrasto, ganhava HRKI, Parquet ou GC das gerações; o disco crescia e
    /// o único sintoma era um `warn` a cada 30 s. Agora cada falha é registada
    /// com o seu segmento e a fila continua; os que deram certo ficam
    /// publicados no HRKM e o segmento mau fica na fila (é a única cópia dos
    /// seus registos — não há geração para onde o quarentenar). No fim, se
    /// algum falhou, devolve-se o erro do primeiro: a corrupção nunca é engolida
    /// por uma resposta `Ok`.
    pub fn pack_pending(
        &self,
        profile: PackingProfile,
    ) -> Result<Vec<PackOutcome>, HeraclitusError> {
        let _packing = self
            .packing_lock
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("v6 packing lock poisoned".into()))?;
        let queue = self.lock_state()?.manifest.packing_queue();
        let mut outcomes = Vec::with_capacity(queue.len());
        let mut falhas = FalhasDaFila::new("hrkl v6 pack");
        for id in queue {
            match self.empacotar_da_fila(id, profile) {
                Ok(outcome) => outcomes.push(outcome),
                Err(err) => falhas.registar(id, err),
            }
        }
        falhas.concluir(outcomes)
    }

    /// Um job de [`Self::pack_pending`]: empacota o segmento `id` e publica a
    /// geração PACKED no HRKM.
    fn empacotar_da_fila(
        &self,
        id: SegmentId,
        profile: PackingProfile,
    ) -> Result<PackOutcome, HeraclitusError> {
        let (desc, source_location, source_generation) =
            {
                let state = self.lock_state()?;
                let desc = state.manifest.segment(id).cloned().ok_or_else(|| {
                    HeraclitusError::Corruption {
                        context: "hrkl v6 pack".into(),
                        detail: format!("segmento {id} desapareceu da fila"),
                    }
                })?;
                let source = desc
                    .generations
                    .iter()
                    .find(|g| g.layout == PhysicalLayout::Raw)
                    .ok_or_else(|| HeraclitusError::Corruption {
                        context: "hrkl v6 pack".into(),
                        detail: format!("segmento {id} sem geração RAW"),
                    })?;
                (desc.clone(), source.location.clone(), source.generation)
            };
        let source_path = resolve_location(&self.root, &source_location)?;
        let target_generation = next_physical_generation(&self.root, &self.segments_dir, &desc)?;
        let target_path = packed_path(&self.segments_dir, id, target_generation);
        let options = PackOptions {
            profile,
            ..PackOptions::default()
        };
        // Deliberadamente SEM `state`: esta é a parte cara.
        let pack_started = Instant::now();
        let outcome = pack_segment(
            &source_path,
            &target_path,
            options,
            source_generation,
            target_generation,
            &persisted_hasher,
        )?;
        self.metrics
            .pack_nanos
            .fetch_add(saturating_nanos(pack_started.elapsed()), Ordering::Relaxed);
        self.metrics
            .pack_source_bytes
            .fetch_add(outcome.receipt.source_physical_size, Ordering::Relaxed);
        self.metrics
            .pack_target_bytes
            .fetch_add(outcome.receipt.target_physical_size, Ordering::Relaxed);

        // §88 passo 12: a evidência imutável e fsyncada existe antes de o
        // HRKM tornar a geração PACKED ativa. Crash aqui deixa somente
        // PACKED+recibo órfãos; o RAW committed segue como autoridade.
        persist_pack_receipt(&self.root.join("receipts"), &outcome.receipt)?;

        let mut state = self.lock_state()?;
        let current = state
            .manifest
            .segment(id)
            .ok_or_else(|| HeraclitusError::Corruption {
                context: "hrkl v6 pack".into(),
                detail: format!("segmento {id} desapareceu antes do publish"),
            })?;
        if current.logical_root != desc.logical_root
            || current.record_count != desc.record_count
            || current.generation(source_generation).is_none()
        {
            return Err(corrupt(
                "hrkl v6 pack",
                format!("segmento {id} mudou enquanto era empacotado"),
            ));
        }
        let before = state.manifest.clone();
        let location = packed_location(id, target_generation);
        if let Err(err) = record_pack(
            &mut state.manifest,
            &outcome.receipt,
            &location,
            self.hlc.now(),
        ) {
            state.manifest = before;
            return Err(err);
        }
        if let Err(err) = self.manifest_store.commit(&mut state.manifest) {
            // O PACKED publicado fica deliberadamente órfão e legível; o
            // retry escolhe outra geração física em vez de sobrescrevê-lo.
            state.manifest = before;
            return Err(err);
        }
        Ok(outcome)
    }

    /// Variante assíncrona para workers Tokio. O I/O/CPU síncrono é sempre
    /// deslocado para `spawn_blocking`; o executor async nunca é bloqueado.
    pub async fn pack_pending_async(
        self: Arc<Self>,
        profile: PackingProfile,
    ) -> Result<Vec<PackOutcome>, HeraclitusError> {
        tokio::task::spawn_blocking(move || self.pack_pending(profile))
            .await
            .map_err(|e| HeraclitusError::StorageEngine(format!("v6 packing worker: {e}")))?
    }

    /// Reconstrói a fila persistida `PACKED sem HRKI` fora do hot path.
    pub fn build_pending_hrki(
        &self,
        policy: &IndexPolicySet,
        index_key: Option<[u8; 32]>,
        fpr: f64,
    ) -> Result<Vec<HrkiBuildOutcome>, HeraclitusError> {
        // Auditoria recursiva 2026-10-03, iteração 1: um sidecar anexado aqui é
        // consumido por `scan_builtin_eq_capped`, que sonda o Bloom com o valor
        // em claro. Com `HashedEquality` o filtro guarda digests com chave e a
        // sonda daria "ausente" em quase todos os segmentos: as linhas PACKED
        // sumiam de uma resposta `Ok`. Recusa-se antes de tocar no disco.
        for campo in BUILTINS_PODADOS_EM_CLARO {
            if policy.politica_de(campo) == IndexPolicy::HashedEquality {
                return Err(HeraclitusError::Config(format!(
                    "HRKI: '{campo}' não pode ser HashedEquality — a varredura podada \
                     sonda o filtro com o valor em claro e perderia linhas PACKED"
                )));
            }
        }
        let _building = self
            .sidecar_lock
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("v6 sidecar lock poisoned".into()))?;
        let manifest = self.lock_state()?.manifest.clone();
        let mut queue: BTreeSet<SegmentId> = manifest.sidecar_queue().into_iter().collect();
        let expected_policy = policy.hash();
        for desc in &manifest.segments_v2 {
            let Some(active) = desc.active() else {
                continue;
            };
            if active.layout != PhysicalLayout::Packed {
                continue;
            }
            // B6: uma localização que não resolve é problema DESTE segmento —
            // entra na fila, onde a falha é registada sem parar os outros.
            let Ok(packed) = resolve_location(&self.root, &active.location) else {
                queue.insert(desc.segment_id);
                continue;
            };
            let sidecar_path = caminho_sidecar(&packed);
            let valid = desc.hrki.as_ref().is_some_and(|artifact| {
                let Ok(catalog_path) = resolve_location(&self.root, &artifact.location) else {
                    return false;
                };
                catalog_path == sidecar_path
                    && artifact.logical_root == desc.logical_root
                    && physical_digest_of_file(&sidecar_path).ok() == Some(artifact.digest)
                    && Hrki::ler_validado(&packed, desc.segment_id, &desc.logical_root)
                        .is_some_and(|h| h.header.index_policy_hash == expected_policy)
            });
            if !valid {
                queue.insert(desc.segment_id);
            }
        }
        // Auditoria 2026-10-16, B6: como em `pack_pending`, um segmento que
        // falha (PACKED ilegível, sidecar que não se escreve) é registado e a
        // fila continua; o erro do primeiro sobe no fim.
        let mut outcomes = Vec::with_capacity(queue.len());
        let mut falhas = FalhasDaFila::new("hrkl v6 hrki build");
        for id in queue {
            match self.construir_hrki_da_fila(id, policy, index_key, fpr) {
                Ok(Some(outcome)) => outcomes.push(outcome),
                Ok(None) => {}
                Err(err) => falhas.registar(id, err),
            }
        }
        falhas.concluir(outcomes)
    }

    /// Um job de [`Self::build_pending_hrki`]. `Ok(None)` quando o segmento
    /// deixou de precisar de sidecar entre a fotografia da fila e o publish.
    fn construir_hrki_da_fila(
        &self,
        id: SegmentId,
        policy: &IndexPolicySet,
        index_key: Option<[u8; 32]>,
        fpr: f64,
    ) -> Result<Option<HrkiBuildOutcome>, HeraclitusError> {
        let (logical_root, generation, location) = {
            let state = self.lock_state()?;
            let Some(desc) = state.manifest.segment(id) else {
                return Ok(None);
            };
            let Some(active) = desc.active() else {
                return Err(corrupt(
                    "hrkl v6 hrki build",
                    format!("segmento {id} sem geração ativa"),
                ));
            };
            if active.layout != PhysicalLayout::Packed {
                // Depois de uma quarentena pode existir PACKED histórico
                // enquanto o reader voltou ao RAW. As fronteiras de bloco
                // do sidecar têm de pertencer ao layout activo.
                return Ok(None);
            }
            (
                desc.logical_root,
                active.generation,
                active.location.clone(),
            )
        };
        let packed = resolve_location(&self.root, &location)?;
        let decode = |payload: &[u8]| {
            let mut episode =
                crate::decode_episode_payload(crate::format::FORMAT_VERSION, payload).ok()?;
            crate::decrypt_storage_episode_in_place(&mut episode, self.keystore.as_deref()).ok()?;
            Some(episode)
        };
        construir_para_packed(
            &packed,
            policy,
            index_key,
            fpr,
            HARD_MAX_BLOCK_BYTES,
            &decode,
        )?;
        let path = caminho_sidecar(&packed);
        let size = heraclitus_core::mundo::fs::metadata(&path)?.len();
        let digest = physical_digest_of_file(&path)?;
        let created_hlc = self.hlc.now();

        let mut state = self.lock_state()?;
        let current = state
            .manifest
            .segment(id)
            .ok_or_else(|| corrupt("hrkl v6 hrki publish", format!("segmento {id} desapareceu")))?;
        if current.logical_root != logical_root
            || current.active_generation != generation
            || current
                .active()
                .is_none_or(|g| g.layout != PhysicalLayout::Packed)
        {
            // O ficheiro fica órfão e reconstruível; nunca se liga
            // metadata calculada para outra geração física.
            return Ok(None);
        }
        let before = state.manifest.clone();
        let artifact = DerivedArtifactRef {
            location: format!("segments/{id:020}.g{generation:04}.packed.hrki"),
            size,
            digest,
            logical_root,
            created_hlc,
        };
        if let Err(err) = attach_sidecar(&mut state.manifest, id, artifact) {
            state.manifest = before;
            return Err(err);
        }
        if let Err(err) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(err);
        }
        self.metrics.hrki_rebuilds.fetch_add(1, Ordering::Relaxed);
        Ok(Some(HrkiBuildOutcome {
            segment_id: id,
            generation,
            path,
            size,
            digest,
        }))
    }

    pub async fn build_pending_hrki_async(
        self: Arc<Self>,
        policy: IndexPolicySet,
        index_key: Option<[u8; 32]>,
        fpr: f64,
    ) -> Result<Vec<HrkiBuildOutcome>, HeraclitusError> {
        tokio::task::spawn_blocking(move || self.build_pending_hrki(&policy, index_key, fpr))
            .await
            .map_err(|e| HeraclitusError::StorageEngine(format!("v6 HRKI worker: {e}")))?
    }

    /// SPEC-0050 §146 — segmentos canónicos sem projecção Parquet válida.
    ///
    /// A fila nasce do HRKM (`lakehouse_queue`), logo sobrevive a restart sem
    /// estado próprio. Filtra-se aqui o que o exportador não consegue ler: a
    /// projecção deriva do layout **PACKED**, portanto um segmento ainda por
    /// empacotar fica na fila até o packer passar. Isso faz a exportação
    /// atrasar-se em relação ao packing — que é o comportamento correcto, e é
    /// exactamente o que `parquet_export_lag_lsn` mede.
    pub fn lakehouse_pending(&self) -> Result<Vec<LakehousePending>, HeraclitusError> {
        let manifest = self.lock_state()?.manifest.clone();
        let queue: BTreeSet<SegmentId> = manifest.lakehouse_queue().into_iter().collect();
        let mut out = Vec::with_capacity(queue.len());
        for desc in &manifest.segments_v2 {
            if !queue.contains(&desc.segment_id) {
                continue;
            }
            let Some(active) = desc.active() else {
                continue;
            };
            if active.layout != PhysicalLayout::Packed {
                continue;
            }
            out.push(LakehousePending {
                segment_id: desc.segment_id,
                generation: active.generation,
                logical_root: desc.logical_root,
                first_lsn: desc.first_lsn,
                last_lsn: desc.last_lsn,
                packed: resolve_location(&self.root, &active.location)?,
            });
        }
        Ok(out)
    }

    /// SPEC-0050 §104/§146 — regista a projecção Parquet e deixa o HRKM
    /// recalcular o watermark contíguo.
    ///
    /// Repete-se aqui a re-validação que o worker do HRKI faz: entre calcular
    /// o artefacto e comitá-lo, um repack pode ter publicado outra geração
    /// física. Ligar metadata derivada de bytes que já não são os activos
    /// daria um watermark a mentir. Quando a geração se moveu, devolve-se
    /// `Ok(false)` — o ficheiro exportado fica órfão e reexportável, e nada no
    /// manifesto é tocado.
    ///
    /// §209, "nenhuma projecção lakehouse participa da durabilidade do
    /// append": esta função só corre **depois** de o segmento estar selado e
    /// empacotado, e falhar aqui nunca propaga para o caminho de escrita.
    pub fn attach_parquet_projection(
        &self,
        segment_id: SegmentId,
        generation: u32,
        logical_root: [u8; 32],
        artifact: DerivedArtifactRef,
    ) -> Result<bool, HeraclitusError> {
        if artifact.logical_root != logical_root {
            return Err(corrupt(
                "hrkl v6 parquet publish",
                "artefacto Parquet nao carrega a raiz logica que diz exportar",
            ));
        }
        let mut state = self.lock_state()?;
        let Some(current) = state.manifest.segment(segment_id) else {
            return Err(corrupt(
                "hrkl v6 parquet publish",
                format!("segmento {segment_id} desapareceu do manifesto"),
            ));
        };
        if current.logical_root != logical_root
            || current.active_generation != generation
            || current
                .active()
                .is_none_or(|g| g.layout != PhysicalLayout::Packed)
        {
            return Ok(false);
        }
        let before = state.manifest.clone();
        if let Err(err) = attach_parquet(&mut state.manifest, segment_id, artifact) {
            state.manifest = before;
            return Err(err);
        }
        if let Err(err) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(err);
        }
        Ok(true)
    }

    /// Apply or remove a legal hold from every sealed segment intersecting an
    /// inclusive LSN range.  The HRKM update is committed atomically; callers
    /// may safely retry after a crash.
    pub fn set_legal_hold_range(
        &self,
        lsn_start: Lsn,
        lsn_end: Lsn,
        hold: bool,
    ) -> Result<usize, HeraclitusError> {
        if lsn_start > lsn_end {
            return Err(HeraclitusError::Config(
                "legal hold possui intervalo LSN invertido".into(),
            ));
        }
        let mut state = self.lock_state()?;
        let segment_ids: Vec<_> = state
            .manifest
            .segments_v2
            .iter()
            .filter(|segment| lsn_start <= segment.last_lsn && segment.first_lsn <= lsn_end)
            .map(|segment| segment.segment_id)
            .collect();
        if segment_ids.is_empty() {
            return Ok(0);
        }
        let before = state.manifest.clone();
        for segment_id in &segment_ids {
            if let Err(error) = set_legal_hold(&mut state.manifest, *segment_id, hold) {
                state.manifest = before;
                return Err(error);
            }
        }
        if let Err(error) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(error);
        }
        Ok(segment_ids.len())
    }

    /// Rebuild all per-segment HRKM flags from the active event-sourced legal
    /// hold ranges.  This closes the crash/restart window and protects segments
    /// that were sealed after a hold was first recorded.
    pub fn reconcile_legal_hold_ranges(
        &self,
        active_ranges: &[(Lsn, Lsn)],
    ) -> Result<usize, HeraclitusError> {
        if active_ranges.iter().any(|(start, end)| start > end) {
            return Err(HeraclitusError::Config(
                "legal hold possui intervalo LSN invertido".into(),
            ));
        }
        let mut state = self.lock_state()?;
        let desired: Vec<_> = state
            .manifest
            .segments_v2
            .iter()
            .map(|segment| {
                let hold = active_ranges
                    .iter()
                    .any(|(start, end)| *start <= segment.last_lsn && segment.first_lsn <= *end);
                (segment.segment_id, hold)
            })
            .collect();
        let changed = desired
            .iter()
            .filter(|(segment_id, hold)| {
                state
                    .manifest
                    .segment(*segment_id)
                    .is_some_and(|segment| segment.retention.legal_hold != *hold)
            })
            .count();
        if changed == 0 {
            return Ok(0);
        }
        let before = state.manifest.clone();
        for (segment_id, hold) in desired {
            if let Err(error) = set_legal_hold(&mut state.manifest, segment_id, hold) {
                state.manifest = before;
                return Err(error);
            }
        }
        if let Err(error) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(error);
        }
        Ok(changed)
    }

    // -----------------------------------------------------------------
    // SPEC-0050 §90–§97 — garbage collection
    // -----------------------------------------------------------------

    /// O registo de pins de §92.
    ///
    /// Desde a v3.0.4 a leitura pontual (`tentar_ler`) e a varredura
    /// (`instantaneo_varredura`) pinam a geração selada que escolheram, sob o
    /// mesmo lock em que a escolheram, até acabarem de a ler. A cauda activa
    /// não é pinada: se rolar a meio, a varredura detecta-o e recomeça.
    ///
    /// Os pins não substituem o invariante que impede perda de dados, que é o
    /// §91, verificado por `assert_gc_invariant`. Em Unix o `unlink` de um
    /// ficheiro aberto deixa o descritor válido; em Windows o `remove_file`
    /// pode falhar com sharing violation e a geração fica `orphaned` para uma
    /// passagem posterior. A cache de leitores PACKED (`packed_readers`) guarda
    /// descritores sem pinar: em Unix, uma geração recolhida pode reter o seu
    /// espaço até a entrada da cache sair (no máximo 32 leitores).
    ///
    /// Quem tiver um leitor de longa duração (um recall frio, uma exportação)
    /// deve pinar por aqui.
    pub fn pins(&self) -> &super::gc::PinRegistry {
        &self.pins
    }

    /// SPEC-0050 §93/§94 — lê a política de retenção de um segmento.
    pub fn retention(
        &self,
        segment_id: SegmentId,
    ) -> Result<Option<heraclitus_core::runtime::RetentionPolicy>, HeraclitusError> {
        Ok(self
            .lock_state()?
            .manifest
            .segment(segment_id)
            .map(|s| s.retention))
    }

    /// Define a política de retenção de um segmento e comita o HRKM.
    ///
    /// Existe porque §93 e §94 são política **por segmento** e até aqui não
    /// tinham superfície nenhuma: o grace period e o legal hold estavam no
    /// formato e no `plan_gc`, e não havia como um operador os definir.
    pub fn set_retention(
        &self,
        segment_id: SegmentId,
        retention: heraclitus_core::runtime::RetentionPolicy,
    ) -> Result<(), HeraclitusError> {
        let mut state = self.lock_state()?;
        let before = state.manifest.clone();
        let Some(desc) = state.manifest.segment_mut(segment_id) else {
            return Err(corrupt(
                "hrkm retention",
                format!("segmento {segment_id} não está catalogado"),
            ));
        };
        desc.retention = retention;
        if let Err(err) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(err);
        }
        Ok(())
    }

    /// SPEC-0050 §94 — legal hold. Bloqueia GC de geração canónica, migração
    /// destrutiva, crypto-shredding e purga de arquivo.
    ///
    /// Separado do [`Self::set_retention`] genérico de propósito: é a operação
    /// que alguém executa sob pressão, com um advogado ao telefone, e tem de
    /// ser impossível de confundir com «ajustar a retenção».
    pub fn set_legal_hold(&self, segment_id: SegmentId, hold: bool) -> Result<(), HeraclitusError> {
        let atual = self.retention(segment_id)?.ok_or_else(|| {
            corrupt(
                "hrkm legal_hold",
                format!("segmento {segment_id} não está catalogado"),
            )
        })?;
        self.set_retention(
            segment_id,
            heraclitus_core::runtime::RetentionPolicy {
                legal_hold: hold,
                ..atual
            },
        )
    }

    /// O plano de GC, sem remover nada (§90). É o que o `--dry-run` mostra.
    ///
    /// Devolve candidatos **e** bloqueados com a razão de cada bloqueio: um GC
    /// que não sabe explicar o que não apagou não é auditável.
    pub fn gc_plan(&self, opts: GcRunOptions) -> Result<super::gc::GcPlan, HeraclitusError> {
        let state = self.lock_state()?;
        Ok(super::gc::plan_gc(
            &state.manifest,
            &self.pins,
            &super::gc::GcOptions {
                now_hlc: self.hlc.now(),
                keep_manifests: opts.keep_manifests,
                collect_quarantined: opts.collect_quarantined,
            },
        ))
    }

    /// Bytes que um GC recuperaria agora, sem executar nada.
    ///
    /// Existe para o arranque poder dizer o número em voz alta. O estado que
    /// esta função mede — gerações RAW superseded que nunca são coletadas —
    /// era invisível: o `record_pack` marca a origem `Superseded` (§88 passo
    /// 13) e, sem ninguém a chamar o GC, ela fica em disco para sempre. Um
    /// banco acaba com RAW **e** PACKED de tudo.
    pub fn gc_reclaimable_bytes(&self) -> Result<u64, HeraclitusError> {
        Ok(self.gc_plan(GcRunOptions::default())?.reclaimable_bytes())
    }

    /// Executa uma passagem de GC (§90–§97).
    ///
    /// A ordem é a do `commit_gc` e não é negociável: validar tudo → publicar
    /// um HRKM que já não referencia os candidatos → remover os bytes. Um
    /// crash entre os dois últimos passos deixa espaço desperdiçado e um
    /// manifesto auto-consistente; a ordem inversa deixaria o HRKM a apontar
    /// para ficheiros ausentes.
    ///
    /// Partilha o `packing_lock` com o packer de propósito: empacotar publica
    /// gerações e o GC remove-as, e as duas coisas a decidir ao mesmo tempo
    /// sobre o mesmo segmento é a corrida que produziria um plano calculado
    /// sobre um manifesto que já mudou.
    pub fn collect_garbage(
        &self,
        opts: GcRunOptions,
    ) -> Result<super::gc::GcExecution, HeraclitusError> {
        let _packing = self
            .packing_lock
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("v6 packing lock poisoned".into()))?;
        let mut state = self.lock_state()?;
        let plan = super::gc::plan_gc(
            &state.manifest,
            &self.pins,
            &super::gc::GcOptions {
                now_hlc: self.hlc.now(),
                keep_manifests: opts.keep_manifests,
                collect_quarantined: opts.collect_quarantined,
            },
        );
        if plan.is_empty() {
            return Ok(super::gc::GcExecution {
                manifest_generation: state.manifest.manifest_generation,
                removed: Vec::new(),
                orphaned: Vec::new(),
                lakehouse_detached: Vec::new(),
                cold_detached: Vec::new(),
            });
        }
        // O commit do HRKM é sob o lock — muda o estado do motor. Os
        // `unlink` não, e mantê-los aqui dentro parava os appends durante a
        // passagem inteira: irrelevante em regime, mas a PRIMEIRA passagem de
        // um banco que nunca correu GC são milhares de ficheiros.
        let pending = super::gc::commit_gc_manifest(
            &self.manifest_store,
            &mut state.manifest,
            &self.root,
            &plan,
        )?;
        drop(state);
        let execution = super::gc::unlink_gc_targets(pending, &mut |_| Ok(()))?;
        // §90 — manifestos antigos também são lixo, e o `keep` vem da mesma
        // opção para que um operador não tenha dois botões a dizer a mesma
        // coisa.
        self.manifest_store
            .prune_old_manifests(opts.keep_manifests)?;
        Ok(execution)
    }

    /// Variante para workers Tokio: o I/O síncrono sai para `spawn_blocking`,
    /// como no `pack_pending_async`.
    pub async fn collect_garbage_async(
        self: Arc<Self>,
        opts: GcRunOptions,
    ) -> Result<super::gc::GcExecution, HeraclitusError> {
        tokio::task::spawn_blocking(move || self.collect_garbage(opts))
            .await
            .map_err(|e| HeraclitusError::StorageEngine(format!("v6 gc worker: {e}")))?
    }
    /// O HLC do log, para carimbar artefactos derivados com o mesmo relogio
    /// que carimba os canonicos.
    pub fn now_hlc(&self) -> u64 {
        self.hlc.now()
    }

    fn collect_builtin_matches<'a>(
        &self,
        records: impl Iterator<Item = (Lsn, &'a [u8])>,
        criterio: &BuiltinEqCriteria<'_>,
        out: &mut Vec<(Lsn, Episode)>,
    ) -> Result<(), HeraclitusError> {
        let &BuiltinEqCriteria {
            field,
            value,
            from,
            to,
            max,
        } = criterio;
        for (lsn, payload) in records {
            if lsn < from || lsn >= to || out.len() >= max {
                continue;
            }
            let mut episode =
                crate::decode_episode_payload(crate::format::FORMAT_VERSION, payload)?;
            let matches = match field {
                "agent_id" => episode.agent_id == value,
                "session_id" => episode.session_id == value,
                _ => false,
            };
            if matches {
                crate::decrypt_storage_episode_in_place(&mut episode, self.keystore.as_deref())?;
                if parte(&episode) {
                    episode.content = Vec::new();
                }
                out.push((lsn, episode));
            }
        }
        Ok(())
    }

    fn append_um(
        &self,
        state: &mut V6State,
        episode: Episode,
        expected_lsn: Option<Lsn>,
    ) -> Result<(Lsn, Arc<Episode>), HeraclitusError> {
        self.append_inner_locked(state, vec![episode], expected_lsn)?
            .pop()
            .ok_or_else(|| HeraclitusError::StorageEngine("gravação sem registro".into()))
    }

    /// Grava e publica os episódios numa só escrita; devolve o LSN de cada um e o
    /// `Arc` entregue ao broadcast, para o chamador partilhar a mesma alocação.
    fn append_inner_locked(
        &self,
        state: &mut V6State,
        episodios: Vec<Episode>,
        expected_lsn: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Arc<Episode>)>, HeraclitusError> {
        let inicio = state.next_lsn;
        if let Some(expected) = expected_lsn {
            if expected != inicio {
                return Err(HeraclitusError::CasConflict {
                    expected,
                    head: inicio,
                });
            }
        }
        let mut prontos = Vec::with_capacity(episodios.len());
        for (lsn, episode) in (inicio..).zip(&episodios) {
            let opaque_meta = episode.id.0.to_bytes();
            let payload =
                crate::encode_storage_payload_v6(opaque_meta, episode, self.keystore.as_deref())?;
            if payload.len() > crate::format::MAX_RECORD_PAYLOAD {
                return Err(HeraclitusError::StorageEngine(format!(
                    "payload V6 de {} bytes excede o máximo permitido ({} bytes)",
                    payload.len(),
                    crate::format::MAX_RECORD_PAYLOAD
                )));
            }
            let hash = persisted_hasher(lsn, episode.ts_hlc, &payload)?;
            prontos.push((lsn, episode.ts_hlc, payload, hash));
        }
        let lote: Vec<_> = prontos
            .iter()
            .map(|(lsn, hlc, payload, hash)| super::raw::RegistoNovo {
                lsn: *lsn,
                hlc: *hlc,
                payload,
                hash,
            })
            .collect();
        let bytes: u64 = lote
            .iter()
            .map(|r| (super::raw::RAW_RECORD_HEADER_LEN + r.payload.len()) as u64)
            .sum();
        // Um lote maior do que o segmento fica inteiro num segmento só dele.
        let needs_roll = state
            .active
            .as_ref()
            .map(|a| {
                a.writer.record_count() > 0
                    && a.writer.bytes_written() + bytes > self.segment_max_bytes
            })
            .unwrap_or(false);
        if needs_roll {
            self.seal_active_locked(state)?;
        }
        let sync_now = should_sync(&self.fsync, state.last_sync);
        self.repor_ativo(state)?;
        let active = state
            .active
            .as_mut()
            .ok_or_else(|| HeraclitusError::StorageEngine("V6Log sem segmento ativo".into()))?;
        if inicio != active.writer.next_expected_lsn() {
            return Err(corrupt(
                "hrkl v6 append",
                "engine LSN does not match the active writer",
            ));
        }
        active.writer.append_lote(&lote)?;
        // Daqui para baixo os registos estão no ficheiro.
        if sync_now {
            if let Err(err) = state.sincronizar() {
                // Auditoria recursiva 2026-10-03, iteração 1: o writer já
                // avançou mas `state.next_lsn` não avança num erro. Sem o
                // `sync_error` que o `sincronizar` deixa, todo o append seguinte
                // falhava com "engine LSN does not match"; e um seal nesse
                // estado catalogava estes LSN e abria a cauda nova com os
                // mesmos — dois segmentos com o mesmo LSN e um arranque que
                // recusa abrir.
                let motivo = format!("fsync do append do LSN {inicio} falhou: {err}");
                state.sync_error = Some(motivo);
                return Err(err);
            }
        } else {
            state.dirty = true;
        }
        state.next_lsn = inicio + lote.len() as u64;
        if let Ok(mut arvore) = self.arvore.lock() {
            for r in &lote {
                // Atrasada, é o `adiantar_arvore` que a leva até aqui.
                if arvore.proximo_lsn() == r.lsn {
                    arvore.acrescentar(r.lsn, r.hash);
                }
            }
        }
        self.metrics
            .append_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        Ok((inicio..)
            .zip(episodios)
            .map(|(lsn, episode)| {
                let episode = Arc::new(episode);
                // Quem segue a cauda não precisa do conteúdo das partes, e o canal
                // guardava-o em memória até o mais lento o ler.
                let aviso = if parte(&episode) {
                    let e = Episode {
                        content: Vec::new(),
                        ..(*episode).clone()
                    };
                    Arc::new(e)
                } else {
                    Arc::clone(&episode)
                };
                let _ = self.tail_tx.send((lsn, aviso));
                (lsn, episode)
            })
            .collect())
    }

    fn seal_active_locked(&self, state: &mut V6State) -> Result<(), HeraclitusError> {
        self.repor_ativo(state)?;
        // A colisao de caminho verifica-se ANTES de tocar no estado.
        //
        // Estava a ser verificada depois do `take()` e depois do `seal()`, que
        // consome o writer: uma colisao — que e deterministica e nao depende de
        // I/O nenhum — deixava o motor SEM segmento activo, e todos os appends
        // seguintes falhavam com "V6Log sem segmento ativo" ate alguem
        // reiniciar o processo. Verificada aqui, o erro nao destroi nada.
        //
        // Nota honesta sobre o que isto NAO resolve: as falhas depois do
        // `seal()` (I/O ao selar, rename, reconcile, commit do manifesto)
        // continuam a deixar `state.active` a None. Aí o writer ja foi
        // consumido e nao ha nada para repor sem reabrir o ficheiro, e o
        // manifesto ja e reposto (`state.manifest = before`) nesses caminhos.
        // Fechar essa janela e uma decisao de desenho do motor de armazenamento
        // — improvisa-la aqui arriscaria perda de dados, que e pior do que a
        // necessidade de reiniciar.
        if let Some(activo) = state.active.as_ref() {
            let destino = raw_path(&self.segments_dir, activo.id);
            if activo.writer.record_count() > 0 && destino.existe() {
                return Err(corrupt(
                    "hrkl v6 seal",
                    "immutable RAW generation path already exists",
                ));
            }
        }
        // Um segmento sem registos não representa história nenhuma: fica como está.
        // Apagá-lo e voltar a criá-lo com o mesmo nome só abria uma janela para um
        // corte de energia deixar o segundo a meio.
        if state
            .active
            .as_ref()
            .is_some_and(|a| a.writer.record_count() == 0)
        {
            return Ok(());
        }
        let active = state
            .active
            .take()
            .ok_or_else(|| HeraclitusError::StorageEngine("V6Log sem segmento ativo".into()))?;

        // Daqui até ao commit do manifesto, uma falha deixa o directório e o
        // manifesto possivelmente divergentes e o writer já consumido: o motor
        // fica DEGRADADO com o motivo, e os appends passam a dizê-lo (antes:
        // "V6Log sem segmento ativo", sem pista de que era preciso reiniciar).
        // Não se improvisa reparação a quente — ver a nota acima.
        let id = active.id;
        if let Err(err) = self.selar_e_publicar(state, active) {
            state.degradado = Some(format!("seal do segmento {id} falhou a meio: {err}"));
            return Err(err);
        }
        // O seal está publicado: o estado em disco é coerente. Se criar o
        // segmento seguinte falhar (p.ex. disco cheio momentâneo), o próximo
        // append volta a tentar em vez de exigir reinício.
        // O seal fez `sync_data` do segmento selado: não resta nada por
        // sincronizar. Limpar `dirty` ANTES de tentar o segmento seguinte —
        // senão, sob GroupCommit, o worker de fsync encontrava `dirty` sem
        // segmento activo e convertia o estado recuperável num `sync_error`
        // permanente que bloqueava escritas E leituras (revisão de 2026-10-03).
        state.dirty = false;
        state.last_sync = Instant::now();
        state.duravel = state.next_lsn;
        state.ativo_pendente = Some(id.saturating_add(1));
        self.repor_ativo(state)?;
        Ok(())
    }

    /// Sela o writer, renomeia para o nome imutável e publica no manifesto.
    fn selar_e_publicar(
        &self,
        state: &mut V6State,
        active: ActiveSegment,
    ) -> Result<(), HeraclitusError> {
        // Antes do `seal`, que consome o writer (O8).
        let offsets = active.writer.offsets_contiguos();
        let footer = active.writer.seal()?;
        // Ja verificado acima, antes de o estado ser tocado; aqui fica so como
        // rede, porque entre as duas verificacoes nada mais cria este nome.
        let final_path = raw_path(&self.segments_dir, active.id);
        if final_path.existe() {
            return Err(corrupt(
                "hrkl v6 seal",
                "immutable RAW generation path already exists",
            ));
        }
        heraclitus_core::ficheiros::substituir(&active.path, &final_path)?;
        // O rename só é durável depois de a entrada de directório o ser. Sem
        // isto, o manifesto — que É publicado com fsync + rename logo a seguir
        // — podia apontar para um nome que uma falha de energia ainda não
        // tinha tornado visível: catálogo válido, ficheiro inexistente.
        super::raw::sync_parent_dir(&final_path)?;
        let before = state.manifest.clone();
        let namespace = state.manifest.storage_namespace_id;
        let changed = reconcile_raw(
            &mut state.manifest,
            &self.root,
            active.id,
            &final_path,
            namespace,
        )?;
        if !changed
            || state.manifest.segment(active.id).map(|s| s.logical_root)
                != Some(footer.logical_root)
        {
            state.manifest = before;
            return Err(corrupt(
                "hrkl v6 seal",
                "sealed RAW was not coherently registered in the manifest",
            ));
        }
        if let Err(err) = self.manifest_store.commit(&mut state.manifest) {
            state.manifest = before;
            return Err(err);
        }
        if let Some((primeiro, offsets)) = offsets {
            if let Ok(mut cache) = self.offsets_raw_selados.lock() {
                cache.guardar(final_path, primeiro, offsets);
            }
        }
        Ok(())
    }

    /// Garante um segmento activo antes de escrever.
    ///
    /// Auditoria 2026-09-05 §5 #7 (conferida em 2026-10-02): um seal que
    /// falhava depois do `take()` deixava `state.active = None` para sempre.
    /// Dos casos possíveis, um é seguro de recuperar a quente — o seal foi
    /// publicado e só a criação do segmento seguinte falhou: o manifesto está
    /// coerente e nenhum LSN foi escrito no segmento por criar, portanto um
    /// ficheiro activo deixado a meio (só cabeçalho, ou menos) pode ser
    /// removido e recriado. Os outros deixam `degradado` e exigem o arranque,
    /// que é quem reconcilia directório e manifesto.
    fn repor_ativo(&self, state: &mut V6State) -> Result<(), HeraclitusError> {
        if state.active.is_some() {
            return Ok(());
        }
        if let Some(motivo) = &state.degradado {
            return Err(HeraclitusError::StorageEngine(format!(
                "HRKL v6 degradado ({motivo}); reinicie o processo para reconciliar o \
                 directório com o manifesto"
            )));
        }
        let Some(id) = state.ativo_pendente else {
            return Err(HeraclitusError::StorageEngine(
                "V6Log sem segmento ativo".into(),
            ));
        };
        let caminho = active_path(&self.segments_dir, id);
        if let Ok(meta) = heraclitus_core::mundo::fs::metadata(&caminho) {
            if meta.is_dir() {
                // Não é um resto nosso (só criamos ficheiros): não se apaga
                // nada, tenta-se de novo no próximo append.
                return Err(HeraclitusError::StorageEngine(format!(
                    "não foi possível criar o segmento activo {}: o caminho é um directório",
                    caminho.display()
                )));
            }
            if meta.len() > super::header::FILE_HEADER_LEN as u64 {
                state.degradado = Some(format!(
                    "ficheiro activo {} com {} bytes de uma criação falhada",
                    caminho.display(),
                    meta.len()
                ));
                return Err(HeraclitusError::StorageEngine(format!(
                    "HRKL v6 degradado: {} já tem dados; reinicie o processo",
                    caminho.display()
                )));
            }
            heraclitus_core::mundo::fs::remove_file(&caminho)?;
        }
        let active = create_active(
            &self.segments_dir,
            id,
            state.next_lsn,
            state.manifest.storage_namespace_id,
            &self.hlc,
            state.manifest.manifest_generation,
        )?;
        // Antes da primeira gravação o limite confirmado já aponta para este
        // segmento. Sem isso um corte de energia deixava uma cauda que o arranque
        // não sabia julgar, e o servidor não voltava sozinho.
        state
            .marcador
            .publicar_segmento_novo(active.id, active.writer.bytes_written())?;
        state.active = Some(active);
        state.ativo_pendente = None;
        Ok(())
    }

    /// O motivo, se o motor ficou degradado por um seal falhado a meio (só o
    /// arranque o repõe). Para sondas de saúde e diagnóstico.
    pub fn degradado(&self) -> Option<String> {
        self.state.lock().ok().and_then(|s| s.degradado.clone())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, V6State>, HeraclitusError> {
        let state = self
            .state
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("mutex do V6Log envenenado".into()))?;
        if let Some(error) = &state.sync_error {
            return Err(HeraclitusError::StorageEngine(format!(
                "V6 fsync failed; restart required: {error}"
            )));
        }
        Ok(state)
    }
}

impl Drop for V6Log {
    fn drop(&mut self) {
        if let Some(stop) = self.sync_stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.sync_worker.take() {
            let _ = worker.join();
        }
        drop(self.arvore_stop.take());
        if let Some(worker) = self.arvore_worker.take() {
            let _ = worker.join();
        }
    }
}

/// A janela `[from, end)` pode ter registos na cauda activa?
///
/// Auditoria 2026-09-05, vaga 2, R119. `cauda_first_lsn` a `None` significa que
/// o instantâneo não apanhou cauda nenhuma. Isso só acontece num motor já
/// degradado — um `seal` que falhe DEPOIS do `take()` deixa `state.active` a
/// `None` de forma permanente (ver a nota honesta em `seal_active_locked`) e
/// nada o repõe sem reiniciar. Nesse estado a releitura sob o lock devolve
/// também `None`, portanto a comparação que este `true` habilita é uma
/// igualdade `None == None` e NUNCA dispara `Rolou`: o ramo é inerte, não é
/// uma defesa activa. Devolve-se `true` na mesma por conservadorismo — se algum
/// dia o motor voltar a repor a cauda sozinho, o `Rolou` passa a ser a resposta
/// certa sem mais nenhuma alteração aqui.
fn janela_toca_a_cauda(cauda_first_lsn: Option<Lsn>, end: Lsn) -> bool {
    cauda_first_lsn.is_none_or(|primeiro| end > primeiro)
}

/// Auditoria 2026-10-16, B6: as falhas de uma fila de trabalho de fundo
/// (packing, HRKI), segmento a segmento.
///
/// Cada falha é registada com o seu segmento no momento em que acontece e a
/// fila continua. No fim, se alguma falhou, devolve-se o erro da primeira — com
/// o segmento no contexto e a lista das outras no detalhe —, para que quem
/// chama continue a ver a corrupção em vez de um `Ok` parcial.
struct FalhasDaFila {
    contexto: &'static str,
    segmentos: Vec<SegmentId>,
    primeira: Option<HeraclitusError>,
}

impl FalhasDaFila {
    fn new(contexto: &'static str) -> Self {
        Self {
            contexto,
            segmentos: Vec::new(),
            primeira: None,
        }
    }

    fn registar(&mut self, segmento: SegmentId, err: HeraclitusError) {
        tracing::error!(
            segmento,
            error = %err,
            "{}: o segmento falhou; a fila continua com os restantes",
            self.contexto
        );
        self.segmentos.push(segmento);
        if self.primeira.is_none() {
            self.primeira = Some(match err {
                HeraclitusError::Corruption { context, detail } => HeraclitusError::Corruption {
                    context: format!("{context} (segmento {segmento})"),
                    detail,
                },
                outro => outro,
            });
        }
    }

    fn concluir<T>(self, feitos: Vec<T>) -> Result<Vec<T>, HeraclitusError> {
        let Some(primeira) = self.primeira else {
            return Ok(feitos);
        };
        Err(match primeira {
            HeraclitusError::Corruption { context, detail } => HeraclitusError::Corruption {
                context,
                detail: format!(
                    "{detail} [{}: segmento(s) {:?} falharam; {} concluído(s) nesta passagem]",
                    self.contexto,
                    self.segmentos,
                    feitos.len()
                ),
            },
            outro => outro,
        })
    }
}

/// Auditoria 2026-10-16, B2: o erro de um LSN confirmado (`< head`) que o
/// segmento que o contém não entregou.
fn lsn_em_falta(lsn: Lsn, head: Lsn, path: &Path, porque: &str) -> HeraclitusError {
    HeraclitusError::Corruption {
        context: "hrkl v6 read".into(),
        detail: format!(
            "LSN {lsn} is below head {head} (confirmed) but {} does not yield it: {porque}",
            path.display()
        ),
    }
}

/// Auditoria 2026-10-16, B2: `[from, end)` é contíguo por construção — o
/// manifesto cobre `0..` sem buracos (`validate_manifest_ranges`), a cauda
/// começa onde o catálogo acaba, e todo LSN abaixo do `head` do instantâneo foi
/// escrito antes de o `head` avançar. Uma linha que falte é portanto um registo
/// que nenhum ramo conseguiu ler, e a resposta não pode ser `Ok`: `catch_up`,
/// `rebuild`, o índice de atributos, o `Subscribe`, o snapshot Raft e o relatório
/// do titular avançam o cursor por linha e nunca mais voltariam a ela.
///
/// `limite` é o `max` da varredura: uma resposta cortada por ele só tem de ser
/// contígua até onde chegou.
fn exigir_janela_completa(
    contexto: &'static str,
    lsns: impl Iterator<Item = Lsn>,
    from: Lsn,
    end: Lsn,
    head: Lsn,
    limite: usize,
    pista: Option<&str>,
) -> Result<(), HeraclitusError> {
    let mut esperado = from;
    let mut linhas = 0usize;
    for lsn in lsns {
        if lsn != esperado {
            break;
        }
        esperado += 1;
        linhas += 1;
    }
    if esperado == end || linhas >= limite {
        return Ok(());
    }
    Err(HeraclitusError::Corruption {
        context: contexto.into(),
        detail: format!(
            "window [{from}, {end}) below head {head}: confirmed LSN {esperado} was not \
             yielded by any segment{}",
            pista.map(|p| format!(" ({p})")).unwrap_or_default()
        ),
    })
}

/// Quanto uma varredura pode devolver de uma vez.
#[derive(Debug, Clone, Copy)]
struct Tecto {
    registos: usize,
    bytes: usize,
}

impl From<usize> for Tecto {
    fn from(registos: usize) -> Self {
        Self {
            registos,
            bytes: usize::MAX,
        }
    }
}

/// Porque e que uma tentativa de leitura nao produziu o registo.
///
/// `Rolou` nao e um erro que se mostre a ninguem: e o sinal de que o segmento
/// activo foi selado no meio da leitura e que vale a pena reresolver o caminho.
enum TentativaFalhou {
    Rolou,
    Erro(HeraclitusError),
}

impl From<HeraclitusError> for TentativaFalhou {
    fn from(e: HeraclitusError) -> Self {
        Self::Erro(e)
    }
}

enum ReadSource {
    /// Caminho do activo e, se o writer o souber, o offset do registo.
    Active(PathBuf, Option<u64>),
    Sealed(PathBuf, PhysicalLayout),
}

#[cfg(test)]
thread_local! {
    /// Leituras pontuais em RAW selado que caíram no percurso completo (O8).
    static PERCURSOS_RAW_SELADO: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Gancho SÓ DE TESTE, disparado entre o instantâneo do estado e o I/O de
    /// uma varredura. Existe para provocar de forma determinística o `seal`
    /// concorrente que a Auditoria 2026-09-05 (A55) mostrou abrir um buraco
    /// silencioso no meio de `scan_capped`. Não há aqui `Mutex` nem campo novo
    /// no `V6Log`: a varredura corre na thread de quem chama, portanto um
    /// `thread_local` chega e não toca no estado de produção.
    static GANCHO_POS_INSTANTANEO: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn instalar_gancho_pos_instantaneo(gancho: impl FnOnce() + 'static) {
    GANCHO_POS_INSTANTANEO.with(|celula| *celula.borrow_mut() = Some(Box::new(gancho)));
}

/// Dispara o gancho de teste **uma única vez** (é consumido ao disparar, para
/// que uma repetição da varredura não volte a rolar o segmento e entre em
/// ciclo). Em release não existe código nenhum aqui.
#[inline]
fn disparar_gancho_pos_instantaneo() {
    #[cfg(test)]
    {
        let gancho = GANCHO_POS_INSTANTANEO.with(|celula| celula.borrow_mut().take());
        if let Some(gancho) = gancho {
            gancho();
        }
    }
}

fn persisted_hasher(lsn: Lsn, hlc: u64, payload: &[u8]) -> V6Result<[u8; 32]> {
    crate::canonical_hash_storage_payload_v6(lsn, hlc, payload)
}

/// Hash canónico de um payload v6 tal como foi persistido. Exposto para que a
/// verificação do cold tier use exactamente a mesma identidade do writer.
pub fn persisted_record_hash(lsn: Lsn, hlc: u64, payload: &[u8]) -> V6Result<[u8; 32]> {
    persisted_hasher(lsn, hlc, payload)
}

fn should_sync(policy: &FsyncPolicy, last_sync: Instant) -> bool {
    match policy {
        FsyncPolicy::Always => true,
        FsyncPolicy::Shared => false,
        FsyncPolicy::GroupCommit { interval_ms } => {
            last_sync.elapsed() >= Duration::from_millis(*interval_ms)
        }
    }
}

fn saturating_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn empty_manifest(namespace: [u8; 16]) -> DatabaseManifest {
    DatabaseManifest {
        manifest_version: 1,
        format_identifier: HRKM_MAGIC,
        storage_namespace_id: namespace,
        ..Default::default()
    }
}

fn create_active(
    segments_dir: &Path,
    id: SegmentId,
    first_lsn: Lsn,
    namespace: [u8; 16],
    hlc: &Hlc,
    manifest_generation: u64,
) -> V6Result<ActiveSegment> {
    let path = active_path(segments_dir, id);
    if path.existe() {
        return Err(corrupt(
            "hrkl v6 create active",
            "active generation path already exists",
        ));
    }
    let writer = RawSegmentWriter::create(
        &path,
        SegmentInit {
            segment_id: id,
            created_hlc: hlc.now(),
            first_lsn,
            writer_epoch: manifest_generation.saturating_add(1),
            storage_namespace_id: namespace,
        },
    )?;
    Ok(ActiveSegment { id, path, writer })
}

fn reconcile_raw(
    manifest: &mut DatabaseManifest,
    root: &Path,
    id: SegmentId,
    path: &Path,
    namespace: [u8; 16],
) -> V6Result<bool> {
    let scan = scan_raw_segment(path)?;
    check_header_identity(&scan.header, id, namespace, PhysicalLayout::Raw)?;
    let footer = scan
        .footer
        .ok_or_else(|| corrupt("hrkl v6 boot", "final RAW generation has no valid footer"))?;
    if scan.torn_at.is_some() {
        return Err(corrupt(
            "hrkl v6 boot",
            "final RAW generation has a torn tail",
        ));
    }
    let report = verify_segment_file(
        path,
        IntegrityLevel::Logical,
        HARD_MAX_BLOCK_BYTES,
        Some(&persisted_hasher),
    )?;
    if !report.is_ok() {
        return Err(corrupt(
            "hrkl v6 boot",
            "final RAW generation failed canonical verification",
        ));
    }
    let location = raw_location(id);
    let digest = physical_digest_of_file(path)?;
    if let Some(existing) = manifest.segment(id) {
        let raw = existing
            .generations
            .iter()
            .find(|g| g.generation == RAW_GENERATION)
            .ok_or_else(|| corrupt("hrkl v6 boot", "catalogued segment has no RAW generation"))?;
        if existing.logical_root != footer.logical_root
            || raw.location != location
            || raw.physical_digest != digest
            || raw.physical_size != heraclitus_core::mundo::fs::metadata(path)?.len()
        {
            return Err(corrupt(
                "hrkl v6 boot",
                "RAW file disagrees with its catalogued generation",
            ));
        }
        return Ok(false);
    }
    let _ = root; // locations são relativos por design; raiz só documenta a fronteira.
    register_sealed_raw(
        manifest,
        id,
        &footer,
        scan.header.canonical_codec as u16,
        &location,
        heraclitus_core::mundo::fs::metadata(path)?.len(),
        digest,
        footer.max_hlc,
    )?;
    Ok(true)
}

/// Confere que um RAW encontrado no directório pertence ao segmento descrito
/// pelo HRKM, ou que é um órfão seguro deixado pelo GC metadata-first.
///
/// O segundo caso é deliberadamente estreito: apenas uma geração PACKED
/// activa e autoritativa permite ignorar o RAW. A validação normal do boot
/// confronta depois header/footer/layout/raiz dessa PACKED com o descritor.
/// Sem essa autoridade, esconder um RAW não catalogado mascararia corrupção.
fn ensure_catalogued_raw_generation(
    manifest: &DatabaseManifest,
    id: SegmentId,
    path: &Path,
) -> V6Result<()> {
    let expected = raw_location(id);
    let Some(desc) = manifest.segment(id) else {
        return Err(corrupt("hrkl v6 boot", "RAW sem segmento no manifesto"));
    };
    let known = desc.generations.iter().any(|generation| {
        generation.generation == RAW_GENERATION
            && generation.layout == PhysicalLayout::Raw
            && generation.location == expected
    });
    if !known {
        let has_active_packed_authority = desc.active().is_some_and(|generation| {
            generation.layout == PhysicalLayout::Packed && generation.is_canonical_authority()
        });
        if has_active_packed_authority {
            return Ok(());
        }
        return Err(corrupt(
            "hrkl v6 boot",
            format!(
                "RAW {} não é uma geração catalogada do segmento {id}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn validate_manifest_ranges(manifest: &DatabaseManifest) -> V6Result<()> {
    let mut ids = BTreeSet::new();
    let mut expected_lsn = 0u64;
    for desc in &manifest.segments_v2 {
        if !ids.insert(desc.segment_id) {
            return Err(corrupt("hrkl v6 manifest", "duplicate segment_id"));
        }
        if desc.record_count == 0 {
            return Err(corrupt("hrkl v6 manifest", "empty segment was catalogued"));
        }
        if desc.first_lsn != expected_lsn {
            return Err(corrupt(
                "hrkl v6 manifest",
                format!(
                    "LSN ranges must be contiguous: expected {expected_lsn}, found {}",
                    desc.first_lsn
                ),
            ));
        }
        expected_lsn = desc
            .last_lsn
            .checked_add(1)
            .ok_or_else(|| corrupt("hrkl v6 manifest", "last LSN overflows u64"))?;
    }
    if !manifest.segments_v2.is_empty()
        && manifest.cumulative_watermark != expected_lsn.saturating_sub(1)
    {
        return Err(corrupt(
            "hrkl v6 manifest",
            "cumulative watermark disagrees with sealed LSN ranges",
        ));
    }
    Ok(())
}

pub(super) fn next_lsn_from_manifest(manifest: &DatabaseManifest) -> V6Result<Lsn> {
    validate_manifest_ranges(manifest)?;
    manifest
        .segments_v2
        .last()
        .map(|s| {
            s.last_lsn
                .checked_add(1)
                .ok_or_else(|| corrupt("hrkl v6 manifest", "last LSN overflows u64"))
        })
        .transpose()
        .map(|v| v.unwrap_or(0))
}

pub(super) fn next_segment_id(manifest: &DatabaseManifest) -> SegmentId {
    manifest
        .segments_v2
        .iter()
        .map(|s| s.segment_id)
        .max()
        .map(|id| id.saturating_add(1))
        .unwrap_or(0)
}

fn next_physical_generation(
    root: &Path,
    segments_dir: &Path,
    desc: &heraclitus_core::runtime::SegmentDescriptorV2,
) -> V6Result<u32> {
    let mut maximum = desc
        .generations
        .iter()
        .map(|g| g.generation)
        .max()
        .unwrap_or(0);
    for (id, generation, _) in discover(segments_dir)?.packed {
        if id == desc.segment_id {
            maximum = maximum.max(generation);
        }
    }
    loop {
        maximum = maximum
            .checked_add(1)
            .ok_or_else(|| corrupt("hrkl v6 pack", "generation number exhausted"))?;
        // Uma geração que não chegou a ser publicada pode já não ter ficheiro e ter
        // deixado o recibo, que não se reescreve.
        let recibo =
            super::receipts::pack_receipt_name(desc.segment_id, desc.active_generation, maximum);
        if !root.join("receipts").join(recibo).existe() {
            return Ok(maximum);
        }
    }
}

fn validate_catalogued_generations(
    root: &Path,
    manifest: &DatabaseManifest,
    namespace: [u8; 16],
) -> V6Result<()> {
    for desc in &manifest.segments_v2 {
        for generation in &desc.generations {
            if generation.state == heraclitus_core::runtime::GenerationState::Quarantined {
                // O HRKM já reconheceu que estes bytes não são autoridade.
                // Podem continuar no disco para perícia ou já ter sido
                // recolhidos pelo GC; nenhum dos casos pode impedir o boot da
                // geração canónica reactivada.
                continue;
            }
            let path = resolve_location(root, &generation.location)?;
            if !path.e_ficheiro() {
                return Err(corrupt(
                    "hrkl v6 boot",
                    format!("catalogued generation is missing: {}", path.display()),
                ));
            }
            let size = heraclitus_core::mundo::fs::metadata(&path)?.len();
            if size != generation.physical_size {
                return Err(corrupt(
                    "hrkl v6 boot",
                    format!(
                        "catalogued generation size mismatch for segment {} generation {}",
                        desc.segment_id, generation.generation
                    ),
                ));
            }
            let header = read_v6_header(&path)?;
            check_header_identity(&header, desc.segment_id, namespace, generation.layout)?;
            let footer = read_footer(&path)?.ok_or_else(|| {
                corrupt(
                    "hrkl v6 boot",
                    format!(
                        "catalogued generation has no valid footer: {}",
                        path.display()
                    ),
                )
            })?;
            if footer.record_count != desc.record_count
                || footer.min_lsn != desc.first_lsn
                || footer.max_lsn != desc.last_lsn
                || footer.min_hlc != desc.min_hlc
                || footer.max_hlc != desc.max_hlc
                || footer.logical_root != desc.logical_root
            {
                return Err(corrupt(
                    "hrkl v6 boot",
                    "catalogued generation footer disagrees with manifest",
                ));
            }
            match generation.layout {
                PhysicalLayout::Raw
                    if footer.block_count != 0
                        || footer.block_directory_offset != 0
                        || footer.block_directory_len != 0 =>
                {
                    return Err(corrupt(
                        "hrkl v6 boot",
                        "RAW generation declares PACKED block metadata",
                    ));
                }
                PhysicalLayout::Packed if footer.block_count == 0 => {
                    return Err(corrupt("hrkl v6 boot", "PACKED generation has no blocks"));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn validate_active_records(scan: &super::raw::RawScan, expected_first: Lsn) -> V6Result<()> {
    if scan.footer.is_some() || scan.torn_at.is_some() {
        return Err(corrupt(
            "hrkl v6 boot",
            "active scan must be repaired and unsealed before resume",
        ));
    }
    let mut expected = expected_first;
    for record in &scan.records {
        if record.lsn != expected {
            return Err(corrupt(
                "hrkl v6 boot",
                format!("active tail LSN {} != expected {expected}", record.lsn),
            ));
        }
        expected = expected
            .checked_add(1)
            .ok_or_else(|| corrupt("hrkl v6 boot", "LSN overflow in active tail"))?;
    }
    if scan.header.first_lsn != expected_first {
        return Err(corrupt(
            "hrkl v6 boot",
            "active header first_lsn disagrees with catalogued history",
        ));
    }
    Ok(())
}

pub(super) fn check_header_identity(
    header: &FileHeaderV6,
    id: SegmentId,
    namespace: [u8; 16],
    layout: PhysicalLayout,
) -> V6Result<()> {
    if header.segment_id != id
        || header.storage_namespace_id != namespace
        || header.physical_layout != layout
        || header.canonical_codec != CANONICAL_CODEC_V1
    {
        return Err(corrupt(
            "hrkl v6 boot",
            "segment filename/header/namespace/layout disagree",
        ));
    }
    Ok(())
}

fn read_v6_header(path: &Path) -> V6Result<FileHeaderV6> {
    use std::io::Read;
    let mut file = heraclitus_core::mundo::fs::File::open(path)?;
    let mut bytes = [0u8; super::header::FILE_HEADER_LEN];
    file.read_exact(&mut bytes)?;
    FileHeaderV6::decode(&bytes)
}

fn discover_namespace(inventory: &Inventory) -> V6Result<Option<[u8; 16]>> {
    let mut namespace = None;
    for (_, path) in inventory
        .raw
        .iter()
        .chain(inventory.active.iter())
        .map(|(_, p)| ((), p))
    {
        let found = read_v6_header(path)?.storage_namespace_id;
        if let Some(existing) = namespace {
            if existing != found {
                return Err(corrupt(
                    "hrkl v6 boot",
                    "storage namespace differs between on-disk segments",
                ));
            }
        } else {
            namespace = Some(found);
        }
    }
    Ok(namespace)
}

/// Gerador único de namespaces v6.
///
/// `pub(crate)` para que a migração (§129) o reutilize em vez de ter o seu
/// próprio: dois geradores de identidade de storage acabariam por divergir, e
/// a identidade é a última coisa que se quer ver a divergir.
pub(crate) fn new_namespace(root: &Path) -> [u8; 16] {
    let mut simulado = [0u8; 16];
    if heraclitus_core::mundo::acaso::encher(&mut simulado) {
        return simulado;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"HERACLITUS:HRKL:V6:NAMESPACE\0");
    hasher.update(root.to_string_lossy().as_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    let nanos = heraclitus_core::mundo::relogio::agora()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_le_bytes();
    hasher.update(&nanos);
    let mut namespace = [0u8; 16];
    namespace.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    namespace
}

pub(super) fn discover(segments_dir: &Path) -> V6Result<Inventory> {
    let mut out = Inventory::default();
    for entry in heraclitus_core::mundo::fs::read_dir(segments_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(".tmp") {
            continue;
        }
        match parse_segment_file(name) {
            Some(SegmentFile::Active(id)) => out.active.push((id, path)),
            Some(SegmentFile::Raw(id)) => out.raw.push((id, path)),
            Some(SegmentFile::Packed(id, generation)) => out.packed.push((id, generation, path)),
            None if name.ends_with(".hrkl") => {
                return Err(corrupt(
                    "hrkl v6 boot",
                    format!("unrecognised HRKL v6 filename {name}"),
                ));
            }
            None => {}
        }
    }
    out.active.sort_by_key(|(id, _)| *id);
    out.raw.sort_by_key(|(id, _)| *id);
    out.packed
        .sort_by_key(|(id, generation, _)| (*id, *generation));
    Ok(out)
}

fn parse_segment_file(name: &str) -> Option<SegmentFile> {
    if let Some(id) = name.strip_suffix(".active.hrkl").and_then(parse_id) {
        return Some(SegmentFile::Active(id));
    }
    if let Some(id) = name.strip_suffix(".g0000.raw.hrkl").and_then(parse_id) {
        return Some(SegmentFile::Raw(id));
    }
    let stem = name.strip_suffix(".packed.hrkl")?;
    let (id, generation) = stem.split_once(".g")?;
    let id = parse_id(id)?;
    if generation.len() != 4 || !generation.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let generation = generation.parse().ok()?;
    Some(SegmentFile::Packed(id, generation))
}

fn parse_id(value: &str) -> Option<SegmentId> {
    (value.len() == 20 && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

fn reject_legacy_root(root: &Path) -> V6Result<()> {
    for entry in heraclitus_core::mundo::fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name
            .strip_suffix(".hrkl")
            .and_then(|id| id.parse::<u64>().ok())
            .is_some()
        {
            // Agora que o v6 é o formato por omissão, esta é a mensagem que um
            // operador vê ao actualizar o binário sem migrar. Tem de dizer o
            // que fazer, e não apenas que se recusa: um erro que descreve o
            // problema sem indicar a saída obriga a ir ler o código-fonte.
            return Err(corrupt(
                "hrkl v6 open",
                format!(
                    "esta pasta contém um log v1--v5 ({}), e o HRKL v6 nunca converte dados implicitamente.
                     
                     Duas saídas:
                       1. migrar (a origem NÃO é alterada):
                            heraclitus migrate-v6 {} <destino-novo>
                          e depois apontar `data_dir` ao destino;
                       2. continuar no formato antigo:
                       storage_format = \"legacy\"   (ou HERACLITUS_STORAGE_FORMAT=legacy)",
                    name,
                    root.display()
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn resolve_location(root: &Path, location: &str) -> V6Result<PathBuf> {
    let relative = Path::new(location);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(corrupt(
            "hrkl v6 manifest",
            "generation location must be a safe relative path",
        ));
    }
    Ok(root.join(relative))
}

fn active_path(segments_dir: &Path, id: SegmentId) -> PathBuf {
    segments_dir.join(format!("{id:020}.active.hrkl"))
}

fn raw_path(segments_dir: &Path, id: SegmentId) -> PathBuf {
    segments_dir.join(format!("{id:020}.g0000.raw.hrkl"))
}

fn packed_path(segments_dir: &Path, id: SegmentId, generation: u32) -> PathBuf {
    segments_dir.join(format!("{id:020}.g{generation:04}.packed.hrkl"))
}

fn raw_location(id: SegmentId) -> String {
    format!("segments/{id:020}.g0000.raw.hrkl")
}

fn packed_location(id: SegmentId, generation: u32) -> String {
    format!("segments/{id:020}.g{generation:04}.packed.hrkl")
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::EventKind;

    #[test]
    fn group_commit_flushes_an_idle_tail_without_another_append() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(
            dir.path(),
            1 << 20,
            FsyncPolicy::GroupCommit { interval_ms: 20 },
        )
        .unwrap();
        {
            let mut state = log.lock_state().unwrap();
            log.append_um(&mut state, event(1), None).unwrap();
            // Model the pending tail even on a slow host where append itself
            // crossed the interval and performed a foreground sync.
            state.dirty = true;
            state.last_sync = Instant::now();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while log.lock_state().unwrap().dirty && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !log.lock_state().unwrap().dirty,
            "idle tail was never synchronized"
        );
        assert_eq!(log.head(), 1);
        drop(log);
        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert!(reopened.read(0).unwrap().is_some());
    }

    /// Auditoria 2026-09-05 §5 #7 (conferida em 2026-10-02): uma falha a
    /// criar o segmento seguinte DEPOIS de o seal estar publicado deixava o
    /// motor sem segmento activo até reiniciar. Agora o próximo append volta a
    /// tentar e recupera; nada se perde e o log reabre íntegro.
    #[test]
    fn falha_a_criar_o_segmento_seguinte_recupera_no_proximo_append() {
        recuperacao_do_segmento_seguinte(FsyncPolicy::Always);
    }

    /// O mesmo sob GroupCommit — o DEFAULT. A revisão de 2026-10-03 mostrou
    /// que o worker de fsync encontrava `dirty` sem segmento activo e
    /// envenenava o motor com `sync_error`: escritas E leituras falhavam até
    /// reiniciar, e a recuperação a quente nunca acontecia.
    #[test]
    fn recuperacao_do_segmento_seguinte_sob_group_commit() {
        recuperacao_do_segmento_seguinte(FsyncPolicy::GroupCommit { interval_ms: 2 });
    }

    /// Segunda ronda da revisão (2026-10-03): em estado degradado (seal
    /// falhado antes do commit), os LSN confirmados do segmento perdido não
    /// estão no manifesto e a varredura devolvia Ok SEM eles. Tem de falhar
    /// alto; LSN catalogados continuam legíveis por varredura.
    #[test]
    fn varredura_em_estado_degradado_nao_omite_lsn_confirmados() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        log.append(event(0)).unwrap();
        log.append(event(1)).unwrap();
        log.seal_active().unwrap(); // LSN 0..2 catalogados
        log.append(event(2)).unwrap();
        log.append(event(3)).unwrap(); // LSN 2..4 só no activo
        {
            // Simula o seal falhado antes do commit: writer perdido, estado
            // degradado, `next_lsn` intacto.
            let mut state = log.lock_state().unwrap();
            state.active = None;
            state.degradado = Some("seal falhado (simulado)".into());
        }
        let erro = log.scan_capped(0, log.head(), usize::MAX).unwrap_err();
        assert!(erro.to_string().contains("não estão catalogados"), "{erro}");
        let catalogados = log.scan_capped(0, 2, usize::MAX).unwrap();
        assert_eq!(catalogados.len(), 2);
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: um fsync falhado DEPOIS de
    /// o writer aceitar o registo deixava o writer em `n + 1` e o motor em
    /// `n`. Os appends seguintes falhavam com "engine LSN does not match" e um
    /// `seal_active` passava, catalogava o LSN `n` e abria a cauda nova com
    /// `first_lsn = n`: o append seguinte voltava a gravar o LSN `n` (agora
    /// noutro segmento) e o arranque recusava abrir a base. Agora o motor fica
    /// envenenado e o arranque reabre-o sem problemas.
    #[test]
    fn fsync_falhado_no_append_envenena_e_o_arranque_reabre() {
        let dir = tempfile::tempdir().unwrap();
        {
            let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
            log.append(event(0)).unwrap();
            log.lock_state()
                .unwrap()
                .active
                .as_mut()
                .unwrap()
                .writer
                .falha_sync = true;
            assert!(log.append(event(1)).is_err(), "o fsync falhou");
            assert_eq!(log.head(), 1, "o LSN 1 não foi confirmado");
            let erro = log.append(event(2)).unwrap_err();
            assert!(erro.to_string().contains("fsync"), "{erro}");
            assert!(
                log.seal_active().is_err(),
                "selar com writer e motor dessincronizados duplicava o LSN 1"
            );
            assert!(log.append(event(2)).is_err(), "continua envenenado");
            assert_eq!(log.head(), 1);
        }
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always)
            .expect("o arranque tem de reabrir depois de um fsync falhado");
        assert_eq!(
            log.read(0).unwrap().unwrap().1.content,
            b"payload-0".to_vec()
        );
        let lsn = log.append(event(3)).unwrap();
        assert_eq!(lsn + 1, log.head());
        log.seal_active().unwrap();
        drop(log);
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(
            log.read(lsn).unwrap().unwrap().1.content,
            b"payload-3".to_vec()
        );
        let todos = log.scan_capped(0, log.head(), usize::MAX).unwrap();
        assert_eq!(
            todos.len() as u64,
            log.head(),
            "LSN sem buracos nem duplicados"
        );
    }

    fn recuperacao_do_segmento_seguinte(politica: FsyncPolicy) {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, politica).unwrap();
        log.append(event(0)).unwrap();
        let atual = log.lock_state().unwrap().active.as_ref().unwrap().id;
        // Um directório no caminho do próximo segmento activo faz o
        // `create_new` falhar depois de o seal estar publicado.
        let bloqueio = active_path(&log.segments_dir, atual + 1);
        std::fs::create_dir_all(&bloqueio).unwrap();
        assert!(
            log.seal_active().is_err(),
            "criar o segmento seguinte falhou"
        );
        assert!(
            log.degradado().is_none(),
            "o seal foi publicado: não é degradação"
        );
        assert!(log.append(event(1)).is_err(), "ainda bloqueado");
        // Dá tempo ao worker de fsync (GroupCommit) de correr várias vezes
        // com o segmento pendente.
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            log.read(0).unwrap().is_some(),
            "com a escrita bloqueada, as leituras de LSN selado continuam"
        );

        std::fs::remove_dir(&bloqueio).unwrap();
        assert_eq!(log.append(event(1)).unwrap(), 1, "recupera sem reiniciar");
        assert_eq!(log.append(event(2)).unwrap(), 2);
        drop(log);

        let reaberto = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(reaberto.head(), 3);
        for lsn in 0..3 {
            assert!(reaberto.read(lsn).unwrap().is_some(), "lsn {lsn}");
        }
    }

    fn event(i: u64) -> Episode {
        Episode::new(
            "v6-engine-test",
            EventKind::Observation,
            format!("payload-{i}").into_bytes(),
        )
    }

    /// Auditoria 2026-10-16, O8: entre o seal e o pack, a leitura pontual num
    /// RAW selado usa os offsets que o writer tinha — nenhum percurso
    /// completo. Depois de reabrir (os offsets não são persistidos) recua para
    /// o percurso e devolve o mesmo.
    #[test]
    fn leitura_pontual_em_raw_selado_usa_os_offsets_do_seal() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..200 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        log.append(event(200)).unwrap();
        let ler = |log: &V6Log, lsn: Lsn| {
            let (lido, e) = log.read(lsn).unwrap().unwrap();
            assert_eq!(lido, lsn);
            assert_eq!(e.content, format!("payload-{lsn}").into_bytes());
        };

        PERCURSOS_RAW_SELADO.with(|c| c.set(0));
        for lsn in [0, 1, 99, 198, 199] {
            ler(&log, lsn);
        }
        assert_eq!(PERCURSOS_RAW_SELADO.with(|c| c.get()), 0);
        drop(log);

        let reaberto = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        PERCURSOS_RAW_SELADO.with(|c| c.set(0));
        for lsn in [199, 0, 100, 42] {
            ler(&reaberto, lsn);
        }
        assert_eq!(
            PERCURSOS_RAW_SELADO.with(|c| c.get()),
            1,
            "só a primeira leitura percorre o segmento"
        );
    }

    /// Um offset que não confere (cache de outro ficheiro, por exemplo) nunca
    /// devolve o registo errado: `read_raw_record_at` confere o LSN e a
    /// leitura recua para o percurso.
    #[test]
    fn offset_que_nao_confere_recua_para_o_percurso() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..50 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        {
            let mut cache = log.offsets_raw_selados.lock().unwrap();
            let caminho = cache.ordem.front().unwrap().clone();
            // Todos os offsets a apontar para o registo do LSN 0.
            let (primeiro, offsets) = cache.por_caminho.get(&caminho).unwrap().clone();
            let errados = vec![offsets[0]; offsets.len()];
            cache
                .por_caminho
                .insert(caminho, (primeiro, Arc::new(errados)));
        }
        PERCURSOS_RAW_SELADO.with(|c| c.set(0));
        let (lsn, e) = log.read(37).unwrap().unwrap();
        assert_eq!(lsn, 37);
        assert_eq!(e.content, b"payload-37".to_vec());
        assert_eq!(PERCURSOS_RAW_SELADO.with(|c| c.get()), 1);
    }

    #[test]
    fn writer_v6_seals_commits_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 160, FsyncPolicy::Always).unwrap();
        for i in 0..40 {
            assert_eq!(log.append(event(i)).unwrap(), i);
        }
        log.flush().unwrap();
        log.seal_active().unwrap();
        let manifest = log.manifest();
        assert!(!manifest.segments_v2.is_empty());
        assert!(manifest
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Raw));
        drop(log);

        let reopened = V6Log::open(dir.path(), 160, FsyncPolicy::Always).unwrap();
        assert_eq!(reopened.head(), 40);
        for i in 0..40 {
            assert_eq!(
                reopened.read(i).unwrap().unwrap().1.content,
                format!("payload-{i}").into_bytes()
            );
        }
        let reports = reopened.verify_sealed(IntegrityLevel::Logical).unwrap();
        assert!(!reports.is_empty());
    }

    #[test]
    fn boot_uses_catalogue_metadata_and_explicit_verify_detects_bitrot() {
        // §159: arrancar com HRKM não pode reler/re-hashear todos os bytes de
        // uma geração selada. Um flip de payload preserva header, footer e
        // tamanho, portanto o boot pode reconstruir o estado a partir do
        // catálogo; a verificação física explícita continua a apanhá-lo.
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..4 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        drop(log);

        let raw = raw_path(&dir.path().join(SEGMENTS_DIR), 0);
        {
            use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

            // 64 bytes de header + 24 do cabeçalho RAW: este byte pertence ao
            // payload do primeiro record, não ao header nem ao footer.
            let offset = (super::super::header::FILE_HEADER_LEN
                + super::super::raw::RAW_RECORD_HEADER_LEN
                + 1) as u64;
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&raw)
                .unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            let mut byte = [0u8; 1];
            file.read_exact(&mut byte).unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(&[byte[0] ^ 0x01]).unwrap();
            file.sync_all().unwrap();
        }

        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always)
            .expect("boot deve usar HRKM, não re-hash integral");
        assert!(
            reopened.verify_sealed(IntegrityLevel::Physical).is_err(),
            "a verificacao fisica explicita tem de confrontar o digest do manifesto"
        );
        assert_eq!(
            reopened.metrics_snapshot().unwrap().physical_crc_failures,
            1,
            "a falha física precisa ser observável operacionalmente"
        );
    }

    #[test]
    fn leitura_pontual_para_no_registo_e_nao_no_fim_do_ficheiro() {
        // Auditoria 2026-09-05, A04: `V6Log::read` materializava o segmento RAW
        // INTEIRO (`scan_raw_segment` = `read_to_end` + um `Vec<u8>` por
        // registo) para devolver um registo e deitar fora os outros. A prova
        // observável de que agora pára no alvo é que a leitura do PRIMEIRO
        // registo deixa de depender de bytes que estão depois dele — aqui, uma
        // "segunda história" anexada ao fim do ficheiro selado, que o
        // varrimento completo recusa com "bytes found after a valid RAW
        // footer".
        //
        // Esta é a propriedade que a correcção troca conscientemente: uma
        // leitura pontual deixa de validar, de passagem, o resto do ficheiro. O
        // teste fixa as duas metades do negócio — a leitura passa a servir o
        // registo que lhe pediram, E quem tem por missão apanhar a adulteração
        // continua a apanhá-la. É também como o ramo PACKED sempre viveu.
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..8 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();

        let raw = raw_path(&dir.path().join(SEGMENTS_DIR), 0);
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new().append(true).open(&raw).unwrap();
            f.write_all(b"uma segunda historia anexada").unwrap();
            f.sync_all().unwrap();
        }

        assert_eq!(
            log.read(0).unwrap().unwrap().1.content,
            b"payload-0".to_vec(),
            "a leitura do primeiro registro não pode depender do fim do ficheiro"
        );
        assert!(
            log.verify_sealed(IntegrityLevel::Physical).is_err(),
            "a adulteração continua a ser apanhada por quem tem de a apanhar"
        );
    }

    #[test]
    fn explicit_active_tail_verify_detects_crc_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        log.append(event(0)).unwrap();
        assert_eq!(log.verify_active_tail().unwrap(), 1);

        let active = active_path(&dir.path().join(SEGMENTS_DIR), 0);
        {
            use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
            let offset = (super::super::header::FILE_HEADER_LEN
                + super::super::raw::RAW_RECORD_HEADER_LEN
                + 1) as u64;
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(active)
                .unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            let mut byte = [0u8; 1];
            file.read_exact(&mut byte).unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(&[byte[0] ^ 1]).unwrap();
            file.sync_all().unwrap();
        }

        assert!(log.verify_active_tail().is_err());
    }

    #[test]
    fn restart_repairs_and_resumes_active_tail() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..12 {
            log.append(event(i)).unwrap();
        }
        log.flush().unwrap();
        drop(log);

        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(reopened.head(), 12);
        assert_eq!(reopened.append(event(12)).unwrap(), 12);
        assert_eq!(reopened.read(0).unwrap().unwrap().1.content, b"payload-0");
        assert_eq!(reopened.read(12).unwrap().unwrap().1.content, b"payload-12");
    }

    #[test]
    fn restart_observes_hlc_from_sealed_manifest_when_active_tail_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        let physical_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let future_hlc = physical_ms.saturating_add(1_000_000) << 16;
        let mut replicated = event(0);
        replicated.ts_hlc = future_hlc;
        assert_eq!(log.append_replicated(0, replicated).unwrap(), 0);
        log.seal_active().unwrap();
        drop(log);

        // O tail criado pelo seal está vazio. Só o max_hlc do HRKM pode
        // avançar o relógio desta nova instância além do evento selado.
        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        let (lsn, stamped) = reopened.append_stamped(event(1)).unwrap();
        assert_eq!(lsn, 1);
        assert!(
            stamped.ts_hlc > future_hlc,
            "HLC reiniciou atrás do histórico selado: {} <= {future_hlc}",
            stamped.ts_hlc
        );
    }

    #[test]
    fn restart_truncates_only_a_partial_active_record() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..8 {
            log.append(event(i)).unwrap();
        }
        log.flush().unwrap();
        drop(log);

        let active = active_path(&dir.path().join(SEGMENTS_DIR), 0);
        let torn = super::super::raw::encode_raw_record(8, 99, b"torn-tail");
        {
            use std::io::Write as _;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&active)
                .unwrap()
                .write_all(&torn[..11])
                .unwrap();
        }

        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(reopened.head(), 8);
        assert_eq!(reopened.append(event(8)).unwrap(), 8);
    }

    #[test]
    fn sealed_raw_orphan_is_reconciled_on_boot() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..6 {
            log.append(event(i)).unwrap();
        }
        log.flush().unwrap();
        drop(log);

        // Simula morte entre `seal+fsync` e o rename/commit do HRKM.
        let segments = dir.path().join(SEGMENTS_DIR);
        let active = active_path(&segments, 0);
        let writer = RawSegmentWriter::resume(&active, &persisted_hasher).unwrap();
        writer.seal().unwrap();
        std::fs::rename(&active, raw_path(&segments, 0)).unwrap();

        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(reopened.head(), 6);
        assert_eq!(reopened.manifest().segments_v2.len(), 1);
        assert_eq!(reopened.read(5).unwrap().unwrap().1.content, b"payload-5");
    }

    #[test]
    fn packing_switches_reader_to_packed_without_changing_events() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 170, FsyncPolicy::Always).unwrap();
        for i in 0..50 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        let outcomes = log.pack_pending(PackingProfile::Balanced).unwrap();
        assert!(!outcomes.is_empty());
        let manifest = log.manifest();
        assert!(manifest
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Packed));
        // Um boot posterior só toca header/footer/metadados das duas gerações
        // (RAW superseded + PACKED activa) e continua a escolher a PACKED.
        drop(log);
        let log = V6Log::open(dir.path(), 170, FsyncPolicy::Always).unwrap();
        assert!(log
            .manifest()
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Packed));
        let expected_reports: usize = log
            .manifest()
            .segments_v2
            .iter()
            .map(|segment| segment.generations.len())
            .sum();
        assert_eq!(
            log.verify_sealed(IntegrityLevel::Physical).unwrap().len(),
            expected_reports,
            "a auditoria física inclui o RAW superseded e a PACKED activa"
        );
        for i in 0..50 {
            assert_eq!(
                log.read(i).unwrap().unwrap().1.content,
                format!("payload-{i}").into_bytes()
            );
        }
    }

    /// Regressao da auditoria (corroborada por dois agentes): `scan_capped`
    /// entregava ao `scan_lsn_range` (inclusivo) o limite superior EXCLUSIVO,
    /// e um `scan(0, n)` sobre um segmento PACKED devolvia n+1 registos — o
    /// evento `n`, do "futuro" da consulta. O ramo RAW nunca teve o defeito, e
    /// e por isso que o teste que ja existia (so RAW) nao o apanhava.
    #[test]
    fn scan_capped_sobre_packed_respeita_o_limite_superior_exclusivo() {
        let dir = tempfile::tempdir().unwrap();
        // Cap generoso o bastante para varios registos por segmento: o defeito
        // so aparece com um limite que cai NO INTERIOR de um segmento.
        let log = V6Log::open(dir.path(), 700, FsyncPolicy::Always).unwrap();
        let n: u64 = 50;
        for i in 0..n {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        assert!(!log
            .pack_pending(PackingProfile::Balanced)
            .unwrap()
            .is_empty());
        let manifest = log.manifest();
        assert!(manifest
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Packed));
        // Sem pelo menos um segmento com 2+ registos o teste seria vazio.
        assert!(
            manifest.segments_v2.iter().any(|s| s.record_count >= 2),
            "a montagem tem de produzir segmentos com varios registros"
        );

        // Para todo o `to`, [0, to) tem exactamente `to` registos, 0..to-1.
        for to in 1..=n {
            let rows = log.scan(0, to).unwrap();
            let lsns: Vec<Lsn> = rows.iter().map(|(l, _)| *l).collect();
            let esperado: Vec<Lsn> = (0..to).collect();
            assert_eq!(lsns, esperado, "scan(0, {to}) devolveu {lsns:?}");
        }
        // E com `from` no interior — limites dos dois lados.
        for from in 0..n {
            for to in (from + 1)..=n {
                let rows = log.scan(from, to).unwrap();
                assert_eq!(
                    rows.first().map(|(l, _)| *l),
                    Some(from),
                    "scan({from}, {to}) nao comeca em {from}"
                );
                assert_eq!(
                    rows.last().map(|(l, _)| *l),
                    Some(to - 1),
                    "scan({from}, {to}) nao acaba em {}",
                    to - 1
                );
                assert_eq!(
                    rows.len() as u64,
                    to - from,
                    "scan({from}, {to}) com tamanho errado"
                );
            }
        }
        // O tecto `max` continua a valer sobre o resultado correcto.
        let capped = log.scan_capped(3, 40, 5).unwrap();
        let lsns: Vec<Lsn> = capped.iter().map(|(l, _)| *l).collect();
        assert_eq!(lsns, vec![3, 4, 5, 6, 7]);
    }

    /// Auditoria 2027-01-01, achado #2: o ramo PACKED de `scan_capped`
    /// ignorava `max` e pedia o segmento inteiro ao `scan_lsn_range` —
    /// cada janela de replay descomprimia o resto do segmento (quadrático;
    /// boot de 2m46s com 20M). Uma janela de 5 tem de descomprimir só os
    /// blocos que contêm esses 5 registos, não o segmento todo.
    #[test]
    fn scan_capped_packed_respeita_max_sem_descomprimir_segmento_inteiro() {
        let dir = tempfile::tempdir().unwrap();
        // Segmento grande e único: 40000 registos PACKED (vários blocos de
        // 256 KiB; a janela tem de descomprimir ~1 bloco, não todos).
        let log = V6Log::open(dir.path(), 1 << 26, FsyncPolicy::Always).unwrap();
        let n: u64 = 40000;
        for i in 0..n {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        assert!(!log
            .pack_pending(PackingProfile::Balanced)
            .unwrap()
            .is_empty());
        assert!(log
            .manifest()
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Packed));

        let (tudo, cont_tudo) = log.varrer_com_contadores(0, n, usize::MAX).unwrap();
        assert_eq!(tudo.len() as u64, n);
        let (janela, cont_janela) = log.varrer_com_contadores(0, n, 5).unwrap();
        assert_eq!(janela.len(), 5);
        assert!(
            cont_janela.bytes_decompressed * 4 < cont_tudo.bytes_decompressed,
            "janela de 5 descomprimiu {} B contra {} B do segmento inteiro: \
             max não está a limitar o ramo PACKED",
            cont_janela.bytes_decompressed,
            cont_tudo.bytes_decompressed
        );
    }

    /// Auditoria 2027-01-01: perda dos manifestos com só segmentos PACKED
    /// em disco abria uma base "vazia" (head 0) reutilizando LSNs —
    /// bifurcação silenciosa sobre dados duráveis. Sem manifesto e sem RAW
    /// para reconciliar, o boot tem de recusar, nunca inventar vazio.
    #[test]
    fn sem_manifestos_com_so_packed_recusa_abrir_vazio() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..20 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        assert!(!log
            .pack_pending(PackingProfile::Balanced)
            .unwrap()
            .is_empty());
        drop(log);

        // Perde manifestos e as gerações RAW; sobra só o PACKED.
        std::fs::remove_dir_all(dir.path().join(MANIFESTS_DIR)).unwrap();
        let segments = dir.path().join(SEGMENTS_DIR);
        for entrada in std::fs::read_dir(&segments).unwrap().flatten() {
            let nome = entrada.file_name().to_string_lossy().into_owned();
            if nome.contains(".raw.") || nome.contains(".active.") {
                std::fs::remove_file(entrada.path()).unwrap();
            }
        }
        assert!(
            std::fs::read_dir(&segments)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(".packed.")),
            "a montagem tem de deixar um PACKED"
        );
        assert!(
            V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).is_err(),
            "sem manifestos e só com PACKED, abrir vazio reutiliza LSNs"
        );
    }

    /// Soma o tamanho de todos os `.hrkl` de um directório de segmentos.
    fn bytes_dos_segmentos(segments_dir: &Path) -> u64 {
        std::fs::read_dir(segments_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "hrkl"))
            .map(|e| e.metadata().unwrap().len())
            .sum()
    }

    #[test]
    fn varredura_por_janelas_nao_rele_o_segmento_inteiro_a_cada_janela() {
        // Auditoria 2026-09-05, A13: `scan_capped` com janela lia e
        // materializava o segmento RAW INTEIRO a CADA chamada, e só depois
        // descartava por comparação os registos fora da janela. Um replay em
        // janelas de `w` sobre segmentos de `r` registos lê cada segmento
        // ceil(r/w) vezes — e aloca `r` payloads para guardar `w`. É o padrão
        // de todos os consumidores de replay (views, compliance, sentinel).
        let dir = tempfile::tempdir().unwrap();
        // Cap pequeno: vários segmentos, cada um com dezenas de registos, para
        // a amplificação ser visível sem escrever megabytes.
        let log = V6Log::open(dir.path(), 4096, FsyncPolicy::Always).unwrap();
        let n: u64 = 400;
        for i in 0..n {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        // Os selados ficam RAW enquanto não houver `pack_pending` — é o ramo
        // sob teste.
        assert!(log
            .manifest()
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Raw));
        let segmentos = dir.path().join(SEGMENTS_DIR);
        let bytes_no_disco = bytes_dos_segmentos(&segmentos);

        const JANELA: usize = 8;
        let head = log.head();

        // A prova mais afiada: UMA janela no início de um segmento não pode
        // custar o segmento inteiro. Antes custava — `scan_raw_segment` lê até
        // ao footer aconteça o que acontecer.
        let primeiro = log.manifest().segments_v2[0].clone();
        let tamanho_primeiro = primeiro.active().unwrap().physical_size;
        assert!(
            primeiro.record_count >= 3 * JANELA as u64,
            "o primeiro segmento tem de ter muito mais do que uma janela ({} registros)",
            primeiro.record_count
        );
        let (linhas, contadores) = log.varrer_com_contadores(0, head, JANELA).unwrap();
        assert_eq!(linhas.len(), JANELA);
        assert!(
            contadores.bytes_physical_read < tamanho_primeiro / 2,
            "uma janela de {JANELA} leu {} bytes de um segmento de {tamanho_primeiro}",
            contadores.bytes_physical_read
        );

        // E o replay completo em janelas: nem um LSN a menos, e um tecto de
        // bytes muito abaixo do que a releitura integral custava. O tecto não
        // é 1x, e não pode ser: sem um índice `lsn -> offset` (que o v6 não
        // tem, e que não cabe neste fix) cada janela ainda percorre o segmento
        // desde o início até ao fim da janela — sobra ~r/2w em vez de ~r/w.
        let mut cur = 0u64;
        let mut lidos = 0u64;
        let mut lsns = Vec::new();
        while cur < head {
            let (linhas, contadores) = log.varrer_com_contadores(cur, head, JANELA).unwrap();
            assert!(!linhas.is_empty(), "janela vazia em {cur}");
            lidos += contadores.bytes_physical_read;
            cur = linhas.last().unwrap().0 + 1;
            lsns.extend(linhas.into_iter().map(|(l, _)| l));
        }
        assert_eq!(
            lsns,
            (0..head).collect::<Vec<Lsn>>(),
            "o replay perdeu LSNs"
        );
        assert!(
            lidos < 4 * bytes_no_disco,
            "o replay em janelas de {JANELA} leu {lidos} bytes para {bytes_no_disco} bytes de segmentos"
        );
    }

    /// Release v3.0.2: `MATCH (n) WHERE n.lsn = X` chega aqui como a janela
    /// `[X, X+1)`, e o crash-loop do qualifier faz uma por cada append
    /// confirmado. A cauda era lida desde o cabeçalho até ao EOF em cada uma —
    /// ~47 ms com 20 000 registos, e o gate de release passou de ~1,5 para mais
    /// de 60 minutos. Uma janela de um registo tem de custar ~um registo na
    /// cauda (o writer sabe o offset) e, num RAW selado, parar no fim da janela.
    #[test]
    fn consulta_pontual_por_lsn_le_um_registo_e_nao_o_segmento() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        let n: u64 = 2_000;
        for i in 0..n {
            log.append(event(i)).unwrap();
        }
        let cauda = std::fs::read_dir(dir.path().join(SEGMENTS_DIR))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().ends_with(".active.hrkl"))
            .unwrap();
        let tamanho_cauda = std::fs::metadata(&cauda).unwrap().len();
        for x in [0, 100, 1_000, n - 1] {
            let (linhas, contadores) = log.varrer_com_contadores(x, x + 1, usize::MAX).unwrap();
            assert_eq!(linhas.len(), 1);
            assert_eq!(linhas[0].0, x);
            assert!(
                contadores.bytes_physical_read < 4096,
                "a janela [{x}, {}) leu {} bytes de uma cauda de {tamanho_cauda}",
                x + 1,
                contadores.bytes_physical_read
            );
        }

        log.seal_active().unwrap();
        let selado = log.manifest().segments_v2[0].clone();
        assert_eq!(selado.active().unwrap().layout, PhysicalLayout::Raw);
        let tamanho_selado = selado.active().unwrap().physical_size;
        let (linhas, contadores) = log.varrer_com_contadores(5, 6, usize::MAX).unwrap();
        assert_eq!(linhas.len(), 1);
        assert!(
            contadores.bytes_physical_read < tamanho_selado / 20,
            "a janela [5, 6) leu {} bytes de um RAW selado de {tamanho_selado}",
            contadores.bytes_physical_read
        );
    }

    #[test]
    fn varredura_raw_janelada_bate_com_o_oraculo_em_toda_a_grelha() {
        // Rede de segurança da refactorização do ramo RAW (Auditoria
        // 2026-09-05, A13): o percurso em streaming tem de devolver exactamente
        // as mesmas linhas, na mesma ordem, para todo o (from, to, max) — com
        // segmentos selados RAW E cauda activa, e com o `max` a cair dentro de
        // um segmento, na fronteira e no meio da cauda.
        //
        // O QUE ESTA GRELHA PROVA, ao certo (correcção à mensagem de commit de
        // A13, apontada na revisão de A55): o oráculo é `log.scan(0, n)`, que é
        // `scan_capped(.., usize::MAX)` — o MESMO código novo. Portanto o que
        // aqui fica fixado é CONSISTÊNCIA INTERNA: janelas, `max` e leitura
        // integral têm de concordar entre si. Não é igualdade com a
        // implementação anterior; essa apoia-se no corpus preexistente da crate
        // (unitários + integração), que corre inalterado sobre o caminho novo.
        // A distinção importa porque um erro sistemático partilhado pelos três
        // caminhos passaria por esta grelha sem ser visto.
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 700, FsyncPolicy::Always).unwrap();
        let n: u64 = 40;
        for i in 0..n {
            log.append(event(i)).unwrap();
        }
        assert!(!log.manifest().segments_v2.is_empty(), "faltam selados");
        // Oráculo: a história inteira, lida de uma vez.
        let tudo: Vec<(Lsn, Vec<u8>)> = log
            .scan(0, n)
            .unwrap()
            .into_iter()
            .map(|(l, e)| (l, e.content))
            .collect();
        assert_eq!(tudo.len(), n as usize);

        for from in 0..n {
            for to in (from + 1)..=n {
                for max in [1usize, 3, 7, usize::MAX] {
                    let obtido: Vec<(Lsn, Vec<u8>)> = log
                        .scan_capped(from, to, max)
                        .unwrap()
                        .into_iter()
                        .map(|(l, e)| (l, e.content))
                        .collect();
                    let esperado: Vec<(Lsn, Vec<u8>)> = tudo
                        .iter()
                        .filter(|(l, _)| *l >= from && *l < to)
                        .take(max)
                        .cloned()
                        .collect();
                    assert_eq!(
                        obtido, esperado,
                        "scan_capped({from}, {to}, {max}) divergiu do oráculo"
                    );
                }
            }
        }
    }

    #[test]
    fn um_seal_entre_o_catalogo_e_a_cauda_nao_pode_abrir_buraco() {
        // Auditoria 2026-09-05, A55. `scan_capped` capturava o catálogo num
        // `lock` (o clone do manifesto) e a cauda activa NOUTRO, já depois de
        // todo o I/O dos selados. Um `seal` concorrente entre os dois instantes
        // move os registos da cauda para um segmento que o catálogo clonado
        // ainda não tem, e o `active` novo já começa num LSN maior: esses LSNs
        // deixam de ser lidos por qualquer um dos dois ramos e a varredura
        // devolve `Ok` com um BURACO no meio. Quem avança cursor por linha
        // (heraclitus-sentinel/src/state/replay.rs) salta-os para sempre.
        let dir = tempfile::tempdir().unwrap();
        // Cap pequeno para haver vários segmentos selados e uma cauda com
        // registos — sem cauda não há nada para o `seal` deslocar.
        let log = Arc::new(V6Log::open(dir.path(), 700, FsyncPolicy::Always).unwrap());
        for i in 0..50u64 {
            log.append(event(i)).unwrap();
        }
        let head = log.head();
        assert_eq!(head, 50);
        let primeiro_da_cauda = {
            let state = log.lock_state().unwrap();
            state.active.as_ref().unwrap().writer.header().first_lsn
        };
        assert!(
            primeiro_da_cauda > 0 && primeiro_da_cauda < head,
            "a montagem precisa de selados ({primeiro_da_cauda}) e de cauda (head {head})"
        );

        let gatilho = Arc::clone(&log);
        instalar_gancho_pos_instantaneo(move || {
            gatilho.seal_active().expect("seal concorrente simulado");
        });

        let linhas = log.scan_capped(0, head, usize::MAX).unwrap();
        let lsns: Vec<Lsn> = linhas.iter().map(|(l, _)| *l).collect();
        assert_eq!(
            lsns,
            (0..head).collect::<Vec<Lsn>>(),
            "varredura com buraco: o segmento selado durante o scan desapareceu"
        );
    }

    #[test]
    fn um_seal_no_meio_da_varredura_podada_nao_pode_perder_matches() {
        // Auditoria 2026-09-05, A55: `scan_builtin_eq_capped` tem exactamente a
        // mesma estrutura de dois instantes — catálogo clonado no início, cauda
        // lida sob o lock no fim. Um `seal` pelo meio faz desaparecer matches
        // em silêncio, o que aqui é pior do que um erro: é um resultado de
        // consulta incompleto que ninguém consegue distinguir de "não há".
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(V6Log::open(dir.path(), 700, FsyncPolicy::Always).unwrap());
        for i in 0..50u64 {
            let mut e = event(i);
            e.agent_id = "alice".into();
            log.append(e).unwrap();
        }
        let head = log.head();
        let primeiro_da_cauda = {
            let state = log.lock_state().unwrap();
            state.active.as_ref().unwrap().writer.header().first_lsn
        };
        assert!(primeiro_da_cauda > 0 && primeiro_da_cauda < head);

        let gatilho = Arc::clone(&log);
        instalar_gancho_pos_instantaneo(move || {
            gatilho.seal_active().expect("seal concorrente simulado");
        });

        let (linhas, _stats) = log
            .scan_builtin_eq_capped("agent_id", "alice", 0, head, usize::MAX)
            .unwrap()
            .unwrap();
        let lsns: Vec<Lsn> = linhas.iter().map(|(l, _)| *l).collect();
        assert_eq!(
            lsns,
            (0..head).collect::<Vec<Lsn>>(),
            "a varredura podada perdeu os registros que estavam na cauda"
        );
    }

    /// Instala um gancho que, a cada instantâneo, apensa um registo e SELA a
    /// cauda, voltando a instalar-se até esgotar `restantes`. Simula um
    /// escritor com carga sustentada: a cada tentativa da varredura o segmento
    /// activo rolou outra vez.
    ///
    /// O append antes do `seal` não é decorativo: selar uma cauda VAZIA
    /// recria-a com o mesmo `first_lsn` (`seal_active_locked`), e um rolo que
    /// não mexe no `first_lsn` não serve de sonda nenhuma.
    fn instalar_rolo_repetido(log: Arc<V6Log>, restantes: usize) {
        if restantes == 0 {
            return;
        }
        let proximo = Arc::clone(&log);
        instalar_gancho_pos_instantaneo(move || {
            let mut e = event(900 + restantes as u64);
            e.agent_id = "alice".into();
            log.append(e).expect("append concorrente simulado");
            log.seal_active().expect("seal concorrente simulado");
            instalar_rolo_repetido(proximo, restantes - 1);
        });
    }

    #[test]
    fn um_rolo_fora_da_janela_nao_pode_fazer_falhar_a_varredura_podada() {
        // Auditoria 2026-09-05, A55 (retrabalho pós-revisão). A detecção de
        // instantâneo envelhecido em `tentar_varrer_builtin_eq` comparava o
        // `first_lsn` da cauda INCONDICIONALMENTE, sem olhar para a janela
        // pedida. Uma janela que vive TODA em segmentos selados não pode ser
        // afectada por um `seal` concorrente — selar só acrescenta segmentos
        // ACIMA do `first_lsn` da cauda, e o que está abaixo já constava do
        // catálogo do instantâneo. Mesmo assim, cada rolo irrelevante deitava
        // fora todo o I/O já feito e, ao terceiro, a varredura devolvia
        // `StorageEngine("varredura podada [0, 5): o segmento activo rolou 3
        // vezes")` onde antes do fix de A55 saíam resultados correctos.
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(V6Log::open(dir.path(), 700, FsyncPolicy::Always).unwrap());
        // [0, 5) fica num segmento SELADO — a janela da sonda não toca a cauda.
        for i in 0..5u64 {
            let mut e = event(i);
            e.agent_id = "alice".into();
            log.append(e).unwrap();
        }
        log.seal_active().unwrap();
        // Cauda com registos, para que os rolos do gancho sejam rolos a sério.
        for i in 5..20u64 {
            let mut e = event(i);
            e.agent_id = "alice".into();
            log.append(e).unwrap();
        }
        let primeiro_da_cauda = {
            let state = log.lock_state().unwrap();
            state.active.as_ref().unwrap().writer.header().first_lsn
        };
        assert!(
            primeiro_da_cauda >= 5,
            "a montagem exige a janela [0, 5) inteiramente abaixo da cauda \
             (cauda começa em {primeiro_da_cauda})"
        );

        // Três rolos: um por tentativa, exactamente o tecto de TENTATIVAS.
        instalar_rolo_repetido(Arc::clone(&log), 3);

        let (linhas, _stats) = log
            .scan_builtin_eq_capped("agent_id", "alice", 0, 5, usize::MAX)
            .expect("um rolo fora da janela não pode fazer falhar a varredura podada")
            .unwrap();
        let lsns: Vec<Lsn> = linhas.iter().map(|(l, _)| *l).collect();
        assert_eq!(
            lsns,
            (0..5).collect::<Vec<Lsn>>(),
            "a janela só toca segmentos selados: o rolo não lhe pode mexer"
        );
        // O gancho que sobrou segura o log. Largado só com o fio, em Windows, o
        // log pararia os seus fios dentro da saída deste, e o processo prendia.
        GANCHO_POS_INSTANTANEO.with(|celula| celula.borrow_mut().take());
    }

    #[test]
    fn a_janela_so_evita_a_comparacao_da_cauda_quando_fica_toda_abaixo_dela() {
        // Auditoria 2026-09-05, vaga 2, R119 (resíduo de A55). O ramo sem cauda
        // do predicado não tinha teste nenhum: `is_none_or` -> `is_some_and`
        // passava despercebido. Tabela dos três casos que decidem se um rolo
        // concorrente é relevante para a janela pedida.
        assert!(
            janela_toca_a_cauda(None, 0),
            "sem cauda tem de manter a comparação"
        );
        assert!(
            janela_toca_a_cauda(None, 5),
            "sem cauda tem de manter a comparação"
        );
        assert!(
            janela_toca_a_cauda(Some(5), 6),
            "end > first_lsn intersecta a cauda"
        );
        assert!(
            !janela_toca_a_cauda(Some(5), 5),
            "end == first_lsn é exclusivo: não toca"
        );
        assert!(
            !janela_toca_a_cauda(Some(5), 1),
            "janela toda abaixo da cauda não toca"
        );
    }

    #[test]
    fn um_candidato_que_o_max_nunca_abre_nao_pode_fazer_a_varredura_errar() {
        // Auditoria 2026-09-05, A55 (retrabalho pós-revisão). Ao juntar catálogo
        // e cauda num instantâneo único, a primeira versão do fix passou a
        // RESOLVER todos os candidatos do intervalo dentro do lock. Efeito
        // colateral não pedido: `Corruption("segmento N sem geração ativa")` e
        // os erros de `resolve_location` passaram a nascer também para
        // candidatos que uma varredura limitada por `max` nunca chegaria a
        // abrir — para o MESMO estado em disco, o motor errava onde antes
        // devolvia linhas. A resolução é preguiçosa: só o candidato que se abre
        // é que pode falhar.
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 700, FsyncPolicy::Always).unwrap();
        for i in 0..5u64 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        for i in 5..10u64 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        let head = log.head();

        // Descritor do SEGUNDO segmento apontado para uma geração que não
        // existe: `desc.active()` devolve `None` e resolvê-lo é `Corruption`.
        // Só em memória — não se toca no manifesto em disco.
        {
            let mut state = log.lock_state().unwrap();
            assert!(
                state.manifest.segments_v2.len() >= 2,
                "a montagem precisa de dois segmentos selados"
            );
            state.manifest.segments_v2[1].active_generation = u32::MAX;
        }

        // `max = 1` esgota-se no primeiro segmento; o segundo nunca é aberto.
        let linhas = log
            .scan_capped(0, head, 1)
            .expect("um candidato que o `max` nunca abre não pode fazer a varredura errar");
        assert_eq!(
            linhas.iter().map(|(l, _)| *l).collect::<Vec<Lsn>>(),
            vec![0],
            "com `max = 1` só o primeiro segmento devia ter sido lido"
        );

        // E o candidato partido continua a ser um erro quando é MESMO aberto —
        // a preguiça não pode virar silêncio.
        let erro = log.scan_capped(0, head, usize::MAX).unwrap_err();
        assert!(
            matches!(&erro, HeraclitusError::Corruption { detail, .. }
                if detail.contains("sem geração ativa")),
            "o candidato aberto tem de continuar a levantar Corruption, veio {erro:?}"
        );
    }

    #[test]
    fn hrki_prunes_consulta_e_sidecar_corrupto_e_reconstruido() {
        use super::super::hrki::{IndexPolicy, IndexPolicySet};

        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 420, FsyncPolicy::Always).unwrap();
        for i in 0..30 {
            let mut e = event(i);
            e.agent_id = "alice".into();
            log.append(e).unwrap();
        }
        for i in 30..60 {
            let mut e = event(i);
            e.agent_id = "bob".into();
            log.append(e).unwrap();
        }
        log.seal_active().unwrap();
        log.pack_pending(PackingProfile::Balanced).unwrap();

        let policy = IndexPolicySet::new().com("agent_id", IndexPolicy::PublicTechnical);
        let built = log.build_pending_hrki(&policy, None, 0.01).unwrap();
        assert!(!built.is_empty());
        assert!(log.manifest().sidecar_queue().is_empty());

        let (alice, stats) = log
            .scan_builtin_eq_capped("agent_id", "alice", 0, log.head(), usize::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(alice.len(), 30);
        assert!(stats.hrki_used > 0);
        assert!(stats.segments_pruned > 0, "nenhum segmento bob foi podado");

        let victim = built[0].path.clone();
        std::fs::write(&victim, b"hrki-corrompido").unwrap();
        let (none, degraded) = log
            .scan_builtin_eq_capped("agent_id", "ninguém", 0, log.head(), usize::MAX)
            .unwrap()
            .unwrap();
        assert!(none.is_empty());
        assert_eq!(degraded.hrki_ignored, 1);
        assert!(
            degraded.blocks_read > 0,
            "fallback não leu o segmento sem sidecar válido"
        );

        let rebuilt = log.build_pending_hrki(&policy, None, 0.01).unwrap();
        assert_eq!(rebuilt.len(), 1, "o digest/CRC corrupto não entrou na fila");
        let (_, restored) = log
            .scan_builtin_eq_capped("agent_id", "ninguém", 0, log.head(), usize::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(restored.hrki_ignored, 0);
        assert_eq!(
            restored.blocks_read, 0,
            "todos os segmentos deviam ser podados"
        );
    }

    #[test]
    fn hrki_hashed_em_builtin_e_recusado_e_nao_poda_linhas() {
        // Auditoria recursiva 2026-10-03, iteração 1: um sidecar com
        // `agent_id` em HashedEquality era anexado ao manifest e a varredura
        // podada, ao sondar o Bloom com "alice" em claro, descartava todos os
        // PACKED — devolvia `Ok` sem as linhas desses segmentos.
        use super::super::hrki::{IndexPolicy, IndexPolicySet};

        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 420, FsyncPolicy::Always).unwrap();
        for i in 0..30 {
            let mut e = event(i);
            e.agent_id = "alice".into();
            log.append(e).unwrap();
        }
        log.seal_active().unwrap();
        log.pack_pending(PackingProfile::Balanced).unwrap();

        for campo in ["agent_id", "session_id"] {
            let policy = IndexPolicySet::new().com(campo, IndexPolicy::HashedEquality);
            let erro = log
                .build_pending_hrki(&policy, Some([7u8; 32]), 0.01)
                .unwrap_err();
            assert!(
                matches!(&erro, HeraclitusError::Config(m) if m.contains(campo)),
                "HashedEquality em '{campo}' tinha de ser recusado, veio {erro:?}"
            );
        }
        assert!(
            log.manifest().segments_v2.iter().all(|d| d.hrki.is_none()),
            "nenhum sidecar hashed pode ter sido anexado ao manifest"
        );

        let (alice, _) = log
            .scan_builtin_eq_capped("agent_id", "alice", 0, log.head(), usize::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(alice.len(), 30, "a varredura podada perdeu linhas PACKED");

        // HashedEquality num attr continua permitido: só os built-ins sondados
        // em claro são recusados.
        let attr = IndexPolicySet::new()
            .com("agent_id", IndexPolicy::PublicTechnical)
            .com("segredo", IndexPolicy::HashedEquality);
        assert!(!log
            .build_pending_hrki(&attr, Some([7u8; 32]), 0.01)
            .unwrap()
            .is_empty());
        let (alice, stats) = log
            .scan_builtin_eq_capped("agent_id", "alice", 0, log.head(), usize::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(alice.len(), 30);
        assert!(stats.hrki_used > 0);
    }

    #[test]
    fn packed_corrupto_e_quarentenado_raw_reativado_e_repackado() {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..40 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();
        log.pack_pending(PackingProfile::Balanced).unwrap();
        let source = log.active_packed_generation(0).unwrap().unwrap();
        assert_eq!(source.generation, 1);

        let offset = (super::super::header::FILE_HEADER_LEN
            + super::super::block::BLOCK_HEADER_LEN
            + 1) as u64;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source.path)
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&[byte[0] ^ 1]).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(log.read(0).is_err(), "CRC do PACKED adulterado não falhou");

        let rebuilt = log
            .quarantine_and_repack(0, source.generation, PackingProfile::Balanced)
            .unwrap();
        assert_eq!(rebuilt.len(), 1);
        let manifest = log.manifest();
        let desc = manifest.segment(0).unwrap();
        assert_eq!(desc.active_generation, 2);
        assert_eq!(
            desc.generation(1).unwrap().state,
            heraclitus_core::runtime::GenerationState::Quarantined
        );
        assert_eq!(
            desc.active().unwrap().layout,
            PhysicalLayout::Packed,
            "RAW foi reactivado antes de gerar o PACKED novo"
        );
        for i in 0..40 {
            assert_eq!(
                log.read(i).unwrap().unwrap().1.content,
                format!("payload-{i}").into_bytes()
            );
        }
        assert_eq!(log.verify_sealed(IntegrityLevel::Logical).unwrap().len(), 2);

        drop(log);
        let reopened = V6Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        assert_eq!(reopened.read(39).unwrap().unwrap().1.content, b"payload-39");
        assert_eq!(reopened.manifest().segment(0).unwrap().active_generation, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn asynchronous_packer_publishes_without_running_on_async_executor() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(V6Log::open(dir.path(), 170, FsyncPolicy::Always).unwrap());
        for i in 0..50 {
            log.append(event(i)).unwrap();
        }
        log.seal_active().unwrap();

        let outcomes = log
            .clone()
            .pack_pending_async(PackingProfile::Balanced)
            .await
            .unwrap();
        assert!(!outcomes.is_empty());
        assert!(log
            .manifest()
            .segments_v2
            .iter()
            .all(|s| s.active().unwrap().layout == PhysicalLayout::Packed));
    }

    #[test]
    fn rejects_legacy_files_instead_of_migrating_silently() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("00000000000000000000.hrkl"), b"legacy").unwrap();
        assert!(V6Log::open(dir.path(), 1024, FsyncPolicy::Always).is_err());
    }

    #[test]
    fn persisted_payload_hasher_preserves_opaque_meta() {
        let episode = event(7);
        let payload_a = crate::encode_storage_payload_v6([0x11; 16], &episode, None).unwrap();
        let payload_b = crate::encode_storage_payload_v6([0x22; 16], &episode, None).unwrap();
        let decoded =
            crate::decode_episode_payload_with_meta(crate::format::FORMAT_VERSION, &payload_a)
                .unwrap();
        assert_eq!(decoded.opaque_meta, [0x11; 16]);
        assert_eq!(decoded.episode.id, episode.id);
        assert_ne!(
            persisted_hasher(9, 10, &payload_a).unwrap(),
            persisted_hasher(9, 10, &payload_b).unwrap(),
            "opaque_meta tem de fazer parte da identidade canónica"
        );
    }

    /// O toco de crash tem de sair do inventário ANTES da primeira leitura de
    /// cabeçalho — e o caminho que prova isso é o que não tem manifesto.
    ///
    /// Com manifesto, o `open` toma o ramo `Some(m)` e nunca chama
    /// `discover_namespace`. Sem manifesto — uma base nova antes do primeiro
    /// seal — chama, e o `discover_namespace` lê o header de cada segmento do
    /// inventário. Num ficheiro de zero bytes isso é um `UnexpectedEof` que
    /// aborta o arranque dezenas de linhas antes de qualquer filtro de toco.
    #[test]
    fn um_toco_sem_manifesto_nao_impede_o_arranque() {
        let dir = tempfile::tempdir().unwrap();
        let segments = dir.path().join(SEGMENTS_DIR);
        std::fs::create_dir_all(&segments).unwrap();

        // Exactamente o que o `create_new` deixa quando o processo morre antes
        // do `write_all` do cabeçalho, e sem uma única geração no disco.
        std::fs::write(active_path(&segments, 0), b"").unwrap();
        assert!(!dir.path().join(MANIFESTS_DIR).join("CURRENT").exists());

        let log = V6Log::open(dir.path(), 4096, FsyncPolicy::Always)
            .expect("um toco de crash nao pode impedir o arranque sem manifesto");
        assert_eq!(log.head(), 0);
        assert_eq!(log.append(event(0)).unwrap(), 0);
    }

    /// A variante que perde dados: gerações seladas no disco, o manifesto
    /// desaparecido, e um toco ao lado. O `reconcile_raw` existe precisamente
    /// para reconstruir o catálogo a partir dos RAW selados — mas só corre se o
    /// arranque chegar lá, e o toco matava-o antes.
    #[test]
    fn um_toco_nao_bloqueia_a_reconstrucao_do_catalogo() {
        let dir = tempfile::tempdir().unwrap();
        let log = V6Log::open(dir.path(), 160, FsyncPolicy::Always).unwrap();
        for i in 0..12 {
            log.append(event(i)).unwrap();
        }
        log.flush().unwrap();
        log.seal_active().unwrap();
        drop(log);

        // O manifesto perde-se (restauro parcial, disco, migração falhada).
        std::fs::remove_dir_all(dir.path().join(MANIFESTS_DIR)).unwrap();

        // E um toco fica ao lado dos segmentos selados.
        let segments = dir.path().join(SEGMENTS_DIR);
        std::fs::write(active_path(&segments, 999), b"").unwrap();

        let log = V6Log::open(dir.path(), 160, FsyncPolicy::Always)
            .expect("o toco bloqueou a reconstrucao do catalogo a partir dos RAW selados");
        assert_eq!(
            log.head(),
            12,
            "registros duraveis ficaram inacessiveis por causa do toco"
        );
        assert_eq!(
            log.read(0).unwrap().unwrap().1.content,
            b"payload-0".to_vec()
        );
    }
}
