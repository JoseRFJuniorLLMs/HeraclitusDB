//! The engine: composes log + memtable + views into one query surface.
//! All intelligence lives in the agent; this is just the riverbed.

use heraclitus_activation::ActivationStore;
use heraclitus_compliance::{ComplianceDashboardSnapshot, RegulatoryState, RequirementEffect};
use heraclitus_core::vm::{ConsistencyVirtualMachine, VmInstruction, VmState, VmVersion};
use heraclitus_core::{
    Episode, EventKind, HeraclitusConfig, HeraclitusError, Lsn, ProductPoint, SegmentId,
};
use heraclitus_crypto::KeyStore;
use heraclitus_index_attr::{AberturaCheckpoint, AttrIndex};

fn validar_namespace_do_indice(
    episode: &heraclitus_core::Episode,
) -> Result<(), heraclitus_core::HeraclitusError> {
    if episode
        .attrs
        .keys()
        .any(|k| heraclitus_index_attr::PSEUDO_CAMPOS.contains(&k.as_str()))
    {
        return Err(heraclitus_core::HeraclitusError::Query(
            "atributos _agent, _kind e _agent_ev são reservados ao envelope do índice".into(),
        ));
    }
    Ok(())
}
use heraclitus_index_graph::entity::EntityResolver;
use heraclitus_index_graph::temporal::TemporalGraph;
use heraclitus_index_graph::GraphIndex;
use heraclitus_index_text::TextIndex;
use heraclitus_index_vector::VectorIndex;
use heraclitus_log::vm_bridge;
use heraclitus_log::{AnyLog, EpisodeLog};
use heraclitus_manifold::ProductMetric;
use heraclitus_memtable::Memtable;
use heraclitus_query::ast::Value as GqlValue;
use heraclitus_query::backend::{
    cluster_of, community_of, hypotheses_of, match_edges_of, neighbors_of, node_metrics_of,
    resolve_of, traverse_of, CommunityResult, EdgeHypotheses, EdgeRow, MetricsResult, NeighborRow,
    PrunedScanResult, QueryBackend,
};
use heraclitus_retrieval::{retrieve, LinearReranker, RecallInputs};
use heraclitus_telemetry_health::{SensorIdentity, TelemetryHealthGraph, TelemetryHealthSnapshot};
use heraclitus_views::{View, ViewRegistry};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

/// Reserved technical attributes used to make external delivery exactly-once.
/// They remain outside the encrypted attribute envelope so retries can still be
/// identified after a subject has been crypto-shredded.
/// Shards do lock de idempotência. Chaves distintas nunca precisaram de
/// esperar umas pelas outras; o lock único fazia-o na mesma.
const IDEMPOTENCY_SHARDS: usize = 64;

/// Tecto de `k` em NEAREST/RECALL (GQL e gRPC). O `k` chegava sem limite
/// (u32 do GQL): um único pedido fazia o HNSW explorar com `ef = k` e
/// hidratar do log o índice inteiro. Um top-k desta ordem já não é uma
/// pesquisa de vizinhos — é uma exportação, e para isso há o Flight.
pub const MAX_TOP_K: usize = 10_000;

/// Definida no índice de atributos, que a trata como campo especial (indexa-a
/// mesmo com valores SKIP_VALUES) — uma só fonte para os dois nunca divergirem
/// (auditoria recursiva 2026-10-03, iteração 1).
/// Quem gravou o registo, carimbado pelo servidor.
pub const PRINCIPAL_ATTR: &str = "__heraclitus_authenticated_principal";
pub const IDEMPOTENCY_KEY_ATTR: &str = heraclitus_index_attr::IDEMPOTENCY_KEY_FIELD;
pub const IDEMPOTENCY_HASH_ATTR: &str = heraclitus_index_attr::IDEMPOTENCY_HASH_FIELD;

/// Recusa do append idempotente quando o índice de atributos não descreve o
/// log inteiro (auditoria recursiva 2026-10-03, iteração 1).
const IDEMPOTENCIA_SEM_INDICE: &str = "Append idempotente não é permitido com o índice de \
     atributos não materializado (HERACLITUS_SKIP_VIEW_REPLAY): a deduplicação não veria \
     as chaves gravadas no intervalo não replayado; repita depois de um arranque normal";

const SENTINEL_DERIVED_KINDS: &[&str] = &[
    "SecurityEvent",
    "SecuritySignal",
    "SecurityRiskAssessment",
    "SecurityInvestigation",
    "SecurityAiInvocation",
    "SecurityIncident",
    "SecurityIncidentTransition",
    "SecurityHypothesis",
    "SecurityActionProposal",
    "SecurityActionAttempt",
    "SecurityActionResult",
    "SecurityApproval",
    "SecurityPolicyDecision",
    "SecurityModelUpdate",
    "SecurityRulesetUpdate",
    "SecurityFeedback",
    "SentinelCheckpoint",
];

fn is_internal_sentinel_episode(episode: &Episode) -> bool {
    episode.agent_id == "sentinel"
        && episode
            .attrs
            .get("sentinel.generated")
            .is_some_and(|value| matches!(value.as_str(), "true" | "derived" | "1"))
        && matches!(
            &episode.kind,
            EventKind::Custom(kind) if SENTINEL_DERIVED_KINDS.contains(&kind.as_str())
        )
}

fn is_sentinel_reserved(episode: &Episode) -> bool {
    episode.agent_id == "sentinel"
        || episode
            .attrs
            .keys()
            .any(|key| key.starts_with("sentinel.") || key.starts_with("sec."))
        || matches!(
            &episode.kind,
            EventKind::Custom(kind) if SENTINEL_DERIVED_KINDS.contains(&kind.as_str())
        )
}

/// Kinds que o `heraclitus-compliance` escreve e cujo replay reconstrói o
/// estado regulatório. Como o do Sentinel, é território interno.
/// Retirados das constantes dos próprios módulos — `regulatory.rs:17-20`,
/// `privacy.rs:16-18`, `sovereignty.rs:17-18`, `deferred.rs:26` e
/// `model_bundle.rs:15` — e não de memória: é a lista que os `replay` casam.
const COMPLIANCE_DERIVED_KINDS: &[&str] = &[
    "CompliancePolicyActivation",
    "ComplianceAssessment",
    "LegalHold",
    "LegalHoldRelease",
    "PrivacyIncidentAssessment",
    "RegulatoryDeadline",
    "ComplianceExport",
    "ComplianceEgressDecision",
    "ComplianceModelDecision",
    "ComplianceEvidenceAnchor",
    "SecurityModelActivation",
];

/// O mesmo contrato de `is_sentinel_reserved`, para o domínio regulatório.
///
/// Sem isto, o append externo — que só exige `AccessRole::Writer` — deixava
/// forjar prova de compliance: o replay confia no atributo
/// `compliance.generated` e no `kind`, e ambos vinham do cliente. Um Writer
/// podia libertar um `LegalHold` que só o Admin devia libertar (abrindo o
/// crypto-shred sobre dados retidos), ou colocar um hold de âmbito total e
/// travar o GC para sempre.
///
/// O caso pior não era sequer a falsificação: repetir um `hold_id` faz
/// `RegulatoryState::replay` devolver `Err`, e como o log é append-only esse
/// episódio não se apaga. O estado regulatório ficava inválido de forma
/// **permanente** — e com ele o crypto-shred e o GC, que falham fechado. Era a
/// única falha do lote sem reparação possível depois de acontecer.
fn is_compliance_reserved(episode: &Episode) -> bool {
    episode.agent_id == "gov-compliance"
        || episode
            .attrs
            .keys()
            .any(|key| key.starts_with("compliance."))
        || matches!(
            &episode.kind,
            EventKind::Custom(kind) if COMPLIANCE_DERIVED_KINDS.contains(&kind.as_str())
        )
}

/// Recusa arrancar com a pasta das chaves vazia sobre um log cifrado.
///
/// É o que se vê depois de restaurar os dados sem a keystore. Antes o servidor
/// abria, mostrava tudo como `[shredded]` e passava a cifrar com chaves novas:
/// quando a pasta certa fosse reposta, os registos novos ficavam sem chave.
fn recusar_keystore_perdida(ks: &KeyStore, log: &AnyLog) -> Result<(), HeraclitusError> {
    if !ks.is_blank()? {
        return Ok(());
    }
    // Uma base em claro que acabou de ligar a cifra também tem a pasta vazia:
    // só um registo cifrado distingue os dois casos. O mais recente é o que
    // diz, porque a cifra se liga e não se desliga.
    let head = log.head();
    let amostra = log.scan_capped(head.saturating_sub(256), head, 256)?;
    if !amostra
        .iter()
        .any(|(_, e)| e.attrs.contains_key(heraclitus_log::KEY_MISSING_ATTR))
    {
        return Ok(());
    }
    Err(HeraclitusError::Config(
        "o log está cifrado e a pasta `keys` está vazia: reponha a cópia das chaves antes de \
         arrancar. Sem ela o conteúdo não se lê, e escrever agora criaria chaves novas"
            .into(),
    ))
}

/// Kinds da meta-auditoria (`audit_query`, `audit_admin`,
/// `audit_admin_strict`). O relatório de acessos do titular só aceita estes.
const AUDIT_KINDS: &[&str] = &["AuditQuery", "AuditAdmin"];
/// Um pedido recusado (ver [`crate::recusas`]). Fora de `AUDIT_KINDS`: não houve
/// acesso, e o relatório do titular lista acessos.
pub const AUDIT_DENIED_KIND: &str = "AuditDenied";

/// O mesmo contrato de `is_sentinel_reserved`, para a meta-auditoria.
///
/// Auditoria recursiva 2026-10-03, iteração 2: os eventos de auditoria
/// genuínos são `Custom("AuditQuery")`/`Custom("AuditAdmin")` banais, e nada
/// impedia um Writer (Append gRPC ou `CREATE (n:AuditAdmin {...})` em GQL) de
/// escrever um igual. O `titular_acessos` (LGPD art. 18) apresentava-o como
/// acesso real — um `shred:<titular>` por um "dpo" que nunca o fez — e o log
/// é imutável, a falsificação ficava para sempre. Reservam-se os kinds e o
/// agente dedicado; o atributo genérico `audit` não, porque é um nome que
/// clientes podem usar nos seus dados — em vez disso o relatório passa a
/// exigir também o kind reservado.
/// Rasto da auditoria: consultas, recusas e o diário administrativo.
pub(crate) fn e_auditoria(e: &Episode) -> bool {
    is_audit_reserved(e) || e.agent_id == "heraclitus-admin"
}

fn is_audit_reserved(episode: &Episode) -> bool {
    episode.agent_id == "heraclitus-audit"
        || matches!(
            &episode.kind,
            EventKind::Custom(kind)
                if AUDIT_KINDS.contains(&kind.as_str()) || kind == AUDIT_DENIED_KIND
        )
}

const AUDIT_RESERVADO: &str =
    "os kinds AuditQuery/AuditAdmin/AuditDenied e o agente heraclitus-audit são reservados à meta-auditoria";

/// Uma amostra da memória residente dos índices, em bytes (estimativas pelas
/// capacidades; ver `Engine::amostrar_memoria_dos_indices`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct MemoriaDosIndices {
    pub vector: u64,
    pub text: u64,
    pub graph: u64,
    pub activation: u64,
    pub attr: u64,
    pub memtable: u64,
    /// O `index_memory_budget_bytes` em vigor quando a amostra foi tirada.
    pub budget: Option<u64>,
}

impl MemoriaDosIndices {
    pub fn total(&self) -> u64 {
        self.vector + self.text + self.graph + self.activation + self.attr + self.memtable
    }

    pub fn over_budget(&self) -> bool {
        self.budget.is_some_and(|teto| self.total() > teto)
    }

    /// As linhas Prometheus desta amostra.
    pub fn prometheus(&self) -> String {
        let mut out = String::new();
        for (indice, bytes) in [
            ("vector", self.vector),
            ("text", self.text),
            ("graph", self.graph),
            ("activation", self.activation),
            ("attr", self.attr),
            ("memtable", self.memtable),
        ] {
            out.push_str(&format!(
                "heraclitus_index_resident_bytes{{index=\"{indice}\"}} {bytes}\n"
            ));
        }
        out.push_str(&format!(
            "heraclitus_index_resident_bytes_total {}\n",
            self.total()
        ));
        if let Some(teto) = self.budget {
            out.push_str(&format!("heraclitus_index_memory_budget_bytes {teto}\n"));
        }
        out.push_str(&format!(
            "heraclitus_index_memory_over_budget {}\n",
            u8::from(self.over_budget())
        ));
        out
    }
}

pub struct Engine {
    /// Backend append-only selecionado explicitamente na configuração.
    /// `legacy` continua sendo o default; `v6` nunca é inferido nem migrado.
    pub log: Arc<AnyLog>,
    pub memtable: Arc<Memtable>,
    views: Mutex<ViewRegistry>,
    vector: Arc<RwLock<VectorIndex>>,
    text: Arc<RwLock<TextIndex>>,
    graph: Arc<RwLock<GraphIndex>>,
    tgraph: Arc<RwLock<TemporalGraph>>,
    entity: Arc<RwLock<EntityResolver>>,
    activation: Arc<RwLock<ActivationStore>>,
    telemetry_health: Arc<RwLock<TelemetryHealthGraph>>,
    /// Índice secundário de atributos (qualquer campo -> [LSN]). Persistido em
    /// `<data_dir>/views`; gerido diretamente pelo Engine (fora do ViewRegistry)
    /// para controlar o checkpoint/replay e o arranque rápido.
    attr: Arc<RwLock<AttrIndex>>,
    attr_dir: std::path::PathBuf,
    /// Raiz do cold tier (object store local); `demote` materializa segmentos aqui.
    #[cfg(feature = "tier")]
    cold_tier_path: std::path::PathBuf,
    /// Contadores da leitura remota HRKL v6. Vivem no Engine porque cada
    /// operação abre um `ColdTierV6` efémero; mantê-los no cliente do object
    /// store faria os valores voltarem a zero entre requests.
    cold_range_reads: std::sync::atomic::AtomicU64,
    cold_bytes_downloaded: std::sync::atomic::AtomicU64,
    /// §3.9 (distill) — cursor do último LSN já consolidado (+1). Persistido em
    /// `<attr_dir>/distill.cursor`; garante que a task periódica não re-agrupa
    /// (e re-emite Facts d)os episódios já processados.
    #[cfg(feature = "distill")]
    distill_cursor: std::sync::atomic::AtomicU64,
    metric: ProductMetric,
    /// Per-agent key store when encryption at rest is enabled (§3.10).
    keystore: Option<Arc<KeyStore>>,
    /// Modo bulk-ingest: `append` grava SÓ no log (pula memtable/views/attr em
    /// RAM). Liga com HERACLITUS_LOG_ONLY=1 — permite cargas massivas (centenas
    /// de GB) com RAM limitada; as views se constroem depois via `view rebuild`.
    log_only: bool,
    /// Índice de atributos NÃO materializado: o arranque carregou o
    /// checkpoint dele (com o watermark antigo) mas saltou o replay da cauda.
    /// Enquanto estiver ligado, `checkpoint_attr` recusa-se a gravar
    /// (auditoria 2026-09-05, A47). É a IRMÃ da marca das views, mas vive aqui
    /// e não no `ViewRegistry` (auditoria 2026-09-05, A50): o índice de
    /// atributos é um componente à parte, e `view rebuild` materializa as views
    /// sem lhe tocar — logo baixar uma marca não pode baixar a outra.
    attr_nao_materializado: std::sync::atomic::AtomicBool,
    /// Teto e política da memória dos índices (`index_memory_budget_bytes`,
    /// `index_memory_policy`), a última amostra e se ela passou do teto. A
    /// amostra é periódica (`amostrar_memoria_dos_indices`); as entradas de
    /// escrita dos clientes só lêem o atómico.
    memoria_teto: Option<u64>,
    memoria_politica: heraclitus_core::IndexMemoryPolicy,
    memoria_amostra: Mutex<Option<MemoriaDosIndices>>,
    memoria_acima_do_teto: std::sync::atomic::AtomicBool,
    /// Meta-auditoria de acessos (padrão immudb): cada query GQL executada
    /// gera um evento `AuditQuery` no próprio log — quem consultou o quê é,
    /// ele próprio, evidência imutável. Liga por config (audit_queries).
    audit_queries: bool,
    /// Auditoria de operações administrativas (shredding, config, replicação).
    /// Controlada por flag independente `audit_admin` (auditoria C3).
    audit_admin: bool,
    /// SPEC-015/021 — quando a replicação está ativa, as escritas passam por
    /// aqui (o líder do raft) em vez de irem direto ao log. Vazio = nó autónomo
    /// (o caminho normal). Preenchido uma vez por `set_replication`.
    replication: std::sync::OnceLock<Arc<dyn ReplRouter>>,
    /// R16: serializa o par (ler head → append) das escritas H-VM, para que
    /// dois upserts concorrentes nunca carimbem o mesmo lsn na VmInstruction.
    hvm_lock: Mutex<()>,
    /// Estado H-VM dobrado até ao cursor (próximo LSN por ver). Ver
    /// [`Engine::hvm_state`].
    hvm_cache: Mutex<Option<(Lsn, Arc<VmState>)>>,
    /// Ponto de consistência para o checkpoint: nenhum append pode estar EM VOO
    /// (já no log, ainda por indexar) quando um snapshot é tirado.
    ///
    /// O LSN é atribuído dentro da secção crítica do worker do log, mas a
    /// INDEXAÇÃO corre fora dela e fora de ordem: com escrita concorrente, o
    /// LSN 6 pode ser aplicado (watermark → 6) antes do 5. Um checkpoint que
    /// caia nessa janela persiste um watermark que já ultrapassou um LSN por
    /// aplicar, e o arranque seguinte replaya só a cauda — o episódio 5 nunca
    /// mais entra nas views nem no índice de atributos, em silêncio e para
    /// sempre. Auditoria 2026-09-05, A07.
    ///
    /// `read` no caminho de escrita (appends continuam concorrentes entre si,
    /// custo zero), `write` no checkpoint. Truncar o watermark PERSISTIDO em
    /// watermarks.json não serviria: quem manda no arranque é o watermark do
    /// snapshot (`View::watermark`) e o do `AttrIndex`, não o JSON.
    index_gate: std::sync::RwLock<()>,
    /// Serializa check+append de uma chave externa. O índice de atributos é
    /// persistente/reconstruível pelo log, portanto isto fecha tanto corridas
    /// concorrentes quanto retries depois de crash/restart.
    /// Serialização da verificação-e-append idempotente, **por chave**.
    ///
    /// Era um único `Mutex<()>` global: cada append idempotente esperava por
    /// todos os outros, mesmo de chaves sem relação nenhuma — e a secção
    /// crítica inclui o append durável inteiro, com o round-trip de consenso
    /// quando há replicação. Um cliente a escrever com a chave `a` ficava atrás
    /// de outro a escrever com a chave `b`, sem qualquer razão.
    ///
    /// A correcção é sharding e não uma reserva em memória, de propósito. A
    /// reserva (bloquear → reservar → libertar → escrever → confirmar) tira
    /// mais latência, mas inventa um estado intermédio que pode sobreviver a um
    /// crash entre reservar e confirmar — um modo de falha novo num caminho que
    /// existe precisamente para garantir exactly-once. O sharding não muda
    /// semântica nenhuma: duas chaves distintas nunca interagem, portanto
    /// serializá-las juntas nunca foi um requisito, era um acidente.
    idempotency_locks: Vec<Mutex<()>>,
    /// Serializa o par (reconstruir estado → apender) dos comandos de caso,
    /// **por `case_id`** — o mesmo padrão de `idempotency_locks`, pela mesma
    /// razão e com o mesmo custo residual de partilha de shard.
    ///
    /// Sem isto, dois comandos concorrentes liam a MESMA revisão, ambos
    /// passavam a validação e ambos entravam no log; a partir daí a
    /// reconstrução devolvia `Err(Conflito)` para sempre. Num log append-only
    /// não há como retirar o segundo, portanto o caso ficava permanentemente
    /// ilegível — é a falha sem reparação possível (auditoria 2026-09-05, A02).
    ///
    /// LIMITAÇÃO declarada: isto fecha a corrida no nó autónomo. Com replicação
    /// activa o append passa pelo líder do raft e um mutex LOCAL não serializa
    /// dois nós; fechar esse caso exige um CAS sobre a revisão observada no
    /// aplicador do raft, que não está feito.
    case_locks: Vec<Mutex<()>>,
    /// Serializa os comandos do Content Hub (reconstruir → validar → apender).
    /// Um só lock, não shards: o estado do hub é UM agregado global
    /// (`reconstruir` dobra todos os envelopes em conjunto), não há chave por
    /// onde repartir. Mesma LIMITAÇÃO declarada de `case_locks` com
    /// replicação activa (auditoria recursiva 2026-10-03, iteração 1).
    content_lock: Mutex<()>,
    /// Estado regulatório dobrado uma vez e estendido pela cauda desde então.
    /// Vive aqui porque o `RegulatoryPolicyEngine` nasce e morre em cada RPC.
    pub regulatory_cache: Arc<heraclitus_compliance::RegulatoryStateCache>,
    /// Protocolo de administração confiável em duas fases (SPEC-0089).
    pub trusted_admin: Arc<crate::trusted_admin::TrustedAdminProtocol>,
    limite_de_recusas: crate::recusas::LimiteDeRecusas,
}

/// Contrato de encaminhamento de escritas pelo consenso. Implementado pelo
/// módulo `cluster` (feature `replication`); sem a feature nunca é preenchido, e
/// `Engine::append` segue o caminho direto ao log.
pub trait ReplRouter: Send + Sync {
    /// Submete um episódio ao líder do raft e devolve o LSN denso quando fica
    /// comitado e aplicado localmente. Num não-líder devolve um erro com o hint.
    fn append(&self, episode: Episode) -> Result<Lsn, HeraclitusError>;
    /// Estado do nó no cluster (papel, líder atual, membros) para `/state`.
    fn status(&self) -> serde_json::Value;
}

/// Wrapper so the same index object can be both registered as a View and
/// queried by the engine (the registry owns Box<dyn View>).
struct Shared<T>(Arc<RwLock<T>>);

// `RwLock` e não `Mutex` por uma razão medida: o checkpoint segura o índice
// enquanto serializa e escreve o snapshot — 70 s para 1,97 GiB com 8,6 M
// eventos, a 2026-09-02 — e sob exclusão mútua isso parava todos os leitores,
// `/stats` incluído, 23% do tempo. Mas `View::checkpoint` recebe `&self`: só
// lê. Estava a usar-se exclusão mútua para uma operação de leitura. Com um
// `RwLock`, o checkpoint e as leituras partilham o lock e correm ao mesmo
// tempo; só `apply`/`restore`/`reset`, que mutam, é que excluem.
impl<T: View> View for Shared<T> {
    fn name(&self) -> &str {
        // Names are static per index type.
        let g = self.0.read().unwrap();
        // SAFETY-free trick: names are 'static string literals in all our
        // views, so returning them outlives the guard.
        match g.name() {
            "vector" => "vector",
            "text" => "text",
            "graph" => "graph",
            "tgraph" => "tgraph",
            "entity" => "entity",
            "activation" => "activation",
            "telemetry-health" => "telemetry-health",
            _ => "view",
        }
    }
    fn apply(&mut self, lsn: Lsn, event: &Episode) {
        self.0.write().unwrap().apply(lsn, event);
    }
    fn watermark(&self) -> Lsn {
        self.0.read().unwrap().watermark()
    }
    // Sem estes forwards, o wrapper engolia os defaults do trait (no-op) e
    // NENHUMA view persistia/restaurava — todo o boot era replay desde 0.
    fn checkpoint(&self, dir: &std::path::Path) -> Result<(), HeraclitusError> {
        self.0.read().unwrap().checkpoint(dir)
    }
    fn restore(&mut self, dir: &std::path::Path) -> Result<bool, HeraclitusError> {
        self.0.write().unwrap().restore(dir)
    }
    fn reset(&mut self) {
        self.0.write().unwrap().reset();
    }
    // Pelo mesmo motivo dos dois acima, e antes que alguém se queime: sem este
    // forward, `Shared` devolvia o default do trait (`None`) e TODAS as views
    // registadas apareciam a desistir do dígito de determinismo que o próprio
    // trait descreve como acceptance gate. Hoje ninguém lê `state_hash` pelo
    // registry — o engine pergunta ao índice concreto (`graph_state_hash`) —
    // por isso não havia sintoma. A armadilha era para o primeiro que
    // percorresse as views a recolher dígitos e concluísse, sem erro nenhum,
    // que nenhuma view os suporta.
    fn state_hash(&self) -> Option<[u8; 32]> {
        self.0.read().unwrap().state_hash()
    }
}

impl Engine {
    /// Open the engine silently (tests, the CLI, embedded callers). For the
    /// narrated server boot use [`Engine::open_with_boot`].
    pub fn open(config: &HeraclitusConfig) -> Result<Self, HeraclitusError> {
        Self::open_with_boot(config, &crate::boot::Boot::silent())
    }

    /// Open the engine while narrating each subsystem through `boot`. The server
    /// passes a console reporter (banner, `[  OK  ]` lines, spinner on the slow
    /// replay phases); `open` passes a silent one so nothing leaks into tests.
    pub fn open_with_boot(
        config: &HeraclitusConfig,
        boot: &crate::boot::Boot,
    ) -> Result<Self, HeraclitusError> {
        use crate::boot::{fmt_bytes, group, sup};

        // SPEC-0050 — a compaction do cold tier v1 percorre recibos de demote
        // **v1**. Num banco v6 todos os recibos são v2, portanto a task é
        // inerte: não corrompe nada, simplesmente nunca encontra o que
        // compactar.
        //
        // Antes isto recusava o arranque. Recusar o servidor inteiro por causa
        // de uma task de fundo opcional era desproporcionado — mas deixá-la a
        // girar em silêncio seria pior, porque o operador ligou-a à espera de
        // que algo acontecesse. O meio honesto é arrancar e dizer-lhe que esta
        // peça em concreto não vai actuar.
        #[cfg(feature = "tier")]
        if config.storage_format == heraclitus_core::StorageFormat::V6
            && config.tier_compaction_interval_secs > 0
        {
            boot.warn_line(
                "Compaction do cold tier",
                "INERTE em v6: percorre recibos v1 e o v6 emite v2; a task não é iniciada",
            );
        }

        // Modo recovery para stores grandes demais p/ a RAM: pula o replay das
        // views pesadas (que vivem 100% em RAM) e a (re)construção do índice de
        // atributos. O banco sobe servindo o log (a fonte da verdade); as views
        // ficam vazias até um `view rebuild`. Liga com HERACLITUS_SKIP_VIEW_REPLAY=1.
        //
        // O que este modo NÃO faz, desde as auditorias 2026-09-05 A46/A47/A50:
        // persistir estado derivado. As views arrancam marcadas como não
        // materializadas (`ViewRegistry::mark_unmaterialized`) e o índice de
        // atributos com a bandeira `attr_nao_materializado` — nenhum dos dois
        // vai a disco enquanto não voltar a descrever o log, porque um snapshot
        // que mente sobre o seu watermark é PIOR do que snapshot nenhum. Um
        // `view rebuild` integral levanta a inibição do lado das VIEWS (o
        // fast-boot delas volta), mas não do lado do índice de atributos, que
        // esse comando não reconstrói: o attr só volta a ser gravado num
        // arranque sem a variável (ou depois de um crypto-shred, que reconstrói
        // os dois do LSN 0).
        let truthy = |k: &str| {
            std::env::var(k)
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
                .unwrap_or(false)
        };
        // Bulk-ingest: appends gravam só no log. Implica pular o replay no boot.
        let log_only = truthy("HERACLITUS_LOG_ONLY");
        let skip_replay = log_only || truthy("HERACLITUS_SKIP_VIEW_REPLAY");
        let privacy_rebuild_marker = config
            .data_dir
            .join("views")
            .join("privacy-rebuild-required");
        let privacy_rebuild = privacy_rebuild_marker.exists();

        // Encryption at rest (§3.10): when enabled, the log seals episode
        // content with a per-agent key kept under `<data_dir>/keys`.
        let keystore = if config.encryption_at_rest {
            let p = boot.phase("Cifra em repouso (keystore por agente)");
            let ks = KeyStore::open(config.data_dir.join("keys"))?;
            p.ok("ChaCha20-Poly1305 · crypto-shred pronto");
            Some(ks)
        } else {
            None
        };
        if privacy_rebuild && keystore.is_none() {
            return Err(HeraclitusError::Config(
                "privacy-rebuild-required existe, mas encryption_at_rest está desligado".into(),
            ));
        }

        let log = {
            let p = boot.phase("Log append-only (a fonte da verdade)");
            let log = Arc::new(AnyLog::open_with_keystore(
                config.storage_format,
                config.data_dir.join("log"),
                config.segment_max_bytes,
                config.fsync.clone(),
                keystore.clone(),
            )?);
            let head = log.head();
            p.ok(format!(
                "{} eventos · head LSN {} · formato {} · segmentos de {}",
                group(head),
                group(head),
                config.storage_format.as_str(),
                fmt_bytes(config.segment_max_bytes)
            ));
            log
        };

        if let Some(ks) = &keystore {
            recusar_keystore_perdida(ks, &log)?;
            heraclitus_views::ckpt::definir_chave(
                &config.data_dir.join("views"),
                Some(ks.derived_state_key()?),
            );
        } else {
            heraclitus_views::ckpt::definir_chave(&config.data_dir.join("views"), None);
        }

        // The geometry announces itself: the learned product manifold signature.
        let metric = {
            let p = boot.phase("Geometria de produto (variedade aprendida)");
            let m = ProductMetric::default();
            let s = &m.sig;
            p.ok(format!(
                "H{}⊗S{}⊗E{} · Poincaré κ={} · esfera κ=+{} · {} dims",
                sup(s.a),
                sup(s.b),
                sup(s.c),
                s.k1,
                s.k2,
                s.a + s.b + s.c
            ));
            m
        };

        let vector = {
            let p = boot.phase("Índice vetorial (HNSW hiperbólico)");
            let v = Arc::new(RwLock::new(VectorIndex::new(metric.clone())));
            p.ok("k-NN no espaço de produto");
            v
        };
        let text = {
            let p = boot.phase("Índice de texto (invertido)");
            let t = Arc::new(RwLock::new(TextIndex::new()));
            p.ok("recall em duas fases");
            t
        };
        let graph = {
            let p = boot.phase("Índice de grafo (proveniência DAG)");
            let g = Arc::new(RwLock::new(GraphIndex::new()));
            p.ok("WHY · arestas de origem");
            g
        };
        let tgraph = {
            let p = boot.phase("Grafo temporal (consultas AS OF)");
            let g = Arc::new(RwLock::new(TemporalGraph::new()));
            p.ok("arestas com intervalos de validade");
            g
        };
        let entity = {
            let p = boot.phase("Resolução de entidades");
            let e = Arc::new(RwLock::new(EntityResolver::new()));
            p.ok("merge/cluster por chave");
            e
        };
        let activation = {
            let p = boot.phase("Ativação ACT-R (memória cognitiva)");
            let a = Arc::new(RwLock::new(ActivationStore::new(config.activation_decay)));
            p.ok(format!("decaimento d={}", config.activation_decay));
            a
        };
        let telemetry_health = {
            let p = boot.phase("Telemetry Health / Sensor Trust");
            let health = Arc::new(RwLock::new(TelemetryHealthGraph::with_log(log.clone())));
            p.ok("Coverage · Freshness · Completeness · Integrity · Trust");
            health
        };

        // O índice de atributos abre ANTES do replay das views, para os dois
        // serem alimentados na MESMA passagem pelo log (boot.md P1-C,
        // conferido em 2026-10-02 — antes o log era varrido e decifrado duas
        // vezes no arranque). Os avisos sobre o checkpoint saem na fase dele.
        let attr_dir = config.data_dir.join("views");
        let (mut attr_indice, attr_estado) = if privacy_rebuild {
            // Rebuild forçado não chega a ler ficheiro nenhum: nada a
            // reportar (e nada a avisar — a lentidão foi pedida).
            (AttrIndex::new(), AberturaCheckpoint::Ausente)
        } else {
            AttrIndex::open_reportando(&attr_dir)
        };
        // A cauda do índice começa DEPOIS do watermark (inclusivo).
        let attr_desde = if attr_indice.has_applied() || !attr_indice.is_empty() {
            attr_indice.watermark().saturating_add(1)
        } else {
            0
        };
        let mut attr_alimentado = false;

        // The slow phase on a big log: replay the tail into every view. The
        // spinner moves here while millions of events stream through.
        let registry = {
            let p = boot.phase("Replay das views a partir do log");
            let mut registry = ViewRegistry::open(&config.data_dir)?;
            registry.register(Box::new(Shared(vector.clone())));
            registry.register(Box::new(Shared(text.clone())));
            registry.register(Box::new(Shared(graph.clone())));
            registry.register(Box::new(Shared(tgraph.clone())));
            registry.register(Box::new(Shared(entity.clone())));
            registry.register(Box::new(Shared(activation.clone())));
            registry.register(Box::new(Shared(telemetry_health.clone())));
            if privacy_rebuild {
                registry.rebuild(&log, None)?;
                registry.checkpoint()?;
                p.ok("rebuild integral obrigatório pós-shred concluído");
            } else if skip_replay {
                // As views ficam VAZIAS — os watermarks carregados do disco
                // deixam de as descrever. Mantê-los fazia um checkpoint
                // posterior (periódico ou de shutdown) gravar snapshots vazios
                // sob watermarks altos, e o arranque seguinte replayava só a
                // cauda: perda PERMANENTE e silenciosa de tudo ≤ watermark nas
                // views derivadas.
                //
                // Auditoria 2026-09-05, A46: zerar os watermarks do registry
                // NÃO chegava — era uma mitigação INERTE. Quem manda no
                // arranque seguinte é o watermark INTERNO de cada view
                // (`catch_up` adopta `v.watermark()` do snapshot como
                // autoridade, e ignora o `watermarks.json`) e `View::apply`
                // sobe-o incondicionalmente. Logo a PRIMEIRA escrita ao vivo
                // desta sessão — que acontece, porque SKIP_VIEW_REPLAY sozinho
                // não liga `log_only` — repunha o watermark da cauda sobre uma
                // view VAZIA, e o checkpoint seguinte gravava esse par
                // mentiroso. A defesa tem de ser não PERSISTIR.
                //
                // Auditoria 2026-09-05, A50: essa marca vive DENTRO do
                // `ViewRegistry`, não numa bandeira do Engine — é o registry o
                // dono dos snapshots, e há quem chame `ViewRegistry::checkpoint`
                // sem passar por `Engine::checkpoint_views` (o `Engine::shred`).
                // Uma bandeira do lado do Engine não cobria esses caminhos, e
                // duas marcas com o mesmo significado podiam divergir.
                // `mark_unmaterialized` faz as DUAS coisas que
                // `reset_watermarks` sozinho não fazia: zera também o watermark
                // INTERNO de cada view (a autoridade) e levanta a marca que
                // inibe o checkpoint enquanto as views não descreverem o log —
                // até um `catch_up` ou um `view rebuild` integral.
                registry.mark_unmaterialized();
                p.ok("PULADO — HERACLITUS_SKIP_VIEW_REPLAY (views vazias; checkpoint inibido até `view rebuild`)");
            } else {
                registry.catch_up_com(&log, Some((&mut attr_indice, attr_desde)))?;
                attr_alimentado = true;
                let wm = registry.min_watermark();
                // Fast boot: persiste já o estado materializado — o próximo
                // arranque restaura os snapshots e replaya SÓ a cauda
                // `(watermark, head]` em vez do log inteiro (a lição da carga
                // massiva de 2026-07-02: replay total não escala).
                registry.checkpoint()?;
                p.ok(format!(
                    "{} views materializadas @ LSN {} · checkpoint gravado",
                    registry.view_names().len(),
                    group(wm),
                ));
            }
            registry
        };

        // Índice secundário de atributos: carrega o checkpoint e replaya só a
        // cauda (arranque rápido); num log virgem constrói tudo uma vez e grava.
        let attr = {
            let p = boot.phase("Índice de atributos (campo → LSN)");
            // Auditoria 2026-09-05, vaga 2 (R90): abrir REPORTANDO. Um
            // checkpoint recusado troca um arranque de cauda por um rebuild
            // integral; sem este aviso a linha da fase é idêntica nos dois
            // casos e uma corrupção recorrente nunca é notada. Mesmo padrão do
            // `ViewRegistry::open` (heraclitus-views/src/lib.rs:122).
            let (indice, estado) = (attr_indice, attr_estado);
            match &estado {
                AberturaCheckpoint::Ilegivel => tracing::warn!(
                    path = %attr_dir.join("attr_index.bin").display(),
                    "checkpoint do índice de atributos ILEGÍVEL (corrompido/formato \
                     desconhecido); o índice vai ser reconstruído desde o LSN 0 — \
                     arranque mais lento, sem perda de dados"
                ),
                AberturaCheckpoint::ErroIo(erro) => tracing::warn!(
                    erro = %erro,
                    path = %attr_dir.display(),
                    "checkpoint do índice de atributos existe mas não se leu; \
                     rebuild desde o LSN 0"
                ),
                AberturaCheckpoint::Carregado | AberturaCheckpoint::Ausente => {}
            }
            let attr = Arc::new(RwLock::new(indice));
            let keys = {
                let mut idx = attr.write().unwrap();
                if !skip_replay {
                    // Build PAGINADO: o log é varrido em janelas (não materializa os
                    // milhões de episódios de uma vez — limita a RAM do arranque).
                    let head = log.head();
                    // A cauda começa DEPOIS do watermark: o watermark é o
                    // último LSN já aplicado (inclusivo). Começar nele fazia o
                    // primeiro lote nunca vir vazio, e o índice inteiro era
                    // regravado em cada arranque mesmo sem nada novo.
                    let mut cur = if idx.has_applied() || !idx.is_empty() {
                        idx.watermark().saturating_add(1)
                    } else {
                        0
                    };
                    // Já alimentado na passagem das views (`catch_up_com`):
                    // este laço só corre no rebuild pós-shred, em que as views
                    // são reconstruídas por outro caminho.
                    if attr_alimentado {
                        cur = head.saturating_add(1);
                    }
                    while cur <= head {
                        let batch = log.scan_capped(cur, head, 256)?;
                        if batch.is_empty() {
                            break;
                        }
                        let last = batch.last().unwrap().0;
                        for (lsn, ep) in &batch {
                            if vm_bridge::is_hvm(ep) {
                                continue; // H-VM frame — fora do índice attr.
                            }
                            idx.apply(*lsn, ep);
                        }
                        cur = last + 1;
                    }
                    if idx.is_dirty() {
                        idx.save(&attr_dir)?;
                    }
                }
                idx.keys()
            };
            if skip_replay {
                p.ok(format!(
                    "PULADO — {} chaves do checkpoint",
                    group(keys as u64)
                ));
            } else {
                // R90: o operador que só vê o boot também tem de perceber
                // porque é que este arranque demorou.
                p.ok(format!(
                    "{} chaves indexadas{}",
                    group(keys as u64),
                    match estado {
                        AberturaCheckpoint::Ilegivel | AberturaCheckpoint::ErroIo(_) =>
                            " (checkpoint ilegível — rebuild integral)",
                        _ => "",
                    }
                ));
            }
            attr
        };

        // §3.9: recupera o cursor do distill persistido (0 se ausente/ilegível).
        // Antes do struct literal porque `attr_dir` é movido para o campo.
        #[cfg(feature = "distill")]
        // Formato novo: valor + complemento (16 B), que distingue um ficheiro a
        // zeros de um cursor 0 legítimo. Formato antigo: 8 B crus, ainda aceite
        // para uma actualização não forçar a re-derivação de toda a base.
        let distill_cursor = std::sync::atomic::AtomicU64::new(
            std::fs::read(attr_dir.join("distill.cursor"))
                .ok()
                .and_then(|b| match b.len() {
                    16 => {
                        let valor = u64::from_le_bytes(b[..8].try_into().ok()?);
                        let inverso = u64::from_le_bytes(b[8..].try_into().ok()?);
                        (inverso == !valor).then_some(valor)
                    }
                    8 => Some(u64::from_le_bytes(b.try_into().ok()?)),
                    _ => None,
                })
                .unwrap_or(0),
        );

        let engine = Self {
            log,
            memtable: Arc::new(Memtable::new(config.memtable_cap)),
            views: Mutex::new(registry),
            vector,
            text,
            graph,
            tgraph,
            entity,
            activation,
            telemetry_health,
            attr,
            attr_dir,
            metric,
            keystore,
            log_only,
            attr_nao_materializado: std::sync::atomic::AtomicBool::new(skip_replay),
            memoria_teto: config.index_memory_budget_bytes,
            memoria_politica: config.index_memory_policy,
            memoria_amostra: Mutex::new(None),
            memoria_acima_do_teto: std::sync::atomic::AtomicBool::new(false),
            audit_queries: config.audit_queries,
            audit_admin: config.audit_admin,
            replication: std::sync::OnceLock::new(),
            hvm_lock: Mutex::new(()),
            hvm_cache: Mutex::new(None),
            index_gate: std::sync::RwLock::new(()),
            idempotency_locks: (0..IDEMPOTENCY_SHARDS).map(|_| Mutex::new(())).collect(),
            case_locks: (0..IDEMPOTENCY_SHARDS).map(|_| Mutex::new(())).collect(),
            content_lock: Mutex::new(()),
            regulatory_cache: Arc::new(heraclitus_compliance::RegulatoryStateCache::default()),
            trusted_admin: Arc::new(crate::trusted_admin::TrustedAdminProtocol::new()),
            limite_de_recusas: Default::default(),
            cold_range_reads: std::sync::atomic::AtomicU64::new(0),
            cold_bytes_downloaded: std::sync::atomic::AtomicU64::new(0),
            #[cfg(feature = "tier")]
            cold_tier_path: config.cold_tier_path.clone(),
            #[cfg(feature = "distill")]
            distill_cursor,
        };
        if privacy_rebuild {
            engine.attr.read().unwrap().save(&engine.attr_dir)?;
            std::fs::remove_file(&privacy_rebuild_marker)?;
        }
        engine.trusted_admin.recover(engine.log.as_ref())?;
        // A primeira amostra sai do arranque: com o teto configurado, um
        // processo que já arranca acima dele recusa escritas desde o início.
        engine.amostrar_memoria_dos_indices();
        Ok(engine)
    }

    /// Mede a memória residente dos índices (estimativas pelas capacidades,
    /// calibradas em `tests/memoria_por_indice.rs`), guarda a amostra e
    /// actualiza o estado do teto. Percorre cada índice sob o seu lock de
    /// leitura: corre em segundo plano, nunca no caminho de um append.
    ///
    /// Não contabiliza o grafo temporal, as entidades nem a telemetria de
    /// saúde, que não crescem por evento na carga medida.
    pub fn amostrar_memoria_dos_indices(&self) -> MemoriaDosIndices {
        let amostra = MemoriaDosIndices {
            vector: self.vector.read().unwrap().resident_bytes(),
            text: self.text.read().unwrap().resident_bytes(),
            graph: self.graph.read().unwrap().resident_bytes(),
            activation: self.activation.read().unwrap().resident_bytes(),
            attr: self.attr.read().unwrap().resident_bytes(),
            memtable: self.memtable.resident_bytes() as u64,
            budget: self.memoria_teto,
        };
        let acima = amostra.over_budget();
        let antes = self
            .memoria_acima_do_teto
            .swap(acima, std::sync::atomic::Ordering::Relaxed);
        if acima && !antes {
            tracing::warn!(
                total = amostra.total(),
                teto = ?self.memoria_teto,
                politica = ?self.memoria_politica,
                "memória dos índices acima do teto"
            );
        } else if antes && !acima {
            tracing::info!(
                total = amostra.total(),
                "memória dos índices voltou abaixo do teto"
            );
        }
        *self.memoria_amostra.lock().unwrap() = Some(amostra.clone());
        amostra
    }

    /// A última amostra da memória dos índices.
    pub fn memoria_dos_indices(&self) -> Option<MemoriaDosIndices> {
        self.memoria_amostra.lock().unwrap().clone()
    }

    /// Chamado pelas entradas de escrita dos CLIENTES (gRPC, GQL `CREATE`,
    /// API embarcada). Nunca pelas escritas internas nem pelo aplicador do
    /// consenso: recusar uma entrada já comprometida partiria a replicação.
    pub fn verificar_teto_de_memoria(&self) -> Result<(), HeraclitusError> {
        if self.memoria_politica == heraclitus_core::IndexMemoryPolicy::RejectWrites
            && self
                .memoria_acima_do_teto
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(HeraclitusError::ResourceExhausted(format!(
                "memória dos índices acima do teto de {} bytes (index_memory_policy = \
                 reject_writes); tente de novo quando baixar",
                self.memoria_teto.unwrap_or_default()
            )));
        }
        Ok(())
    }

    /// Ativa a replicação: a partir daqui `append` encaminha pelo consenso.
    /// Chamado uma vez no boot quando `config.replication` está presente.
    pub fn set_replication(&self, router: Arc<dyn ReplRouter>) {
        let _ = self.replication.set(router);
    }

    /// Indexação síncrona de um episódio já no log (memtable + views + attr).
    /// É o núcleo partilhado por `append` e pelo hook de apply do consenso — ao
    /// replicar, cada nó indexa localmente o que aplica (read-your-writes).
    /// Marca um append como EM VOO até o guard cair. O `append_internal`
    /// segura-o entre `append_shared` e `index_applied_shared`; o checkpoint pede o
    /// lado exclusivo do mesmo `RwLock` e espera por todos os que estiverem em
    /// voo antes de tirar o snapshot (auditoria 2026-09-05, A07).
    ///
    /// Público porque quem indexa por fora do `append_internal` (o aplicador do
    /// consenso, ou um teste que materialize a janela) tem de poder abrir a
    /// mesma janela — o `index_applied` sozinho não a delimita.
    pub fn begin_indexing(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.index_gate.read().unwrap()
    }

    pub fn index_applied(&self, lsn: Lsn, episode: &Episode) {
        if self.vai_para_a_memtable(lsn, episode) {
            self.memtable.apply(lsn, episode.clone());
        }
    }

    /// Como [`index_applied`](Self::index_applied), com o episódio partilhado:
    /// as views e o índice de atributos lêem-no por referência e a memtable
    /// guarda o próprio `Arc`. otimizacao-20m §3.7 (conferido em 2026-10-02):
    /// cada append fazia uma cópia profunda do episódio — conteúdo, attrs e
    /// embedding — só para a memtable, e o log já o tinha clonado no
    /// `append_stamped`. Com `append_shared` não há cópia nenhuma: a memtable,
    /// as views e o `tail_subscribe` vêem a mesma alocação.
    fn index_applied_shared(&self, lsn: Lsn, episode: Arc<Episode>) {
        if self.vai_para_a_memtable(lsn, &episode) {
            self.memtable.apply_shared(lsn, episode);
        }
    }

    /// O índice de atributos NÃO descreve o log inteiro: ou o arranque saltou
    /// o replay da cauda (`attr_nao_materializado`, buraco entre o watermark do
    /// checkpoint e o head do arranque), ou estamos em LOG_ONLY e as escritas
    /// desta sessão nunca lá chegam (`vai_para_a_memtable`).
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: a bandeira só travava o
    /// `checkpoint_attr`. Idempotência, `kind_lookup_lsns`, `attr_lookup_lsns`,
    /// `attr_range_lookup_lsns` e `titular` tratavam o índice parcial como
    /// completo — duplicados permanentes no log imutável e linhas largadas sem
    /// aviso. Quem responde a partir do índice tem de perguntar isto primeiro.
    fn attr_incompleto(&self) -> bool {
        self.log_only
            || self
                .attr_nao_materializado
                .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Publica nas views e no índice de atributos; `true` se o episódio deve
    /// ainda ir para a memtable.
    fn vai_para_a_memtable(&self, lsn: Lsn, episode: &Episode) -> bool {
        if self.log_only {
            return false;
        }
        // Frames H-VM (`hvm_isa`) não entram nas views/attr/memtable — vivem no
        // replay do VM. Excluí-los aqui e nos replays de boot mantém os índices
        // (e o `state_hash`) idênticos ao vivo vs. reconstruídos.
        if vm_bridge::is_hvm(episode) {
            return false;
        }
        let agent_evidence = matches!(
            &episode.kind,
            EventKind::Custom(kind) if kind == "AgentEvidence"
        );
        self.views.lock().unwrap().apply(lsn, episode);
        self.attr.write().unwrap().apply(lsn, episode);
        // Count/byte eviction is safe only AFTER synchronous view publication.
        !agent_evidence
    }

    /// Meta-auditoria: regista a execução de uma query como EVENTO no log
    /// (best-effort — auditar nunca pode falhar a query auditada). O texto é
    /// truncado para não inchar o log com queries gigantes.
    ///
    /// Com erro, o acesso não ficou registado: quem lê deve recusar a resposta
    /// (ver [`Self::leitura_auditada`]). Com a auditoria desligada é `Ok`.
    pub fn audit_query(&self, gql: &str, ok: bool, principal: &str) -> Result<(), HeraclitusError> {
        if !self.audit_queries {
            return Ok(());
        }
        let mut text: String = gql.chars().take(500).collect();
        if gql.len() > text.len() {
            text.push('…');
        }
        let mut e = Episode::new(
            "server",
            EventKind::Custom("AuditQuery".into()),
            text.into_bytes(),
        );
        e.attrs.insert("audit".into(), "query".into());
        e.attrs.insert("principal".into(), principal.into());
        e.attrs
            .insert("ok".into(), if ok { "true".into() } else { "false".into() });
        // `append_internal`: os kinds de auditoria são reservados no `append`
        // externo (auditoria recursiva 2026-10-03, iteração 2).
        self.append_internal(e).map(|_| ()).map_err(|erro| {
            tracing::error!(principal, %erro, "acesso não registado na auditoria");
            HeraclitusError::Config(format!(
                "a auditoria de consultas está ligada e este acesso não pôde ser registado: {erro}"
            ))
        })
    }

    /// Regista a leitura e só devolve o resultado se o registo ficou no log.
    pub fn leitura_auditada<T>(
        &self,
        texto: &str,
        principal: &str,
        resultado: Result<T, HeraclitusError>,
    ) -> Result<T, HeraclitusError> {
        self.audit_query(texto, resultado.is_ok(), principal)?;
        resultado
    }

    /// Registra toda tentativa de operação administrativa, inclusive falhas (auditoria C3/B2).
    /// Controlada pela flag `audit_admin`. Avisa via log caso o append falhe.
    pub fn audit_admin(&self, operation: &str, ok: bool, principal: &str) {
        if !self.audit_admin {
            return;
        }
        let mut e = Episode::new(
            "heraclitus-audit",
            EventKind::Custom("AuditAdmin".into()),
            operation.as_bytes().to_vec(),
        );
        e.attrs.insert("audit".into(), "admin".into());
        e.attrs.insert("principal".into(), principal.into());
        e.attrs.insert("operation".into(), operation.into());
        e.attrs
            .insert("ok".into(), if ok { "true".into() } else { "false".into() });
        if let Err(err) = self.append_internal(e) {
            eprintln!(
                "AVISO DE SEGURANÇA: Falha ao persistir evento de auditoria administrativa \
                 (op: {operation}, principal: {principal}): {err:?}"
            );
        }
    }

    pub(crate) fn limite_de_recusas(&self) -> &crate::recusas::LimiteDeRecusas {
        &self.limite_de_recusas
    }

    /// Grava um pedido recusado. Não depende de `audit_queries`: uma recusa é
    /// rara, e é o que se procura depois de um incidente.
    pub(crate) fn audit_denied(&self, r: &crate::recusas::Recusa, suprimidas: u64) {
        let mut e = Episode::new(
            "heraclitus-audit",
            EventKind::Custom(AUDIT_DENIED_KIND.into()),
            format!("{} {}", r.superficie, r.operacao).into_bytes(),
        );
        e.attrs.insert("audit".into(), "denied".into());
        e.attrs.insert("ok".into(), "false".into());
        e.attrs.insert("surface".into(), r.superficie.into());
        e.attrs.insert("operation".into(), r.operacao.clone());
        e.attrs.insert(
            "reason".into(),
            if r.principal.is_some() {
                "forbidden"
            } else {
                "unauthenticated"
            }
            .into(),
        );
        if let Some(p) = &r.principal {
            e.attrs.insert("principal".into(), p.clone());
        }
        if let Some(o) = &r.origem {
            e.attrs.insert("peer".into(), o.clone());
        }
        if suprimidas > 0 {
            e.attrs.insert("suppressed".into(), suprimidas.to_string());
        }
        if let Err(erro) = self.append_internal(e) {
            self.limite_de_recusas.devolver(r, suprimidas);
            tracing::error!(%erro, operacao = %r.operacao, "recusa não registada no log");
        }
    }

    /// Registra operação administrativa com garantia transacional síncrona (fail-closed).
    /// Se a gravação no log de auditoria falhar, a operação inteira deve falhar.
    pub fn audit_admin_strict(
        &self,
        operation: &str,
        ok: bool,
        principal: &str,
    ) -> Result<Lsn, HeraclitusError> {
        if !self.audit_admin {
            return Ok(0);
        }
        let mut e = Episode::new(
            "heraclitus-audit",
            EventKind::Custom("AuditAdmin".into()),
            operation.as_bytes().to_vec(),
        );
        e.attrs.insert("audit".into(), "admin".into());
        e.attrs.insert("principal".into(), principal.into());
        e.attrs.insert("operation".into(), operation.into());
        e.attrs
            .insert("ok".into(), if ok { "true".into() } else { "false".into() });
        self.append_internal(e)
    }

    /// Retorna o protocolo de administração confiável (SPEC-0089).
    pub fn trusted_admin(&self) -> &Arc<crate::trusted_admin::TrustedAdminProtocol> {
        &self.trusted_admin
    }

    /// Grava o checkpoint do índice de atributos (o servidor pode chamar
    /// periodicamente / no shutdown para o arranque seguinte só replayar a cauda).
    pub fn checkpoint_attr(&self) -> Result<(), HeraclitusError> {
        // Auditoria 2026-09-05, A47 — a irmã de A46, do lado do índice de
        // atributos. No arranque com o replay saltado carrega-se o checkpoint
        // (`AttrIndex::open`, com o watermark antigo) e salta-se o catch-up: o
        // índice fica com um buraco. A primeira escrita ao vivo empurra o
        // watermark para além dele (`watermark = max(watermark, lsn)`) e gravar
        // aqui consolidava a mentira — o arranque normal seguinte parte de
        // `idx.watermark()` e o intervalo perdido NUNCA mais é indexado.
        // Zerar o watermark no arranque não resolveria (o próximo `apply`
        // repõe-o, foi essa a lição de A46): a defesa tem de ser não persistir.
        // Não gravar mantém o checkpoint anterior, que descreve fielmente um
        // estado mais antigo — o boot seguinte replaya mais log, e acerta.
        if self
            .attr_nao_materializado
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            tracing::warn!(
                "índice de atributos não materializado (replay saltado no arranque): \
                 checkpoint RECUSADO para não consolidar um buraco permanente"
            );
            return Ok(());
        }
        // Auditoria 2026-09-05, A07 — barreira de consistência. Esperar pelo
        // lado exclusivo do `index_gate` garante que NENHUM append está entre o
        // log e o `index_applied`; tomar o lock do índice ANTES de largar a
        // barreira impede que um append novo se intrometa. Larga-se a barreira
        // logo a seguir para não bloquear a escrita durante o `save` inteiro:
        // um append que entre a partir daí fica à espera do lock do índice, e o
        // LSN dele é maior que o watermark gravado — o replay da cauda cobre-o.
        let voo = self.index_gate.write().unwrap();
        let idx = self.attr.read().unwrap();
        drop(voo);
        if !idx.is_dirty() {
            // Nada aplicado desde o último save: o ficheiro em disco já
            // descreve exactamente este estado.
            return Ok(());
        }
        idx.save(&self.attr_dir)
    }

    /// Fast boot: persiste o snapshot de TODAS as views (vector/text/graph/
    /// tgraph/entity/activation) + índice de atributos + watermarks. Chamado
    /// no shutdown gracioso e disponível para checkpoints periódicos — o
    /// arranque seguinte restaura e replaya só a cauda `(watermark, head]`.
    pub fn checkpoint_views(&self) -> Result<(), HeraclitusError> {
        {
            // Auditoria 2026-09-05, A07 — barreira de consistência: esperar
            // pelo lado exclusivo do `index_gate` garante que nenhum append
            // está entre o log e o `index_applied`. Ordem única de locks em
            // todo o Engine (index_gate → views → attr) e o lock das views é
            // LARGADO antes do `checkpoint_attr`: quem segura views nunca pode
            // ficar à espera do `index_gate`, senão cruzava-se com um append
            // (que segura o gate e quer views).
            //
            // Auditoria 2026-09-05, A46/A50 — numa sessão que saltou o replay,
            // gravar é PIOR do que não gravar: as views estão vazias e o
            // watermark interno de cada uma volta à cauda do log à PRIMEIRA
            // escrita ao vivo (`View::apply` faz `watermark = max(watermark,
            // lsn)`), portanto o snapshot sairia quase vazio mas carimbado com
            // um LSN alto — e é o watermark do snapshot que o `catch_up` toma
            // como autoridade no arranque seguinte. Quem RECUSA é o próprio
            // `ViewRegistry::checkpoint` (no-op com warn enquanto a marca
            // estiver de pé): a guarda vive com quem é dono dos snapshots, para
            // valer também em quem chama o registry sem passar por aqui — é o
            // caso do `Engine::shred`. Não gravar preserva o checkpoint
            // anterior, que descreve fielmente um estado mais antigo: o boot
            // seguinte replaya mais log e acerta.
            //
            // Auditoria boot.md P0-D (conferida em 2026-10-02): a barreira e o
            // lock do registry são tomados POR VIEW, e o lock é largado entre
            // views. Antes, o lock ficava preso durante a serialização + fsync
            // de todas as views seguidas e cada append (o `index_applied`
            // precisa dele) esperava pela soma. Cada snapshot leva o seu
            // watermark, que é a autoridade no arranque; a barreira por view
            // continua a garantir que esse watermark não salta um LSN em voo.
            let n = self.views.lock().unwrap().view_count();
            for i in 0..n {
                let voo = self.index_gate.write().unwrap();
                let mut views = self.views.lock().unwrap();
                drop(voo);
                views.checkpoint_view(i)?;
            }
            self.views.lock().unwrap().finish_checkpoint()?;
        }
        // O índice de atributos tem a sua PRÓPRIA marca e a sua própria guarda
        // (A47), e esta chamada não pode ser saltada só porque as views
        // estavam por materializar: `view rebuild` materializa as views e não
        // toca no attr, portanto há um estado legítimo em que só uma das duas
        // já pode ser gravada.
        self.checkpoint_attr()
    }

    /// SPEC-027 wired — endogenous telemetry: append the engine's vitals as
    /// ordinary `SystemMetric` episodes, so the DB can query its own history
    /// through the normal GQL engine (`WHERE n.kind = "SystemMetric"`).
    /// Returns how many metric episodes were appended.
    pub fn emit_telemetry(&self) -> Result<u64, HeraclitusError> {
        use heraclitus_core::telemetry::SystemMetric;
        let head = self.log.head();
        let sealed = self.log.sealed_segment_count();
        let metrics = [
            SystemMetric::new("log_head_lsn", head as f64),
            SystemMetric::new("sealed_segments", sealed as f64),
        ];
        // CRÍTICO com replicação: passa por `append` (não `log.append` direto).
        // Uma escrita direta ao log local contornaria o consenso e faria o
        // `append_replicated` do raft colidir (`lsn < head` ⇒ CasConflict),
        // divergindo/derrubando o nó. Via `append`, a telemetria vai pelo líder
        // e replica; num seguidor devolve "não sou líder" e o tick apenas salta.
        for m in &metrics {
            self.append(m.to_episode("heraclitus-engine"))?;
        }
        Ok(metrics.len() as u64)
    }

    // ── H-VM ledger (M20) ────────────────────────────────────────────────────
    // The Sovereignty-Layer key/value ledger, reachable from the engine. Writes
    // are H-VM ISA bytecode appended to the *same* durable log as episodes
    // (`vm_bridge`, additive — the format is untouched); reads replay the log
    // through the deterministic reducer (read-your-writes via the log being the
    // truth). State is replayed on demand today; an incremental cache backed by
    // the Bᵋ-tree checkpoint is the next refinement.

    /// Append an H-VM upsert to the durable log.
    pub fn hvm_upsert(&self, key: Vec<u8>, val: Vec<u8>) -> Result<Lsn, HeraclitusError> {
        // R16: head+append atómicos face a outras escritas H-VM — sem o lock,
        // dois upserts concorrentes carimbavam o MESMO lsn na instrução.
        let _g = self.hvm_lock.lock().unwrap();
        let lsn = self.log.head();
        let instr = VmInstruction::Upsert {
            key,
            val,
            lsn,
            ev_id: heraclitus_core::EventId::new(),
        };
        self.hvm_append(&instr)
    }

    /// Append an H-VM delete to the durable log.
    pub fn hvm_delete(&self, key: Vec<u8>) -> Result<Lsn, HeraclitusError> {
        let _g = self.hvm_lock.lock().unwrap();
        let lsn = self.log.head();
        let instr = VmInstruction::Delete {
            key,
            lsn,
            ev_id: heraclitus_core::EventId::new(),
        };
        self.hvm_append(&instr)
    }

    /// Encode an H-VM instruction as an ISA-frame `Episode` (`Custom("hvm_isa")`)
    /// and route it through [`Engine::append`] — assim as escritas H-VM passam
    /// pelo **consenso** quando a replicação está ativa (líder aplica, quórum
    /// acka, cada nó replica o frame e reconstrói o `VmState` por replay). O frame
    /// é excluído dos índices derivados (`index_applied`/views saltam `is_hvm`),
    /// por isso não polui o grafo nem diverge o `state_hash`.
    fn hvm_append(&self, instr: &VmInstruction) -> Result<Lsn, HeraclitusError> {
        let frame = heraclitus_core::vm::encode(VmVersion(1), instr);
        // : este é o ÚNICO produtor legítimo de frames hvm_isa.
        self.append_internal(Episode::new(
            vm_bridge::HVM_AGENT,
            EventKind::Custom(vm_bridge::HVM_KIND.to_string()),
            frame,
        ))
    }

    /// Replay the H-VM ledger from the log into a deterministic [`VmState`].
    ///
    /// O estado fica em cache com o cursor do último LSN visto e cada chamada
    /// aplica só a cauda nova (antes, cada pedido replayava o log inteiro). O
    /// log é append-only, portanto o prefixo já dobrado não muda — excepto
    /// quando a visibilidade do passado muda: crypto-shred (o frame deixa de
    /// se decifrar), rebuild e demote invalidam a cache e o próximo pedido
    /// faz o replay integral, que é a definição.
    pub fn hvm_state(&self) -> Result<VmState, HeraclitusError> {
        Ok((*self.hvm_state_shared()?).clone())
    }

    /// Read-only callers share a stable snapshot; unchanged ledgers allocate
    /// nothing. An update copies only if an older reader still owns the Arc.
    pub fn hvm_state_shared(&self) -> Result<Arc<VmState>, HeraclitusError> {
        let vm = ConsistencyVirtualMachine::new(VmVersion(1));
        let mut cache = self.hvm_cache.lock().unwrap();
        if let Some((cursor, state)) = cache.as_ref() {
            if *cursor == self.log.head() {
                return Ok(Arc::clone(state));
            }
        }
        let (from, state) = cache.take().unwrap_or_default();
        // Um erro deixa a cache vazia: o próximo pedido refaz tudo do zero.
        let (state, next) =
            vm_bridge::replay_vm_from(&self.log, &vm, Arc::unwrap_or_clone(state), from)?;
        let state = Arc::new(state);
        *cache = Some((next, Arc::clone(&state)));
        Ok(state)
    }

    /// Invalida o estado H-VM em cache (ver [`Engine::hvm_state`]).
    fn invalidar_hvm(&self) {
        *self.hvm_cache.lock().unwrap() = None;
    }

    /// Materialize the H-VM ledger into a Bᵋ-tree (Fractal Tree) and persist it
    /// atomically as a checkpoint. Reload with `heraclitus_btree::BEpsilonTree::load`.
    pub fn hvm_checkpoint(&self, path: &std::path::Path) -> Result<(), HeraclitusError> {
        let vm = ConsistencyVirtualMachine::new(VmVersion(1));
        // replay_vm_to_btree agora é file-backed: constrói e persiste a árvore no
        // `path` (from_map opens+upsert+commit); o save separado ficou redundante.
        let _tree = vm_bridge::replay_vm_to_btree(&self.log, &vm, path)?;
        Ok(())
    }

    /// Checkpoint the H-VM ledger to the **server-owned** default path
    /// (`<data_dir>/hvm.hbt`), returning the path written. The REST endpoint uses
    /// this so a caller can never supply a filesystem path (no path traversal).
    pub fn hvm_checkpoint_default(&self) -> Result<std::path::PathBuf, HeraclitusError> {
        // `attr_dir` is `<data_dir>/views`; its parent is the data dir.
        let base = self.attr_dir.parent().unwrap_or(self.attr_dir.as_path());
        let path = base.join("hvm.hbt");
        self.hvm_checkpoint(&path)?;
        Ok(path)
    }

    /// SPEC-0046 §36 — snapshot operacional derivado exclusivamente do log
    /// append-only e dos recibos persistidos em `<data_dir>/receipts`.
    ///
    /// A construção é deliberadamente read-only e mantém tokens externos sem
    /// trust chain no estado `not_yet_production_trusted`; a superfície REST não
    /// pode promover evidência apenas por estar apresentando-a num dashboard.
    pub fn compliance_status(&self) -> Result<ComplianceDashboardSnapshot, HeraclitusError> {
        let data_dir = self.attr_dir.parent().unwrap_or(self.attr_dir.as_path());
        ComplianceDashboardSnapshot::build(
            self.log.as_ref(),
            data_dir.join("receipts"),
            heraclitus_compliance::now_unix_ms() / 1_000,
        )
        .map_err(|error| HeraclitusError::Config(format!("compliance dashboard: {error}")))
    }

    /// Resolve a server-owned compliance export directory. Remote callers can
    /// choose an identifier, never an arbitrary host path.
    pub(crate) fn compliance_export_dir(
        &self,
        category: &str,
        export_id: &str,
    ) -> Result<std::path::PathBuf, HeraclitusError> {
        let safe = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
                // O ponto está no allowlist, e sem esta linha `".."` passava:
                // é não-vazio, é curto, e todos os seus caracteres são
                // permitidos. Como o valor vira UM componente do caminho, isso
                // bastava para sair do directório de exportações do servidor —
                // o comentário acima promete "never an arbitrary host path" e
                // não era verdade. Recusar qualquer nome só de pontos fecha o
                // caso sem restringir nomes legítimos.
                && !value.chars().all(|ch| ch == '.')
        };
        if !safe(category) || !safe(export_id) {
            return Err(HeraclitusError::Config(
                "category/export_id deve conter apenas ASCII alfanumérico, '-', '_' ou '.', \
                 e não pode ser só pontos"
                    .into(),
            ));
        }
        let data_dir = self.attr_dir.parent().unwrap_or(self.attr_dir.as_path());
        Ok(data_dir
            .join("compliance")
            .join("exports")
            .join(category)
            .join(export_id))
    }

    /// True when the consensus replication router is installed (cluster mode).
    /// Usado por endpoints cuja escrita ainda **não** passa pelo consenso (o
    /// `tier` demote appenda o recibo direto ao log) para os recusar sob
    /// replicação em vez de deixar um nó divergir. O H-VM já passa por
    /// `Engine::append` (logo pelo consenso), por isso deixou de precisar disto.
    pub fn is_replicated(&self) -> bool {
        self.replication.get().is_some()
    }

    /// O `state_hash` do índice de grafo — usado em testes de equivalência de
    /// consenso (deve ser idêntico entre nós que replicaram o mesmo log).
    pub fn graph_state_hash(&self) -> [u8; 32] {
        self.graph.read().unwrap().state_hash()
    }

    /// Abre o backend do cold tier a partir de `cold_tier_path` — um URL de
    /// nuvem (`gs://…`/`s3://…`, features `gcp`/`aws` do tier) ou um caminho
    /// local (default). As credenciais de nuvem vêm do ambiente.
    #[cfg(feature = "tier")]
    fn open_cold_tier(&self) -> Result<heraclitus_tier::ColdTier, HeraclitusError> {
        Ok(
            heraclitus_tier::ColdTier::open_location(&self.cold_tier_path.to_string_lossy())?
                .with_keystore(self.keystore.clone()),
        )
    }

    #[cfg(feature = "tier")]
    fn open_cold_tier_v6(&self) -> Result<heraclitus_tier::ColdTierV6, HeraclitusError> {
        Ok(
            heraclitus_tier::ColdTierV6::open_location(&self.cold_tier_path.to_string_lossy())?
                .with_keystore(self.keystore.clone()),
        )
    }

    /// Ids dos segmentos selados — candidatos a demote para o cold tier.
    pub fn sealed_segment_ids(&self) -> Vec<SegmentId> {
        self.log.sealed_segment_ids()
    }

    /// Demote um segmento selado para o cold tier (object store local em
    /// `cold_tier_path`): upload do `.hrkl` + espelho Parquet + recibo Merkle
    /// (`DemotionReceipt`) apenso ao log. Feature `tier`.
    ///
    /// §2.6 (caminho unificado de evento derivado): o upload é preparado pelo
    /// crate tier SEM append; o recibo entra pelo `Engine::append` — logo é
    /// indexado ao vivo (≡ boot-replay, sem divergência de state_hash) E passa
    /// pelo consenso quando a replicação está ativa. NOTA: o OBJETO cold só
    /// existe no store local DESTE nó — por isso o endpoint continua a recusar
    /// demote sob replicação até o object store ser partilhado (nuvem).
    #[cfg(feature = "tier")]
    async fn demote_legacy_segment(
        &self,
        segment_id: SegmentId,
    ) -> Result<heraclitus_tier::DemotionReceipt, HeraclitusError> {
        let cold = self.open_cold_tier()?;
        let legacy = self.log.legacy_arc().ok_or_else(|| {
            HeraclitusError::Config(
                "demote do cold tier legado ainda não suporta storage_format=v6".into(),
            )
        })?;
        let receipt = cold.demote_prepared(legacy.as_ref(), segment_id).await?;
        self.append(heraclitus_tier::ColdTier::receipt_episode(&receipt)?)?;
        Ok(receipt)
    }

    /// Compatibilidade da API v1. O endpoint genérico usa
    /// [`Self::demote_segment_any`] para também devolver recibos v2.
    #[cfg(feature = "tier")]
    pub async fn demote_segment(
        &self,
        segment_id: SegmentId,
    ) -> Result<heraclitus_tier::DemotionReceipt, HeraclitusError> {
        self.demote_legacy_segment(segment_id).await
    }

    /// Publica o layout correspondente ao formato aberto. Legacy mantém o
    /// recibo v1; HRKL v6 publica a geração PACKED imutável e appenda recibo
    /// v2 pelo mesmo `Engine::append` usado pelas demais escritas derivadas.
    #[cfg(feature = "tier")]
    pub async fn demote_segment_any(
        &self,
        segment_id: SegmentId,
    ) -> Result<heraclitus_tier::AnyDemotionReceipt, HeraclitusError> {
        self.invalidar_hvm();
        match self.log.as_ref() {
            AnyLog::Legacy(_) => self
                .demote_legacy_segment(segment_id)
                .await
                .map(heraclitus_tier::AnyDemotionReceipt::V1),
            AnyLog::V6(log) => {
                let source = match log.active_packed_generation(segment_id)? {
                    Some(source) => source,
                    None => {
                        // A API de demotion recebe um segmento lógico, não uma
                        // geração. Se ele ainda está RAW, conclui a fila de
                        // packing antes de escolher a geração publicada.
                        log.pack_pending(heraclitus_log::v6::PackingProfile::Balanced)?;
                        log.active_packed_generation(segment_id)?.ok_or_else(|| {
                            HeraclitusError::Query(format!(
                                "segmento v6 {segment_id} não existe ou não possui geração PACKED ativa"
                            ))
                        })?
                    }
                };
                let cold = self.open_cold_tier_v6()?;
                let receipt = cold
                    .publish_generation(
                        &source.path,
                        source.generation,
                        source.source_generation,
                        source.created_hlc,
                    )
                    .await?;

                // Retry depois de resposta perdida: o PUT é idempotente e o
                // log também não ganha um segundo recibo equivalente.
                if let Some(existing) =
                    self.demotion_receipts_any()?
                        .into_iter()
                        .find_map(|r| match r {
                            heraclitus_tier::AnyDemotionReceipt::V2(v2)
                                if v2.segment_id == receipt.segment_id
                                    && v2.generation == receipt.generation
                                    && v2.physical_digest == receipt.physical_digest =>
                            {
                                Some(v2)
                            }
                            _ => None,
                        })
                {
                    return Ok(heraclitus_tier::AnyDemotionReceipt::V2(existing));
                }
                self.append(receipt.episode()?)?;
                Ok(heraclitus_tier::AnyDemotionReceipt::V2(Box::new(receipt)))
            }
        }
    }

    /// C2.6 — um tick de compaction do cold tier, disparado pela
    /// [`heraclitus_tier::CompactionPolicy`]: para cada segmento demotado
    /// (recibo mais recente da cadeia), conta os eventos LOGICAMENTE apagados
    /// ainda presentes no objeto (tombstones semânticos `attrs.tombstone_of`
    /// cujo alvo cai no range LSN do segmento, menos os já removidos pela
    /// cadeia de compactions) e, se a política disparar, reescreve o objeto
    /// sem eles e appenda o novo recibo pelo caminho unificado §2.6.
    /// Devolve os recibos novos (vazio = nada a compactar).
    #[cfg(feature = "tier")]
    pub async fn tier_compaction_tick(
        &self,
        policy: &heraclitus_tier::CompactionPolicy,
    ) -> Result<Vec<heraclitus_tier::DemotionReceipt>, HeraclitusError> {
        use std::collections::{HashMap, HashSet};
        // 1. Tombstones semânticos: alvo → LSN do alvo (via o índice de grafo).
        //    Scan janelado do log à procura de `tombstone_of` (a mesma regra do
        //    VectorIndex); o LSN do alvo resolve o segmento a que pertence.
        let mut tombstoned: HashSet<heraclitus_core::EventId> = HashSet::new();
        let head = self.log.head();
        let mut cur = 0u64;
        while cur < head {
            let batch = self.log.scan_capped(cur, head, 256)?;
            let Some(&(last, _)) = batch.last() else {
                break;
            };
            for (_, ep) in &batch {
                if let Some(t) = ep.attrs.get("tombstone_of") {
                    if let Ok(id) = t.parse::<heraclitus_core::EventId>() {
                        tombstoned.insert(id);
                    }
                }
            }
            cur = last + 1;
        }
        if tombstoned.is_empty() {
            return Ok(Vec::new());
        }
        let tomb_lsns: Vec<Lsn> = {
            let g = self.graph.read().unwrap();
            tombstoned.iter().filter_map(|id| g.lsn_of(id)).collect()
        };

        // 2. Recibo MAIS RECENTE por segmento + total já removido pela cadeia.
        let mut latest: HashMap<SegmentId, heraclitus_tier::DemotionReceipt> = HashMap::new();
        let mut dropped_so_far: HashMap<SegmentId, u64> = HashMap::new();
        for r in self.demotion_receipts()? {
            *dropped_so_far.entry(r.segment_id).or_default() += r.dropped;
            latest.insert(r.segment_id, r); // ordem do log ⇒ o último é o mais novo
        }

        // 3. Trigger + rewrite por segmento.
        let cold = self.open_cold_tier()?;
        let mut out = Vec::new();
        for (seg, receipt) in latest {
            let in_range = tomb_lsns
                .iter()
                .filter(|l| **l >= receipt.min_lsn && **l <= receipt.max_lsn)
                .count() as u64;
            let still_present =
                in_range.saturating_sub(dropped_so_far.get(&seg).copied().unwrap_or(0));
            if !policy.should_compact(still_present, receipt.record_count) {
                continue;
            }
            let new_receipt = cold
                .compact_cold_prepared(&receipt, |_lsn, ep| tombstoned.contains(&ep.id))
                .await?;
            // §2.6: o recibo novo entra pelo caminho unificado (indexa + consenso).
            self.append(heraclitus_tier::ColdTier::receipt_episode(&new_receipt)?)?;
            out.push(new_receipt);
        }
        Ok(out)
    }

    /// Verifica um recibo de demote: re-computa o Merkle do objeto cold e confere.
    #[cfg(feature = "tier")]
    pub async fn verify_demotion(
        &self,
        receipt: &heraclitus_tier::DemotionReceipt,
    ) -> Result<bool, HeraclitusError> {
        let cold = self.open_cold_tier()?;
        cold.verify_receipt(receipt).await
    }

    #[cfg(feature = "tier")]
    pub async fn verify_demotion_v2(
        &self,
        receipt: &heraclitus_tier::DemotionReceiptV2,
    ) -> Result<bool, HeraclitusError> {
        let cold = self.open_cold_tier_v6()?;
        let report = cold
            .verify_generation(
                receipt,
                heraclitus_log::v6::IntegrityLevel::Logical,
                Some(&heraclitus_log::v6::persisted_record_hash),
            )
            .await?;
        self.cold_range_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.cold_bytes_downloaded.fetch_add(
            report.bytes_downloaded,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(report.is_ok())
    }

    /// Os recibos de demote no log (o que já foi materializado no cold tier).
    /// Scan JANELADO do log (R20: o scan sem teto materializava o log inteiro
    /// num Vec — a mesma classe do R9/R10; op de manutenção não é desculpa
    /// para um alloc proporcional ao log).
    ///
    /// Devolve **só** os recibos v1, que são os que o caminho `cold/…` desta
    /// build sabe reler. Os v2 (SPEC-0050 §86) aparecem em
    /// [`Self::demotion_receipts_any`].
    #[cfg(feature = "tier")]
    pub fn demotion_receipts(
        &self,
    ) -> Result<Vec<heraclitus_tier::DemotionReceipt>, HeraclitusError> {
        Ok(self
            .demotion_receipts_any()?
            .into_iter()
            .filter_map(|r| match r {
                heraclitus_tier::AnyDemotionReceipt::V1(v1) => Some(v1),
                heraclitus_tier::AnyDemotionReceipt::V2(_) => None,
            })
            .collect())
    }

    /// Todos os recibos de demote, de qualquer versão.
    ///
    /// A discriminação é feita por `receipt_version`
    /// ([`heraclitus_tier::receipts_v2::decode_receipt_payload`]) e não por
    /// tentativa de desserialização: um recibo v2 lido com o `serde` do v1
    /// falha em silêncio e **desaparece** da listagem, o que faria um segmento
    /// demotado parecer nunca ter sido demotado.
    #[cfg(feature = "tier")]
    pub fn demotion_receipts_any(
        &self,
    ) -> Result<Vec<heraclitus_tier::AnyDemotionReceipt>, HeraclitusError> {
        let head = self.log.head();
        let mut out = Vec::new();
        let mut cur = 0u64;
        while cur < head {
            let batch = self.log.scan_capped(cur, head, 256)?;
            let Some(&(last, _)) = batch.last() else {
                break;
            };
            for (_lsn, ep) in &batch {
                if ep.kind == EventKind::DemotionReceipt {
                    if let Ok(r) = heraclitus_tier::receipts_v2::decode_receipt_payload(&ep.content)
                    {
                        out.push(r);
                    }
                }
            }
            cur = last + 1;
        }
        Ok(out)
    }

    /// Recall-on-demand: busca do cold tier os episódios de um segmento demotado
    /// (o recibo mais recente para esse segmento). Feature `tier`. NÃO reinsere
    /// nos índices quentes — devolve os episódios frios ao chamador.
    #[cfg(feature = "tier")]
    pub async fn fetch_cold_segment(
        &self,
        segment_id: SegmentId,
    ) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        let receipt = self
            .demotion_receipts_any()?
            .into_iter()
            .rev()
            .find(|r| match r {
                heraclitus_tier::AnyDemotionReceipt::V1(v1) => v1.segment_id == segment_id,
                heraclitus_tier::AnyDemotionReceipt::V2(v2) => v2.segment_id == segment_id,
            })
            .ok_or_else(|| {
                HeraclitusError::Query(format!("sem recibo de demote para o segmento {segment_id}"))
            })?;
        match receipt {
            heraclitus_tier::AnyDemotionReceipt::V1(v1) => {
                let cold = self.open_cold_tier()?;
                cold.fetch_cold(&v1).await
            }
            heraclitus_tier::AnyDemotionReceipt::V2(v2) => {
                let cold = self.open_cold_tier_v6()?;
                let (events, stats) = cold.recall_receipt(&v2).await?;
                self.cold_range_reads
                    .fetch_add(stats.requests, std::sync::atomic::Ordering::Relaxed);
                self.cold_bytes_downloaded
                    .fetch_add(stats.bytes_fetched, std::sync::atomic::Ordering::Relaxed);
                Ok(events)
            }
        }
    }

    /// §3.9 — um tick de consolidação (distill): agrupa os episódios de
    /// Observação NOVOS (desde o cursor) na variedade e emite um `Fact`
    /// (`FactDerived`) por cluster estável, via `Engine::append` (caminho
    /// unificado §2.6 — indexado ao vivo ≡ boot-replay + consenso quando ativo).
    /// Avança e persiste o cursor. Devolve os LSNs dos Facts appendados.
    ///
    /// v0 honesto: o clustering vê a janela `[cursor, head)` capada por
    /// `QUERY_SCAN_CAP` de uma vez (agglomerativo precisa dos pontos juntos) —
    /// clusters que atravessam a fronteira de um tick/cap ficam partidos, e um
    /// erro de `append` a meio pode deixar Facts emitidos sem o cursor avançar
    /// (re-emissão no próximo tick). Ambos aceitáveis para consolidação
    /// aproximada; documentados. NÃO correr sob replicação (cursor local ao nó).
    #[cfg(feature = "distill")]
    pub fn distill_tick(
        &self,
        cfg: &heraclitus_distill::DistillConfig,
    ) -> Result<Vec<Lsn>, HeraclitusError> {
        use heraclitus_compliance::{
            classify_derived_episode, ClassificationPolicy, SourceClassification,
        };
        use std::collections::HashMap as StdHashMap;
        use std::sync::atomic::Ordering;
        let from = self.distill_cursor.load(Ordering::Acquire);
        let head = self.log.head();
        if from >= head {
            return Ok(Vec::new());
        }
        let episodes =
            self.log
                .scan_capped(from, head, heraclitus_query::backend::QUERY_SCAN_CAP)?;
        // Fronteira coberta: o próximo tick continua daqui (não do head, para o
        // caso de o cap ter truncado a janela).
        let next_cursor = episodes.last().map(|(l, _)| l + 1).unwrap_or(head);

        let distiller = heraclitus_distill::Distiller::new(self.metric.clone(), cfg.clone());
        let facts = distiller.distill_episodes(&episodes, head)?;

        // SPEC-0046: classificação acompanha a proveniência real do distill.
        // Preparar TODOS os Facts antes de appendar evita uma emissão parcial se
        // uma fonte estiver sem rótulo ou a política não puder ser validada.
        //
        // Auditoria recursiva 2026-10-03, iteração 2: um Fact cuja classificação
        // falha (cluster que mistura fontes com e sem rótulo, rótulo que a
        // política desconhece, política ausente, inválida ou ainda não vigente)
        // é DESCARTADO com aviso, em vez de abortar o tick inteiro. Abortar
        // deixava o cursor parado: o tick seguinte voltava a ver a mesma janela
        // envenenada e falhava outra vez, para sempre. Como `classification.*`
        // é escrevível por qualquer Writer, bastava um Writer para parar a
        // consolidação de todos. O fail-closed mantém-se por Fact — nenhum
        // FactDerived sai sem classificação válida — mas a liveness do pipeline
        // deixa de depender de cada cluster. As fontes continuam no log; só o
        // Fact derivado daquele cluster não é emitido.
        let sources_by_id: StdHashMap<_, _> = episodes
            .iter()
            .map(|(_, episode)| (episode.id, episode))
            .collect();
        // A política é lida no máximo uma vez por tick; um erro de leitura fica
        // guardado para descartar os restantes Facts classificados sem reler.
        let mut classification_policy: Option<Result<ClassificationPolicy, String>> = None;
        let load_policy = || -> Result<ClassificationPolicy, String> {
            let data_dir = self.attr_dir.parent().unwrap_or(self.attr_dir.as_path());
            let path = data_dir
                .join("compliance")
                .join("classification-policy.json");
            let raw = std::fs::read(&path).map_err(|error| {
                format!(
                    "fontes classificadas exigem política em {}: {error}",
                    path.display()
                )
            })?;
            let policy: ClassificationPolicy = serde_json::from_slice(&raw).map_err(|error| {
                format!(
                    "política de classificação inválida em {}: {error}",
                    path.display()
                )
            })?;
            policy.validate().map_err(|error| {
                format!(
                    "política de classificação inválida em {}: {error}",
                    path.display()
                )
            })?;
            if policy.identity.effective_from > head {
                return Err(format!(
                    "política de classificação {} só vigora a partir do LSN {} (head atual: {head})",
                    policy.identity.policy_id, policy.identity.effective_from
                ));
            }
            Ok(policy)
        };
        let mut classify = |fact: &mut Episode| -> Result<(), String> {
            let classified_parent_count = fact
                .parents
                .iter()
                .filter_map(|id| sources_by_id.get(id))
                .filter(|source| source.attrs.contains_key("classification.label"))
                .count();
            if classified_parent_count == 0 {
                return Ok(());
            }
            if classified_parent_count != fact.parents.len() {
                return Err(
                    "distill recusado: cluster mistura fontes classificadas e sem classificação"
                        .into(),
                );
            }
            let policy = classification_policy
                .get_or_insert_with(load_policy)
                .as_ref()
                .map_err(Clone::clone)?;

            let sources: Vec<SourceClassification> = fact
                .parents
                .iter()
                .map(|id| {
                    let source = sources_by_id.get(id).ok_or_else(|| {
                        format!("distill perdeu a fonte classificada {id} da janela corrente")
                    })?;
                    let label = source
                        .attrs
                        .get("classification.label")
                        .cloned()
                        .ok_or_else(|| format!("fonte {id} não possui classification.label"))?;
                    Ok(SourceClassification {
                        event_id: *id,
                        label,
                    })
                })
                .collect::<Result<_, String>>()?;
            classify_derived_episode(fact, &sources, None, None, policy).map_err(|error| {
                format!(
                    "não foi possível classificar FactDerived {}: {error}",
                    fact.id
                )
            })?;
            Ok(())
        };
        let mut prepared = Vec::with_capacity(facts.len());
        for mut fact in facts {
            match classify(&mut fact) {
                Ok(()) => prepared.push(fact),
                Err(error) => tracing::warn!(
                    fact_id = %fact.id,
                    parents = fact.parents.len(),
                    %error,
                    "distill: Fact descartado por classificação inválida; o tick continua"
                ),
            }
        }
        let facts = prepared;
        let mut out = Vec::with_capacity(facts.len());
        for ev in facts {
            out.push(self.append(ev)?); // §2.6
        }

        self.distill_cursor.store(next_cursor, Ordering::Release);
        // Persistência do cursor: tmp + fsync + rename + fsync do directório.
        //
        // O comentário anterior dizia "nunca perde dados", e isso é verdade
        // pela metade: um cursor perdido não apaga nada, mas volta a appendar
        // os `FactDerived` de uma janela já derivada — e num log append-only
        // esses duplicados ficam lá para sempre. Sem fsync, uma falha de
        // energia deixava 8 bytes a zeros, que o leitor aceitava como cursor 0
        // (é um valor legítimo) e re-derivava a base inteira.
        //
        // Guardam-se 16 bytes: o valor e o seu complemento. Um ficheiro a
        // zeros deixa de ser indistinguível de um cursor válido, sem precisar
        // de checksum para oito bytes. O formato antigo de 8 bytes continua a
        // ser lido, para uma actualização não forçar uma re-derivação.
        let path = self.attr_dir.join("distill.cursor");
        let tmp = self.attr_dir.join("distill.cursor.tmp");
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&next_cursor.to_le_bytes());
        bytes[8..].copy_from_slice(&(!next_cursor).to_le_bytes());
        let gravado = (|| -> std::io::Result<()> {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if gravado.is_ok() && std::fs::rename(&tmp, &path).is_ok() {
            #[cfg(unix)]
            if let Ok(d) = std::fs::File::open(&self.attr_dir) {
                let _ = d.sync_all();
            }
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(out)
    }

    /// Prova de reconstrucao determinista.
    ///
    /// A afirmacao mais forte deste sistema perante um auditor nao e "o painel
    /// mostrou isto naquele dia" — e **"consigo reconstruir o estado que levou
    /// a esta conclusao"**. O contrato ja existe e e testado (`state_hash`
    /// identico entre replays), mas nunca esteve visivel.
    ///
    /// Com `executar = false` devolve so os hashes atuais: barato, nao mexe em
    /// nada, e permite a um auditor comparar com os de outra instancia ou de
    /// outro momento.
    ///
    /// Com `executar = true` reconstroi as views a partir do LSN 0 e compara os
    /// hashes antes/depois. Se baterem, o replay e determinista **agora, sobre
    /// este log** — que e diferente de "os testes dizem que e". E caro e mexe
    /// nas views vivas, por isso e a pedido explicito.
    pub fn replay_prova(&self, executar: bool) -> serde_json::Value {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let antes = hex(self.graph_state_hash());
        let head = self.log.head();

        if !executar {
            return serde_json::json!({
                "executado": false,
                "head": head,
                "graph_state_hash": antes,
                "nota": "Hashes do estado atual. Reconstruir e comparar exige `executar=true`.",
            });
        }

        let t0 = std::time::Instant::now();
        if let Err(e) = self.rebuild(None) {
            return serde_json::json!({
                "executado": true, "ok": false, "erro": e.to_string(),
            });
        }
        let depois = hex(self.graph_state_hash());
        serde_json::json!({
            "executado": true,
            "ok": antes == depois,
            "head": head,
            "hash_antes": antes,
            "hash_depois": depois,
            "segundos": t0.elapsed().as_secs_f64(),
            "nota": if antes == depois {
                "Estado reconstruido a partir do LSN 0 e IDENTICO ao anterior."
            } else {
                "DIVERGENCIA: a reconstrucao nao reproduziu o estado. Isto e um incidente."
            },
        })
    }

    /// Fontes que escrevem neste log: quem, quanto, e desde/ate quando.
    ///
    /// Numa plataforma forense, **uma fonte que se cala e um incidente** — pode
    /// ser o atacante a desligar o log. Este endpoint da a materia-prima para
    /// detetar isso: com o instante do ultimo evento de cada fonte, o painel
    /// compara com o ritmo historico dela e assinala silencio.
    ///
    /// Sai do indice `_agent`, nao de um varrimento: duas leituras por fonte
    /// (o primeiro e o ultimo LSN, que sao as pontas dos postings ordenados).
    pub fn fontes(&self) -> serde_json::Value {
        let vals = self.attr.read().unwrap().field_values("_agent");
        let mut fontes = Vec::with_capacity(vals.len());
        let (mut global_min, mut global_max) = (u64::MAX, 0u64);

        for (agente, eventos) in vals {
            let span = self.attr.read().unwrap().field_span("_agent", &agente);
            let (mut primeiro_ms, mut ultimo_ms) = (None, None);
            if let Some((a, b)) = span {
                if let Ok(Some((_, ep))) = self.log.read(a) {
                    let ms = ep.ts_hlc >> 16;
                    primeiro_ms = Some(ms);
                    global_min = global_min.min(ms);
                }
                if let Ok(Some((_, ep))) = self.log.read(b) {
                    let ms = ep.ts_hlc >> 16;
                    ultimo_ms = Some(ms);
                    global_max = global_max.max(ms);
                }
            }
            fontes.push(serde_json::json!({
                "agente": agente,
                "eventos": eventos,
                "primeiro_ms": primeiro_ms,
                "ultimo_ms": ultimo_ms,
                "primeiro_lsn": span.map(|s| s.0),
                "ultimo_lsn": span.map(|s| s.1),
            }));
        }

        serde_json::json!({
            "fontes": fontes,
            // Retencao: o evento mais antigo do log. O Marco Civil (12.965/2014)
            // obriga a guardar registos de conexao 1 ano e de aplicacao 6 meses;
            // a LGPD obriga a NAO guardar alem do necessario. Os dois lados
            // precisam deste numero.
            "mais_antigo_ms": if global_min == u64::MAX { None } else { Some(global_min) },
            "mais_recente_ms": if global_max == 0 { None } else { Some(global_max) },
            "head": self.log.head(),
        })
    }

    /// Caracteristicas de UMA fonte: que tipos de evento produz, que campos
    /// preenche, e sob que principal autenticado escreve.
    ///
    /// Num SOC a pergunta nao e so "quem escreve" — e "o que e que esta fonte
    /// mete no log". Um agente que sempre mandou `Observation` e comeca a
    /// mandar outra coisa, ou que passa a preencher um campo novo, mudou de
    /// comportamento; e isso e a materia-prima de uma deteccao.
    ///
    /// Le eventos, portanto tem tecto (`amostra_max`). Com o tecto atingido, o
    /// resultado diz `amostrado: true` — uma distribuicao calculada sobre parte
    /// dos dados nao pode ser apresentada como se fosse sobre todos.
    pub fn fonte_detalhe(&self, agente: &str, amostra_max: usize) -> serde_json::Value {
        let (lsns, varrido) = match self.lsns_do_agente(agente) {
            Ok(r) => r,
            Err(e) => return serde_json::json!({ "agente": agente, "error": e.to_string() }),
        };
        let total = lsns.len();
        // Amostra pelas pontas: os mais RECENTES importam mais para saber o que
        // a fonte faz agora, mas os primeiros mostram como comecou.
        let lidos: Vec<Lsn> = if total <= amostra_max {
            lsns.clone()
        } else {
            let metade = amostra_max / 2;
            lsns.iter()
                .take(metade)
                .chain(lsns.iter().rev().take(amostra_max - metade))
                .copied()
                .collect()
        };

        let mut tipos: std::collections::BTreeMap<String, u64> = Default::default();
        let mut campos: std::collections::BTreeMap<String, u64> = Default::default();
        let mut principais: std::collections::BTreeMap<String, u64> = Default::default();
        let mut sessoes: std::collections::BTreeSet<String> = Default::default();
        let (mut bytes, mut n) = (0u64, 0u64);

        for lsn in lidos {
            if let Ok(Some((_, ep))) = self.log.read(lsn) {
                n += 1;
                bytes += ep.content.len() as u64;
                let k = match &ep.kind {
                    heraclitus_core::EventKind::Custom(s) => s.clone(),
                    outro => format!("{outro:?}"),
                };
                *tipos.entry(k).or_insert(0) += 1;
                for campo in ep.attrs.keys() {
                    *campos.entry(campo.clone()).or_insert(0) += 1;
                }
                if let Some(p) = ep.attrs.get("__heraclitus_authenticated_principal") {
                    *principais.entry(p.clone()).or_insert(0) += 1;
                }
                if !ep.session_id.is_empty() {
                    sessoes.insert(ep.session_id.clone());
                }
            }
        }

        serde_json::json!({
            "agente": agente,
            "eventos": total,
            "amostrado": total > amostra_max,
            "amostra": n,
            "tipos": tipos,
            "campos": campos,
            // Quem escreveu, do ponto de vista da AUTENTICACAO — distinto do
            // `agent_id`, que e a quem os dados dizem respeito. Uma fonte que
            // muda de principal e uma mudanca de quem tem a credencial.
            "principais": principais,
            "sessoes": sessoes.len(),
            "bytes_medios": bytes.checked_div(n).unwrap_or(0),
            "via_varrimento": varrido,
        })
    }

    /// LSNs dos eventos cujo `agent_id` é EXATAMENTE `agent_id`, e se vieram
    /// de um varrimento do log (`true`) em vez do índice `_agent` (`false`).
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: `titular` e
    /// `fonte_detalhe` liam só `lookup("_agent", ..)`. O índice deixa de fora
    /// `agent_id` acima de 80 bytes (o *ingest* aceita qualquer comprimento)
    /// e guarda-os aparados, por isso um titular com id comprido — como o
    /// `titular:hmac-sha256:<64 hex>` do próprio projeto — saía com 0 eventos
    /// e `indexado: true`: a declaração falsa "não temos nada sobre si". Quando
    /// o índice não PODE ter a resposta, varre-se o log. É caro (um passe ao
    /// log inteiro), mas é a única resposta verdadeira, e só acontece para ids
    /// que o índice não guarda.
    ///
    /// O varrimento aplica os MESMOS filtros que o caminho do índice (sem
    /// frames H-VM, sem `AgentEvidence`) para as duas vias contarem o mesmo.
    fn lsns_do_agente(&self, agent_id: &str) -> Result<(Vec<Lsn>, bool), HeraclitusError> {
        if heraclitus_index_attr::agente_indexavel(agent_id) {
            let candidates = self
                .attr
                .read()
                .unwrap()
                .lookup("_agent", agent_id)
                .to_vec();
            let mut lsns = Vec::with_capacity(candidates.len());
            for lsn in candidates {
                if let Some((_, ep)) = self.log.read(lsn)? {
                    if ep.agent_id == agent_id
                        && !matches!(&ep.kind, EventKind::Custom(k) if k == "AgentEvidence")
                        && !vm_bridge::is_hvm(&ep)
                    {
                        lsns.push(lsn);
                    }
                }
            }
            return Ok((lsns, false));
        }
        let head = self.log.head();
        let mut lsns = Vec::new();
        let mut cur = 0u64;
        while cur < head {
            let lote = self.log.scan_capped(cur, head, 20_000)?;
            let Some(&(ultimo, _)) = lote.last() else {
                break;
            };
            for (lsn, ep) in &lote {
                let agent_evidence =
                    matches!(&ep.kind, EventKind::Custom(k) if k == "AgentEvidence");
                if ep.agent_id == agent_id && !agent_evidence && !vm_bridge::is_hvm(ep) {
                    lsns.push(*lsn);
                }
            }
            cur = ultimo + 1;
        }
        Ok((lsns, true))
    }

    /// Campos indexados e a cardinalidade de cada um.
    ///
    /// Responde "que categorias de dados estao a ser tratadas?" a partir do que
    /// esta MESMO no log — o inverso de um registo de tratamento mantido a mao,
    /// que descreve o que alguem se lembrou de escrever.
    ///
    /// So nomes de campo e contagens: nunca valores. Listar os valores de um
    /// campo `cpf` seria despejar os CPFs todos.
    pub fn atributos(&self) -> serde_json::Value {
        let campos = self.attr.read().unwrap().fields();
        let lista: Vec<_> = campos
            .into_iter()
            .map(|(campo, distintos)| {
                serde_json::json!({
                    "campo": campo,
                    "valores_distintos": distintos,
                })
            })
            .collect();
        serde_json::json!({ "campos": lista })
    }

    /// O ultimo LSN escrito (exclusivo: o proximo append usa este valor).
    pub fn head(&self) -> Lsn {
        self.log.head()
    }

    /// Estado derivado de saúde de um sensor. `as_of_lsn` é exclusivo, como
    /// nas consultas `AS OF LSN n`; sem limite usa o head atual do log.
    pub fn telemetry_health(
        &self,
        identity: &SensorIdentity,
        as_of_lsn: Option<Lsn>,
    ) -> Option<TelemetryHealthSnapshot> {
        let bound = as_of_lsn.unwrap_or_else(|| self.log.head());
        self.telemetry_health
            .write()
            .unwrap()
            .snapshot_as_of(identity, bound)
    }

    /// A view de saúde, partilhada.
    ///
    /// SPEC-0071 §9.1 — o health gate da política lê daqui, através do
    /// [`crate::telemetry_probe::ViewTelemetryProbe`].
    pub fn telemetry_health_graph(&self) -> Arc<RwLock<TelemetryHealthGraph>> {
        self.telemetry_health.clone()
    }

    /// Snapshot ordenado de todos os sensores conhecidos até o LSN exclusivo.
    pub fn telemetry_health_all(&self, as_of_lsn: Option<Lsn>) -> Vec<TelemetryHealthSnapshot> {
        self.try_telemetry_health_all(as_of_lsn).unwrap_or_default()
    }

    pub fn try_telemetry_health_all(
        &self,
        as_of_lsn: Option<Lsn>,
    ) -> Result<Vec<TelemetryHealthSnapshot>, HeraclitusError> {
        let bound = as_of_lsn.unwrap_or_else(|| self.log.head());
        self.telemetry_health
            .read()
            .map_err(|_| HeraclitusError::StorageEngine("telemetry view lock poisoned".into()))?
            .try_snapshots_as_of(bound)
    }

    /// SPEC-0071 §3/§4.1 — os eventos canónicos de segurança, `AS OF LSN`.
    ///
    /// É uma projecção **derivada** dos atributos `security_*` que o
    /// `bridge.py` já escreve no log; não há estado persistido nem índice
    /// próprio, e é por isso que reconstruir com um `as_of_lsn` mais antigo dá
    /// exactamente o que estava lá nesse ponto.
    ///
    /// Varre em janelas em vez de materializar o log: o mesmo padrão de todas
    /// as outras varreduras deste ficheiro, e pela mesma razão — uma consulta
    /// que traz a base inteira para RAM deixa de ser uma consulta e passa a ser
    /// um incidente.
    pub fn security_events(
        &self,
        filtro: &heraclitus_telemetry_health::SecurityEventFilter,
        as_of_lsn: Option<Lsn>,
        limite: usize,
    ) -> Result<Vec<heraclitus_telemetry_health::SecurityEventView>, HeraclitusError> {
        self.security_events_desde(filtro, 0, as_of_lsn, limite)
    }

    /// Como [`Engine::security_events`], mas a varredura começa em `desde`
    /// (inclusive) em vez de no LSN 0.
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: a varredura começava SEMPRE
    /// no LSN 0 e parava nos primeiros `limite` resultados, pelo que, com mais
    /// eventos a bater no filtro do que o tecto do REST (1000), os mais
    /// recentes eram inalcançáveis — o `as_of_lsn` só baixa o limite superior.
    /// O limite inferior é o cursor que deixa o cliente paginar até ao fim,
    /// mantendo a ordem crescente de LSN.
    pub fn security_events_desde(
        &self,
        filtro: &heraclitus_telemetry_health::SecurityEventFilter,
        desde: Lsn,
        as_of_lsn: Option<Lsn>,
        limite: usize,
    ) -> Result<Vec<heraclitus_telemetry_health::SecurityEventView>, HeraclitusError> {
        use heraclitus_telemetry_health::SecurityEventView;
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut encontrados = Vec::new();
        let mut cursor = desde;
        while cursor < ate && encontrados.len() < limite {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (lsn, episode) in linhas {
                if encontrados.len() >= limite {
                    break;
                }
                if let Some(v) = SecurityEventView::projectar(lsn, &episode) {
                    if filtro.aceita(&v) {
                        encontrados.push(v);
                    }
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(encontrados)
    }

    /// Contagens por categoria, datasource e outcome, `AS OF LSN`.
    pub fn security_event_counts(
        &self,
        as_of_lsn: Option<Lsn>,
    ) -> Result<heraclitus_telemetry_health::SecurityEventCounts, HeraclitusError> {
        use heraclitus_telemetry_health::{SecurityEventCounts, SecurityEventView};
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut contagens = SecurityEventCounts::default();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (lsn, episode) in linhas {
                if let Some(v) = SecurityEventView::projectar(lsn, &episode) {
                    contagens.contar(&v);
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(contagens)
    }

    /// O carimbo de ingestao (ms epoch) do evento em `lsn`, se legivel.
    pub fn ts_ms(&self, lsn: Lsn) -> Option<u64> {
        match self.log.read(lsn) {
            Ok(Some((_, ep))) => Some(ep.ts_hlc >> 16),
            _ => None,
        }
    }

    /// O LSN a partir do qual os eventos foram registados em/depois de `ms`.
    ///
    /// O `ts_hlc` e carimbado pelo `Log::append`, e o HLC e monotono — logo a
    /// ordem dos LSN E a ordem do tempo de INGESTAO, e uma busca binaria sobre
    /// o log resolve isto em O(log n) leituras em vez de um varrimento.
    ///
    /// Atencao ao que isto significa: o tempo aqui e quando o registo ENTROU,
    /// nao quando o facto aconteceu no mundo. Um lote importado ontem de logs
    /// da semana passada aparece com o carimbo de ontem.
    pub fn lsn_em(&self, ms: u64) -> Lsn {
        let (mut lo, mut hi) = (0u64, self.log.head());
        while lo < hi {
            let meio = lo + (hi - lo) / 2;
            match self.log.read(meio) {
                Ok(Some((_, ep))) if (ep.ts_hlc >> 16) < ms => lo = meio + 1,
                // Buraco no log (LSN sem registo legivel): trata-se como
                // "ainda nao chegou a `ms`" para a busca continuar em vez de
                // parar num ponto arbitrario.
                Ok(None) | Err(_) => lo = meio + 1,
                _ => hi = meio,
            }
        }
        lo
    }

    /// Diff entre dois instantes do log: o que existe em `ate` que nao existia
    /// em `de`, campo a campo.
    ///
    /// Num log append-only nada e apagado, por isso um diff **nao pode** mostrar
    /// remocoes. Mostra as duas coisas que um investigador de facto procura:
    ///
    ///  - **apareceu** — um valor cujo primeiro registo cai dentro da janela.
    ///    Um IP, um utilizador, um comando que o sistema nunca tinha visto.
    ///  - **calou-se** — um valor que existia antes e nao produziu nada na
    ///    janela. Numa plataforma forense isto pesa tanto como o resto: uma
    ///    fonte que emudece pode ser o atacante a desligar o registo.
    ///
    /// Sai todo do indice de atributos — nao le o log, tirando as duas leituras
    /// para carimbar as pontas da janela.
    pub fn diff(&self, de: Lsn, ate: Lsn, topo: usize) -> serde_json::Value {
        let head = self.log.head();
        let ate = ate.min(head);
        let de = de.min(ate);

        let campos = self.attr.read().unwrap().diff(de, ate, topo);
        let ms = |lsn: Lsn| self.ts_ms(lsn);

        serde_json::json!({
            "de": de,
            "ate": ate,
            "head": head,
            "eventos": ate.saturating_sub(de),
            "de_ms": ms(de),
            // `ate` e exclusivo: o ultimo evento DENTRO da janela e `ate - 1`.
            "ate_ms": if ate > de { ms(ate - 1) } else { None },
            // A janela ANTERIOR de igual duracao e o termo de comparacao de
            // "calou-se" e de "disparou". Vai no JSON para o painel poder
            // dizer contra o que compara, em vez de o subentender.
            "anterior_de": de.saturating_sub(ate.saturating_sub(de)),
            "anterior_ate": de,
            "campos": campos,
            "nota": "Janela [de, ate), comparada com a janela anterior de igual \
                     duracao. O tempo e o de INGESTAO (carimbo do append), nao o \
                     momento em que o facto ocorreu no mundo.",
        })
    }

    /// Pegada de um titular no log: quantos eventos, de que tipos, desde
    /// quando, e se a chave dele ainda existe.
    ///
    /// Responde ao que a LGPD art. 18 (I e II) obriga a conseguir responder —
    /// confirmação da existência do tratamento e acesso aos dados — e é a
    /// base do ecrã do titular no painel.
    ///
    /// Usa o índice `_agent` do `AttrIndex`. Um índice construído antes de
    /// esse campo existir não o tem: `indexado: false` diz isso em vez de
    /// devolver zero eventos e deixar alguém concluir que não há dados
    /// nenhuns sobre a pessoa. Nesse caso, `rebuild` resolve.
    pub fn titular(&self, agent_id: &str, limite: usize) -> serde_json::Value {
        // Um erro de leitura no varrimento NÃO pode virar "0 eventos" (LGPD
        // art. 18): sai como erro, com `indexado: false`.
        let (lsns, varrido) = match self.lsns_do_agente(agent_id) {
            Ok(r) => r,
            Err(e) => {
                return serde_json::json!({
                    "titular": agent_id,
                    "indexado": false,
                    "error": e.to_string(),
                })
            }
        };
        // O índice conhece o campo `_agent`? Se não conhecer, foi construído
        // antes desta funcionalidade — e aí "0 eventos" NÃO é uma resposta, é
        // uma ausência de índice. Dizer a um titular "não temos nada sobre si"
        // por causa de um índice desatualizado é uma declaração falsa.
        //
        // Nota: os frames H-VM (`hvm_isa`) são excluídos dos índices por
        // desenho (`index_applied`) — vivem no replay da VM. Um log só com
        // esses frames dá `agentes_indexados: 0` legitimamente.
        let agentes_indexados = self.attr.read().unwrap().field_entries("_agent");

        let mut tipos: std::collections::BTreeMap<String, u64> = Default::default();
        let mut amostra = Vec::new();
        let (mut primeiro_ms, mut ultimo_ms) = (u64::MAX, 0u64);
        for &lsn in &lsns {
            if let Ok(Some((_, ep))) = self.log.read(lsn) {
                let kind = match &ep.kind {
                    heraclitus_core::EventKind::Custom(s) => s.clone(),
                    outro => format!("{outro:?}"),
                };
                *tipos.entry(kind.clone()).or_insert(0) += 1;
                let ms = ep.ts_hlc >> 16;
                primeiro_ms = primeiro_ms.min(ms);
                ultimo_ms = ultimo_ms.max(ms);
                if amostra.len() < limite {
                    // METADADOS apenas. O conteúdo não sai por aqui: este
                    // endpoint existe para provar tratamento, não para o expor.
                    amostra.push(serde_json::json!({
                        "lsn": lsn,
                        "kind": kind,
                        "bytes": ep.content.len(),
                        "t_ms": ms,
                        "atributos": ep.attrs.len(),
                    }));
                }
            }
        }

        serde_json::json!({
            "titular": agent_id,
            "eventos": lsns.len(),
            "tipos": tipos,
            "primeiro_ms": if primeiro_ms == u64::MAX { serde_json::Value::Null } else { primeiro_ms.into() },
            "ultimo_ms": if ultimo_ms == 0 { serde_json::Value::Null } else { ultimo_ms.into() },
            "cifrado": self.keystore.is_some(),
            // `false` com `cifrado: true` = a chave foi destruída: os dados
            // deste titular já foram eliminados por crypto-shred.
            "chave_presente": self
                .keystore
                .as_ref()
                // `get` devolve `None` quando a chave nao existe — que e
                // exatamente o estado pos-shred. Nao se usa a chave para nada:
                // so se pergunta se ainda la esta.
                .map(|ks| ks.get(agent_id).is_some())
                .unwrap_or(false),
            // `false` = este índice não conhece o campo do titular, ou não
            // descreve o log inteiro (replay saltado / LOG_ONLY — auditoria
            // recursiva 2026-10-03, iteração 1: antes saía `true` com uma
            // contagem por baixo). A contagem acima não é de confiança; um
            // arranque normal resolve.
            //
            // Com `via_varrimento: true` a contagem saiu do próprio log (id que
            // o índice não guarda — auditoria recursiva 2026-10-03, iteração
            // 1) e não depende do estado do índice: é de confiança.
            "indexado": varrido || (agentes_indexados > 0 && !self.attr_incompleto()),
            "via_varrimento": varrido,
            "agentes_indexados": agentes_indexados,
            "amostra": amostra,
        })
    }

    /// Eventos de auditoria que mencionam este titular.
    ///
    /// O `audit_queries` transforma cada consulta GQL num evento do log — quem
    /// consultou o quê é, ele próprio, prova. Aqui procuram-se os que citam
    /// este identificador, mais os `shred:<id>` do `AuditAdmin`.
    ///
    /// **Ressalva:** é uma procura por menção no texto registado, não um
    /// índice de "acessos a este titular". Uma consulta que devolva dados dele
    /// sem o nomear não aparece. É o que a informação atual permite afirmar.
    ///
    /// Devolve as `limite` menções MAIS RECENTES, com `total` (todas as que
    /// existem) e `truncado` (se ficaram mais antigas de fora).
    pub fn titular_acessos(&self, agent_id: &str, limite: usize) -> serde_json::Value {
        let head = self.log.head();
        // Auditoria recursiva 2026-10-03, iteração 1: a varredura parava nas
        // `limite` PRIMEIRAS menções (as mais antigas) e respondia sem marca
        // de corte. A própria meta-auditoria REST (cada GET /titular/X fica no
        // log com X no texto) enchia esse teto, e os acessos mais recentes —
        // os que interessam, p.ex. o de um intruso — desapareciam do
        // relatório. Agora varre-se o log inteiro, guardam-se as `limite`
        // MAIS RECENTES (por ordem de LSN) e o total e o corte saem no JSON.
        let mut achados: std::collections::VecDeque<serde_json::Value> =
            std::collections::VecDeque::new();
        let mut total = 0usize;
        let mut cur = 0u64;
        // Um erro de leitura NÃO pode virar uma lista curta com aspecto de
        // completa (revisão de 2026-10-03, terceira ronda): é o relatório de
        // acessos de um titular (LGPD art. 18). O erro sai no JSON e o REST
        // responde com erro em vez de 200.
        let mut erro: Option<String> = None;
        while cur < head {
            let lote = match self.log.scan_capped(cur, head, 20_000) {
                Ok(l) => l,
                Err(e) => {
                    erro = Some(e.to_string());
                    break;
                }
            };
            let Some(&(ultimo, _)) = lote.last() else {
                break;
            };
            for (lsn, ep) in &lote {
                // Auditoria recursiva 2026-10-03, iteração 2: o atributo
                // `audit` sozinho vinha do cliente; só os kinds reservados
                // (`is_audit_reserved`) provam que foi o servidor a escrever.
                let e_auditoria = ep.attrs.contains_key("audit")
                    && matches!(
                        &ep.kind,
                        EventKind::Custom(kind) if AUDIT_KINDS.contains(&kind.as_str())
                    );
                if !e_auditoria {
                    continue;
                }
                let texto = String::from_utf8_lossy(&ep.content);
                let operacao = ep.attrs.get("operation").cloned().unwrap_or_default();
                if !texto.contains(agent_id) && !operacao.contains(agent_id) {
                    continue;
                }
                total += 1;
                if limite == 0 {
                    continue;
                }
                if achados.len() >= limite {
                    achados.pop_front();
                }
                achados.push_back(serde_json::json!({
                    "lsn": lsn,
                    "t_ms": ep.ts_hlc >> 16,
                    "tipo": ep.attrs.get("audit").cloned().unwrap_or_default(),
                    "principal": ep.attrs.get("principal").cloned().unwrap_or_default(),
                    "operacao": operacao,
                    "ok": ep.attrs.get("ok").cloned().unwrap_or_default(),
                }));
            }
            cur = ultimo + 1;
        }
        let achados: Vec<serde_json::Value> = achados.into();
        // `truncado: true` = há `total - acessos.len()` menções MAIS ANTIGAS
        // fora da resposta; as listadas são as mais recentes. Quem recebe o
        // relatório tem de poder distinguir uma lista cortada de uma completa.
        let truncado = total > achados.len();
        match erro {
            None => serde_json::json!({
                "titular": agent_id,
                "acessos": achados,
                "total": total,
                "truncado": truncado,
            }),
            Some(erro) => serde_json::json!({
                "titular": agent_id,
                "acessos": achados,
                "total": total,
                "truncado": truncado,
                "completo": false,
                "error": erro,
            }),
        }
    }

    /// Crypto-shred (§3.10): destroy an agent's encryption key so all of its
    /// sealed content becomes permanently unreadable. The log is never mutated.
    /// Errors if encryption at rest is disabled.
    pub fn shred(&self, agent_id: &str) -> Result<bool, HeraclitusError> {
        let ctx = crate::trusted_admin::AdminContext::new(
            "embedded-admin",
            "local",
            vec!["admin".into()],
        );
        let op = crate::trusted_admin::AdminOperation::new(
            ctx.request_id.clone(),
            ctx.request_id.clone(),
            crate::trusted_admin::AdminOperationKind::CryptoShred {
                agent_id: agent_id.into(),
            },
            "embedded crypto-shred",
        );
        self.execute_admin(&ctx, &op, |token| self.shred_effect(agent_id, token))
    }

    pub(crate) fn execute_admin<T: serde::Serialize + serde::de::DeserializeOwned>(
        &self,
        ctx: &crate::trusted_admin::AdminContext,
        op: &crate::trusted_admin::AdminOperation,
        effect: impl FnOnce(&crate::trusted_admin::AdminExecutionToken) -> Result<T, HeraclitusError>,
    ) -> Result<T, HeraclitusError> {
        if self.is_replicated() {
            return Err(HeraclitusError::Config("destructive administration requires cluster-wide reconciliation; refused on replicated node".into()));
        }
        self.trusted_admin.execute(
            ctx,
            op,
            |ep| {
                let lsn = self.append_internal(ep)?;
                self.log.flush()?;
                Ok(lsn)
            },
            effect,
        )
    }

    /// Reconcilia uma operação administrativa UNKNOWN (SPEC-0089 §9) — ver
    /// [`crate::trusted_admin::TrustedAdminProtocol::reconcile`]. Tem de ser
    /// chamada de dentro do efeito de um `execute_admin` (é ela própria uma
    /// operação administrativa com intenção e resultado no diário).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile_admin(
        &self,
        reconciler: &crate::trusted_admin::AdminContext,
        tenant: &str,
        principal: &str,
        idempotency_key: &str,
        outcome: crate::trusted_admin::ReconciledOutcome,
        evidence: &str,
    ) -> Result<crate::trusted_admin::AdminState, HeraclitusError> {
        self.trusted_admin.reconcile(
            reconciler,
            tenant,
            principal,
            idempotency_key,
            outcome,
            evidence,
            self.log.as_ref(),
            |ep| {
                let lsn = self.append_internal(ep)?;
                self.log.flush()?;
                Ok(lsn)
            },
        )
    }

    pub(crate) fn shred_effect(
        &self,
        agent_id: &str,
        token: &crate::trusted_admin::AdminExecutionToken,
    ) -> Result<bool, HeraclitusError> {
        // O token só existe depois de uma intenção durável (o construtor é
        // privado ao protocolo); aqui verifica-se que essa intenção era
        // MESMO destruir a chave deste titular, e não outra operação.
        if !token.authorizes_crypto_shred(agent_id) {
            return Err(HeraclitusError::Config(format!(
                "admin token {} was not issued for crypto-shred of '{agent_id}'",
                token.operation_id()
            )));
        }
        if agent_id == "heraclitus-admin" {
            return Err(HeraclitusError::Config(
                "administrative journal cannot be shredded".into(),
            ));
        }
        let ks = self.keystore.as_ref().ok_or_else(|| {
            HeraclitusError::Config("encryption at rest is disabled; nothing to shred".into())
        })?;
        let indexing = self.index_gate.write().unwrap();
        // Auditoria recursiva 2026-10-03, iteração 2: um titular shredded
        // ANTES de a marca `.shredded` existir não a tem. Se entretanto voltou
        // a escrever (chave nova K2), os registos antigos falham o AEAD com
        // uma chave viva e o scan de conformidade abaixo abortava em `Crypto`
        // antes do `ks.shred` — que, sem ficheiro de chave, também saía sem
        // marcar. Repetir o shred nunca reparava o titular. Marca-se primeiro
        // (marca + chave viva é inofensivo: a chave real continua a abrir os
        // seus registos) e o scan devolve-os como tombstones; a marca só fica
        // se o shred avançar ou se o scan vir registos já apagados deste
        // titular — evidência de um shred anterior. Veto ou no-op sem
        // evidência desfazem a marca criada aqui.
        let marca_nova = ks.mark_shredded(agent_id)?;
        let ja_apagado = match self.ensure_crypto_shred_allowed(agent_id) {
            Ok(ja_apagado) => ja_apagado,
            Err(e) => {
                if marca_nova {
                    // O veto é o erro a reportar; se desmarcar falhar fica
                    // "marca + chave viva", o mesmo estado inofensivo de um
                    // crash a meio do `KeyStore::shred`.
                    let _ = ks.unmark_shredded(agent_id);
                }
                return Err(e);
            }
        };
        std::fs::create_dir_all(&self.attr_dir)?;
        let marker = self.attr_dir.join("privacy-rebuild-required");
        let recovery_pending = marker.exists();
        if !recovery_pending {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&marker)?;
            f.write_all(b"rebuild all derived state before serving\n")?;
            f.sync_all()?;
            // O `sync_all` torna o CONTEÚDO durável, não a existência do
            // ficheiro. Sem o fsync do directório, uma falha de energia entre
            // criar o marcador e destruir a chave deixava o shred feito e o
            // marcador desaparecido — o arranque seguinte não sabia que tinha
            // de reconstruir, e o plaintext dessa agente ficava nas views e
            // nos índices depois de a chave ter sido destruída. É precisamente
            // a janela que este marcador existe para cobrir.
            #[cfg(unix)]
            if let Ok(d) = std::fs::File::open(&self.attr_dir) {
                d.sync_all()?;
            }
        }

        let destroyed = ks.shred(agent_id)?;
        // Frames H-VM desta titular deixam de se decifrar: o estado em cache
        // já não é o que um replay integral daria.
        self.invalidar_hvm();
        if !destroyed && !ja_apagado && marca_nova {
            // Nenhuma chave destruída e nenhum registo apagado deste titular
            // no log (id nunca usado, ou só registos em claro): a marca criada
            // acima não tem fundamento e só enfraquecia a detecção de
            // adulteração dos registos futuros deste id.
            ks.unmark_shredded(agent_id)?;
        }
        if !destroyed && !recovery_pending {
            // Sem chave e sem operação interrompida: idempotência normal.
            let _ = std::fs::remove_file(&marker);
            return Ok(false);
        }

        self.memtable.clear();
        heraclitus_views::ckpt::definir_chave(&self.attr_dir, Some(ks.rotate_derived_state_key()?));
        {
            let mut views = self.views.lock().unwrap();
            views.rebuild(&self.log, None)?;
            views.checkpoint()?;
        }

        let mut rebuilt = AttrIndex::new();
        let head = self.log.head();
        let mut cur = 0u64;
        while cur <= head {
            let batch = self.log.scan_capped(cur, head, 256)?;
            let Some(&(last, _)) = batch.last() else {
                break;
            };
            for (lsn, ep) in &batch {
                if !vm_bridge::is_hvm(ep) {
                    rebuilt.apply(*lsn, ep);
                }
            }
            cur = last.saturating_add(1);
        }
        rebuilt.save(&self.attr_dir)?;
        *self.attr.write().unwrap() = rebuilt;
        // Este é o único caminho que reconstrói AMBOS os lados do estado
        // derivado a partir do LSN 0 (views logo acima, índice de atributos
        // aqui): depois dele nada está incompleto e os checkpoints voltam a ser
        // persistíveis (auditoria 2026-09-05, A46/A47). A marca das views já
        // caiu no `rebuild(&log, None)` acima — tinha de cair ANTES do
        // `views.checkpoint()`, senão os snapshots PRÉ-shred (com o plaintext
        // da titular) ficavam em disco e o `remove_file(marker)` no fim
        // apagava a única pista de que era preciso reconstruir (A50).
        self.attr_nao_materializado
            .store(false, std::sync::atomic::Ordering::Relaxed);

        let subject_hash = blake3::hash(agent_id.as_bytes()).to_hex().to_string();
        let mut receipt = Episode::new(
            "heraclitus-privacy",
            EventKind::Custom("PrivacyErasureReceipt".into()),
            b"derived state rebuilt after crypto-shred".to_vec(),
        );
        receipt
            .attrs
            .insert("subject_key_hash".into(), subject_hash);
        receipt
            .attrs
            .insert("operation".into(), "crypto-shred".into());
        drop(indexing);
        self.append(receipt)?;
        std::fs::remove_file(marker)?;
        Ok(destroyed || recovery_pending)
    }

    /// Fail-closed compliance gate for the irreversible key destruction.
    ///
    /// Legal holds are resolved from their append-only events, not only from
    /// sealed-segment HRKM flags, so a hold also protects an active tail that
    /// has not sealed yet. Regulatory `PreventDestruction`, an unexpired
    /// regulatory `RetainForSeconds` window, protected retention classes and
    /// non-public classification independently veto the operation.
    ///
    /// Devolve `true` se o scan encontrou registos deste titular que já saem
    /// como tombstone de crypto-shred — evidência de que uma chave dele já foi
    /// destruída (auditoria recursiva 2026-10-03, iteração 2; ver
    /// `shred_effect`).
    fn ensure_crypto_shred_allowed(&self, agent_id: &str) -> Result<bool, HeraclitusError> {
        let head = self.log.head();
        let state = RegulatoryState::replay(self.log.as_ref(), head).map_err(|error| {
            HeraclitusError::Config(format!(
                "crypto-shred bloqueado: estado regulatório inválido: {error}"
            ))
        })?;
        if let Some(record) =
            state.decisions.iter().find(|record| {
                record.decision.context.subject_id == agent_id
                    && record.decision.requirements.iter().any(|requirement| {
                        requirement.effect == RequirementEffect::PreventDestruction
                    })
            })
        {
            return Err(HeraclitusError::Config(format!(
                "crypto-shred bloqueado pela decisão regulatória {}",
                record.decision.decision_id
            )));
        }
        // `RetainForSeconds` é uma obrigação de retenção mínima (o dashboard
        // conta-a como "Retention Exception" ao lado de `PreventDestruction`)
        // e a SPEC-0046 §34 manda o crypto-shred respeitar as obrigações
        // legais ANTES de destruir a chave. Antes só `PreventDestruction`
        // vetava: uma avaliação persistida com retenção de um ano deixava o
        // shred destruir a chave um minuto depois (auditoria recursiva
        // 2026-10-03, iteração 2). A decisão não traz início de retenção
        // explícito, por isso a janela ancora no carimbo com que o log gravou
        // a própria avaliação: a obrigação nunca começa DEPOIS de ser
        // registada, logo a âncora só pode sobre-proteger (fail-closed).
        // Avaliação ilegível ou sem carimbo também veta.
        let agora_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        for record in state
            .decisions
            .iter()
            .filter(|record| record.decision.context.subject_id == agent_id)
        {
            let Some(segundos) = record
                .decision
                .requirements
                .iter()
                .filter_map(|requirement| match requirement.effect {
                    RequirementEffect::RetainForSeconds { seconds } => Some(seconds),
                    _ => None,
                })
                .max()
            else {
                continue;
            };
            let expirada = self
                .ts_ms(record.lsn)
                .filter(|registada_ms| *registada_ms != 0)
                .is_some_and(|registada_ms| {
                    agora_ms >= registada_ms.saturating_add(segundos.saturating_mul(1000))
                });
            if !expirada {
                return Err(HeraclitusError::Config(format!(
                    "crypto-shred bloqueado pela retenção de {segundos}s da decisão regulatória {}",
                    record.decision.decision_id
                )));
            }
        }

        let active_holds: Vec<_> = state
            .active_holds()
            .map(|record| {
                (
                    record.hold.hold_id.as_str(),
                    record.hold.scope.lsn_start,
                    record.hold.scope.lsn_end,
                )
            })
            .collect();
        let mut ja_apagado = false;
        let mut cursor = 0;
        while cursor < head {
            let batch = self.log.scan_capped(cursor, head, 256)?;
            let Some((last_lsn, _)) = batch.last() else {
                break;
            };
            for (lsn, episode) in &batch {
                if episode.agent_id != agent_id {
                    continue;
                }
                if episode.attrs.contains_key(heraclitus_log::KEY_MISSING_ATTR)
                    || episode.content == heraclitus_crypto::SHREDDED
                        && episode
                            .attrs
                            .get("__heraclitus_shredded")
                            .is_some_and(|v| v == "true")
                {
                    ja_apagado = true;
                }
                if let Some((hold_id, _, _)) = active_holds
                    .iter()
                    .find(|(_, start, end)| *start <= *lsn && *lsn <= *end)
                {
                    return Err(HeraclitusError::Config(format!(
                        "crypto-shred bloqueado pelo LegalHold {hold_id}"
                    )));
                }
                if episode.attrs.get("retention.class").is_some_and(|class| {
                    matches!(
                        class.as_str(),
                        "incident_evidence"
                            | "permanent_archive"
                            | "classified_information"
                            | "legal_hold"
                    )
                }) {
                    return Err(HeraclitusError::Config(format!(
                        "crypto-shred bloqueado pela classe de retenção no LSN {lsn}"
                    )));
                }
                if episode
                    .attrs
                    .get("classification.rank")
                    .is_some_and(|rank| rank.parse::<u16>().map_or(true, |rank| rank > 0))
                {
                    return Err(HeraclitusError::Config(format!(
                        "crypto-shred bloqueado por informação classificada no LSN {lsn}"
                    )));
                }
            }
            cursor = last_lsn.saturating_add(1);
        }
        Ok(ja_apagado)
    }

    /// Append + synchronously index into memtable AND views.
    /// Read-your-own-writes holds for every index path.
    /// As verificações ESTÁTICAS que `append`/`append_idempotent` fazem antes
    /// de escrever, sem escrever nada: namespaces reservados (diário
    /// administrativo, H-VM, sentinel, compliance, meta-auditoria), atributos de idempotência
    /// e o formato da chave.
    ///
    /// Existe para o `AppendBatch` validar o lote INTEIRO antes do primeiro
    /// append (revisão de 2026-10-03, segunda ronda): estas regras só corriam
    /// dentro do append, e um item reservado falhava depois de os anteriores
    /// já estarem gravados, com o mesmo código de erro de uma recusa à entrada.
    pub fn validar_append(&self, episode: &Episode, key: &str) -> Result<(), HeraclitusError> {
        validar_namespace_do_indice(episode)?;
        if episode.agent_id == "heraclitus-admin"
            || matches!(&episode.kind, EventKind::Custom(k) if k == "AdminIntent" || k == "AdminResult")
        {
            return Err(HeraclitusError::Query(
                "administrative journal is reserved to authenticated execution".into(),
            ));
        }
        if vm_bridge::is_hvm(episode) {
            return Err(HeraclitusError::Query(format!(
                "o kind '{}' é reservado ao ledger H-VM",
                vm_bridge::HVM_KIND
            )));
        }
        if is_sentinel_reserved(episode) {
            return Err(HeraclitusError::Query(
                "tipos, agente e atributos sentinel.* / sec.* são reservados ao pipeline interno"
                    .into(),
            ));
        }
        if is_compliance_reserved(episode) {
            return Err(HeraclitusError::Query(
                "tipos, agente e atributos compliance.* são reservados ao motor regulatório".into(),
            ));
        }
        if is_audit_reserved(episode) {
            return Err(HeraclitusError::Query(AUDIT_RESERVADO.into()));
        }
        if episode.attrs.contains_key(IDEMPOTENCY_KEY_ATTR)
            || episode.attrs.contains_key(IDEMPOTENCY_HASH_ATTR)
        {
            return Err(HeraclitusError::Query(
                "atributos de idempotência são reservados; use AppendRequest.idempotency_key"
                    .into(),
            ));
        }
        if !key.is_empty() {
            if self.log_only {
                return Err(HeraclitusError::Config(
                    "Append idempotente não é permitido em HERACLITUS_LOG_ONLY".into(),
                ));
            }
            // Auditoria recursiva 2026-10-03, iteração 1: a mesma razão do
            // LOG_ONLY — ver `append_idempotent_validated`.
            if self.attr_incompleto() {
                return Err(HeraclitusError::Config(IDEMPOTENCIA_SEM_INDICE.into()));
            }
            if key.len() > 80
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
            {
                return Err(HeraclitusError::Query(
                    "idempotency_key deve ter 1..80 caracteres ASCII [A-Za-z0-9._:-]".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn append(&self, episode: Episode) -> Result<Lsn, HeraclitusError> {
        validar_namespace_do_indice(&episode)?;
        if episode.agent_id == "heraclitus-admin"
            || matches!(&episode.kind, EventKind::Custom(k) if k == "AdminIntent" || k == "AdminResult")
        {
            return Err(HeraclitusError::Query(
                "administrative journal is reserved to authenticated execution".into(),
            ));
        }
        // O kind `hvm_isa` é RESERVADO ao ledger soberano. Qualquer cliente podia
        // escolhê-lo num Append normal (gRPC/REST/GQL) e o efeito era duplo e
        // IRREVERSÍVEL (o log é imutável): (1) `is_hvm` fazia o episódio ser
        // saltado por views/attr/memtable, ficando invisível a todas as queries;
        // e (2) o frame entrava no replay do H-VM, onde bytes arbitrários não
        // decodificam como instrução ISA — envenenando o ledger de forma
        // permanente. As escritas H-VM legítimas usam `append_internal`.
        if vm_bridge::is_hvm(&episode) {
            return Err(HeraclitusError::Query(format!(
                "o kind '{}' é reservado ao ledger H-VM — use /hvm/upsert ou /hvm/delete",
                vm_bridge::HVM_KIND
            )));
        }
        if is_sentinel_reserved(&episode) {
            return Err(HeraclitusError::Query(
                "tipos, agente e atributos sentinel.* / sec.* são reservados ao pipeline interno"
                    .into(),
            ));
        }
        if is_compliance_reserved(&episode) {
            return Err(HeraclitusError::Query(
                "tipos, agente e atributos compliance.* são reservados ao motor regulatório".into(),
            ));
        }
        if is_audit_reserved(&episode) {
            return Err(HeraclitusError::Query(AUDIT_RESERVADO.into()));
        }
        if episode.attrs.contains_key(IDEMPOTENCY_KEY_ATTR)
            || episode.attrs.contains_key(IDEMPOTENCY_HASH_ATTR)
        {
            return Err(HeraclitusError::Query(
                "atributos de idempotência são reservados; use AppendRequest.idempotency_key"
                    .into(),
            ));
        }
        self.append_internal(episode)
    }

    /// Exactly-once lógico para produtores externos.
    ///
    /// O primeiro request grava a chave e um hash canónico do payload no mesmo
    /// episódio. Um retry byte-equivalente recebe o LSN original; a mesma chave
    /// com dados diferentes é recusada explicitamente. O lock cobre a janela
    /// check→append no líder. Depois de restart o índice é reconstruído do log.
    pub fn append_idempotent(
        &self,
        episode: Episode,
        key: &str,
    ) -> Result<(Lsn, bool, String), HeraclitusError> {
        self.verificar_teto_de_memoria()?;
        validar_namespace_do_indice(&episode)?;
        if episode.agent_id == "heraclitus-admin"
            || matches!(&episode.kind, EventKind::Custom(k) if k == "AdminIntent" || k == "AdminResult")
        {
            return Err(HeraclitusError::Query(
                "administrative journal is reserved to authenticated execution".into(),
            ));
        }
        if is_sentinel_reserved(&episode) {
            return Err(HeraclitusError::Query(
                "tipos, agente e atributos sentinel.* / sec.* são reservados ao pipeline interno"
                    .into(),
            ));
        }
        if is_compliance_reserved(&episode) {
            return Err(HeraclitusError::Query(
                "tipos, agente e atributos compliance.* são reservados ao motor regulatório".into(),
            ));
        }
        if is_audit_reserved(&episode) {
            return Err(HeraclitusError::Query(AUDIT_RESERVADO.into()));
        }
        if key.is_empty() {
            // O `EventId` é gerado por `Episode::new` ANTES de chegar aqui, e
            // `append_internal` nunca lhe toca (só o `ts_hlc` é carimbado pelo
            // log). Ler o `id` do episódio custa zero; relê-lo do disco, como
            // se fazia, custava uma leitura pontual COMPLETA por append —
            // abrir o ficheiro do segmento, seek, ler o registo e descodificar
            // o bincode — para devolver um valor que já estava em memória.
            // Medido a 2026-08-19: era o desperdício mais caro do caminho de
            // escrita por gRPC. Ver docs/md/auditorias/otimizacao-20m.md §3.5.
            let id = episode.id.to_string();
            let lsn = self.append(episode)?;
            return Ok((lsn, false, id));
        }
        self.append_idempotent_validated(episode, key, false)
    }

    /// [`Self::append_idempotent`] em nome de uma credencial, dentro do alcance
    /// dela.
    pub fn append_de(
        &self,
        principal: &crate::auth::Principal,
        episode: Episode,
        key: &str,
    ) -> Result<(Lsn, bool, String), HeraclitusError> {
        // As regras da chave valem para a que o cliente enviou, não para a que
        // sai do alcance.
        self.validar_append(&episode, key)?;
        let propria = principal.autorizar_escrita(self, &episode, key)?;
        self.append_idempotent(episode, &propria)
            .map_err(|e| match e {
                HeraclitusError::IdempotencyConflict { .. } => {
                    HeraclitusError::IdempotencyConflict { key: key.into() }
                }
                e => e,
            })
    }

    /// O shard que serializa esta chave. Chaves diferentes que caiam no mesmo
    /// shard partilham lock — é contenção residual, não um erro: a correcção
    /// só precisa que a MESMA chave nunca corra em paralelo consigo própria.
    fn idempotency_shard(&self, key: &str) -> &Mutex<()> {
        let digest = blake3::hash(key.as_bytes());
        let indice = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or_default())
            as usize
            % self.idempotency_locks.len();
        &self.idempotency_locks[indice]
    }

    /// O shard que serializa os comandos deste caso. Mesma ideia (e mesma
    /// contenção residual) do `idempotency_shard`, mas em `case_locks` e não
    /// nos mesmos shards: são dois invariantes distintos, e partilhá-los só
    /// acrescentaria espera entre caminhos que nunca interagem
    /// (auditoria 2026-09-05, A02).
    fn case_shard(&self, case_id: &str) -> &Mutex<()> {
        let digest = blake3::hash(case_id.as_bytes());
        let indice = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or_default())
            as usize
            % self.case_locks.len();
        &self.case_locks[indice]
    }

    /// `aceita_indice_parcial`: `true` SÓ para o Sentinel interno — ver
    /// `append_sentinel_derived` (auditoria recursiva 2026-10-03, iteração 2).
    fn append_idempotent_validated(
        &self,
        mut episode: Episode,
        key: &str,
        aceita_indice_parcial: bool,
    ) -> Result<(Lsn, bool, String), HeraclitusError> {
        if self.log_only {
            return Err(HeraclitusError::Config(
                "Append idempotente não é permitido em HERACLITUS_LOG_ONLY".into(),
            ));
        }
        // Auditoria recursiva 2026-10-03, iteração 1: a deduplicação decide SÓ
        // pelo índice de atributos. Com o replay saltado no arranque
        // (HERACLITUS_SKIP_VIEW_REPLAY) uma chave gravada no buraco
        // (watermark do checkpoint, head do arranque] não está lá: o retry
        // byte-igual era gravado OUTRA vez e um payload diferente não dava
        // `IdempotencyConflict` — e o log é imutável, o duplicado fica para
        // sempre. Varrer o buraco a cada pedido não escala no modo que existe
        // precisamente para bases grandes demais; recusar é a resposta honesta
        // (o cliente repete depois de um arranque normal).
        if !aceita_indice_parcial && self.attr_incompleto() {
            return Err(HeraclitusError::Config(IDEMPOTENCIA_SEM_INDICE.into()));
        }
        if key.len() > 80
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        {
            return Err(HeraclitusError::Query(
                "idempotency_key deve ter 1..80 caracteres ASCII [A-Za-z0-9._:-]".into(),
            ));
        }
        if vm_bridge::is_hvm(&episode) {
            return Err(HeraclitusError::Query(format!(
                "o kind '{}' é reservado ao ledger H-VM",
                vm_bridge::HVM_KIND
            )));
        }
        if episode.attrs.contains_key(IDEMPOTENCY_KEY_ATTR)
            || episode.attrs.contains_key(IDEMPOTENCY_HASH_ATTR)
        {
            return Err(HeraclitusError::Query(
                "atributos de idempotência são reservados".into(),
            ));
        }

        // EventId/ts_hlc são gerados pelo destino e não participam do hash: um
        // retry legítimo cria um Episode novo antes de chegar aqui.
        //
        // A credencial que gravou também não: é posta pelo servidor, e com ela
        // no hash o reenvio do mesmo facto por outra credencial (rotação, segunda
        // instância do produtor) era recusado como conteúdo diferente. O hash
        // antigo continua a ser aceite para os registos que já existem.
        let hash_do_pedido = |attrs: &std::collections::BTreeMap<String, String>| {
            let mut canonical = blake3::Hasher::new();
            serde_json::to_writer(
                &mut canonical,
                &(
                    &episode.agent_id,
                    &episode.session_id,
                    &episode.kind,
                    &episode.content,
                    &episode.embedding,
                    attrs,
                    &episode.valid_from,
                    &episode.valid_to,
                    &episode.parents,
                ),
            )
            .map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
            Ok::<_, HeraclitusError>(canonical.finalize().to_hex().to_string())
        };
        let mut sem_principal = episode.attrs.clone();
        sem_principal.remove(PRINCIPAL_ATTR);
        let payload_hash = hash_do_pedido(&sem_principal)?;
        let hash_com_principal = hash_do_pedido(&episode.attrs)?;

        let _guard = self.idempotency_shard(key).lock().unwrap();
        // `.read()` e não `.write()`: `lookup` é `&self`. Tomar o lock de
        // escrita aqui bloqueava o indexador durante toda a secção crítica —
        // que inclui o append durável — por causa de uma consulta.
        let previous = self
            .attr
            .read()
            .unwrap()
            .lookup(IDEMPOTENCY_KEY_ATTR, key)
            .last()
            .copied();
        if let Some(lsn) = previous {
            let (_, existing) = self
                .log
                .read(lsn)?
                .ok_or_else(|| HeraclitusError::Corruption {
                    context: "idempotency index".into(),
                    detail: format!("LSN {lsn} ausente para a chave {key}"),
                })?;
            let mut legacy = blake3::Hasher::new();
            serde_json::to_writer(
                &mut legacy,
                &(
                    &episode.agent_id,
                    &episode.session_id,
                    &episode.kind,
                    &episode.content,
                    &episode.embedding,
                    &episode.attrs,
                    &episode.valid_from,
                    &episode.valid_to,
                ),
            )
            .map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
            let legacy_hash = legacy.finalize().to_hex().to_string();
            if existing.parents == episode.parents
                && existing.attrs.get(IDEMPOTENCY_HASH_ATTR).is_some_and(|h| {
                    *h == payload_hash || *h == hash_com_principal || *h == legacy_hash
                })
            {
                return Ok((lsn, true, existing.id.to_string()));
            }
            return Err(HeraclitusError::IdempotencyConflict {
                key: key.to_string(),
            });
        }

        episode
            .attrs
            .insert(IDEMPOTENCY_KEY_ATTR.into(), key.to_string());
        episode
            .attrs
            .insert(IDEMPOTENCY_HASH_ATTR.into(), payload_hash);
        // O id é o do próprio Episode: nem o log nem o raft o reatribuem.
        // Antes relia-se o registo acabado de escrever só para o obter — no
        // V6 uma leitura pontual percorre o segmento activo desde o cabeçalho
        // (otimizacao-20m §3.5, conferido em 2026-10-02), por cada append
        // idempotente.
        let id = episode.id.to_string();
        let lsn = self.append_internal(episode)?;
        Ok((lsn, false, id))
    }

    /// Append sem a validação de kind reservado — só para o caminho INTERNO do
    /// H-VM, que precisa mesmo de emitir frames `hvm_isa`.
    fn append_internal(&self, episode: Episode) -> Result<Lsn, HeraclitusError> {
        // SPEC-015/021: com replicação ativa, a escrita passa pelo consenso (o
        // líder aplica via a state machine, que grava no log de CADA nó e chama
        // de volta `index_applied` aqui). Num não-líder, devolve um erro com o
        // hint do líder — a fonte da verdade continua a ser o log replicado.
        if let Some(router) = self.replication.get() {
            return router.append(episode);
        }
        // Bulk-ingest: grava só no log (RAM limitada p/ cargas massivas). As
        // views/attr se reconstroem depois do log (a fonte da verdade).
        if self.log_only {
            return self.log.append(episode);
        }
        // Indexar o episódio COM o `ts_hlc` carimbado pelo log. Antes indexava-se
        // o original (pré-carimbo, `ts_hlc = 0`) enquanto o log guardava o valor
        // real: as views vivas divergiam das reconstruídas do LSN 0 — quebra do
        // invariante I6 (a `activation` usa `ts_hlc >> 16` como instante de acesso,
        // logo ao vivo registava tudo no instante 0).
        // O append fica marcado como EM VOO desde antes de receber o LSN até
        // depois de indexado: é a janela em que o log já sabe do episódio e as
        // views ainda não. Um checkpoint que caísse aqui persistia um watermark
        // à frente de um LSN por aplicar (auditoria 2026-09-05, A07). Read
        // lock: dois appends nunca esperam um pelo outro.
        let _voo = self.begin_indexing();
        let (lsn, stamped) = self.log.append_shared(episode)?;
        self.index_applied_shared(lsn, stamped);
        Ok(lsn)
    }

    /// Authoritative append boundary for the in-process Sentinel.  Keeping it
    /// separate from `append` lets external writers fail closed on reserved
    /// security namespaces while derived writes still follow Engine indexing
    /// (and, when leader ownership is implemented, the Raft router).
    pub(crate) fn append_sentinel_derived(
        &self,
        episode: Episode,
        idempotency_key: &str,
    ) -> Result<Lsn, HeraclitusError> {
        if !is_internal_sentinel_episode(&episode) {
            return Err(HeraclitusError::Query(
                "append_sentinel_derived exige episódio derivado válido do Sentinel".into(),
            ));
        }
        // Auditoria recursiva 2026-10-03, iteração 2: a recusa da iteração 1
        // (índice de atributos com buraco → sem append idempotente) apanhava
        // também este caminho, e sob HERACLITUS_SKIP_VIEW_REPLAY o Sentinel
        // inteiro parava — o `worker_loop` repetia o mesmo LSN para sempre,
        // sem SecurityEvent, sinal, incidente, acção L4 nem checkpoint. Para o
        // Sentinel a recusa não compra nada: ele deduplica pelo seu próprio
        // estado, reconstruído do LOG no arranque (`passagem_de_ids`), não pelo
        // índice; e a regra dele é que perder uma observação é pior do que
        // emiti-la duas vezes. O índice continua a apanhar as chaves fora do
        // buraco e as desta sessão. O LOG_ONLY continua recusado, como antes.
        self.append_idempotent_validated(episode, idempotency_key, true)
            .map(|(lsn, _, _)| lsn)
    }

    /// Fronteira de append para o motor regulatório — a irmã de
    /// `append_sentinel_derived`. Auditoria 2026-09-05 (`grpc.rs:521`): as
    /// operações admin de compliance escreviam directo em `self.log`, e o
    /// episódio não passava por `index_applied` — invisível às views e ao
    /// índice de atributos até ao próximo arranque. Por aqui segue o caminho
    /// unificado (e, com replicação activa, o consenso).
    pub(crate) fn append_compliance_derived(
        &self,
        episode: Episode,
    ) -> Result<Lsn, HeraclitusError> {
        if !is_compliance_reserved(&episode) {
            return Err(HeraclitusError::Query(
                "append_compliance_derived exige episódio do domínio regulatório".into(),
            ));
        }
        self.append_internal(episode)
    }

    /// Hidratação capada para os caminhos que ainda pedem episódios ao
    /// índice (`attr_lookup`/`attr_range_lookup`). O planner do GQL já não
    /// passa por aqui: pede os LSNs e hidrata um a um até ao LIMIT.
    fn hidratar(&self, lsns: Vec<Lsn>) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        let mut out: Vec<(Lsn, Episode)> =
            Vec::with_capacity(lsns.len().min(heraclitus_query::backend::QUERY_SCAN_CAP));
        for l in lsns {
            if let Some(hit) = self.log.read(l)? {
                out.push(hit);
            }
            if out.len() > heraclitus_query::backend::QUERY_SCAN_CAP {
                return heraclitus_query::backend::complete_query_rows(out);
            }
        }
        Ok(out)
    }

    pub fn snapshot(&self) -> Lsn {
        self.log.head()
    }

    pub fn rebuild(&self, view: Option<&str>) -> Result<(), HeraclitusError> {
        self.invalidar_hvm();
        // `view rebuild` SEM nome reconstrói todas as views do LSN 0: é a
        // saída documentada de um arranque com o replay saltado, e é aí que as
        // views deixam de estar incompletas e voltam a poder ser persistidas
        // (auditoria 2026-09-05, A46/A50). Quem baixa a marca é o próprio
        // `ViewRegistry::rebuild` — um rebuild de UMA view só não a baixa,
        // porque as outras continuam vazias. O índice de atributos NÃO é tocado
        // por este caminho, por isso a bandeira dele fica como está (A47).
        //
        // Auditoria recursiva 2026-10-03, iteração 1 — barreira de indexação.
        // Um append em voo já está no log (o head cobre-o) mas ainda espera
        // pelo lock das views para o `index_applied`. Sem o lado exclusivo do
        // `index_gate`, o rebuild repunha as views, lia o head e aplicava esse
        // LSN; o append aplicava-o DEPOIS outra vez. A `ActivationStore` não é
        // idempotente (`touch` conta cada acesso): o acesso ficava duplicado,
        // inflava o ACT-R no recall e o checkpoint seguinte gravava-o.
        // Ao contrário do checkpoint, a barreira NÃO pode ser largada antes do
        // fim: o head é lido dentro do `ViewRegistry::rebuild`, e um append
        // que entrasse entre largar a barreira e essa leitura voltava a cair
        // na janela. Mesma ordem de locks que o `shred_effect`
        // (index_gate → views).
        let _indexacao = self.index_gate.write().unwrap();
        self.views.lock().unwrap().rebuild(&self.log, view)?;
        Ok(())
    }

    /// Dimensão do produto (H⊗S⊗E) EM VIGOR no índice vectorial, ou `None`
    /// enquanto nenhum embedding entrou.
    ///
    /// Auditoria 2026-09-05, vaga 2 (R60): existe para a ingestão poder
    /// recusar um embedding incomparável. O campo `vector` é privado, e a
    /// referência tem de ser esta — NUNCA a assinatura de `ProductMetric`,
    /// que é decorativa (default 32/8/8, que nenhum cliente real usa).
    pub fn embedding_layout(&self) -> Option<(usize, usize, usize)> {
        self.vector.read().unwrap().layout()
    }

    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({
            "head": self.log.head(),
            "storage_format": self.log.format().as_str(),
            "memtable": self.memtable.len(),
            "memtable_bytes_estimated": self.memtable.resident_bytes(),
            "index_memory": self.memoria_dos_indices(),
            // Contagens: leitura pura. Com `.write()` cada uma esperava pelo
            // checkpoint em curso, e era isso que punha o `/stats` a 44 s.
            "vector_indexed": self.vector.read().unwrap().len(),
            "text_indexed": self.text.read().unwrap().len(),
            "graph_nodes": self.graph.read().unwrap().len(),
            "tgraph_edges": self.tgraph.read().unwrap().edges.len(),
            "entity_keys": self.entity.read().unwrap().mappings.len(),
            "activation_tracked": self.activation.read().unwrap().len(),
            "views": self.views.lock().unwrap().view_names(),
            "storage_metrics": self.storage_metrics(),
        })
    }

    pub fn storage_metrics(&self) -> serde_json::Value {
        let AnyLog::V6(log) = self.log.as_ref() else {
            return serde_json::json!({
                "available": false,
                "reason": "HRKL v6 metrics require storage_format=v6"
            });
        };
        match log.metrics_snapshot() {
            Ok(m) => {
                let cold_range_reads = self
                    .cold_range_reads
                    .load(std::sync::atomic::Ordering::Relaxed);
                let cold_bytes_downloaded = self
                    .cold_bytes_downloaded
                    .load(std::sync::atomic::Ordering::Relaxed);
                serde_json::json!({
                "available": true,
                "hrkl_append_bytes_total": m.hrkl_append_bytes_total,
                "hrkl_raw_bytes": m.hrkl_raw_bytes,
                "hrkl_packed_bytes": m.hrkl_packed_bytes,
                "hrkl_compression_ratio": m.hrkl_compression_ratio,
                "hrkl_pack_queue_depth": m.hrkl_pack_queue_depth,
                "hrkl_pack_seconds": m.hrkl_pack_seconds,
                "hrkl_pack_throughput_bytes_sec": m.hrkl_pack_throughput_bytes_sec,
                "hrkl_blocks_total": m.hrkl_blocks_total,
                "hrkl_blocks_read": m.hrkl_blocks_read,
                "hrkl_blocks_pruned": m.hrkl_blocks_pruned,
                "hrkl_bytes_pruned": m.hrkl_bytes_pruned,
                "hrkl_decompressed_bytes": m.hrkl_decompressed_bytes,
                "hrki_hits": m.hrki_hits,
                "hrki_misses": m.hrki_misses,
                "hrki_rebuilds": m.hrki_rebuilds,
                "cold_range_reads": cold_range_reads,
                "cold_bytes_downloaded": cold_bytes_downloaded,
                "parquet_export_lag_lsn": m.parquet_export_lag_lsn,
                "canonical_verify_failures": m.canonical_verify_failures,
                "physical_crc_failures": m.physical_crc_failures,
                })
            }
            Err(error) => serde_json::json!({
                "available": false,
                "error": error.to_string(),
            }),
        }
    }

    /// Exposição Prometheus text format dos nomes normativos da §150.
    pub fn prometheus_metrics(&self) -> Result<String, HeraclitusError> {
        let AnyLog::V6(log) = self.log.as_ref() else {
            return Err(HeraclitusError::Config(
                "HRKL v6 metrics require storage_format=v6".into(),
            ));
        };
        let m = log.metrics_snapshot()?;
        let cold_range_reads = self
            .cold_range_reads
            .load(std::sync::atomic::Ordering::Relaxed);
        let cold_bytes_downloaded = self
            .cold_bytes_downloaded
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut texto = format!(
            concat!(
                "hrkl_append_bytes_total {}\n",
                "hrkl_raw_bytes {}\n",
                "hrkl_packed_bytes {}\n",
                "hrkl_compression_ratio {}\n",
                "hrkl_pack_queue_depth {}\n",
                "hrkl_pack_seconds {}\n",
                "hrkl_pack_throughput_bytes_sec {}\n",
                "hrkl_blocks_total {}\n",
                "hrkl_blocks_read {}\n",
                "hrkl_blocks_pruned {}\n",
                "hrkl_bytes_pruned {}\n",
                "hrkl_decompressed_bytes {}\n",
                "hrki_hits {}\n",
                "hrki_misses {}\n",
                "hrki_rebuilds {}\n",
                "cold_range_reads {}\n",
                "cold_bytes_downloaded {}\n",
                "parquet_export_lag_lsn {}\n",
                "canonical_verify_failures {}\n",
                "physical_crc_failures {}\n",
                "heraclitus_hlc_skew_ms {}\n",
                // 1 = um seal falhou a meio e só o arranque reconcilia; os
                // appends estão a ser recusados (`V6Log::degradado`).
                "hrkl_degraded {}\n"
            ),
            m.hrkl_append_bytes_total,
            m.hrkl_raw_bytes,
            m.hrkl_packed_bytes,
            m.hrkl_compression_ratio,
            m.hrkl_pack_queue_depth,
            m.hrkl_pack_seconds,
            m.hrkl_pack_throughput_bytes_sec,
            m.hrkl_blocks_total,
            m.hrkl_blocks_read,
            m.hrkl_blocks_pruned,
            m.hrkl_bytes_pruned,
            m.hrkl_decompressed_bytes,
            m.hrki_hits,
            m.hrki_misses,
            m.hrki_rebuilds,
            cold_range_reads,
            cold_bytes_downloaded,
            m.parquet_export_lag_lsn,
            m.canonical_verify_failures,
            m.physical_crc_failures,
            log.hlc_skew_ms(),
            u8::from(log.degradado().is_some()),
        );
        if let Some(memoria) = self.memoria_dos_indices() {
            texto.push_str(&memoria.prometheus());
        }
        Ok(texto)
    }

    /// Sela o segmento activo e descreve o que ficou fechado: a partir daqui
    /// cada LSN de `first_lsn..=last_lsn` tem prova de inclusão contra
    /// `logical_root`. `sealed: null` quando não havia registos por selar.
    pub fn selar_segmento(&self) -> Result<serde_json::Value, HeraclitusError> {
        let log = self.log.v6_arc().ok_or_else(|| {
            HeraclitusError::Config("a selagem por comando exige storage_format = v6".into())
        })?;
        let selado = log.selar_agora()?.map(|s| {
            serde_json::json!({
                "segment_id": s.segment_id,
                "first_lsn": s.first_lsn,
                "last_lsn": s.last_lsn,
                "records": s.record_count,
                "logical_root": heraclitus_log::v6::verify::hex32(&s.logical_root),
            })
        });
        Ok(serde_json::json!({ "sealed": selado }))
    }

    pub fn verify(&self) -> Result<serde_json::Value, HeraclitusError> {
        match self.log.as_ref() {
            AnyLog::Legacy(log) => {
                let r = log.verify_durable()?;
                Ok(serde_json::json!({
                    "format": "legacy",
                    "segments": r.segments,
                    "sealed": r.sealed,
                    "records": r.records,
                    "merkle_ok": r.merkle_ok,
                    // `verify_durable` devolve Err assim que a raiz não bate.
                    "ok": true,
                    "sem_raiz": r.sealed.saturating_sub(r.merkle_ok)
                }))
            }
            AnyLog::V6(log) => {
                let manifest = log.manifest();
                let reports = log.verify_sealed(heraclitus_log::v6::IntegrityLevel::Logical)?;
                let active_records = log.verify_active_tail()?;
                let sealed = manifest.segments_v2.len();
                Ok(serde_json::json!({
                    "format": "v6",
                    "segments": sealed,
                    "sealed": sealed,
                    "records": log.head(),
                    "merkle_ok": sealed,
                    "physical_generations_verified": reports.len(),
                    "active_tail_records": active_records,
                    "active_tail_crc_ok": true,
                    "scope": "sealed logical+physical; active framing+crc+payload",
                    "ok": true,
                    "sem_raiz": 0
                }))
            }
        }
    }

    /// `heraclitus_state()` — introspecção operacional num só JSON: head,
    /// segmentos (id/versão/selado/raiz Merkle) e watermarks das views. O que
    /// um operador precisa para diagnosticar um boot/replay sem ir a logs.
    pub fn state(&self) -> serde_json::Value {
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let segments: Vec<serde_json::Value> = match self.log.as_ref() {
            AnyLog::Legacy(log) => log
                .sealed_segments()
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "id": m.id,
                        "version": m.version,
                        "sealed": m.sealed,
                        "base_lsn": m.base_lsn,
                        "max_lsn": m.max_lsn,
                        "blake3_root": m.blake3_root.as_ref().map(hex),
                    })
                })
                .collect(),
            AnyLog::V6(log) => log
                .manifest()
                .segments_v2
                .iter()
                .map(|m| {
                    let active = m.active();
                    serde_json::json!({
                        "id": m.segment_id,
                        "version": 6,
                        "sealed": true,
                        "base_lsn": m.first_lsn,
                        "max_lsn": m.last_lsn,
                        "blake3_root": hex(&m.logical_root),
                        "active_generation": m.active_generation,
                        "physical_layout": active.map(|g| format!("{:?}", g.layout).to_ascii_lowercase()),
                        "physical_generations": m.generations.len(),
                    })
                })
                .collect(),
        };
        let mut views = self.views.lock().unwrap();
        let mut out = serde_json::json!({
            "head_lsn": self.log.head(),
            "storage_format": self.log.format().as_str(),
            "sealed_segments": segments,
            "views": {
                "watermarks": views.watermarks(),
                "min_watermark": views.min_watermark(),
            },
            "log_only": self.log_only,
        });
        // SPEC-015/021: com replicação ativa, expõe papel/líder/membros do nó —
        // o que um operador precisa para diagnosticar o cluster.
        if let Some(rep) = self.replication.get() {
            out["replication"] = rep.status();
        }
        out
    }

    /// `heraclitus_verify_segment(id)` — prova de integridade pontual.
    pub fn verify_segment(
        &self,
        id: heraclitus_core::SegmentId,
    ) -> Result<serde_json::Value, HeraclitusError> {
        let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        match self.log.as_ref() {
            AnyLog::Legacy(log) => match log.verify_segment(id)? {
                None => Ok(serde_json::json!({ "found": false, "id": id })),
                Some(r) => Ok(serde_json::json!({
                    "found": true,
                    "id": r.id,
                    "version": r.version,
                    "sealed": r.sealed,
                    "records": r.records,
                    "base_lsn": r.base_lsn,
                    "max_lsn": r.max_lsn,
                    "computed_root": hex(&r.computed_root),
                    "stored_root": r.stored_root.as_ref().map(hex),
                    "valid": r.valid,
                })),
            },
            AnyLog::V6(log) => {
                let Some(reports) =
                    log.verify_segment(id, heraclitus_log::v6::IntegrityLevel::Logical)?
                else {
                    return Ok(serde_json::json!({ "found": false, "id": id }));
                };
                let manifest = log.manifest();
                let desc = manifest
                    .segment(id)
                    .ok_or_else(|| HeraclitusError::Corruption {
                        context: "hrkl v6 verify".into(),
                        detail: format!(
                            "segmento {id} desapareceu do manifesto durante verificação"
                        ),
                    })?;
                let generations: Vec<_> = reports
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "layout": format!("{:?}", r.layout).to_ascii_lowercase(),
                            "records": r.record_count,
                            "blocks": r.block_count,
                            "physical_ok": r.physical_ok,
                            "logical_ok": r.logical_ok,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "found": true,
                    "id": id,
                    "version": 6,
                    "sealed": true,
                    "records": desc.record_count,
                    "base_lsn": desc.first_lsn,
                    "max_lsn": desc.last_lsn,
                    "computed_root": hex(&desc.logical_root),
                    "stored_root": hex(&desc.logical_root),
                    "valid": reports.iter().all(|r| r.is_ok()),
                    "generations": generations,
                }))
            }
        }
    }

    /// Two-stage recall (§3.8) over the real indexes + memtable merge.
    ///
    /// Devolve, por candidato e pela ordem final: `(id, lsn a publicar,
    /// episódio hidratado, score)`. O `Episode` é `None` quando a leitura
    /// falhou o filtro `e.id == cand.id` — o ramo de fallback, onde o `lsn`
    /// devolvido é o `cand.lsn` cru.
    ///
    /// Existe para os dois consumidores partilharem UMA leitura por candidato:
    /// o JSON de `/recall` e o `QueryBackend::recall` do GQL. Antes o segundo
    /// chamava o primeiro, deitava fora o JSON (incluindo uma cópia do
    /// `content` inteiro) e relia cada LSN do log — dois preads + CRC + decifra
    /// a mais por linha, num caminho de latência interactiva (auditoria
    /// 2026-09-05, A56).
    #[allow(clippy::type_complexity)]
    fn recall_hidratado(
        &self,
        text: &str,
        k: usize,
    ) -> Result<Vec<(heraclitus_core::EventId, Lsn, Option<Episode>, f32)>, HeraclitusError> {
        // Recência ACT-R: `now` TEM de estar na mesma unidade que os tempos de
        // acesso gravados pelo `ActivationStore` (`ts_hlc >> 16`, ms físicos) —
        // NÃO o LSN, senão todas as idades colapsavam a 1 e o decay de recência
        // morria (activation degenerava em frequência pura). Usa-se o ts do
        // evento mais recente como relógio (mesma codificação, determinístico).
        let now = self
            .log
            .read(self.log.head().saturating_sub(1))
            .ok()
            .flatten()
            .map(|(_, e)| e.ts_hlc >> 16)
            .unwrap_or(0);
        let txt_hits: Vec<_> = {
            let idx = self.text.read().unwrap();
            idx.search(text, heraclitus_retrieval::RECALL_N)
                .into_iter()
                .map(|h| (h.id, h.lsn, h.score))
                .collect()
        };
        let act_hits: Vec<_> = {
            let act = self.activation.read().unwrap();
            act.top_k(now, heraclitus_retrieval::RECALL_N)
                .into_iter()
                .map(|h| (h.id, h.score))
                .collect()
        };
        let mem_hits: Vec<_> = self
            .memtable
            .text_search(text, heraclitus_retrieval::RECALL_N)
            .into_iter()
            .map(|h| (h.id, h.lsn, h.score))
            .collect();

        let reranker = LinearReranker {
            head_lsn: self.log.head(),
            ..Default::default()
        };
        // Auditoria 2026-09-05, A10: a memtable entra como CANAL PRÓPRIO, não
        // como cauda do canal BM25.
        //
        // Antes concatenavam-se as duas listas (`mem_hits` seguido de
        // `txt_hits`) e entregava-se o resultado ao RRF como se fosse UM
        // ranking. Mas o RRF lê a POSIÇÃO como relevância dentro da lista: os
        // 200 hits da memtable ocupavam os ranks 0..199 e o TOPO do BM25
        // começava no rank 200 — pior do que o último hit da memtable. Com mais
        // de `RECALL_N` correspondências, o melhor documento do corpus por BM25
        // ficava em 201.º e era eliminado pelo `.take(RECALL_N)` ANTES de o
        // reranker o ver; quem decidia o corte era a contagem crua de
        // substrings da memtable (que nem fronteiras de token respeita).
        //
        // Como canais separados, o topo de cada um fica no topo, e um id
        // presente nos dois soma duas contribuições legítimas — o acordo entre
        // canais que o RRF existe para premiar. Os sinais do reranker não
        // mudam: o `retrieve` reconstrói `txt_by` na mesma ordem de precedência
        // (memtable primeiro, BM25 a sobrepor-se).
        let ranked = retrieve(
            text,
            RecallInputs {
                vector: Vec::new(), // no query embedding for raw text (no LLM in the engine)
                text: txt_hits,
                memtable_text: mem_hits,
                activation: act_hits,
            },
            &reranker,
            k,
        );

        // Hydrate rows from the log.
        let mut hidratados = Vec::with_capacity(ranked.len());
        for (cand, score) in ranked {
            // Candidato vindo SÓ do canal de ativação chega com lsn=0 (o canal
            // não transporta LSN) — a leitura em 0 falhava o filtro de id e a
            // linha saía sem conteúdo. Resolve-se o LSN real pelo índice de
            // grafo (id → lsn) antes de hidratar.
            let lsn = if cand.lsn == 0 {
                self.graph
                    .write()
                    .unwrap()
                    .lsn_of(&cand.id)
                    .unwrap_or(cand.lsn)
            } else {
                cand.lsn
            };
            match self.log.read(lsn)?.filter(|(_, e)| e.id == cand.id) {
                Some((lsn, ep)) => hidratados.push((cand.id, lsn, Some(ep), score)),
                // Ramo de fallback: publica-se `cand.lsn` (NÃO o resolvido) —
                // é o que a resposta pública sempre disse, e mudá-lo alteraria
                // o JSON de /recall e do gRPC.
                None => hidratados.push((cand.id, cand.lsn, None, score)),
            }
        }
        Ok(hidratados)
    }

    /// `/recall` (REST e gRPC): a projecção JSON de `recall_hidratado`.
    ///
    /// A hidratação vive lá em cima porque o caminho do GQL precisa dos
    /// `Episode` e não do JSON — antes chamava esta função, deitava fora tudo
    /// menos `lsn`/`score` e RELIA cada candidato do log (auditoria
    /// 2026-09-05, A56). Aqui não muda nada: mesmos bytes de saída.
    pub fn recall(&self, text: &str, k: usize) -> Result<serde_json::Value, HeraclitusError> {
        self.recall_visivel(text, k, &|_| true)
    }

    /// [`Self::recall`] só com os episódios que `ve` aceite.
    pub fn recall_visivel(
        &self,
        text: &str,
        k: usize,
        ve: &dyn Fn(&Episode) -> bool,
    ) -> Result<serde_json::Value, HeraclitusError> {
        let rows: Vec<serde_json::Value> = self
            .recall_hidratado(text, k.min(MAX_TOP_K))?
            .into_iter()
            .filter(|(_, _, episodio, _)| episodio.as_ref().is_none_or(ve))
            .map(|(id, lsn, episodio, score)| match episodio {
                Some(ep) => serde_json::json!({
                    "lsn": lsn,
                    "id": ep.id.to_string(),
                    "content": crate::rest::bytes_str(&ep.content),
                    "score": score,
                }),
                None => serde_json::json!({
                    "id": id.to_string(), "lsn": lsn, "score": score
                }),
            })
            .collect();
        Ok(serde_json::Value::Array(rows))
    }
}

/// Kinds cujos episódios o `AttrIndex::apply` consome SEM criar postings
/// gerais (`_kind`, `_agent`, atributos): hoje só `AgentEvidence`, que vive no
/// plano de evidência dedicado (SPEC-0085).
///
/// Auditoria recursiva 2026-10-03, iteração 1: o índice responde "não há" para
/// estes kinds sem nunca os ter visto; quem consulta por eles tem de recuar
/// para o varrimento do log. A comparação é insensível à capitalização porque
/// o pós-filtro de rótulo do planner também o é — um `agentevidence` casa com
/// os episódios `AgentEvidence`, que o índice não conhece.
fn kind_fora_do_indice_attr(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("AgentEvidence")
}

/// The engine IS the real `QueryBackend` for the GQL layer: HNSW for
/// NEAREST, two-stage for RECALL, graph index for PROVENANCE.
impl QueryBackend for Engine {
    fn kind_lookup_lsns(
        &self,
        label: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        if !heraclitus_index_attr::valor_indexavel(label) {
            return Ok(None);
        }
        // Auditoria recursiva 2026-10-03, iteração 1: o `AttrIndex::apply`
        // NUNCA indexa `AgentEvidence` sob `_kind` (SPEC-0085). Com outros
        // kinds no log o campo é conhecido, o rótulo não aparece em
        // `field_values` e devolvia-se `Some(vazio)` — o planner tomava-o como
        // resposta final e `MATCH (n:AgentEvidence)` dava zero linhas sobre
        // episódios que o varrimento devolve. A SPEC-0085 §5 manda recuar para
        // o log canónico quando o kind não está representado no índice geral.
        if kind_fora_do_indice_attr(label) {
            return Ok(None);
        }
        // Auditoria recursiva 2026-10-03, iteração 1: com o índice parcial o
        // `Some` seria tomado pelo planner como o conjunto COMPLETO de
        // candidatos e os matches do buraco desapareciam sem aviso.
        if self.attr_incompleto() {
            return Ok(None);
        }
        let idx = self.attr.read().unwrap();
        if !idx.conhece_campo("_kind") {
            return Ok(None);
        }
        let bound = as_of.unwrap_or_else(|| self.log.head());
        let mut lsns = Vec::new();
        for (kind, _) in idx.field_values("_kind") {
            if kind.eq_ignore_ascii_case(label) {
                lsns.extend(
                    idx.lookup("_kind", &kind)
                        .iter()
                        .copied()
                        .filter(|lsn| *lsn < bound),
                );
            }
        }
        lsns.sort_unstable();
        lsns.dedup();
        Ok(Some(lsns))
    }
    fn scan(&self, as_of: Option<Lsn>) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        // R9: capado como o LogBackend de referência — um scan sem teto
        // materializava o log inteiro num Vec (OOM em logs grandes).
        heraclitus_query::backend::complete_query_rows(self.log.scan_capped(
            0,
            as_of.unwrap_or(u64::MAX),
            heraclitus_query::backend::QUERY_SCAN_CAP + 1,
        )?)
    }

    /// Snapshot do grafo temporal materializado (a view incremental, sem replay).
    fn graph(&self) -> Result<TemporalGraph, HeraclitusError> {
        Ok(self.tgraph.read().unwrap().clone())
    }

    fn scan_range(&self, from: Lsn, to: Lsn) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
        // Windowed + capped: segment pruning makes a time slice cheap, and the
        // QUERY_SCAN_CAP keeps a broad scan from exhausting memory (§query guard).
        heraclitus_query::backend::complete_query_rows(self.log.scan_capped(
            from,
            to,
            heraclitus_query::backend::QUERY_SCAN_CAP + 1,
        )?)
    }

    fn scan_builtin_eq(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<PrunedScanResult>, HeraclitusError> {
        let bound = as_of.unwrap_or_else(|| self.log.head());
        self.log
            .scan_builtin_eq_capped(
                field,
                value,
                0,
                bound,
                heraclitus_query::backend::QUERY_SCAN_CAP + 1,
            )
            .map(|result| {
                result.and_then(|(mut rows, stats)| {
                    if rows.len() > heraclitus_query::backend::QUERY_SCAN_CAP {
                        return None;
                    }
                    rows.retain(|(lsn, _)| *lsn < bound);
                    Some(PrunedScanResult {
                        rows,
                        stats: Some(stats),
                    })
                })
            })
    }

    fn attr_lookup(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<(Lsn, Episode)>>, HeraclitusError> {
        let Some(lsns) = self.attr_lookup_lsns(field, value, as_of)? else {
            return Ok(None);
        };
        self.hidratar(lsns).map(Some)
    }

    fn attr_lookup_lsns(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        // `None` = "o índice não pode responder a isto; varre o log". Um
        // valor que o índice nunca indexou (SKIP_VALUES como `sim`/`true`/`0`,
        // ou texto acima de MAX_VALUE_LEN) daria aqui um resultado VAZIO
        // indistinguível de "não há matches" — e o planner tomava esse vazio
        // como resposta final, devolvendo zero linhas sobre dados existentes.
        // Recuar para o varrimento é a resposta certa; o pós-filtro do planner
        // faz o resto.
        if value != value.trim() || !heraclitus_index_attr::valor_indexavel(value) {
            return Ok(None);
        }
        // Auditoria recursiva 2026-10-03, iteração 1: `WHERE n.kind =
        // "AgentEvidence"` chega aqui como `_kind` (pseudo-atributo do
        // planner) e tinha o mesmo `Some(vazio)` do `kind_lookup_lsns` — o
        // kind nunca entra no índice geral. Varre-se o log.
        if field == "_kind" && kind_fora_do_indice_attr(value) {
            return Ok(None);
        }
        // Auditoria recursiva 2026-10-03, iteração 1: "não conheço" pelo lado
        // da COMPLETUDE — um índice com buraco não pode dar resposta final.
        if self.attr_incompleto() {
            return Ok(None);
        }
        // Só os LSNs: a hidratação fica no planner, que a pára ao encher o
        // LIMIT (auditoria 2026-09-05 — antes lia-se TODO o posting, até
        // QUERY_SCAN_CAP episódios, para devolver 10).
        let mut lsns: Vec<Lsn> = {
            let idx = self.attr.read().unwrap();
            // A mesma regra pelo lado do CAMPO (auditoria 2026-09-05, A49):
            // `apply` só indexa `_agent`, `_kind` e as chaves de `event.attrs`
            // — nunca campos do ENVELOPE. Mas o pós-filtro do planner serve
            // `ts_hlc` do envelope, portanto o hint chega aqui e o `lookup`
            // devolvia vazio por o dicionário nunca ter visto o campo. Um
            // "não conheço" a fazer-se passar por "não há" faz a query
            // responder ZERO linhas sobre dados que estão no log. É a guarda
            // que o LogBackend de referência já tinha.
            if !idx.conhece_campo(field) {
                return Ok(None);
            }
            idx.lookup(field, value).to_vec()
        };
        if let Some(bound) = as_of {
            lsns.retain(|l| *l < bound);
        }
        lsns.sort_unstable();
        Ok(Some(lsns))
    }

    fn read_lsn(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, HeraclitusError> {
        // O(1) via o índice de offset por-LSN do log (seek directo).
        self.log.read(lsn)
    }

    /// `agent_id = x` pelo índice de atributos (v8): `_agent` cobre todos os
    /// eventos excepto `AgentEvidence` e frames H-VM; `_agent_ev` cobre os
    /// `AgentEvidence`. Os frames H-VM são todos do agente `hvm` e não passam
    /// pelo índice, por isso esse valor varre. Um índice com buraco
    /// (`attr_incompleto`) também.
    fn builtin_eq_lsns(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        if field != "agent_id" || value == vm_bridge::HVM_AGENT || self.attr_incompleto() {
            return Ok(None);
        }
        let Some(mut lsns) = self.attr.read().unwrap().lsns_do_agente(value) else {
            return Ok(None);
        };
        let bound = as_of.unwrap_or_else(|| self.log.head());
        lsns.retain(|l| *l < bound);
        Ok(Some(lsns))
    }

    /// Os vetores do HNSW são o embedding que a view recebeu de cada episódio,
    /// sem projecção (`VectorIndex::apply`). O que não passa pela view — frames
    /// H-VM, `AgentEvidence`, um `EventId` repetido, um append ainda entre o
    /// log e as views — simplesmente falta na lista, e o planner lê-o do log.
    /// Em LOG_ONLY as views não recebem nada: a lista seria toda buracos.
    fn resident_vector_keys(
        &self,
        from: Lsn,
        to: Lsn,
        key: &dyn Fn(&ProductPoint) -> Option<f64>,
    ) -> Result<Option<heraclitus_query::backend::ResidentVectorKeys>, HeraclitusError> {
        if self.log_only {
            return Ok(None);
        }
        let idx = self.vector.read().unwrap();
        let mut out = Vec::with_capacity(idx.len().min(to.saturating_sub(from) as usize));
        idx.for_each_point_in(from, to, |lsn, ponto| out.push((lsn, key(ponto))));
        Ok(Some(out))
    }

    /// Range numérico (C1.6): resolvido pelo BTreeMap ordenado do índice de
    /// atributos — `WHERE n.valor > x AND n.valor < y` vira `range()` +
    /// hidratação O(1)/LSN, sem scan do log.
    fn attr_range_lookup(
        &self,
        field: &str,
        min: Option<(f64, bool)>,
        max: Option<(f64, bool)>,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<(Lsn, Episode)>>, HeraclitusError> {
        let Some(lsns) = self.attr_range_lookup_lsns(field, min, max, as_of)? else {
            return Ok(None);
        };
        self.hidratar(lsns).map(Some)
    }

    fn attr_range_lookup_lsns(
        &self,
        field: &str,
        min: Option<(f64, bool)>,
        max: Option<(f64, bool)>,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        use std::ops::Bound;
        let to_bound = |b: Option<(f64, bool)>| match b {
            None => Bound::Unbounded,
            Some((v, true)) => Bound::Included(v),
            Some((v, false)) => Bound::Excluded(v),
        };
        // Os valores numéricos em SKIP_VALUES (`0`, `-1`) NUNCA entram no índice
        // ordenado. Um intervalo que os abranja perderia esses episódios em
        // silêncio — a mesma falha do `attr_lookup`, pelo lado do range. Se o
        // intervalo pedido puder conter um valor ignorado, o índice não pode
        // responder: recua-se para o varrimento.
        let inclui = |x: f64| {
            let acima = match min {
                None => true,
                Some((v, true)) => x >= v,
                Some((v, false)) => x > v,
            };
            let abaixo = match max {
                None => true,
                Some((v, true)) => x <= v,
                Some((v, false)) => x < v,
            };
            acima && abaixo
        };
        if [0.0f64, -1.0].iter().any(|x| inclui(*x)) {
            return Ok(None);
        }
        // Auditoria recursiva 2026-10-03, iteração 1: idem `attr_lookup_lsns`.
        if self.attr_incompleto() {
            return Ok(None);
        }
        let mut lsns: Vec<Lsn> = {
            let idx = self.attr.read().unwrap();
            // Auditoria 2026-09-05, A48 — a irmã da guarda do `attr_lookup`,
            // pelo lado do intervalo. `lookup_range` também devolve vazio
            // quando o dicionário não conhece o campo, e um `ts_hlc > x` (que
            // nem cai no guard dos SKIP_VALUES `0`/`-1`) saía daqui como
            // `Some(vazio)` autoritativo: zero linhas para o predicado mais
            // natural que existe num banco de eventos, uma janela temporal.
            if !idx.conhece_campo(field) {
                return Ok(None);
            }
            idx.lookup_range(field, to_bound(min), to_bound(max))
        };
        if let Some(bound) = as_of {
            lsns.retain(|l| *l < bound);
        }
        Ok(Some(lsns))
    }

    fn head(&self) -> Result<Lsn, HeraclitusError> {
        // Views apply synchronously on append, so the log head is the
        // consistency point the engine can serve.
        Ok(self.log.head())
    }

    fn recall(
        &self,
        text: &str,
        k: usize,
        as_of: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
        // Audit #10: AS OF is honored by post-filtering on LSN (the indexes
        // are head-versioned in v0; a versioned-index time travel is the
        // planned upgrade). Over-fetch to compensate for filtered rows.
        //
        // Conferência de 2026-10-02 (falta_fazer.md:101): o over-fetch era
        // FIXO (k*4). Com mais de 3/4 dos candidatos depois do AS OF a
        // resposta saía com menos de `k` linhas sem aviso, embora houvesse
        // candidatos válidos mais abaixo no ranking. Agora o fetch cresce até
        // haver `k` sobreviventes ou a fonte deixar de devolver mais.
        let k = k.min(MAX_TOP_K);
        let mut fetch = if as_of.is_some() {
            k.saturating_mul(4)
        } else {
            k
        };
        loop {
            // Auditoria 2026-09-05, A56: usa-se o `Episode` que a hidratação
            // já trouxe, em vez de reler o mesmo LSN do log — mesmo ranking,
            // mesmos scores, mesma resolução de `lsn == 0` pelo índice de
            // grafo e mesmo filtro de id.
            let candidatos = self.recall_hidratado(text, fetch)?;
            let devolvidos = candidatos.len();
            let mut out = Vec::new();
            for (_id, lsn, episodio, score) in candidatos {
                if let Some(bound) = as_of {
                    if lsn >= bound {
                        continue;
                    }
                }
                match episodio {
                    Some(ep) => out.push((lsn, ep, score)),
                    // Ramo de fallback preservado tal e qual, incluindo a
                    // leitura SEM filtro de id: aqui o `lsn` é o `cand.lsn`
                    // cru, que pode ser 0 e devolver outro episódio.
                    None => {
                        if let Some((l, e)) = self.log.read(lsn)? {
                            out.push((l, e, score));
                        }
                    }
                }
            }
            let esgotado = devolvidos < fetch || fetch >= MAX_TOP_K.saturating_mul(4);
            if as_of.is_none() || out.len() >= k || esgotado {
                out.truncate(k);
                return Ok(out);
            }
            fetch = fetch.saturating_mul(4).min(MAX_TOP_K.saturating_mul(4));
        }
    }

    fn nearest(
        &self,
        vector: &[f32],
        k: usize,
        as_of: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
        let dims = {
            // Interpret the raw vector as the hyperbolic component (v0).
            let mut hyp = vector.to_vec();
            heraclitus_manifold::project_to_ball(&mut hyp);
            ProductPoint {
                hyp,
                sph: vec![],
                euc: vec![],
            }
        };
        // Audit #10: honor AS OF via LSN post-filter (over-fetch first).
        //
        // Conferência de 2026-10-02:
        // - `k` vinha do GQL sem tecto (u32): `NEAREST k=4000000000` pedia ao
        //   HNSW um `ef` desse tamanho e hidratava o índice inteiro do log;
        // - o over-fetch fixo (k*4) devolvia menos de `k` linhas em silêncio
        //   quando o AS OF filtrava mais de 3/4 dos candidatos — agora cresce
        //   até haver `k` sobreviventes ou o índice se esgotar;
        // - cada sobrevivente era lido do log ANTES do corte em `k`: com o
        //   fetch alargado isso seriam até 4k leituras para devolver k. Agora
        //   ordena-se e corta-se pelos LSN/distâncias e só os `k` finais são
        //   hidratados. A deduplicação com a memtable passa a ser por LSN (o
        //   mesmo evento tem o mesmo LSN nas duas fontes), sem ler nada.
        let k = k.min(MAX_TOP_K);
        if k == 0 {
            return Ok(Vec::new());
        }
        let in_snapshot = |lsn: Lsn| as_of.map(|b| lsn < b).unwrap_or(true);
        let indexados = self.vector.read().unwrap().len();
        let mut fetch = if as_of.is_some() {
            k.saturating_mul(4)
        } else {
            k
        };
        let mut candidatos: Vec<(Lsn, f32)>;
        loop {
            let hits = self
                .vector
                .read()
                .unwrap()
                .search_as_of(&dims, fetch, 128, None, as_of);
            let devolvidos = hits.len();
            candidatos = hits
                .into_iter()
                .filter(|h| in_snapshot(h.lsn))
                .map(|h| (h.lsn, h.dist))
                .collect();
            let esgotado = devolvidos < fetch || fetch >= indexados;
            if as_of.is_none() || candidatos.len() >= k || esgotado {
                break;
            }
            fetch = fetch.saturating_mul(4).min(indexados.max(k));
        }
        // Merge the memtable tail (exact) for read-your-own-writes.
        let mem = self.memtable.knn(&self.metric, &dims, fetch);
        let visibility = self.vector.read().unwrap();
        for m in mem
            .into_iter()
            .filter(|m| in_snapshot(m.lsn) && visibility.event_visible_at(&m.id, as_of))
        {
            if !candidatos.iter().any(|(lsn, _)| *lsn == m.lsn) {
                candidatos.push((m.lsn, m.score));
            }
        }
        drop(visibility);
        candidatos.sort_by(|a, b| a.1.total_cmp(&b.1));
        let mut out = Vec::with_capacity(k.min(candidatos.len()));
        for (lsn, dist) in candidatos {
            if out.len() == k {
                break;
            }
            if let Some((l, e)) = self.log.read(lsn)? {
                out.push((l, e, dist));
            }
        }
        Ok(out)
    }

    fn read_event(
        &self,
        id: &str,
    ) -> Result<heraclitus_query::backend::EventLookup, HeraclitusError> {
        use heraclitus_query::backend::EventLookup;
        // Índice parcial (replay saltado, LOG_ONLY): a ausência não diz nada.
        if self.attr_incompleto() {
            return Ok(EventLookup::Unknown);
        }
        let Ok(id) = id.parse::<heraclitus_core::EventId>() else {
            return Ok(EventLookup::Absent);
        };
        let lsn = self.graph.read().unwrap().lsn_of(&id);
        Ok(match lsn {
            Some(lsn) => match self.log.read(lsn)? {
                Some((lsn, e)) => EventLookup::Found(lsn, Box::new(e)),
                None => EventLookup::Absent,
            },
            None => EventLookup::Absent,
        })
    }

    fn provenance(&self, id: &str) -> Result<Vec<String>, HeraclitusError> {
        let parsed: Result<heraclitus_core::EventId, _> = id.parse();
        match parsed {
            Ok(eid) => Ok(self
                .graph
                .write()
                .unwrap()
                .parents(&eid)
                .into_iter()
                .map(|p| p.to_string())
                .collect()),
            Err(_) => Ok(Vec::new()),
        }
    }

    fn lsn_for_timestamp(&self, ts_ms: u64) -> Result<Lsn, HeraclitusError> {
        // R9: busca binária sobre o ts monotónico por LSN (o mesmo algoritmo do
        // LogBackend de referência) — a versão anterior fazia scan(0, MAX) e
        // materializava o log INTEIRO em RAM a cada AS OF TIMESTAMP.
        let head = self.log.head();
        let mut low = 0;
        let mut high = head;
        let mut ans = head;
        while low <= high {
            let mid = low + (high - low) / 2;
            match self.log.read(mid)? {
                Some((_, e)) => {
                    if (e.ts_hlc >> 16) > ts_ms {
                        ans = mid;
                        if mid == 0 {
                            break;
                        }
                        high = mid - 1;
                    } else {
                        low = mid + 1;
                    }
                }
                None => {
                    if mid == 0 {
                        break;
                    }
                    high = mid - 1;
                }
            }
        }
        Ok(ans)
    }

    fn neighbors(
        &self,
        node: &str,
        etype: Option<&str>,
        as_of: Option<Lsn>,
        min_confidence: f32,
    ) -> Result<Vec<NeighborRow>, HeraclitusError> {
        // Real path: read the incrementally-maintained view (no replay). The
        // M8 gate is that this matches `LogBackend`'s from-scratch replay.
        let g = self.tgraph.read().unwrap();
        Ok(neighbors_of(&g, node, etype, as_of, min_confidence))
    }

    fn traverse(
        &self,
        start: &str,
        max_depth: usize,
        as_of: Option<Lsn>,
        min_confidence: f32,
    ) -> Result<Vec<(String, usize)>, HeraclitusError> {
        let g = self.tgraph.read().unwrap();
        Ok(traverse_of(&g, start, max_depth, as_of, min_confidence))
    }

    fn match_edges(
        &self,
        src: Option<&str>,
        etype: Option<&str>,
        dst: Option<&str>,
        as_of: Option<Lsn>,
    ) -> Result<Vec<EdgeRow>, HeraclitusError> {
        let g = self.tgraph.read().unwrap();
        Ok(match_edges_of(&g, src, etype, dst, as_of))
    }

    fn edge_hypotheses(
        &self,
        from: &str,
        to: &str,
        etype: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<EdgeHypotheses>, HeraclitusError> {
        Ok(hypotheses_of(
            &self.tgraph.read().unwrap(),
            from,
            to,
            etype,
            as_of,
        ))
    }

    fn community(
        &self,
        node: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<CommunityResult>, HeraclitusError> {
        Ok(community_of(&self.tgraph.read().unwrap(), node, as_of))
    }

    fn community_leiden(
        &self,
        node: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<CommunityResult>, HeraclitusError> {
        Ok(heraclitus_query::backend::community_leiden_of(
            &self.tgraph.read().unwrap(),
            node,
            as_of,
        ))
    }

    fn node_metrics(
        &self,
        node: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<MetricsResult>, HeraclitusError> {
        Ok(node_metrics_of(&self.tgraph.read().unwrap(), node, as_of))
    }

    fn resolve_entity(
        &self,
        key: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<String>, HeraclitusError> {
        let er = self.entity.write().unwrap();
        Ok(resolve_of(&er, key, as_of))
    }

    fn entity_cluster(
        &self,
        entity_id: &str,
        as_of: Option<Lsn>,
    ) -> Result<Vec<String>, HeraclitusError> {
        let er = self.entity.write().unwrap();
        Ok(cluster_of(&er, entity_id, as_of))
    }

    fn append(
        &self,
        label: Option<&str>,
        props: &[(String, GqlValue)],
    ) -> Result<Lsn, HeraclitusError> {
        // GQL `CREATE` e `DECIDE`: escritas de cliente.
        self.verificar_teto_de_memoria()?;
        let kind = match label {
            Some(l) if l.eq_ignore_ascii_case("action") => EventKind::Action,
            Some(l) if l.eq_ignore_ascii_case("message") => EventKind::Message,
            Some(l) if l.eq_ignore_ascii_case("observation") => EventKind::Observation,
            Some(l) => EventKind::Custom(l.to_string()),
            None => EventKind::Observation,
        };
        let mut attrs = HashMap::new();
        for (k, v) in props {
            attrs.insert(k.clone(), v.as_text());
        }
        let mut e = Episode::new("gql", kind, Vec::new());
        e.attrs = attrs.into_iter().collect();
        Engine::append(self, e)
    }
}

impl heraclitus_sentinel::DerivedEventSink for Engine {
    fn append(&self, episode: Episode, idempotency_key: &str) -> Result<Lsn, HeraclitusError> {
        self.append_sentinel_derived(episode, idempotency_key)
    }
}

impl heraclitus_compliance::ComplianceSink for Engine {
    fn append_compliance(&self, episode: Episode) -> Result<Lsn, HeraclitusError> {
        self.append_compliance_derived(episode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::FsyncPolicy;
    use heraclitus_query::backend::{replay_graph, LogBackend};

    /// Auditoria 2026-09-05 (`grpc.rs:521`, CONFIRMADO): as escritas do RPC
    /// admin de compliance iam directas ao log, sem `index_applied`. Um
    /// `LegalHold` acabado de colocar não existia para o índice `_kind` até ao
    /// próximo arranque — e o planner tomava o `Some(vazio)` do índice como
    /// resposta final: zero linhas sobre um episódio que ESTÁ no log.
    #[test]
    fn escrita_de_compliance_via_rpc_fica_visivel_ao_indice_sem_reiniciar() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let (ok, msg) = crate::grpc::legal_hold_op(
            &engine,
            "legal-hold-place",
            r#"{"hold_id":"h1","lsn_start":0,"lsn_end":10,
                "authority":"tribunal","reason":"prova"}"#,
        );
        assert!(ok, "{msg}");
        assert_eq!(engine.head(), 1, "o hold está no log");

        // O caminho do índice de atributos (`n.kind` → `_kind`), SEM reiniciar.
        let v = heraclitus_query::execute(
            "MATCH (n) WHERE n.kind = \"LegalHold\" RETURN n",
            engine.as_ref(),
        )
        .unwrap();
        assert_eq!(
            v.as_array().map(|a| a.len()),
            Some(1),
            "o índice `_kind` tem de ver o hold sem reiniciar: {v}"
        );
        // E por rótulo.
        let v = heraclitus_query::execute("MATCH (n:LegalHold) RETURN n", engine.as_ref()).unwrap();
        assert_eq!(v.as_array().map(|a| a.len()), Some(1), "{v}");
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: um `agent_id` acima de 80
    /// bytes (o formato `titular:hmac-sha256:<64 hex>` tem 84) não entra no
    /// índice `_agent`, e `titular` respondia 0 eventos com `indexado: true` —
    /// "não temos nada sobre si" para quem tem dados no log.
    #[test]
    fn titular_com_id_fora_do_indice_conta_os_eventos_do_log() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        // Outra fonte, de id curto: põe `agentes_indexados > 0`.
        engine
            .append(Episode::new("ana", EventKind::Observation, b"x".to_vec()))
            .unwrap();
        let longo = format!("titular:hmac-sha256:{}", "ab".repeat(32));
        assert!(longo.len() > 80, "montagem: o id tem de exceder o limite");
        for i in 0..3 {
            engine
                .append(Episode::new(
                    longo.as_str(),
                    EventKind::Custom("Consulta".into()),
                    format!("registo {i}").into_bytes(),
                ))
                .unwrap();
        }
        // Mesmo titular com espaço à volta: é OUTRO agent_id e não conta.
        engine
            .append(Episode::new(
                format!(" {longo}").as_str(),
                EventKind::Observation,
                b"y".to_vec(),
            ))
            .unwrap();

        let t = engine.titular(&longo, 10);
        assert_eq!(t["eventos"], 3, "titular com id longo: {t}");
        assert_eq!(t["tipos"]["Consulta"], 3, "{t}");
        assert_eq!(t["indexado"], true, "{t}");
        assert_eq!(t["amostra"].as_array().map(|a| a.len()), Some(3), "{t}");

        let f = engine.fonte_detalhe(&longo, 10);
        assert_eq!(f["eventos"], 3, "fonte_detalhe com id longo: {f}");

        // O caminho do índice continua a servir os ids curtos.
        let curto = engine.titular("ana", 10);
        assert_eq!(curto["eventos"], 1, "{curto}");
        assert_eq!(curto["via_varrimento"], false, "{curto}");
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: `AgentEvidence` nunca entra
    /// no índice `_kind` (SPEC-0085), mas com outros kinds no log o campo é
    /// conhecido e `kind_lookup_lsns` devolvia `Some(vazio)` — o rótulo dava
    /// zero linhas enquanto o varrimento devolvia as evidências.
    #[test]
    fn rotulo_agent_evidence_recua_para_o_varrimento() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        engine
            .append(Episode::new(
                "app",
                EventKind::Custom("Nota".into()),
                b"n".to_vec(),
            ))
            .unwrap();
        for i in 0..2 {
            engine
                .append(Episode::new(
                    "agente",
                    EventKind::Custom("AgentEvidence".into()),
                    format!("ev-{i}").into_bytes(),
                ))
                .unwrap();
        }
        let todas = heraclitus_query::execute("MATCH (n) RETURN n", &engine).unwrap();
        assert_eq!(todas.as_array().map(|a| a.len()), Some(3), "{todas}");
        for gql in [
            "MATCH (n:AgentEvidence) RETURN n",
            "MATCH (n:agentevidence) RETURN n",
            "MATCH (n) WHERE n.kind = \"AgentEvidence\" RETURN n",
        ] {
            let v = heraclitus_query::execute(gql, &engine).unwrap();
            assert_eq!(v.as_array().map(|a| a.len()), Some(2), "{gql}: {v}");
        }
        // O índice continua a servir os kinds que indexa.
        let v = heraclitus_query::execute("MATCH (n:Nota) RETURN n", &engine).unwrap();
        assert_eq!(v.as_array().map(|a| a.len()), Some(1), "{v}");
    }

    /// Auditoria 2026-09-05 (LIMIT não empurrado): o índice devolve LSNs sem
    /// hidratar e a leitura pontual é O(1); `attr_lookup` continua a ser
    /// exactamente a hidratação desses LSNs.
    #[test]
    fn attr_lookup_lsns_e_read_lsn_batem_com_attr_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for cor in ["azul", "azul", "verde", "azul"] {
            let mut e = Episode::new("a", EventKind::Observation, cor.as_bytes().to_vec());
            e.attrs.insert("cor".into(), cor.into());
            engine.append(e).unwrap();
        }
        let lsns = engine
            .attr_lookup_lsns("cor", "azul", None)
            .unwrap()
            .unwrap();
        assert_eq!(lsns, vec![0, 1, 3]);
        let hidratados = engine.attr_lookup("cor", "azul", None).unwrap().unwrap();
        assert_eq!(
            hidratados.iter().map(|(l, _)| *l).collect::<Vec<_>>(),
            lsns,
            "attr_lookup é a hidratação de attr_lookup_lsns"
        );
        // AS OF corta pelo LSN, e a leitura pontual devolve o episódio certo.
        assert_eq!(
            engine
                .attr_lookup_lsns("cor", "azul", Some(2))
                .unwrap()
                .unwrap(),
            vec![0, 1]
        );
        let (l, e) = engine.read_lsn(3).unwrap().unwrap();
        assert_eq!((l, e.content.as_slice()), (3, b"azul".as_slice()));
        assert!(engine.read_lsn(99).unwrap().is_none());
        // Valor que o índice nunca indexa (SKIP_VALUES): o índice não responde.
        assert!(engine.attr_lookup_lsns("cor", "0", None).unwrap().is_none());
    }

    /// Appends a provenance chain a←b←c plus a distilled fact f from {a,b}
    /// through the engine (which maintains the tgraph view incrementally).
    fn seed_chain(engine: &Engine) -> [String; 4] {
        let mut a = Episode::new("ag", EventKind::Observation, b"a".to_vec());
        a.attrs.insert("edge_type".into(), "socio_de".into());
        let mut b = Episode::new("ag", EventKind::Observation, b"b".to_vec());
        b.attrs.insert("edge_type".into(), "pagou".into());
        b.parents.push(a.id);
        let mut c = Episode::new("ag", EventKind::Observation, b"c".to_vec());
        c.parents.push(b.id);
        let mut f = Episode::new("distill", EventKind::FactDerived, b"f".to_vec());
        f.attrs.insert("edge_type".into(), "similar_a".into());
        f.parents.push(a.id);
        f.parents.push(b.id);
        let ids = [
            a.id.to_string(),
            b.id.to_string(),
            c.id.to_string(),
            f.id.to_string(),
        ];
        for e in [a, b, c, f] {
            engine.append(e).unwrap();
        }
        ids
    }
    #[test]
    fn idempotency_binds_causal_parents_and_rejects_journal_forgery() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let mut first = Episode::new("agent", EventKind::Observation, b"same".to_vec());
        first.parents.push(heraclitus_core::EventId::new());
        engine
            .append_idempotent(first.clone(), "causal-retry")
            .unwrap();
        assert!(
            engine
                .append_idempotent(first.clone(), "causal-retry")
                .unwrap()
                .1
        );
        first.parents.clear();
        assert!(matches!(
            engine.append_idempotent(first, "causal-retry"),
            Err(HeraclitusError::IdempotencyConflict { .. })
        ));
        assert!(engine
            .append(Episode::new(
                "heraclitus-admin",
                EventKind::Custom("AdminIntent".into()),
                b"{}".to_vec()
            ))
            .is_err());
        assert!(engine
            .append_idempotent(
                Episode::new(
                    "forged",
                    EventKind::Custom("AdminResult".into()),
                    b"{}".to_vec()
                ),
                "forged"
            )
            .is_err());
    }

    fn engine_in(dir: &std::path::Path) -> Engine {
        let cfg = HeraclitusConfig {
            data_dir: dir.to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        Engine::open(&cfg).unwrap()
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: `titular_acessos` parava
    /// nas `limite` menções MAIS ANTIGAS e respondia sem marca de corte — as
    /// consultas de rotina enchiam o teto e o acesso posterior de um intruso
    /// nunca aparecia no relatório LGPD art. 18.
    #[test]
    fn acessos_do_titular_mostram_os_mais_recentes_e_marcam_o_corte() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            audit_queries: true,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for _ in 0..5 {
            engine
                .audit_query("REST GET /titular/maria-x", true, "auditora")
                .unwrap();
        }
        engine
            .audit_query("REST GET /titular/maria-x", true, "intruso")
            .unwrap();

        let r = engine.titular_acessos("maria-x", 3);
        let lista = r["acessos"].as_array().unwrap();
        assert_eq!(lista.len(), 3, "{r}");
        assert_eq!(
            lista.last().unwrap()["principal"],
            "intruso",
            "o acesso mais recente tem de constar: {r}"
        );
        assert_eq!(r["total"], 6, "{r}");
        assert_eq!(r["truncado"], true, "o corte tem de ser explícito: {r}");
        // Ordem por LSN preservada dentro da janela.
        let lsns: Vec<u64> = lista.iter().map(|a| a["lsn"].as_u64().unwrap()).collect();
        assert!(lsns.windows(2).all(|w| w[0] < w[1]), "{r}");

        // Sem corte: lista completa e `truncado: false`.
        let r = engine.titular_acessos("maria-x", 100);
        assert_eq!(r["acessos"].as_array().unwrap().len(), 6, "{r}");
        assert_eq!(r["truncado"], false, "{r}");
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: um Writer escrevia um
    /// `AuditAdmin` forjado (Append ou `CREATE` em GQL) e o relatório LGPD do
    /// titular mostrava um crypto-shred por um "dpo" que nunca aconteceu.
    #[test]
    fn auditoria_nao_se_forja_pelo_append_externo() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            audit_admin: true,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();

        let forjado = |agente: &str, kind: &str| {
            let mut e = Episode::new(
                agente,
                EventKind::Custom(kind.into()),
                b"shred:titular-123".to_vec(),
            );
            e.attrs.insert("audit".into(), "admin".into());
            e.attrs.insert("principal".into(), "dpo".into());
            e.attrs
                .insert("operation".into(), "shred:titular-123".into());
            e.attrs.insert("ok".into(), "true".into());
            e
        };
        // Os três caminhos externos: append, append idempotente e a
        // validação prévia do AppendBatch.
        assert!(engine.append(forjado("attacker", "AuditAdmin")).is_err());
        assert!(engine.append(forjado("attacker", "AuditQuery")).is_err());
        assert!(engine
            .append_idempotent(forjado("attacker", "AuditAdmin"), "forja-1")
            .is_err());
        assert!(engine
            .validar_append(&forjado("attacker", "AuditAdmin"), "")
            .is_err());
        // O agente dedicado também não se personifica.
        assert!(engine
            .append(forjado("heraclitus-audit", "Observacao"))
            .is_err());

        // GQL CREATE vai pelo mesmo `Engine::append`.
        let gql = r#"CREATE (n:AuditAdmin {audit: "admin", principal: "dpo", operation: "shred:titular-123", ok: "true"})"#;
        assert!(heraclitus_query::execute(gql, &engine).is_err());

        // O atributo `audit` continua livre para dados de clientes, mas num
        // kind qualquer já não conta como prova de acesso.
        assert!(engine.append(forjado("attacker", "Observacao")).is_ok());
        let r = engine.titular_acessos("titular-123", 100);
        assert_eq!(r["total"], 0, "nenhuma auditoria forjada pode constar: {r}");

        // A meta-auditoria genuína continua a ser escrita e listada.
        engine.audit_admin("shred:titular-123", true, "admin-real");
        engine
            .audit_admin_strict("shred:titular-123", true, "admin-real")
            .unwrap();
        let r = engine.titular_acessos("titular-123", 100);
        assert_eq!(r["total"], 2, "{r}");
        assert!(r["acessos"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["principal"] == "admin-real"));
    }

    #[test]
    fn action_attempt_is_reserved_and_internal_sink_preserves_claim_owner() {
        let temp = tempfile::tempdir().unwrap();
        let engine = engine_in(temp.path());
        let mut claim = Episode::new(
            "sentinel",
            EventKind::Custom("SecurityActionAttempt".into()),
            b"{}".to_vec(),
        );
        claim
            .attrs
            .insert("sentinel.generated".into(), "true".into());
        assert!(engine.append(claim.clone()).is_err());
        let owner = claim.id;
        let lsn = engine
            .append_sentinel_derived(claim.clone(), "attempt:test-owner")
            .unwrap();
        assert_eq!(engine.log.read(lsn).unwrap().unwrap().1.id, owner);
        claim.id = Episode::new("retry", EventKind::Observation, vec![]).id;
        assert_ne!(claim.id, owner);
        assert_eq!(
            engine
                .append_sentinel_derived(claim, "attempt:test-owner")
                .unwrap(),
            lsn
        );
        assert_eq!(engine.log.read(lsn).unwrap().unwrap().1.id, owner);
    }

    #[test]
    fn sentinel_namespaces_are_external_reserved_but_internal_sink_can_append() {
        let temp = tempfile::tempdir().unwrap();
        let engine = engine_in(temp.path());

        let forged = Episode::new(
            "attacker",
            EventKind::Custom("SecuritySignal".into()),
            b"{}".to_vec(),
        );
        assert!(engine.append(forged).is_err());

        let mut forged_attr = Episode::new("attacker", EventKind::Observation, b"{}".to_vec());
        forged_attr
            .attrs
            .insert("sentinel.generated".into(), "true".into());
        assert!(engine
            .append_idempotent(forged_attr, "forged-sentinel")
            .is_err());

        let mut derived = Episode::new(
            "sentinel",
            EventKind::Custom("SecuritySignal".into()),
            b"{}".to_vec(),
        );
        derived
            .attrs
            .insert("sentinel.generated".into(), "true".into());
        let retry = derived.clone();
        assert_eq!(
            engine
                .append_sentinel_derived(derived, "sentinel:test:derived")
                .unwrap(),
            0
        );
        assert_eq!(
            engine
                .append_sentinel_derived(retry, "sentinel:test:derived")
                .unwrap(),
            0
        );
        assert_eq!(engine.log.head(), 1);
    }

    /// O append externo so exige `AccessRole::Writer`, e os replays de
    /// compliance confiam no `kind` e no atributo `compliance.generated` — dois
    /// sinais que vinham do cliente. Sem esta reserva, um Writer podia libertar
    /// um `LegalHold` que so o Admin devia libertar (abrindo o crypto-shred
    /// sobre dados retidos), pôr um hold de âmbito total e travar o GC, ou —
    /// pior — repetir um `hold_id` e deixar o estado regulatorio invalido para
    /// sempre, porque o log e append-only e o episodio nunca se apaga.
    #[test]
    fn compliance_namespaces_are_reserved_to_the_regulatory_engine() {
        let temp = tempfile::tempdir().unwrap();
        let engine = engine_in(temp.path());

        // Um release forjado levantaria uma retencao judicial.
        let forjado = Episode::new(
            "attacker",
            EventKind::Custom("LegalHoldRelease".into()),
            b"{}".to_vec(),
        );
        assert!(
            engine.append(forjado).is_err(),
            "um Writer nao pode forjar um LegalHoldRelease"
        );

        // O hold em si trava o GC e a eliminacao enquanto existir.
        let hold = Episode::new(
            "attacker",
            EventKind::Custom("LegalHold".into()),
            b"{}".to_vec(),
        );
        assert!(
            engine.append_idempotent(hold, "forjado-hold").is_err(),
            "um Writer nao pode forjar um LegalHold"
        );

        // O atributo de proveniencia e o que os replays leem para decidir se a
        // linha e prova regulatoria; tem de ser tao reservado como o kind.
        let mut atributo = Episode::new("attacker", EventKind::Observation, b"{}".to_vec());
        atributo
            .attrs
            .insert("compliance.generated".into(), "true".into());
        assert!(
            engine.append(atributo).is_err(),
            "compliance.* nao pode vir de fora"
        );

        // E o agente do motor regulatorio tambem nao se pode personificar.
        let agente = Episode::new("gov-compliance", EventKind::Observation, b"{}".to_vec());
        assert!(
            engine.append(agente).is_err(),
            "o agent_id do motor regulatorio e reservado"
        );

        // Telemetria normal continua a passar — a reserva nao pode ser um
        // bloqueio geral a palavra "compliance".
        let normal = Episode::new("app", EventKind::Observation, b"{\"ok\":1}".to_vec());
        assert!(engine.append(normal).is_ok());
    }

    #[test]
    fn v6_engine_append_query_and_restart_are_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            storage_format: heraclitus_core::StorageFormat::V6,
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };

        {
            let engine = Engine::open(&cfg).unwrap();
            assert_eq!(engine.log.format(), heraclitus_core::StorageFormat::V6);
            for i in 0..6 {
                let mut event = Episode::new(
                    "v6-test",
                    EventKind::Observation,
                    format!("event-{i}").into_bytes(),
                );
                event.attrs.insert("ordinal".into(), i.to_string());
                assert_eq!(engine.append(event).unwrap(), i);
            }
            let rows = heraclitus_query::execute("MATCH (n) RETURN n", &engine).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 6);
            assert_eq!(engine.state()["storage_format"], "v6");
            assert_eq!(engine.verify().unwrap()["format"], "v6");
        }

        let reopened = Engine::open(&cfg).unwrap();
        assert_eq!(reopened.snapshot(), 6);
        assert_eq!(reopened.log.read(5).unwrap().unwrap().1.content, b"event-5");
        let rows = heraclitus_query::execute("MATCH (n) RETURN n", &reopened).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 6);
        assert_eq!(
            reopened
                .append(Episode::new(
                    "v6-test",
                    EventKind::Observation,
                    b"after-restart".to_vec(),
                ))
                .unwrap(),
            6
        );
    }

    #[test]
    fn v6_engine_real_query_backend_uses_hrki_and_explain_reports_pruning() {
        use heraclitus_log::v6::hrki::{IndexPolicy, IndexPolicySet};
        use heraclitus_log::v6::PackingProfile;

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            storage_format: heraclitus_core::StorageFormat::V6,
            segment_max_bytes: 1_024,
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..40 {
            let agent = if i < 20 { "alice" } else { "bob" };
            let mut e = Episode::new(agent, EventKind::Observation, vec![b'x'; 512]);
            e.session_id = format!("s-{agent}");
            engine.append(e).unwrap();
        }
        let v6 = engine.log.v6_arc().unwrap();
        v6.seal_active().unwrap();
        v6.pack_pending(PackingProfile::Balanced).unwrap();
        v6.build_pending_hrki(
            &IndexPolicySet::new()
                .com("agent_id", IndexPolicy::PublicTechnical)
                .com("session_id", IndexPolicy::PublicTechnical),
            None,
            0.01,
        )
        .unwrap();

        let probe = QueryBackend::scan_builtin_eq(&engine, "agent_id", "alice", None)
            .unwrap()
            .expect("Engine v6 deve expor a capability HRKI");
        assert_eq!(probe.rows.len(), 20);
        let stats = probe.stats.unwrap();
        assert!(stats.hrki_used > 0);
        assert!(stats.hrki_pruned > 0);
        assert!(stats.bytes_pruned > 0);

        let rows =
            heraclitus_query::execute("MATCH (n) WHERE n.agent_id = \"alice\" RETURN n", &engine)
                .unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 20);
        // `agent_id` passou a sair do índice de atributos (`_agent` +
        // `_agent_ev`), que tem precedência sobre o skip-scan; o EXPLAIN mostra
        // o caminho que a execução toma.
        let explain = heraclitus_query::execute(
            "EXPLAIN MATCH (n) WHERE n.agent_id = \"alice\" RETURN n",
            &engine,
        )
        .unwrap();
        let explain = explain.as_str().unwrap();
        assert!(explain.contains("BuiltinIndex"), "{explain}");
        assert!(explain.contains("candidates = 20"), "{explain}");
        // `session_id` não tem índice: a poda HRKI continua a ser o caminho, e
        // o EXPLAIN reporta-a.
        let rows = heraclitus_query::execute(
            "MATCH (n) WHERE n.session_id = \"s-alice\" RETURN n",
            &engine,
        )
        .unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 20);
        let explain = heraclitus_query::execute(
            "EXPLAIN MATCH (n) WHERE n.session_id = \"s-alice\" RETURN n",
            &engine,
        )
        .unwrap();
        let explain = explain.as_str().unwrap();
        assert!(explain.contains("StoragePruning"), "{explain}");
        assert!(explain.contains("bytes pruned ="), "{explain}");

        let metrics = engine.storage_metrics();
        assert_eq!(metrics["available"], true);
        assert!(metrics["hrkl_append_bytes_total"].as_u64().unwrap() > 0);
        assert!(metrics["hrkl_packed_bytes"].as_u64().unwrap() > 0);
        assert!(metrics["hrkl_pack_seconds"].as_f64().unwrap() > 0.0);
        assert!(metrics["hrkl_blocks_pruned"].as_u64().unwrap() > 0);
        assert!(metrics["hrkl_bytes_pruned"].as_u64().unwrap() > 0);
        assert!(metrics["hrki_hits"].as_u64().unwrap() > 0);
        assert!(metrics["hrki_rebuilds"].as_u64().unwrap() > 0);
        let prometheus = engine.prometheus_metrics().unwrap();
        for name in [
            "hrkl_append_bytes_total",
            "hrkl_pack_queue_depth",
            "hrkl_blocks_pruned",
            "hrki_rebuilds",
            "parquet_export_lag_lsn",
            "canonical_verify_failures",
            "physical_crc_failures",
        ] {
            assert!(
                prometheus.lines().any(|line| line.starts_with(name)),
                "{name}"
            );
        }
    }

    #[test]
    fn idempotent_append_retries_return_original_lsn_and_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let key = "forge:0123456789abcdef";
        let make = || {
            let mut e = Episode::new(
                "subject:abc",
                EventKind::Custom("OperationalFact".into()),
                b"same".to_vec(),
            );
            e.attrs.insert("fact_id".into(), "fact-1".into());
            e
        };

        let original = {
            let engine = engine_in(dir.path());
            let (lsn, deduplicated, event_id) = engine.append_idempotent(make(), key).unwrap();
            assert!(!deduplicated);
            let head = engine.snapshot();
            let retry = engine.append_idempotent(make(), key).unwrap();
            assert_eq!(retry.0, lsn);
            assert!(retry.1);
            assert_eq!(retry.2, event_id);
            assert_eq!(engine.snapshot(), head, "retry não pode avançar o log");

            let mut conflicting = make();
            conflicting.content = b"different".to_vec();
            assert!(matches!(
                engine.append_idempotent(conflicting, key),
                Err(HeraclitusError::IdempotencyConflict { .. })
            ));
            lsn
        };

        let reopened = engine_in(dir.path());
        let retry = reopened.append_idempotent(make(), key).unwrap();
        assert_eq!(
            (retry.0, retry.1),
            (original, true),
            "o índice reconstruído do log tem de deduplicar depois de restart"
        );
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: chaves válidas que são
    /// SKIP_VALUES do índice (`0`, `true`, `null`, ...) e appends de
    /// `AgentEvidence` nunca eram encontradas pelo lookup do retry — cada
    /// retry gravava uma cópia nova e um payload diferente não dava conflito.
    #[test]
    fn idempotency_dedups_skip_value_keys_and_agent_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let casos = [
            ("0", EventKind::Observation),
            ("true", EventKind::Observation),
            ("NULL", EventKind::Observation),
            ("sim", EventKind::Observation),
            ("ev-1", EventKind::Custom("AgentEvidence".into())),
        ];
        for (key, kind) in casos {
            let make = || Episode::new("producer", kind.clone(), b"same".to_vec());
            let (lsn, deduplicated, id) = engine.append_idempotent(make(), key).unwrap();
            assert!(!deduplicated, "{key}");
            let head = engine.snapshot();
            let retry = engine.append_idempotent(make(), key).unwrap();
            assert_eq!(retry, (lsn, true, id), "retry da chave {key}");
            assert_eq!(engine.snapshot(), head, "retry de {key} avançou o log");
            let mut outro = make();
            outro.content = b"different".to_vec();
            assert!(
                matches!(
                    engine.append_idempotent(outro, key),
                    Err(HeraclitusError::IdempotencyConflict { .. })
                ),
                "payload diferente sob a chave {key}"
            );
        }
        drop(engine);
        let reopened = engine_in(dir.path());
        let retry = reopened
            .append_idempotent(
                Episode::new("producer", EventKind::Observation, b"same".to_vec()),
                "0",
            )
            .unwrap();
        assert!(retry.1, "o índice reconstruído tem de deduplicar a chave 0");
    }

    /// SPEC-0089 §14 (conferência de 2026-10-02): o token de execução era
    /// ignorado pelo `shred_effect`. Um token emitido para OUTRA operação —
    /// aqui, um legal hold — destruía a chave de qualquer titular, e o diário
    /// ficava a descrever uma operação diferente da executada.
    #[test]
    fn shred_effect_recusa_token_de_outra_operacao() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            encryption_at_rest: true,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        engine
            .append(Episode::new(
                "titular-b",
                EventKind::Observation,
                b"x".to_vec(),
            ))
            .unwrap();
        let ctx = crate::trusted_admin::AdminContext::new("chefe", "local", vec!["admin".into()]);
        let hold = crate::trusted_admin::AdminOperation::new(
            "op-hold",
            "k-hold",
            crate::trusted_admin::AdminOperationKind::LegalHoldCreate {
                hold_id: "h1".into(),
                reason: "processo".into(),
            },
            "processo",
        );
        let erro = engine
            .execute_admin(&ctx, &hold, |token| engine.shred_effect("titular-b", token))
            .unwrap_err()
            .to_string();
        assert!(erro.contains("not issued for crypto-shred"), "{erro}");
        // A chave sobreviveu: o shred legítimo ainda a encontra e destrói.
        assert!(engine.shred("titular-b").unwrap());
    }

    #[test]
    fn shred_rebuilds_all_derived_state_and_queries_keep_working() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            encryption_at_rest: true,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        let mut event = Episode::new(
            "titular:hmac-sha256:subject-a",
            EventKind::Custom("OperationalFact".into()),
            b"Carlos entrou".to_vec(),
        );
        event
            .attrs
            .insert("actor_name".into(), "Carlos Silva".into());
        let lsn = engine.append(event).unwrap();
        let before = heraclitus_query::execute(
            "MATCH (n) WHERE n.actor_name = \"Carlos Silva\" RETURN n",
            &engine,
        )
        .unwrap();
        assert_eq!(before.as_array().unwrap().len(), 1);

        assert!(engine.shred("titular:hmac-sha256:subject-a").unwrap());
        let after = heraclitus_query::execute(
            "MATCH (n) WHERE n.actor_name = \"Carlos Silva\" RETURN n",
            &engine,
        )
        .unwrap();
        assert!(after.as_array().unwrap().is_empty());
        let (_, shredded) = engine.log.read(lsn).unwrap().unwrap();
        assert_eq!(shredded.content, heraclitus_crypto::SHREDDED);
        assert!(!engine.attr_dir.join("privacy-rebuild-required").exists());
        drop(engine);

        let reopened = Engine::open(&cfg).unwrap();
        let after_restart = heraclitus_query::execute(
            "MATCH (n) WHERE n.actor_name = \"Carlos Silva\" RETURN n",
            &reopened,
        )
        .unwrap();
        assert!(after_restart.as_array().unwrap().is_empty());
        assert!(reopened.log.read(lsn).unwrap().is_some());
    }

    #[test]
    fn legal_hold_blocks_crypto_shred_before_key_destruction() {
        use heraclitus_compliance::{
            EvidenceSelector, LegalHold, LegalHoldRelease, RegulatoryPolicyEngine,
        };

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            encryption_at_rest: true,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        let agent = "titular:hmac-sha256:held-subject";
        let lsn = engine
            .append(Episode::new(
                agent,
                EventKind::Custom("PersonalData".into()),
                b"protected".to_vec(),
            ))
            .unwrap();
        let regulatory = RegulatoryPolicyEngine::new(engine.log.clone());
        regulatory
            .place_legal_hold(LegalHold {
                hold_id: "hold-shred-test".into(),
                scope: EvidenceSelector {
                    lsn_start: lsn,
                    lsn_end: lsn,
                },
                authority: "court".into(),
                reason: "preserve evidence".into(),
                created_at_lsn: lsn,
            })
            .unwrap();

        assert!(engine.shred(agent).is_err());
        assert_eq!(
            engine.log.read(lsn).unwrap().unwrap().1.content,
            b"protected"
        );
        // Auditoria recursiva 2026-10-03, iteração 2: o veto desfaz a marca
        // `.shredded` que o `shred_effect` escreve antes do gate.
        assert!(!engine.keystore.as_ref().unwrap().was_shredded(agent));

        regulatory
            .release_legal_hold(LegalHoldRelease {
                hold_id: "hold-shred-test".into(),
                authority: "court".into(),
                reason: "case closed".into(),
                released_at_lsn: engine.log.head(),
            })
            .unwrap();
        assert!(engine.shred(agent).unwrap());
        assert_eq!(
            engine.log.read(lsn).unwrap().unwrap().1.content,
            heraclitus_crypto::SHREDDED
        );
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: um titular shredded ANTES
    /// de a marca `.shredded` existir (chave apagada, sem marca) tem de ficar
    /// reparado ao repetir o shred — tanto se ainda não voltou a escrever
    /// (caso A: o `KeyStore::shred` saía cedo sem chave) como se já criou a
    /// chave nova K2 (caso B: o scan de conformidade abortava em `Crypto`
    /// antes do shred). Um shred de um id sem registos não deixa marca.
    #[test]
    fn repetir_shred_repara_titular_apagado_antes_da_marca() {
        fn scan_integral(engine: &Engine) -> Result<usize, HeraclitusError> {
            let head = engine.log.head().saturating_add(1);
            Ok(engine.log.scan_capped(0, head, usize::MAX)?.len())
        }
        fn shred_pre_marca(cfg: &HeraclitusConfig, agent: &str) {
            // O que um shred anterior à correcção deixava em disco: a chave
            // apagada e nenhuma marca.
            let hex: String = agent.bytes().map(|b| format!("{b:02x}")).collect();
            let keys = cfg.data_dir.join("keys");
            std::fs::remove_file(keys.join(format!("{hex}.key"))).unwrap();
            assert!(!keys.join(format!("{hex}.shredded")).exists());
        }
        let evento = |agent: &str, texto: &[u8]| {
            Episode::new(
                agent,
                EventKind::Custom("PersonalData".into()),
                texto.to_vec(),
            )
        };

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            encryption_at_rest: true,
            ..Default::default()
        };
        let a = "titular:hmac-sha256:caso-a";
        let b = "titular:hmac-sha256:caso-b";
        let engine = Engine::open(&cfg).unwrap();
        let lsn_a = engine.append(evento(a, b"antigo a")).unwrap();
        let lsn_b = engine.append(evento(b, b"antigo b")).unwrap();
        drop(engine);
        shred_pre_marca(&cfg, a);
        shred_pre_marca(&cfg, b);
        let engine = Engine::open(&cfg).unwrap();
        let ks = engine.keystore.clone().unwrap();

        // Caso B: o titular voltou a escrever (K2) antes da actualização; o
        // log inteiro já não se lia e repetir o shred abortava no gate.
        engine.append(evento(b, b"novo b")).unwrap();
        assert!(matches!(
            scan_integral(&engine),
            Err(HeraclitusError::Crypto(_))
        ));
        assert!(engine.shred(b).unwrap(), "o shred repetido destrói K2");
        assert!(ks.was_shredded(b));

        // Caso A: sem chave; o shred repetido é um no-op mas tem de marcar.
        assert!(!engine.shred(a).unwrap());
        assert!(ks.was_shredded(a));
        engine.append(evento(a, b"novo a")).unwrap();
        scan_integral(&engine).expect("o scan integral nao pode abortar");
        for lsn in [lsn_a, lsn_b] {
            let (_, ep) = engine.log.read(lsn).unwrap().unwrap();
            assert_eq!(ep.content, heraclitus_crypto::SHREDDED);
        }

        // Id sem registos: nada a reparar, nenhuma marca inventada.
        assert!(!engine.shred("titular:hmac-sha256:nunca-usado").unwrap());
        assert!(!ks.was_shredded("titular:hmac-sha256:nunca-usado"));
        drop(engine);
        let reaberto = Engine::open(&cfg).unwrap();
        scan_integral(&reaberto).expect("reabrir nao pode abortar");
    }

    /// §3.9/§2.6 — a task de distill consolida clusters em Facts pelo caminho
    /// unificado (Engine::append): os Facts ficam indexados AO VIVO (state_hash
    /// do grafo idêntico vivo vs reopen), o cursor evita re-emissão, e episódios
    /// novos num tick seguinte geram Facts novos.
    #[cfg(feature = "distill")]
    #[test]
    fn distill_tick_consolidates_via_unified_append_with_cursor() {
        use heraclitus_core::ProductPoint;
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let obs = |text: &str, x: f32| {
            let mut e = Episode::new("agent", EventKind::Observation, text.as_bytes().to_vec());
            e.embedding = Some(ProductPoint {
                hyp: vec![x, 0.0],
                sph: vec![],
                euc: vec![],
            });
            e
        };

        let dcfg = heraclitus_distill::DistillConfig::default();
        let live_hash = {
            let engine = Engine::open(&cfg).unwrap();
            // Cluster apertado de "gato" + um outlier longe.
            for i in 0..4 {
                engine
                    .append(obs(&format!("gato {i}"), 0.60 + i as f32 * 0.01))
                    .unwrap();
            }
            engine.append(obs("galaxia distante", -0.7)).unwrap();

            let facts = engine.distill_tick(&dcfg).unwrap();
            assert_eq!(facts.len(), 1, "exatamente um cluster estável vira Fact");
            let (_, ev) = engine.log.read(facts[0]).unwrap().unwrap();
            assert_eq!(ev.kind, EventKind::FactDerived);
            assert_eq!(
                ev.parents.len(),
                4,
                "proveniência = os 4 episódios do cluster"
            );

            // Cursor: sem episódios novos, o 2º tick não re-emite nada.
            assert!(
                engine.distill_tick(&dcfg).unwrap().is_empty(),
                "cursor evita re-emissão"
            );

            // Episódios novos ⇒ o 3º tick consolida um Fact novo.
            for i in 0..3 {
                engine
                    .append(obs(&format!("chuva {i}"), -0.2 + i as f32 * 0.01))
                    .unwrap();
            }
            assert_eq!(
                engine.distill_tick(&dcfg).unwrap().len(),
                1,
                "cluster novo vira Fact"
            );

            engine.graph_state_hash()
        };

        // §2.6: os Facts foram indexados AO VIVO — o boot-replay produz o MESMO
        // state_hash do grafo (não divergem vivo vs reopen).
        let engine2 = Engine::open(&cfg).unwrap();
        assert_eq!(
            live_hash,
            engine2.graph_state_hash(),
            "Facts do distill indexados ao vivo ≡ boot-replay"
        );
        // E o cursor persistiu: reabrir e um tick sem episódios novos é no-op.
        assert!(
            engine2.distill_tick(&dcfg).unwrap().is_empty(),
            "cursor sobrevive ao restart"
        );
    }

    #[cfg(feature = "distill")]
    #[test]
    fn distill_tick_propagates_the_most_restrictive_classification() {
        use heraclitus_compliance::{ClassificationControls, ClassificationPolicy};
        use heraclitus_core::ProductPoint;
        use std::collections::{BTreeMap, BTreeSet};

        let dir = tempfile::tempdir().unwrap();
        let compliance_dir = dir.path().join("compliance");
        std::fs::create_dir_all(&compliance_dir).unwrap();
        let labels = BTreeMap::from([
            (
                "internal".into(),
                ClassificationControls {
                    label: "internal".into(),
                    rank: 1,
                    access_policy: "employees".into(),
                    export_policy: "company-only".into(),
                    ai_disclosure_policy: "approved-models".into(),
                    retention_policy: "ordinary".into(),
                },
            ),
            (
                "secret".into(),
                ClassificationControls {
                    label: "secret".into(),
                    rank: 5,
                    access_policy: "need-to-know".into(),
                    export_policy: "never".into(),
                    ai_disclosure_policy: "deny".into(),
                    retention_policy: "classified_information".into(),
                },
            ),
        ]);
        let policy = ClassificationPolicy::new(
            "classification-main",
            "2026-08-30",
            0,
            labels,
            BTreeSet::new(),
        )
        .unwrap();
        std::fs::write(
            compliance_dir.join("classification-policy.json"),
            serde_json::to_vec_pretty(&policy).unwrap(),
        )
        .unwrap();

        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..4 {
            let mut event = Episode::new(
                "classified-source",
                EventKind::Observation,
                format!("segredo {i}").into_bytes(),
            );
            event.embedding = Some(ProductPoint {
                hyp: vec![0.40 + i as f32 * 0.01, 0.0],
                sph: vec![],
                euc: vec![],
            });
            event
                .attrs
                .insert("classification.label".into(), "secret".into());
            engine.append(event).unwrap();
        }

        let facts = engine
            .distill_tick(&heraclitus_distill::DistillConfig::default())
            .unwrap();
        assert_eq!(facts.len(), 1);
        let (_, derived) = engine.log.read(facts[0]).unwrap().unwrap();
        assert_eq!(derived.attrs["classification.label"], "secret");
        assert_eq!(derived.attrs["classification.rank"], "5");
        assert_eq!(
            derived.attrs["classification.retention_policy"],
            "classified_information"
        );
        assert_eq!(
            derived.attrs["classification.policy_id"],
            "classification-main"
        );
        assert_eq!(derived.parents.len(), 4);
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: um cluster cuja
    /// classificação falha (mistura fontes com e sem rótulo, ou rótulo sem
    /// política) não pode parar o distill para sempre. Antes, o tick devolvia
    /// `Err` sem avançar o cursor e todos os ticks seguintes reencontravam a
    /// mesma janela envenenada. Agora só o Fact desse cluster é descartado.
    #[cfg(feature = "distill")]
    #[test]
    fn distill_tick_drops_unclassifiable_cluster_without_halting() {
        use heraclitus_core::ProductPoint;
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let obs = |text: &str, x: f32, label: Option<&str>| {
            let mut e = Episode::new("writer", EventKind::Observation, text.as_bytes().to_vec());
            e.embedding = Some(ProductPoint {
                hyp: vec![x, 0.0],
                sph: vec![],
                euc: vec![],
            });
            if let Some(label) = label {
                e.attrs.insert("classification.label".into(), label.into());
            }
            e
        };
        let dcfg = heraclitus_distill::DistillConfig::default();
        let engine = Engine::open(&cfg).unwrap();

        // Tick 1: cluster misto (1 rotulado + 3 sem rótulo) e um cluster limpo.
        engine.append(obs("gato 0", 0.60, Some("public"))).unwrap();
        for i in 1..4 {
            engine
                .append(obs(&format!("gato {i}"), 0.60 + i as f32 * 0.01, None))
                .unwrap();
        }
        for i in 0..3 {
            engine
                .append(obs(&format!("chuva {i}"), -0.2 + i as f32 * 0.01, None))
                .unwrap();
        }
        let facts = engine
            .distill_tick(&dcfg)
            .expect("cluster misto não pode abortar o tick");
        assert_eq!(facts.len(), 1, "só o cluster limpo vira Fact");
        let (_, ev) = engine.log.read(facts[0]).unwrap().unwrap();
        assert_eq!(ev.kind, EventKind::FactDerived);
        assert_eq!(ev.parents.len(), 3);
        assert!(!ev.attrs.contains_key("classification.label"));
        assert!(
            engine.distill_tick(&dcfg).unwrap().is_empty(),
            "o cursor avançou para lá da janela envenenada"
        );

        // Tick 2: rótulo sem política de classificação (fail-closed por Fact).
        for i in 0..3 {
            engine
                .append(obs(
                    &format!("sol {i}"),
                    0.60 + i as f32 * 0.01,
                    Some("public"),
                ))
                .unwrap();
        }
        assert!(
            engine
                .distill_tick(&dcfg)
                .expect("política ausente não pode abortar o tick")
                .is_empty(),
            "sem política, o Fact classificado não é emitido"
        );

        // Tick 3: a consolidação continua viva para os episódios seguintes.
        for i in 0..3 {
            engine
                .append(obs(&format!("vento {i}"), -0.2 + i as f32 * 0.01, None))
                .unwrap();
        }
        assert_eq!(
            engine.distill_tick(&dcfg).unwrap().len(),
            1,
            "distill continua a produzir Facts depois de clusters inválidos"
        );
    }

    #[test]
    fn spec027_telemetry_lands_in_log_and_is_gql_queryable() {
        // SPEC-027 wired: emit_telemetry appends SystemMetric episodes to the
        // ordinary log, and the DB can investigate itself via the normal GQL
        // engine — the self-query the spec promises.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let before = engine.log.head();
        let n = engine.emit_telemetry().unwrap();
        assert_eq!(n, 2, "log_head_lsn + sealed_segments");
        assert_eq!(engine.log.head(), before + n);

        // Self-query: the engine finds its own vitals through GQL.
        let rows = heraclitus_query::execute(
            "MATCH (n) WHERE n.agent_id = \"heraclitus-engine\" RETURN n",
            &engine,
        )
        .unwrap();
        let arr = rows.as_array().unwrap();
        assert_eq!(arr.len(), 2, "both metric episodes visible via GQL");
        let dump = rows.to_string();
        assert!(dump.contains("log_head_lsn"), "got: {dump}");
        assert!(dump.contains("sealed_segments"));
    }

    #[test]
    fn m20_hvm_ledger_through_engine_survives_reopen_and_checkpoints() {
        // M20 integration: the H-VM ledger is reachable from the Engine, durable
        // across a reopen (replay), and checkpointable to a Bᵋ-tree on disk.
        let dir = tempfile::tempdir().unwrap();
        let ckpt = dir.path().join("hvm.hbt");
        {
            let engine = engine_in(dir.path());
            engine
                .hvm_upsert(b"user:1".to_vec(), b"alice".to_vec())
                .unwrap();
            engine
                .hvm_upsert(b"user:2".to_vec(), b"bob".to_vec())
                .unwrap();
            engine.hvm_delete(b"user:1".to_vec()).unwrap();

            let state = engine.hvm_state().unwrap();
            assert_eq!(
                state.memory_layers.get(b"user:2".as_slice()),
                Some(&b"bob".to_vec())
            );
            assert!(!state.memory_layers.contains_key(b"user:1".as_slice()));

            // Checkpoint to a Bᵋ-tree on disk and verify its contents.
            engine.hvm_checkpoint(&ckpt).unwrap();
            let loaded = heraclitus_btree::BEpsilonTree::load(&ckpt).unwrap();
            assert_eq!(loaded.get(b"user:2"), Some(b"bob".to_vec()));
            assert_eq!(loaded.get(b"user:1"), None);
        }

        // Reopen over the same data dir: the ledger replays from the durable log.
        let engine2 = engine_in(dir.path());
        let state2 = engine2.hvm_state().unwrap();
        assert_eq!(
            state2.memory_layers.get(b"user:2".as_slice()),
            Some(&b"bob".to_vec())
        );
        assert!(!state2.memory_layers.contains_key(b"user:1".as_slice()));
    }

    /// Estado H-VM em cache (conferência de 2026-10-02): cada leitura aplica
    /// só a cauda nova. Tem de ser SEMPRE igual ao replay integral — com
    /// escritas H-VM e episódios normais intercalados entre leituras, e
    /// depois de um rebuild (que invalida a cache).
    #[test]
    fn hvm_state_incremental_e_igual_ao_replay_integral() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let integral = |engine: &Engine| {
            let vm = ConsistencyVirtualMachine::new(VmVersion(1));
            vm_bridge::replay_vm(&engine.log, &vm).unwrap()
        };
        for ronda in 0..5u8 {
            for i in 0..7u8 {
                engine.hvm_upsert(vec![b'k', i], vec![ronda, i]).unwrap();
                engine
                    .append(Episode::new("a", EventKind::Observation, vec![ronda, i]))
                    .unwrap();
            }
            engine.hvm_delete(vec![b'k', ronda]).unwrap();
            assert_eq!(
                engine.hvm_state().unwrap(),
                integral(&engine),
                "ronda {ronda}"
            );
        }
        // Segunda leitura sem escritas: nada novo, o mesmo estado.
        assert_eq!(engine.hvm_state().unwrap(), integral(&engine));
        engine.rebuild(None).unwrap();
        assert_eq!(engine.hvm_state().unwrap(), integral(&engine));
        drop(engine);
        let reaberto = engine_in(dir.path());
        assert_eq!(reaberto.hvm_state().unwrap(), integral(&reaberto));
    }

    #[test]
    fn hvm_checkpoint_default_writes_under_data_dir_and_is_not_replicated() {
        // P5: o endpoint usa estes dois — o checkpoint vai para um caminho do
        // servidor (nunca do cliente) e as escritas são recusadas sob replicação.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        assert!(!engine.is_replicated(), "nó autónomo por default");
        engine.hvm_upsert(b"k".to_vec(), b"v".to_vec()).unwrap();
        let path = engine.hvm_checkpoint_default().unwrap();
        assert!(path.ends_with("hvm.hbt"));
        assert!(
            path.starts_with(dir.path()),
            "checkpoint sob o data_dir: {path:?}"
        );
        let tree = heraclitus_btree::BEpsilonTree::load(&path).unwrap();
        assert_eq!(tree.get(b"k"), Some(b"v".to_vec()));
    }

    #[test]
    fn hvm_frames_keep_graph_state_hash_consistent_live_vs_reopen() {
        // Correção arquitetural: os frames H-VM (hvm_isa) NÃO entram no ÍNDICE de
        // grafo — nem ao vivo (bypass do index_applied) nem no boot-replay. Antes,
        // o replay de boot indexava-os (grafo passava de 3 para 5 nós) enquanto o
        // caminho vivo os saltava ⇒ o `state_hash` do grafo DIVERGIA entre um nó
        // recém-escrito e um nó reaberto — veneno para a equivalência do consenso.
        // (`MATCH (n)` lê o LOG, por isso não reflete o índice; o state_hash sim.)
        let dir = tempfile::tempdir().unwrap();
        let live_hash = {
            let engine = engine_in(dir.path());
            for i in 0..3 {
                engine
                    .append(Episode::new(
                        "alice",
                        EventKind::Observation,
                        format!("evento {i}").into_bytes(),
                    ))
                    .unwrap();
            }
            engine.hvm_upsert(b"k1".to_vec(), b"v1".to_vec()).unwrap();
            engine.hvm_upsert(b"k2".to_vec(), b"v2".to_vec()).unwrap();
            // `let` para o guard cair ANTES do `engine` no fim do bloco.
            let h = engine.graph.write().unwrap().state_hash();
            h
        };
        // Reopen: o boot-replay tem de produzir o MESMO state_hash do grafo.
        let engine2 = engine_in(dir.path());
        let reopened_hash = engine2.graph.write().unwrap().state_hash();
        assert_eq!(
            live_hash, reopened_hash,
            "escritas H-VM não devem divergir o state_hash do grafo (vivo vs replay)"
        );
        assert_eq!(
            engine2.hvm_state().unwrap().memory_layers.len(),
            2,
            "ledger intacto"
        );
    }

    #[test]
    fn m8_incremental_view_equals_replay_bit_for_bit() {
        // THE M8 GATE: the graph maintained incrementally on the append path
        // must equal the graph rebuilt from scratch by replaying the log.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let _ids = seed_chain(&engine);

        let replayed = replay_graph(&engine.log).unwrap();
        let live = engine.tgraph.write().unwrap();
        assert_eq!(
            live.state_hash(),
            replayed.state_hash(),
            "incremental view must equal from-scratch replay, byte for byte"
        );
        assert_eq!(live.edges.len(), 4);
    }

    #[test]
    fn m8_reopen_rebuilds_identical_graph() {
        // Crash/restart story: a fresh engine over the same data_dir replays
        // the log and lands on the identical graph state.
        let dir = tempfile::tempdir().unwrap();
        let hash_a = {
            let engine = engine_in(dir.path());
            seed_chain(&engine);
            let h = engine.tgraph.write().unwrap().state_hash();
            h
        };
        let engine_b = engine_in(dir.path());
        let hash_b = engine_b.tgraph.write().unwrap().state_hash();
        assert_eq!(hash_a, hash_b, "reopened engine must reconstruct the graph");
    }

    #[test]
    fn m8_neighbors_via_gql_matches_reference() {
        // NEIGHBORS through GQL: the real (view-backed) engine and the
        // reference (replay-backed) LogBackend must return identical rows.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let ids = seed_chain(&engine);

        let be = LogBackend::new(engine.log.clone());
        let q = format!("NEIGHBORS (\"{}\")", ids[0]);
        let via_engine = heraclitus_query::execute(&q, &engine).unwrap();
        let via_log = heraclitus_query::execute(&q, &be).unwrap();
        assert_eq!(via_engine, via_log, "real backend must match the reference");
        assert_eq!(via_engine.as_array().unwrap().len(), 2);

        let qt = format!("TRAVERSE (\"{}\", 3)", ids[0]);
        let t_engine = heraclitus_query::execute(&qt, &engine).unwrap();
        let t_log = heraclitus_query::execute(&qt, &be).unwrap();
        assert_eq!(t_engine, t_log);
    }

    /// Appends explicit, mutable edges through the engine (M9): the socio edge
    /// is asserted then retracted; the pagou edge stays open.
    fn seed_mutations(engine: &Engine) {
        let mk = |from: &str, to: &str, etype: &str, op: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("edge_from".into(), from.into());
            e.attrs.insert("edge_to".into(), to.into());
            e.attrs.insert("edge_type".into(), etype.into());
            e.attrs.insert("edge_op".into(), op.into());
            e
        };
        engine
            .append(mk("Alfa", "Maria", "socio_de", "assert"))
            .unwrap();
        engine
            .append(mk("Alfa", "Beto", "pagou", "assert"))
            .unwrap();
        engine
            .append(mk("Alfa", "Maria", "socio_de", "retract"))
            .unwrap();
    }

    #[test]
    fn m9_edge_match_via_gql_matches_reference() {
        // M9 GATE: relationship MATCH with AS OF + edge mutation. The real
        // (view-backed) engine and the reference (replay-backed) LogBackend
        // must agree at every snapshot.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        seed_mutations(&engine);
        let be = LogBackend::new(engine.log.clone());

        for q in [
            "MATCH (a)-[r]->(b) RETURN *",
            "MATCH (a)-[r]->(b) AS OF LSN 2 RETURN *",
            "MATCH (a)-[r]->(b) AS OF LSN 1 RETURN *",
            "MATCH (a)-[r:pagou]->(b) RETURN b.id, r.type",
            "MATCH (a)-[r]->(b) WHERE b = \"Maria\" AS OF LSN 2 RETURN *",
        ] {
            let via_engine = heraclitus_query::execute(q, &engine).unwrap();
            let via_log = heraclitus_query::execute(q, &be).unwrap();
            assert_eq!(via_engine, via_log, "engine vs reference disagree on `{q}`");
        }

        // Incremental view must still equal a from-scratch replay, even with the
        // valid_to mutation in play.
        let replayed = replay_graph(&engine.log).unwrap();
        let live = engine.tgraph.write().unwrap();
        assert_eq!(live.state_hash(), replayed.state_hash());
        // The retracted edge is closed, not deleted.
        assert_eq!(live.edges.len(), 2);
    }

    /// GATE DIFERENCIAL sobre campos do ENVELOPE (auditoria 2026-09-05,
    /// A48/A49). `ts_hlc` e servido do envelope pelo pos-filtro mas nunca entra
    /// no indice de atributos; o Engine respondia `Some(vazio)` e a query dava
    /// zero linhas, enquanto o backend de referencia (replay do log) devolvia
    /// tudo. Os dois backends TEM de concordar sobre os MESMOS dados — e a
    /// unica forma de apanhar esta classe de divergencia sem a inventar linha a
    /// linha.
    #[test]
    fn ts_hlc_via_gql_bate_com_a_referencia() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        for i in 0..3 {
            let mut e = Episode::new("ag", EventKind::Observation, format!("ep {i}").into_bytes());
            e.attrs.insert("valor".into(), (i * 10 + 7).to_string());
            engine.append(e).unwrap();
        }
        let ts = engine.log.read(0).unwrap().unwrap().1.ts_hlc;
        let be = LogBackend::new(engine.log.clone());

        for q in [
            "MATCH (n) WHERE n.ts_hlc > 1 RETURN n".to_string(),
            format!("MATCH (n) WHERE n.ts_hlc = \"{ts}\" RETURN n"),
            // Controlo: um atributo a serio, que o indice conhece — nao pode
            // regredir por causa da guarda nova.
            "MATCH (n) WHERE n.valor > 5 RETURN n".to_string(),
        ] {
            let via_engine = heraclitus_query::execute(&q, &engine).unwrap();
            let via_log = heraclitus_query::execute(&q, &be).unwrap();
            assert_eq!(via_engine, via_log, "engine diverge da referencia em `{q}`");
        }
    }

    #[test]
    fn m10_fuse_runs_on_the_real_engine() {
        // FUSE is a default QueryBackend method, so the engine inherits it and
        // it flows through `execute` (and thus gRPC). Smoke-test the end-to-end
        // path on the real backend: it returns the per-channel breakdown and is
        // reproducible. (The "fusion wins" gate itself lives in the query crate
        // against the exact reference backend.)
        use heraclitus_core::ProductPoint;
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());

        let anchor = Episode::new("ag", EventKind::Observation, b"anchor".to_vec());
        let a_id = anchor.id;
        engine.append(anchor).unwrap();
        let child = |conf: &str, hyp: f32, text: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, text.as_bytes().to_vec());
            e.parents.push(a_id);
            e.attrs.insert("confidence".into(), conf.into());
            e.embedding = Some(ProductPoint {
                hyp: vec![hyp],
                sph: vec![],
                euc: vec![],
            });
            engine.append(e).unwrap();
        };
        child("0.7", 0.65, "fraude");
        child("1.0", 0.0, "pagamento rotineiro");
        child("0.2", 0.5, "transferencia comum");
        child("0.2", 0.95, "fraude fraude");

        let q = format!("FUSE (\"fraude\", [0.5], \"{a_id}\", 10)");
        let v = heraclitus_query::execute(&q, &engine).unwrap();
        let rows = v.as_array().unwrap();
        assert!(!rows.is_empty(), "fusion returns candidates");
        // Every row carries the audited per-channel breakdown.
        for r in rows {
            assert!(r["graph_score"].is_number());
            assert!(r["vector_score"].is_number());
            assert!(r["text_score"].is_number());
            assert!(r["score"].is_number());
        }
        let v2 = heraclitus_query::execute(&q, &engine).unwrap();
        assert_eq!(v, v2, "reproducible on the engine too");
    }

    #[test]
    fn m11_entity_resolution_view_equals_replay() {
        // M11 GATE: the incrementally maintained resolver equals a from-scratch
        // replay, and RESOLVE/CLUSTER via GQL match the reference backend.
        use heraclitus_query::backend::replay_resolver;
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());

        let mention = |key: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("entity_key".into(), key.into());
            e
        };
        let merge = |a: &str, b: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("er_op".into(), "merge".into());
            e.attrs.insert("er_a".into(), a.into());
            e.attrs.insert("er_b".into(), b.into());
            e
        };
        engine.append(mention("CPF:111")).unwrap();
        engine.append(mention("CPF:222")).unwrap();
        engine.append(mention("CPF:333")).unwrap();
        engine.append(merge("CPF:222", "CPF:111")).unwrap();
        engine.append(merge("CPF:333", "CPF:111")).unwrap();

        // View == replay (bit-identical).
        let replayed = replay_resolver(&engine.log).unwrap();
        let live = engine.entity.write().unwrap();
        assert_eq!(live.state_hash(), replayed.state_hash());
        drop(live);

        // GQL on the real engine matches the reference backend.
        let be = LogBackend::new(engine.log.clone());
        for q in [
            "RESOLVE (\"CPF:333\")",
            "RESOLVE (\"CPF:222\") AS OF LSN 3",
            "CLUSTER (\"CPF:111\")",
        ] {
            assert_eq!(
                heraclitus_query::execute(q, &engine).unwrap(),
                heraclitus_query::execute(q, &be).unwrap(),
                "engine vs reference disagree on `{q}`"
            );
        }
        // All three CPFs collapsed onto one entity.
        let cluster = heraclitus_query::execute("CLUSTER (\"CPF:111\")", &engine).unwrap();
        assert_eq!(cluster.as_array().unwrap().len(), 3);
    }

    #[test]
    fn m12_hypothesis_graph_via_gql_matches_reference() {
        // M12 GATE: conflicting hypotheses on one edge coexist; HYPOTHESES on the
        // real (view) engine matches the reference (replay), including AS OF.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let hyp = |hid: &str, conf: &str, stance: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("edge_from".into(), "X".into());
            e.attrs.insert("edge_to".into(), "Y".into());
            e.attrs.insert("edge_type".into(), "fraud_partner".into());
            e.attrs.insert("hypothesis".into(), hid.into());
            e.attrs.insert("confidence".into(), conf.into());
            e.attrs.insert("stance".into(), stance.into());
            e
        };
        engine.append(hyp("R1", "0.8", "support")).unwrap();
        engine.append(hyp("R2", "0.6", "refute")).unwrap();

        // View == replay (the extra version must be in both).
        let replayed = replay_graph(&engine.log).unwrap();
        let live = engine.tgraph.write().unwrap();
        assert_eq!(live.state_hash(), replayed.state_hash());
        assert_eq!(live.edges.len(), 1, "one edge, two hypotheses");
        drop(live);

        let be = LogBackend::new(engine.log.clone());
        for q in [
            "HYPOTHESES (\"X\", \"Y\", \"fraud_partner\")",
            "HYPOTHESES (\"X\", \"Y\", \"fraud_partner\") AS OF LSN 1",
        ] {
            assert_eq!(
                heraclitus_query::execute(q, &engine).unwrap(),
                heraclitus_query::execute(q, &be).unwrap(),
                "engine vs reference disagree on `{q}`"
            );
        }
        let v = heraclitus_query::execute("HYPOTHESES (\"X\", \"Y\", \"fraud_partner\")", &engine)
            .unwrap();
        assert_eq!(v["hypotheses"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn m13_why_via_gql_matches_reference() {
        // M13 GATE: WHY over the provenance DAG. The real engine and the
        // reference backend agree, and the trace bottoms out at the roots.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let a = Episode::new("ag", EventKind::Observation, b"a".to_vec());
        let b = Episode::new("ag", EventKind::Observation, b"b".to_vec());
        let mut f = Episode::new("distill", EventKind::FactDerived, b"f".to_vec());
        f.parents = vec![a.id, b.id];
        let mut d = Episode::new("ag", EventKind::Action, b"d".to_vec());
        d.parents = vec![f.id];
        let did = d.id.to_string();
        for e in [a, b, f, d] {
            engine.append(e).unwrap();
        }

        let be = LogBackend::new(engine.log.clone());
        let q = format!("WHY (\"{did}\")");
        assert_eq!(
            heraclitus_query::execute(&q, &engine).unwrap(),
            heraclitus_query::execute(&q, &be).unwrap(),
            "engine vs reference disagree on WHY"
        );
        let v = heraclitus_query::execute(&q, &engine).unwrap();
        assert_eq!(v["steps"].as_array().unwrap().len(), 4);
        assert_eq!(
            v["roots"].as_array().unwrap().len(),
            2,
            "two root observations"
        );
    }

    #[test]
    fn m14_analytics_via_gql_matches_reference() {
        // M14 GATE: COMMUNITY/METRICS on the real engine match the reference and
        // detect the fraud rings consistently.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let edge = |from: &str, to: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("edge_from".into(), from.into());
            e.attrs.insert("edge_to".into(), to.into());
            e.attrs.insert("edge_type".into(), "socio_de".into());
            e
        };
        for (a, b) in [("A1", "A2"), ("A2", "A3"), ("A3", "A1"), ("B1", "B2")] {
            engine.append(edge(a, b)).unwrap();
        }
        let be = LogBackend::new(engine.log.clone());
        for q in [
            "COMMUNITY (\"A1\")",
            "METRICS (\"A1\")",
            "COMMUNITY (\"B1\")",
        ] {
            assert_eq!(
                heraclitus_query::execute(q, &engine).unwrap(),
                heraclitus_query::execute(q, &be).unwrap(),
                "engine vs reference disagree on `{q}`"
            );
        }
        let v = heraclitus_query::execute("COMMUNITY (\"A1\")", &engine).unwrap();
        assert_eq!(v["members"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn m15_decide_emits_actions_reproducible_via_replay() {
        // M15 GATE: a decision is an Action event in the log; a fresh engine
        // replaying the same data sees the decisions; re-deciding is idempotent.
        let dir = tempfile::tempdir().unwrap();
        let edge = |from: &str, to: &str, etype: &str, conf: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("edge_from".into(), from.into());
            e.attrs.insert("edge_to".into(), to.into());
            e.attrs.insert("edge_type".into(), etype.into());
            e.attrs.insert("confidence".into(), conf.into());
            e
        };
        let fired = {
            let engine = engine_in(dir.path());
            for leaf in ["L1", "L2", "L3", "L4"] {
                engine.append(edge("H", leaf, "socio_de", "1.0")).unwrap();
            }
            engine
                .append(edge("X", "Y", "fraud_partner", "0.9"))
                .unwrap();
            let v = heraclitus_query::execute("DECIDE ()", &engine).unwrap();
            v["fired"].as_array().unwrap().len()
        };
        assert!(fired >= 2, "hub and fraud edge flagged");

        // Reopen: replay reconstructs the decisions (they are log events).
        let engine2 = engine_in(dir.path());
        let actions = heraclitus_query::execute("MATCH (n:Action) RETURN n", &engine2).unwrap();
        assert_eq!(
            actions.as_array().unwrap().len(),
            fired,
            "replay reproduces decisions"
        );

        // Deciding again on the reopened engine is idempotent.
        let v2 = heraclitus_query::execute("DECIDE ()", &engine2).unwrap();
        assert!(
            v2["fired"].as_array().unwrap().is_empty(),
            "no duplicate actions after replay"
        );
        assert_eq!(v2["skipped"].as_array().unwrap().len(), fired);
    }

    #[test]
    fn m16_simulate_does_not_touch_the_real_engine() {
        // M16 GATE: a counterfactual on the real engine changes the observed
        // result but leaves the base graph and the log untouched.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let edge = |from: &str, to: &str| {
            let mut e = Episode::new("ag", EventKind::Observation, vec![]);
            e.attrs.insert("edge_from".into(), from.into());
            e.attrs.insert("edge_to".into(), to.into());
            e.attrs.insert("edge_type".into(), "socio_de".into());
            e
        };
        for (a, b) in [
            ("A1", "A2"),
            ("A2", "A3"),
            ("A3", "A1"),
            ("B1", "B2"),
            ("A1", "B1"),
        ] {
            engine.append(edge(a, b)).unwrap();
        }
        let head_before = engine.snapshot();
        let real = heraclitus_query::execute("COMMUNITY (\"A1\")", &engine).unwrap();
        assert_eq!(
            real["members"].as_array().unwrap().len(),
            5,
            "A1..A3 + B1,B2 joined"
        );

        // Counterfactual removal splits the community.
        let cf = heraclitus_query::execute(
            "SIMULATE REMOVE EDGE (\"A1\", \"B1\", \"socio_de\") THEN COMMUNITY (\"A1\")",
            &engine,
        )
        .unwrap();
        assert_eq!(
            cf["members"].as_array().unwrap().len(),
            3,
            "bridge removed in the counterfactual"
        );

        // Base + log untouched.
        let real_again = heraclitus_query::execute("COMMUNITY (\"A1\")", &engine).unwrap();
        assert_eq!(real_again["members"].as_array().unwrap().len(), 5);
        assert_eq!(engine.snapshot(), head_before, "the log head did not move");
    }

    #[test]
    fn m17_adapt_learns_and_is_replay_stable() {
        // M17 GATE: ADAPT learns a better threshold from feedback on the engine,
        // and a reopened engine (replay) learns the exact same rule.
        let dir = tempfile::tempdir().unwrap();
        let feedback = |score: &str, verdict: &str| {
            let mut e = Episode::new("analyst", EventKind::Observation, vec![]);
            e.attrs
                .insert("feedback_rule".into(), "flag_anomaly".into());
            e.attrs.insert("score".into(), score.into());
            e.attrs.insert("verdict".into(), verdict.into());
            e
        };
        let learned = {
            let engine = engine_in(dir.path());
            for (s, v) in [
                ("3.0", "confirm"),
                ("2.0", "confirm"),
                ("1.6", "reject"),
                ("1.0", "reject"),
            ] {
                engine.append(feedback(s, v)).unwrap();
            }
            let r = heraclitus_query::execute("ADAPT ()", &engine).unwrap();
            assert!(r["adapted"]["f1"].as_f64().unwrap() > r["default"]["f1"].as_f64().unwrap());
            r["learned_threshold"].as_f64().unwrap()
        };

        // Reopen and re-learn: replay yields the identical rule.
        let engine2 = engine_in(dir.path());
        let r2 = heraclitus_query::execute("ADAPT ()", &engine2).unwrap();
        assert_eq!(
            r2["learned_threshold"].as_f64().unwrap(),
            learned,
            "replay learns the same rule"
        );
    }

    #[test]
    fn m18_require_lsn_contract_on_the_engine() {
        // M18 GATE: read-your-writes via the consistency contract. After N
        // appends, REQUIRE LSN >= N succeeds and REQUIRE LSN >= N+1 fails.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        for i in 0..3 {
            engine
                .append(Episode::new(
                    "ag",
                    EventKind::Observation,
                    format!("e{i}").into_bytes(),
                ))
                .unwrap();
        }
        let head = engine.snapshot();
        assert_eq!(head, 3);

        let ok = heraclitus_query::execute(
            &format!("REQUIRE LSN >= {head} MATCH (n) RETURN n"),
            &engine,
        )
        .unwrap();
        assert_eq!(ok.as_array().unwrap().len(), 3);

        let err = heraclitus_query::execute(
            &format!("REQUIRE LSN >= {} MATCH (n) RETURN n", head + 1),
            &engine,
        )
        .unwrap_err();
        assert!(format!("{err}").contains("consistency requirement not met"));
    }

    #[test]
    fn attr_index_resolves_equality_and_matches_reference() {
        // O índice secundário: `MATCH (n) WHERE n.cnpj = "X"` resolve pelo índice
        // (não por scan) e devolve exatamente os mesmos nós que a referência.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        for i in 0..500u64 {
            let mut e = Episode::new(
                "etl",
                EventKind::Observation,
                format!("emp {i}").into_bytes(),
            );
            let cnpj = if i % 50 == 7 {
                "11222333000144".to_string()
            } else {
                format!("{i:014}")
            };
            e.attrs.insert("cnpj".into(), cnpj);
            e.attrs.insert("uf".into(), "MG".into());
            engine.append(e).unwrap();
        }
        let q = r#"MATCH (n) WHERE n.cnpj = "11222333000144" RETURN n"#;
        let via_engine = heraclitus_query::execute(q, &engine).unwrap();
        // 10 ocorrências (i = 7,57,…,457)
        assert_eq!(via_engine.as_array().unwrap().len(), 10);

        // índice == scan de referência (mesmas linhas, mesma ordem)
        let be = LogBackend::new(engine.log.clone());
        let via_ref = heraclitus_query::execute(q, &be).unwrap();
        assert_eq!(
            via_engine, via_ref,
            "índice deve igualar o scan de referência"
        );

        // campo arbitrário também é indexado (uf), e valor inexistente => vazio
        assert_eq!(
            heraclitus_query::execute(r#"MATCH (n) WHERE n.uf = "MG" RETURN n"#, &engine)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            500
        );
        assert!(
            heraclitus_query::execute(r#"MATCH (n) WHERE n.cnpj = "0000" RETURN n"#, &engine)
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    /// SPEC-0046 §94 — a janela que o `reconcile_legal_holds` fecha, e que so
    /// passou a importar quando o hold se tornou colocavel.
    ///
    /// O `set_legal_hold_range` marca os segmentos que EXISTEM no momento em
    /// que o hold e colocado. Um segmento selado depois disso, dentro do mesmo
    /// intervalo de LSN, ficava sem o bit no HRKM — e o GC automatico
    /// coletava-o, apagando prova sob retencao judicial sem nada o assinalar.
    ///
    /// A task de GC do servidor passou a reconciliar antes de cada passagem.
    /// Este teste faz o mesmo pela via directa: coloca o hold, sela DEPOIS, e
    /// verifica que so apos a reconciliacao o segmento novo fica protegido.
    #[test]
    fn a_reconciliacao_protege_um_segmento_selado_depois_do_hold() {
        use heraclitus_compliance::RegulatoryPolicyEngine;

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        engine
            .append(Episode::new("a", EventKind::Observation, b"antes".to_vec()))
            .unwrap();

        // Hold com fim aberto ate um LSN muito a frente: cobre o que vier.
        let (ok, msg) = crate::grpc::legal_hold_op(
            &engine,
            "legal-hold-place",
            r#"{"hold_id":"h","lsn_start":0,"lsn_end":1000000,
                "authority":"tribunal","reason":"preservar"}"#,
        );
        assert!(ok, "{msg}");

        let v6 = engine.log.v6_arc().expect("v6");
        // Um segmento NOVO, selado depois de o hold ter sido colocado.
        engine
            .append(Episode::new(
                "a",
                EventKind::Observation,
                b"depois".to_vec(),
            ))
            .unwrap();
        v6.seal_active().unwrap();

        let sem_hold = v6
            .manifest()
            .segments_v2
            .iter()
            .filter(|s| !s.retention.legal_hold)
            .count();
        assert!(
            sem_hold > 0,
            "premissa do teste: tem de haver um segmento por proteger antes da reconciliacao"
        );

        let marcados = RegulatoryPolicyEngine::new(engine.log.clone())
            .reconcile_legal_holds()
            .unwrap();
        assert!(marcados > 0, "a reconciliacao nao marcou nada");
        assert_eq!(
            v6.manifest()
                .segments_v2
                .iter()
                .filter(|s| !s.retention.legal_hold)
                .count(),
            0,
            "sobrou um segmento no intervalo do hold sem proteccao no HRKM"
        );
    }

    /// Uma procura por um valor que o indice de atributos NUNCA guarda —
    /// SKIP_VALUES como `sim`, ou texto acima de MAX_VALUE_LEN — devolvia ZERO
    /// linhas sobre dados existentes: o `attr_lookup` do Engine dava `Some(vazio)`
    /// e o planner tomava-o como resposta final em vez de varrer.
    ///
    /// Isto e do CAMINHO POR OMISSAO (no unico), nao so do cluster.
    #[test]
    fn procura_por_valor_nao_indexavel_nao_devolve_vazio() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();

        // `sim` esta em SKIP_VALUES — nunca e indexado.
        let mut e = Episode::new("ana", EventKind::Observation, b"registo".to_vec());
        e.attrs.insert("ativo".into(), "sim".into());
        engine.append(e).unwrap();
        // Um valor longo (> 80 bytes) tambem nao e indexado.
        let mut longo = Episode::new("ana", EventKind::Observation, b"outro".to_vec());
        let texto = "x".repeat(120);
        longo.attrs.insert("descricao".into(), texto.clone());
        engine.append(longo).unwrap();

        let r = heraclitus_query::execute("MATCH (n) WHERE n.ativo = \"sim\" RETURN n", &engine)
            .unwrap();
        assert_eq!(
            r.as_array().unwrap().len(),
            1,
            "o episodio com ativo=sim tem de aparecer: {r:?}"
        );

        let r2 = heraclitus_query::execute(
            &format!("MATCH (n) WHERE n.descricao = \"{texto}\" RETURN n"),
            &engine,
        )
        .unwrap();
        assert_eq!(
            r2.as_array().unwrap().len(),
            1,
            "valor longo tambem tem de aparecer"
        );

        // E um valor indexavel legitimo continua a funcionar (o indice nao ficou
        // desligado por engano).
        let mut c = Episode::new("ana", EventKind::Observation, b"c".to_vec());
        c.attrs.insert("cpf".into(), "12345678900".into());
        engine.append(c).unwrap();
        let r3 =
            heraclitus_query::execute("MATCH (n) WHERE n.cpf = \"12345678900\" RETURN n", &engine)
                .unwrap();
        assert_eq!(r3.as_array().unwrap().len(), 1);
    }

    /// O mesmo pelo lado do indice ORDENADO: um intervalo que abrange um valor
    /// numerico ignorado (`0`, `-1`) tem de varrer, senao perde esses episodios.
    #[test]
    fn range_que_abrange_valor_ignorado_nao_perde_linhas() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();

        // saldo = 0 esta em SKIP_VALUES; nunca entra no indice ordenado.
        let mut zero = Episode::new("ana", EventKind::Observation, b"z".to_vec());
        zero.attrs.insert("saldo".into(), "0".into());
        engine.append(zero).unwrap();
        let mut cinco = Episode::new("ana", EventKind::Observation, b"c".to_vec());
        cinco.attrs.insert("saldo".into(), "5".into());
        engine.append(cinco).unwrap();

        // O intervalo [-10, 10] abrange o 0 ignorado: tem de os apanhar aos dois.
        let r = heraclitus_query::execute(
            "MATCH (n) WHERE n.saldo > -10 AND n.saldo < 10 RETURN n",
            &engine,
        )
        .unwrap();
        assert_eq!(
            r.as_array().unwrap().len(),
            2,
            "o intervalo abrange 0 (ignorado) e 5: {r:?}"
        );
    }

    /// A MESMA classe de falha, pelo lado do CAMPO e nao do valor (auditoria
    /// 2026-09-05, A48/A49). `AttrIndex::apply` so indexa `_agent`, `_kind` e
    /// as chaves de `event.attrs` — nunca campos do ENVELOPE. Mas o pos-filtro
    /// do planner serve `ts_hlc` do envelope, logo o hint gera-se e o Engine
    /// respondia `Some(vazio)` (por `lookup`/`lookup_range` de um campo que o
    /// dicionario nunca viu). O planner toma esse vazio como autoritativo e a
    /// query devolve ZERO linhas sobre dados que estao no log — enquanto o
    /// mesmo GQL sobre o backend de referencia devolve as linhas todas.
    #[test]
    fn procura_por_campo_do_envelope_nao_devolve_vazio() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();

        let mut e = Episode::new("ana", EventKind::Observation, b"registo".to_vec());
        e.attrs.insert("cpf".into(), "12345678900".into());
        engine.append(e).unwrap();
        let ts = engine.log.read(0).unwrap().unwrap().1.ts_hlc;
        assert!(ts > 1, "premissa: o HLC de um episodio real e > 1");

        // Igualdade sobre um campo do envelope (A49).
        let r = heraclitus_query::execute(
            &format!("MATCH (n) WHERE n.ts_hlc = \"{ts}\" RETURN n"),
            &engine,
        )
        .unwrap();
        assert_eq!(
            r.as_array().unwrap().len(),
            1,
            "o episodio tem esse ts_hlc e tem de aparecer: {r:?}"
        );

        // Intervalo sobre o mesmo campo (A48) — fora do guard dos SKIP_VALUES
        // (`0`/`-1`), portanto ia mesmo ao indice ordenado.
        let r2 =
            heraclitus_query::execute("MATCH (n) WHERE n.ts_hlc > 1 RETURN n", &engine).unwrap();
        assert_eq!(
            r2.as_array().unwrap().len(),
            1,
            "todo o episodio tem ts_hlc > 1: {r2:?}"
        );

        // NAO-REGRESSAO: o indice nao ficou desligado para os campos que ele
        // conhece de verdade, e um valor genuinamente inexistente continua a
        // dar zero.
        let r3 =
            heraclitus_query::execute("MATCH (n) WHERE n.cpf = \"12345678900\" RETURN n", &engine)
                .unwrap();
        assert_eq!(r3.as_array().unwrap().len(), 1, "{r3:?}");
        let r4 =
            heraclitus_query::execute("MATCH (n) WHERE n.cpf = \"00000000000\" RETURN n", &engine)
                .unwrap();
        assert_eq!(r4.as_array().unwrap().len(), 0, "{r4:?}");
    }

    /// PERDA SILENCIOSA POR CHECKPOINT NA JANELA ERRADA (auditoria 2026-09-05,
    /// A07).
    ///
    /// O LSN e atribuido dentro da seccao critica do worker do log, mas a
    /// indexacao corre FORA dela: com escrita concorrente, o LSN 1 pode ser
    /// aplicado (watermark -> 1) antes do 0. Um checkpoint que caia nessa
    /// janela grava um snapshot que declara watermark 1 mas nao contem o 0; no
    /// arranque seguinte o `catch_up` replaya so `(1, head]` e o episodio 0
    /// nunca mais entra nas views nem no indice de atributos — some do NEAREST,
    /// RECALL, MATCH e do `WHERE n.campo = "x"`, sem erro nem aviso, ate um
    /// rebuild manual.
    ///
    /// O teste materializa a janela em vez de a caçar por escalonamento:
    /// `begin_indexing` (o MESMO guard que o `append_internal` usa, nao uma
    /// costura de teste) mantem o episodio A em voo enquanto o B e indexado e
    /// o checkpoint corre noutra thread.
    #[test]
    fn checkpoint_nao_persiste_watermark_a_frente_de_um_append_em_voo() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(engine_in(dir.path()));

        let mut a = Episode::new("ag", EventKind::Observation, b"alfa rio".to_vec());
        a.attrs.insert("dossie".into(), "alfa".into());
        let mut b = Episode::new("ag", EventKind::Observation, b"beta rio".to_vec());
        b.attrs.insert("dossie".into(), "beta".into());

        let voo = engine.begin_indexing();
        // A leva o LSN MENOR e fica por indexar; B leva o maior e e indexado
        // primeiro — a ordem que faz o watermark ultrapassar um buraco.
        let (lsn_a, a_carimbado) = engine.log.append_stamped(a).unwrap();
        let (lsn_b, b_carimbado) = engine.log.append_stamped(b).unwrap();
        engine.index_applied(lsn_b, &b_carimbado);

        let e2 = engine.clone();
        let h = std::thread::spawn(move || e2.checkpoint_views().unwrap());
        // Margem larga: com dados minusculos, sem a barreira o checkpoint
        // termina muito antes disto.
        std::thread::sleep(std::time::Duration::from_millis(300));
        engine.index_applied(lsn_a, &a_carimbado);
        drop(voo);
        h.join().unwrap();
        drop(engine);

        // Arranque seguinte: o episodio A tem de estar no estado derivado.
        let engine2 = engine_in(dir.path());
        assert_eq!(
            engine2.stats()["text_indexed"].as_u64(),
            Some(2),
            "o episodio em voo desapareceu das views"
        );
        let v = heraclitus_query::execute("MATCH (n) WHERE n.dossie = \"alfa\" RETURN n", &engine2)
            .unwrap();
        assert_eq!(
            v.as_array().unwrap().len(),
            1,
            "o episodio em voo desapareceu do indice de atributos: {v}"
        );
    }

    /// A MESMA barreira, pelo lado do `checkpoint_attr` chamado SOZINHO — que e
    /// API publica e nao passa pelo `checkpoint_views` (auditoria 2026-09-05,
    /// A07). Sem ela, o `AttrIndex::save` grava um watermark que ja ultrapassou
    /// o LSN em voo e o arranque seguinte parte de `idx.watermark()`: o
    /// episodio A nunca mais e indexado.
    #[test]
    fn checkpoint_do_indice_de_atributos_espera_pelo_append_em_voo() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(engine_in(dir.path()));

        let mut a = Episode::new("ag", EventKind::Observation, b"alfa".to_vec());
        a.attrs.insert("dossie".into(), "alfa".into());
        let mut b = Episode::new("ag", EventKind::Observation, b"beta".to_vec());
        b.attrs.insert("dossie".into(), "beta".into());

        let voo = engine.begin_indexing();
        let (lsn_a, a_carimbado) = engine.log.append_stamped(a).unwrap();
        let (lsn_b, b_carimbado) = engine.log.append_stamped(b).unwrap();
        engine.index_applied(lsn_b, &b_carimbado);

        let e2 = engine.clone();
        let h = std::thread::spawn(move || e2.checkpoint_attr().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(300));
        engine.index_applied(lsn_a, &a_carimbado);
        drop(voo);
        h.join().unwrap();
        drop(engine);

        let engine2 = engine_in(dir.path());
        let v = heraclitus_query::execute("MATCH (n) WHERE n.dossie = \"alfa\" RETURN n", &engine2)
            .unwrap();
        assert_eq!(
            v.as_array().unwrap().len(),
            1,
            "o episodio em voo ficou fora do indice de atributos para sempre: {v}"
        );
    }

    #[test]
    fn append_partilha_o_mesmo_episodio_entre_log_broadcast_e_memtable() {
        // O caminho de append não faz cópias profundas do episódio: o que o
        // `tail_subscribe` entrega e o que a memtable guarda são a MESMA
        // alocação, carimbada pelo log e igual ao que ficou persistido.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        let mut tail = engine.log.tail_subscribe();

        let mut ep = Episode::new("ag", EventKind::Observation, b"partilhado".to_vec());
        ep.attrs.insert("chave".into(), "valor".into());
        let id = ep.id;
        let lsn = engine.append(ep).unwrap();

        let (lsn_tail, entregue) = tail.try_recv().unwrap();
        assert_eq!(lsn_tail, lsn);
        assert_eq!(entregue.id, id);
        assert_ne!(entregue.ts_hlc, 0, "o log carimba o HLC antes de publicar");
        let (lsn_mem, guardado) = engine.memtable.get_shared(&id).unwrap();
        assert_eq!(lsn_mem, lsn);
        assert!(
            Arc::ptr_eq(&entregue, &guardado),
            "a memtable guardou uma cópia em vez do Arc publicado pelo log"
        );

        let (_, persistido) = engine.log.read(lsn).unwrap().unwrap();
        assert_eq!(persistido.ts_hlc, guardado.ts_hlc);
        assert_eq!(persistido.content, guardado.content);
        assert_eq!(persistido.attrs, guardado.attrs);
    }

    /// O `view rebuild` aplicava DUAS vezes um append em voo (auditoria
    /// recursiva 2026-10-03, iteração 1).
    ///
    /// Sem a barreira do `index_gate`, o rebuild repunha as views e aplicava
    /// tudo ate ao head — incluindo um LSN ja commitado mas ainda por indexar —
    /// e o append aplicava-o depois outra vez. A `ActivationStore` conta cada
    /// `touch`, por isso o acesso ficava duplicado. A janela e materializada
    /// com `begin_indexing`, como nos testes do checkpoint acima.
    #[test]
    fn rebuild_nao_aplica_duas_vezes_um_append_em_voo() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(engine_in(dir.path()));
        engine
            .append(Episode::new(
                "ag",
                EventKind::Observation,
                b"antes".to_vec(),
            ))
            .unwrap();

        let ep = Episode::new("ag", EventKind::Observation, b"em voo".to_vec());
        let id = ep.id;
        let voo = engine.begin_indexing();
        let (lsn, carimbado) = engine.log.append_stamped(ep).unwrap();

        let e2 = engine.clone();
        let h = std::thread::spawn(move || e2.rebuild(None).unwrap());
        // Margem larga: com dados minusculos, sem a barreira o rebuild termina
        // muito antes disto e ja aplicou o LSN em voo.
        std::thread::sleep(std::time::Duration::from_millis(300));
        engine.index_applied(lsn, &carimbado);
        drop(voo);
        h.join().unwrap();

        let agora = (carimbado.ts_hlc >> 16) + 1;
        let apos_corrida = engine.activation.read().unwrap().score(&id, agora);
        // Referencia: um rebuild sem nenhum append em voo aplica cada LSN uma
        // unica vez — e o mesmo que um replay do LSN 0.
        engine.rebuild(None).unwrap();
        let referencia = engine.activation.read().unwrap().score(&id, agora);
        assert!(
            referencia.is_some(),
            "o episodio tem de estar na activation"
        );
        assert_eq!(
            apos_corrida, referencia,
            "o append em voo foi contado duas vezes pela activation"
        );
    }

    /// O MELHOR documento por BM25 desaparecia do `/recall` (auditoria
    /// 2026-09-05, A10).
    ///
    /// O canal de texto era a CONCATENACAO de dois rankings independentes — a
    /// memtable (contagem crua de ocorrencias) seguida do indice BM25 — numa
    /// unica "lista" entregue ao RRF. Como o RRF le a POSICAO como relevancia
    /// dentro da lista, os 200 hits da memtable ocupavam os ranks 0..199 e o
    /// topo do canal BM25 comecava no rank 200: pior do que o ULTIMO hit da
    /// memtable. Com mais de RECALL_N correspondencias, o melhor documento do
    /// corpus por BM25 caia fora do corte `.take(RECALL_N)` ANTES de o
    /// reranker o ver, e quem decidia o corte era a contagem crua de
    /// substrings.
    ///
    /// Montagem: UM episodio curtissimo com o termo uma vez (topo do BM25 pela
    /// normalizacao de comprimento, fundo da memtable que so conta
    /// ocorrencias) e 250 episodios LONGOS com o termo tres vezes. O canal de
    /// ativacao e neutralizado de proposito — um `touch` extra em cada
    /// episodio de ruido poe o alvo em ultimo nesse canal — para o teste medir
    /// SO o corte do canal de texto e nao a lotaria dos empates de recencia ao
    /// milissegundo.
    #[test]
    fn o_melhor_do_canal_bm25_sobrevive_ao_corte_do_recall() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());

        // Curto e com UMA ocorrencia: o melhor BM25 do corpus, e o pior da
        // memtable. Primeiro, para ser tambem o menos recente.
        let alvo = Episode::new("ag", EventKind::Observation, b"fraude".to_vec());
        let id_alvo = alvo.id.to_string();
        engine.append(alvo).unwrap();

        let enchimento = "processo administrativo interno arquivado ".repeat(40);
        let mut ruido = Vec::new();
        for i in 0..250 {
            let corpo = format!("{enchimento} fraude fraude fraude caso {i}");
            let e = Episode::new("ag", EventKind::Observation, corpo.into_bytes());
            ruido.push(e.id);
            engine.append(e).unwrap();
        }

        // Um acesso a mais em cada episodio de ruido: com dois acessos contra
        // um, a massa de ativacao deles fica ESTRITAMENTE acima da do alvo, e o
        // top-200 do canal de ativacao deixa o alvo de fora sem depender de
        // desempates.
        let recente = engine
            .log
            .read(engine.log.head() - 1)
            .unwrap()
            .unwrap()
            .1
            .ts_hlc
            >> 16;
        {
            let act = engine.activation.read().unwrap();
            for id in &ruido {
                act.touch(*id, recente);
            }
        }

        // k acima de RECALL_N: o que sai e exactamente o conjunto que
        // sobreviveu ao corte da fusao, sem truncagem posterior.
        let v = engine.recall("fraude", 250).unwrap();
        let ids: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap_or_default().to_string())
            .collect();
        assert!(
            ids.contains(&id_alvo),
            "o documento com o melhor BM25 do corpus foi cortado antes do reranker \
             ({} candidatos devolvidos)",
            ids.len()
        );
    }

    /// O RECALL do GQL lia CADA candidato duas vezes do log (auditoria
    /// 2026-09-05, A56): `QueryBackend::recall` chamava `Engine::recall`, que
    /// ja hidratava cada candidato e construia um JSON com o `content`
    /// completo, deitava tudo fora excepto `lsn`/`score`, e voltava a ler o
    /// mesmo LSN para reconstruir o `Episode` que tinha existido dez linhas
    /// antes. Cada leitura sao dois preads posicionais + CRC-32C +
    /// desserializacao + decifra.
    ///
    /// O teste mede as duas coisas que importam: que o RESULTADO nao mudou (as
    /// linhas do GQL continuam a ser exactamente as de `Engine::recall`, que e
    /// o oraculo) e que o numero de leituras caiu para uma por linha.
    #[test]
    fn recall_do_gql_nao_le_cada_candidato_duas_vezes_do_log() {
        let dir = tempfile::tempdir().unwrap();
        // Formato legado de proposito: e ai que vive o contador de leituras. O
        // caminho do RECALL e o mesmo nos dois formatos (`self.log.read`),
        // portanto medi-lo aqui prova-o para ambos.
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::Legacy,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..20 {
            engine
                .append(Episode::new(
                    "ag",
                    EventKind::Observation,
                    format!("rio caudaloso numero {i}").into_bytes(),
                ))
                .unwrap();
        }

        // ORACULO: as linhas que o caminho JSON (REST/gRPC) devolve. O caminho
        // do GQL tem de concordar com ele, linha a linha e pela mesma ordem.
        let esperado = engine.recall("rio", 10).unwrap();
        let esperado: Vec<(u64, String, String)> = esperado
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["lsn"].as_u64().unwrap_or(0),
                    r["id"].as_str().unwrap_or_default().to_string(),
                    // Comparar o score como texto: o que importa e ser o MESMO
                    // numero, e um f32 formatado nao tem ambiguidade de igualdade.
                    format!("{:?}", r["score"].as_f64().unwrap_or(0.0) as f32),
                )
            })
            .collect();
        assert!(
            !esperado.is_empty(),
            "montagem: o recall tem de devolver algo"
        );

        let ler_contador = || {
            engine
                .log
                .leituras_efectuadas()
                .expect("o log legado tem o contador de leituras")
        };
        let antes = ler_contador();
        let linhas = QueryBackend::recall(&engine, "rio", 10, None).unwrap();
        let gastas = ler_contador() - antes;

        let obtido: Vec<(u64, String, String)> = linhas
            .iter()
            .map(|(l, e, s)| (*l, e.id.to_string(), format!("{s:?}")))
            .collect();
        assert_eq!(obtido, esperado, "o refactor mexeu no que o RECALL devolve");

        // `+1` e a leitura do head que fixa o relogio da recencia (ACT-R).
        assert!(
            gastas >= linhas.len() as u64,
            "o contador de leituras tem de contar: {gastas} para {} linhas",
            linhas.len()
        );
        assert!(
            gastas <= linhas.len() as u64 + 1,
            "RECALL leu {gastas} vezes para {} linhas (era 2x + 1)",
            linhas.len()
        );
    }

    /// Soak nightly de 20/10/2026: `ORDER BY DIST_HYP(...) ASC LIMIT k` sai dos
    /// vetores residentes do HNSW em vez de descodificar o log inteiro. Contra
    /// um oraculo calculado a mao sobre o log, com o mais proximo de todos num
    /// `AgentEvidence`, que nunca passa pelas views.
    #[test]
    fn order_by_dist_hyp_sai_dos_vetores_residentes_e_ve_o_que_falta_no_indice() {
        for formato in [
            heraclitus_core::StorageFormat::Legacy,
            HeraclitusConfig::default().storage_format,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                storage_format: formato,
                ..Default::default()
            };
            let engine = Engine::open(&cfg).unwrap();
            for i in 0..300u32 {
                let mut e =
                    Episode::new("ag", EventKind::Observation, format!("e{i}").into_bytes());
                if i % 11 != 0 {
                    e.embedding = Some(heraclitus_core::ProductPoint {
                        hyp: vec![(i % 17) as f32 / 100.0, (i % 5) as f32 / 100.0],
                        sph: vec![],
                        euc: vec![],
                    });
                }
                engine.append(e).unwrap();
            }
            // Fora da grelha das observacoes (multiplos de 0,01): nenhuma pode
            // empatar a distancia 0 com a evidencia e ganhar pelo LSN menor.
            let mut evidencia = Episode::new(
                "ag",
                EventKind::Custom("AgentEvidence".into()),
                b"evidencia".to_vec(),
            );
            evidencia.embedding = Some(heraclitus_core::ProductPoint {
                hyp: vec![0.055, 0.025],
                sph: vec![],
                euc: vec![],
            });
            let lsn_evidencia = engine.append(evidencia).unwrap();

            // O indice nao tem o AgentEvidence nem os episodios sem embedding.
            let residentes = engine
                .resident_vector_keys(0, engine.head(), &|_| Some(0.0))
                .unwrap()
                .unwrap();
            assert_eq!(residentes.len(), 300 - 28, "{formato:?}");
            assert!(residentes.iter().all(|(l, _)| *l != lsn_evidencia));

            // ORACULO: a mesma distancia do planner, sobre todos os episodios
            // do log, ordenada por (distancia, LSN), sem embedding no fim.
            let q = [0.055f32, 0.025];
            let k1 = ProductMetric::default().sig.k1;
            let mut todas: Vec<(f64, Lsn)> = engine
                .log
                .scan_capped(0, engine.head(), usize::MAX)
                .unwrap()
                .into_iter()
                .map(|(l, e)| {
                    let d = e
                        .embedding
                        .as_ref()
                        .filter(|p| p.hyp.len() == q.len())
                        .map(|p| heraclitus_manifold::dist_hyp(&q, &p.hyp, -k1))
                        .unwrap_or(f64::INFINITY);
                    (d, l)
                })
                .collect();
            todas.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            let esperado: Vec<u64> = todas.iter().take(5).map(|(_, l)| *l).collect();
            assert_eq!(esperado[0], lsn_evidencia, "montagem: o mais proximo");

            let antes = engine.log.leituras_efectuadas();
            let v = heraclitus_query::execute(
                "MATCH (n) RETURN n ORDER BY DIST_HYP([0.055, 0.025]) ASC LIMIT 5",
                &engine,
            )
            .unwrap();
            let obtido: Vec<u64> = v
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["lsn"].as_u64().unwrap())
                .collect();
            assert_eq!(obtido, esperado, "{formato:?}");

            // O varrimento antigo nao faz leituras pontuais; o atalho faz
            // exactamente uma por linha devolvida.
            if let (Some(antes), Some(depois)) = (antes, engine.log.leituras_efectuadas()) {
                assert_eq!(depois - antes, 5, "{formato:?}");
            }
        }
    }

    /// Teto de memoria dos indices: com `reject_writes`, as escritas de
    /// clientes (gRPC via `append_idempotent`, GQL `CREATE`) sao recusadas com
    /// `ResourceExhausted` enquanto a ultima amostra estiver acima do teto; as
    /// escritas internas continuam. Com `warn`, so sinaliza.
    #[test]
    fn teto_de_memoria_dos_indices_recusa_so_escritas_de_clientes() {
        let abrir = |politica| {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                storage_format: heraclitus_core::StorageFormat::V6,
                index_memory_budget_bytes: Some(1),
                index_memory_policy: politica,
                ..Default::default()
            };
            (Engine::open(&cfg).unwrap(), dir)
        };
        let episodio =
            |i: u32| Episode::new("ag", EventKind::Observation, format!("e{i}").into_bytes());

        let (engine, _dir) = abrir(heraclitus_core::IndexMemoryPolicy::RejectWrites);
        // Escrita interna: nunca passa pelo teto.
        engine.append(episodio(0)).unwrap();
        let amostra = engine.amostrar_memoria_dos_indices();
        assert!(amostra.total() > 1, "{amostra:?}");
        assert!(amostra.over_budget());
        assert!(matches!(
            engine.append_idempotent(episodio(1), "chave-1"),
            Err(HeraclitusError::ResourceExhausted(_))
        ));
        assert!(matches!(
            heraclitus_query::execute("CREATE (n:Nota {texto: \"x\"})", &engine),
            Err(HeraclitusError::ResourceExhausted(_))
        ));
        engine.append(episodio(2)).unwrap();
        // Métricas e /stats publicam a amostra.
        let prometheus = engine.prometheus_metrics().unwrap();
        assert!(prometheus.contains("heraclitus_index_resident_bytes{index=\"vector\"}"));
        assert!(prometheus.contains("heraclitus_index_memory_over_budget 1"));
        assert_eq!(engine.stats()["index_memory"]["budget"], 1);

        let (engine, _dir) = abrir(heraclitus_core::IndexMemoryPolicy::Warn);
        engine.append(episodio(0)).unwrap();
        assert!(engine.amostrar_memoria_dos_indices().over_budget());
        engine.append_idempotent(episodio(1), "chave-1").unwrap();
        assert!(engine.verificar_teto_de_memoria().is_ok());
        heraclitus_query::execute("CREATE (n:Nota {texto: \"x\"})", &engine).unwrap();
    }

    /// Soak nightly de 20/10/2026: `WHERE n.agent_id = "x"` sai do indice de
    /// atributos v8 (`_agent` + `_agent_ev`), com as evidencias desse agente
    /// incluidas e o LIMIT empurrado para a hidratacao.
    #[test]
    fn agent_id_sai_do_indice_e_inclui_as_evidencias_do_agente() {
        for formato in [
            heraclitus_core::StorageFormat::Legacy,
            HeraclitusConfig::default().storage_format,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                storage_format: formato,
                ..Default::default()
            };
            let engine = Engine::open(&cfg).unwrap();
            let agentes = ["ana", "bia", "eva"];
            for i in 0..200usize {
                let kind = if i % 10 == 0 {
                    EventKind::Custom("AgentEvidence".into())
                } else {
                    EventKind::Observation
                };
                engine
                    .append(Episode::new(
                        agentes[i % agentes.len()],
                        kind,
                        format!("e{i}").into_bytes(),
                    ))
                    .unwrap();
            }

            // ORACULO: o log inteiro, filtrado a mao.
            let esperado: Vec<(u64, bool)> = engine
                .log
                .scan_capped(0, engine.head(), usize::MAX)
                .unwrap()
                .into_iter()
                .filter(|(_, e)| e.agent_id == "ana")
                .map(|(l, e)| {
                    (
                        l,
                        matches!(&e.kind, EventKind::Custom(k) if k == "AgentEvidence"),
                    )
                })
                .collect();
            assert!(
                esperado.iter().any(|(_, evidencia)| *evidencia),
                "montagem: a ana tem evidencias"
            );

            let lsns = |gql: &str| -> Vec<u64> {
                heraclitus_query::execute(gql, &engine)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r["lsn"].as_u64().unwrap())
                    .collect()
            };
            let todos: Vec<u64> = esperado.iter().map(|(l, _)| *l).collect();
            assert_eq!(
                lsns("MATCH (n) WHERE n.agent_id = \"ana\" RETURN n"),
                todos,
                "{formato:?}"
            );

            // O skip-scan nao faz leituras pontuais; o indice faz uma por linha.
            let antes = engine.log.leituras_efectuadas();
            assert_eq!(
                lsns("MATCH (n) WHERE n.agent_id = \"ana\" RETURN n LIMIT 4"),
                todos[..4].to_vec(),
                "{formato:?}"
            );
            if let (Some(antes), Some(depois)) = (antes, engine.log.leituras_efectuadas()) {
                assert_eq!(depois - antes, 4, "{formato:?}");
            }

            // Frames H-VM nao passam pelo indice: esse agente varre.
            assert!(engine
                .builtin_eq_lsns("agent_id", vm_bridge::HVM_AGENT, None)
                .unwrap()
                .is_none());
            assert!(engine
                .builtin_eq_lsns("session_id", "s", None)
                .unwrap()
                .is_none());

            // Um cliente nao pode forjar o pseudo-campo das evidencias.
            let mut forjado = Episode::new("eva", EventKind::Observation, b"f".to_vec());
            forjado.attrs.insert(
                heraclitus_index_attr::AGENT_EVIDENCE_FIELD.into(),
                "ana".into(),
            );
            assert!(engine.append(forjado).is_err());
        }
    }

    /// A guarda ao nivel do backend, sem passar pelo planner: um campo que o
    /// indice nunca viu tem de dar `None` ("nao sei responder; varre"), nunca
    /// `Some(vazio)` ("nao ha nada"), que e o que o LogBackend de referencia ja
    /// fazia (auditoria 2026-09-05, A48/A49).
    #[test]
    fn indice_que_nao_conhece_o_campo_recua_para_o_varrimento() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        let mut e = Episode::new("ana", EventKind::Observation, b"registo".to_vec());
        e.attrs.insert("cor".into(), "azul".into());
        engine.append(e).unwrap();

        assert!(
            matches!(
                QueryBackend::attr_lookup(&engine, "campo_fora_do_indice", "x", None),
                Ok(None)
            ),
            "campo desconhecido: o indice nao pode responder"
        );
        assert!(
            matches!(
                QueryBackend::attr_range_lookup(
                    &engine,
                    "campo_fora_do_indice",
                    Some((1.0, false)),
                    None,
                    None
                ),
                Ok(None)
            ),
            "campo desconhecido, pelo lado do range"
        );
        // Campo CONHECIDO sem correspondencias continua a ser vazio
        // autoritativo — nao se trocou uma mentira por um varrimento sempre.
        assert!(
            matches!(
                QueryBackend::attr_lookup(&engine, "cor", "vermelho", None),
                Ok(Some(ref v)) if v.is_empty()
            ),
            "campo conhecido sem matches: o vazio E a resposta certa"
        );
    }
}

#[cfg(test)]
mod legal_hold_entrypoint_tests {
    use super::*;
    use heraclitus_core::config::HeraclitusConfig;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy};
    use std::sync::Arc;

    /// SPEC-0046 §94 / C10 — a porta de entrada do legal hold.
    ///
    /// A verificacao adversarial de 2026-08-30 apurou que o circuito estava
    /// inteiro e era **inalcancavel**: `place_legal_hold` persiste o evento e
    /// carimba o HRKM, o `plan_gc` respeita-o, o `ensure_crypto_shred_allowed`
    /// bloqueia — e nada em producao podia criar um hold. Nem rota REST, nem
    /// RPC, nem comando. §94 era uma garantia que so os testes exerciam.
    ///
    /// Este teste percorre a operacao do RPC `admin`, com o corpo JSON que um
    /// operador enviaria, e verifica o EFEITO: bloqueia, lista, liberta.
    #[test]
    fn a_operacao_admin_coloca_lista_e_levanta_um_hold() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            encryption_at_rest: true,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let agent = "titular:hmac-sha256:sujeito-retido";
        let lsn = engine
            .append(Episode::new(
                agent,
                EventKind::Custom("PersonalData".into()),
                b"protegido".to_vec(),
            ))
            .unwrap();

        // Antes do hold, o shred passa — e este ramo do teste e o que da
        // significado ao resto: sem ele, "bloqueado" podia ser um shred que
        // nunca funcionou.
        let sonda = "titular:hmac-sha256:sem-hold";
        engine
            .append(Episode::new(
                sonda,
                EventKind::Custom("PersonalData".into()),
                b"efemero".to_vec(),
            ))
            .unwrap();
        assert!(engine.shred(sonda).unwrap());

        let (ok, msg) = crate::grpc::legal_hold_op(
            &engine,
            "legal-hold-place",
            &format!(
                r#"{{"hold_id":"hold-1","lsn_start":{lsn},"lsn_end":{lsn},
                     "authority":"tribunal","reason":"preservar prova"}}"#
            ),
        );
        assert!(ok, "{msg}");

        // A listagem diz a verdade sobre o que esta retido.
        let (ok, listagem) = crate::grpc::legal_hold_op(&engine, "legal-holds", "");
        assert!(ok, "{listagem}");
        let holds: serde_json::Value = serde_json::from_str(&listagem).unwrap();
        assert_eq!(holds.as_array().unwrap().len(), 1);
        assert_eq!(holds[0]["hold_id"], "hold-1");
        assert_eq!(holds[0]["authority"], "tribunal");

        // O efeito: §98 (crypto-shred) cede perante §94 (legal hold) — C10.
        assert!(engine.shred(agent).is_err());
        assert_eq!(
            engine.log.read(lsn).unwrap().unwrap().1.content,
            b"protegido"
        );

        // E o GC nao pode coletar o que esta retido.
        if let Some(v6) = engine.log.v6_arc() {
            let plano = v6
                .gc_plan(heraclitus_log::v6::GcRunOptions::default())
                .unwrap();
            assert!(
                plano.generations.is_empty(),
                "o GC nao pode ter candidatos com um hold activo: {:?}",
                plano.generations
            );
        }

        // Levantar exige autoridade e razao, e e auditado no log.
        let (ok, msg) = crate::grpc::legal_hold_op(
            &engine,
            "legal-hold-release",
            r#"{"hold_id":"hold-1","authority":"tribunal","reason":"caso encerrado"}"#,
        );
        assert!(ok, "{msg}");

        let (_, listagem) = crate::grpc::legal_hold_op(&engine, "legal-holds", "");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&listagem)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert!(engine.shred(agent).unwrap());
    }

    /// Um pedido sem autoridade ou sem razao e recusado: um hold anonimo nao
    /// e accionavel por quem o tiver de justificar depois.
    #[test]
    fn um_hold_sem_autoridade_ou_razao_e_recusado() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        for corpo in [
            r#"{"hold_id":"h","lsn_start":0,"lsn_end":0,"reason":"r"}"#,
            r#"{"hold_id":"h","lsn_start":0,"lsn_end":0,"authority":"a"}"#,
            r#"{"lsn_start":0,"lsn_end":0,"authority":"a","reason":"r"}"#,
            "isto nao e json",
        ] {
            let (ok, _) = crate::grpc::legal_hold_op(&engine, "legal-hold-place", corpo);
            assert!(!ok, "aceitou um pedido incompleto: {corpo}");
        }
    }

    /// Sem `lsn_end`, o hold cobre o que existe AGORA — nao o futuro. Um hold
    /// de fim aberto reteria eventos que nenhuma autoridade avaliou.
    #[test]
    fn um_hold_sem_fim_nao_retem_o_futuro() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        engine
            .append(Episode::new("a", EventKind::Observation, b"antes".to_vec()))
            .unwrap();
        let (ok, _) = crate::grpc::legal_hold_op(
            &engine,
            "legal-hold-place",
            r#"{"hold_id":"h","authority":"a","reason":"r"}"#,
        );
        assert!(ok);
        let depois = engine
            .append(Episode::new(
                "a",
                EventKind::Observation,
                b"depois".to_vec(),
            ))
            .unwrap();

        let (_, listagem) = crate::grpc::legal_hold_op(&engine, "legal-holds", "");
        let holds: serde_json::Value = serde_json::from_str(&listagem).unwrap();
        assert!(
            holds[0]["lsn_end"].as_u64().unwrap() < depois,
            "o hold cobriu um evento posterior a sua criacao"
        );
    }
}

#[cfg(test)]
mod regulatory_entrypoint_tests {
    use super::*;
    use heraclitus_compliance::{
        BusinessCalendar, ComplianceContext, ComplianceEvidenceRef, CompliancePredicate,
        ComplianceRequirement, ConfiguredRegulatoryPolicy, DeadlinePolicy, DeferredAnchorRequest,
        DeferredTransferPolicy, IncidentPackageData, InstitutionalSigner, LocalTsa,
        ModelBundlePolicy, ModelManifest, PolicyActivation, PolicyIdentity, PrivacyExportPolicy,
        PrivacyIncidentAssessment, RegulatoryRule, RequirementEffect, RetentionClass, RiskLevel,
        SignedDeferredAnchorRequest, SoftKeySigner,
    };
    use heraclitus_core::{FsyncPolicy, HeraclitusConfig};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    #[test]
    fn admin_activates_evaluates_lists_and_enforces_regulatory_policy() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            encryption_at_rest: true,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let subject = "titular:hmac-sha256:policy-protected";
        engine
            .append(Episode::new(
                subject,
                EventKind::Custom("PersonalData".into()),
                b"protected by policy".to_vec(),
            ))
            .unwrap();

        let policy = ConfiguredRegulatoryPolicy::new(
            "lgpd-retention",
            "2026.1",
            0,
            vec![RegulatoryRule {
                rule_id: "prevent-personal-data-destruction".into(),
                predicate: CompliancePredicate {
                    event_kind: Some("PersonalData".into()),
                    retention_class: Some(RetentionClass::PersonalData),
                    attr_equals: BTreeMap::new(),
                },
                requirements: vec![ComplianceRequirement {
                    requirement_id: "legal-basis-required".into(),
                    legal_basis: "LGPD art. 16".into(),
                    effect: RequirementEffect::PreventDestruction,
                }],
            }],
        )
        .unwrap();
        let activation = PolicyActivation {
            policy,
            activated_by: "dpo@example.test".into(),
            approval_ref: "change-0046".into(),
        };
        let (ok, message) = crate::grpc::regulatory_policy_op(
            &engine,
            "regulatory-policy-activate",
            &serde_json::to_string(&activation).unwrap(),
        );
        assert!(ok, "{message}");

        let context = ComplianceContext {
            subject_id: subject.into(),
            event_kind: "PersonalData".into(),
            attrs: BTreeMap::new(),
            retention_class: RetentionClass::PersonalData,
            effective_at: 0,
            as_of_lsn: engine.log.head().saturating_sub(1),
        };
        let request = serde_json::json!({
            "policy_id": "lgpd-retention",
            "context": context,
        });
        let (ok, decision) =
            crate::grpc::regulatory_policy_op(&engine, "regulatory-evaluate", &request.to_string());
        assert!(ok, "{decision}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&decision).unwrap()["decision"]
                ["requirements"][0]["effect"]["effect"],
            "prevent_destruction"
        );

        let (ok, policies) = crate::grpc::regulatory_policy_op(&engine, "regulatory-policies", "");
        assert!(ok, "{policies}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&policies)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let (ok, decisions) =
            crate::grpc::regulatory_policy_op(&engine, "regulatory-decisions", "");
        assert!(ok, "{decisions}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&decisions)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );

        assert!(
            engine.shred(subject).is_err(),
            "a decisão persistida precisa bloquear a destruição real"
        );
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: uma decisão persistida com
    /// `RetainForSeconds` era ignorada pelo gate do crypto-shred (só
    /// `PreventDestruction` vetava), e a chave do titular era destruída dentro
    /// da janela de retenção. A retenção tem de vetar enquanto a janela
    /// (ancorada no carimbo da avaliação) não expirar, e deixar de vetar
    /// depois dela — senão a decisão append-only bloquearia para sempre.
    #[test]
    fn retencao_regulatoria_bloqueia_crypto_shred_ate_expirar() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            encryption_at_rest: true,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let longa = "agent-7";
        let curta = "agent-8";
        for (agente, kind) in [(longa, "IncidentRecord"), (curta, "ShortIncident")] {
            engine
                .append(Episode::new(
                    agente,
                    EventKind::Custom(kind.into()),
                    b"incident evidence".to_vec(),
                ))
                .unwrap();
        }
        let regra = |rule_id: &str, kind: &str, seconds: u64| RegulatoryRule {
            rule_id: rule_id.into(),
            predicate: CompliancePredicate {
                event_kind: Some(kind.into()),
                retention_class: Some(RetentionClass::IncidentEvidence),
                attr_equals: BTreeMap::new(),
            },
            requirements: vec![ComplianceRequirement {
                requirement_id: format!("retain-{rule_id}"),
                legal_basis: "GSI/PR IN 1".into(),
                effect: RequirementEffect::RetainForSeconds { seconds },
            }],
        };
        let policy = ConfiguredRegulatoryPolicy::new(
            "gov-br-retention",
            "2026.1",
            0,
            vec![
                regra("incident-evidence", "IncidentRecord", 31_536_000),
                regra("short-evidence", "ShortIncident", 1),
            ],
        )
        .unwrap();
        let activation = PolicyActivation {
            policy,
            activated_by: "dpo@example.test".into(),
            approval_ref: "change-0046".into(),
        };
        let (ok, message) = crate::grpc::regulatory_policy_op(
            &engine,
            "regulatory-policy-activate",
            &serde_json::to_string(&activation).unwrap(),
        );
        assert!(ok, "{message}");
        let mut ancora_curta_ms = None;
        for (agente, kind) in [(longa, "IncidentRecord"), (curta, "ShortIncident")] {
            let context = ComplianceContext {
                subject_id: agente.into(),
                event_kind: kind.into(),
                attrs: BTreeMap::new(),
                retention_class: RetentionClass::IncidentEvidence,
                effective_at: 0,
                as_of_lsn: engine.log.head().saturating_sub(1),
            };
            let request = serde_json::json!({
                "policy_id": "gov-br-retention",
                "context": context,
            });
            let (ok, decision) = crate::grpc::regulatory_policy_op(
                &engine,
                "regulatory-evaluate",
                &request.to_string(),
            );
            assert!(ok, "{decision}");
            let decision = serde_json::from_str::<serde_json::Value>(&decision).unwrap();
            assert_eq!(
                decision["decision"]["requirements"][0]["effect"]["effect"],
                "retain_for_seconds"
            );
            if agente == curta {
                ancora_curta_ms = engine.ts_ms(decision["lsn"].as_u64().unwrap());
            }
        }

        let erro = engine
            .shred(longa)
            .expect_err("a retenção de um ano tem de bloquear o crypto-shred");
        assert!(erro.to_string().contains("retenção"), "{erro}");

        // A janela ancora no carimbo HLC da avaliação e o veto compara-o com o
        // relógio de parede. Um sleep fixo de 1,2 s falhava ~1 vez em 20 no
        // WSL2, onde o NTP faz o relógio recuar ~1,35 s: o carimbo ficava à
        // frente do relógio e a janela ainda não tinha expirado (o veto estava
        // certo; recuar o relógio só prolonga a retenção). Espera-se pelo mesmo
        // critério da produção e tenta-se de novo se o relógio recuar entre a
        // leitura daqui e a do shred.
        let expira_ms = ancora_curta_ms.expect("carimbo da avaliação curta") + 1_000;
        let agora_ms = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        };
        let limite = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if agora_ms() >= expira_ms {
                match engine.shred(curta) {
                    Ok(destruida) => {
                        assert!(destruida, "expirada a janela, a retenção deixa de vetar");
                        break;
                    }
                    Err(erro) if erro.to_string().contains("retenção") => {}
                    Err(erro) => {
                        panic!("expirada a janela, o shred falhou por outra razão: {erro}")
                    }
                }
            }
            assert!(
                std::time::Instant::now() < limite,
                "a retenção de 1 s continuou a vetar 30 s depois da avaliação"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            engine.shred(longa).is_err(),
            "a retenção longa continua a vetar"
        );
    }

    #[test]
    fn admin_builds_auditable_anpd_draft_under_the_server_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let evidence = Episode::new(
            "sentinel",
            EventKind::Custom("IncidentEvidence".into()),
            b"evidence".to_vec(),
        );
        let evidence_id = evidence.id;
        let evidence_lsn = engine.append_internal(evidence).unwrap();
        let evidence_ref = ComplianceEvidenceRef {
            lsn: evidence_lsn,
            event_id: evidence_id,
            relation: "source incident".into(),
        };
        let assessment = PrivacyIncidentAssessment {
            assessment_id: "assessment-anpd-1".into(),
            incident_id: "incident-anpd-1".into(),
            personal_data_involved: true,
            categories: vec!["credentials".into()],
            estimated_subjects: Some(12),
            vulnerable_subjects: false,
            sensitive_data: false,
            estimated_risk: RiskLevel::High,
            evidence: vec![evidence_ref.clone()],
            assessed_by: "privacy-officer".into(),
            assessed_at_lsn: engine.log.head(),
            policy: PolicyIdentity {
                policy_id: "incident-assessment".into(),
                version: "2026.1".into(),
                digest: [7; 32],
                effective_from: 0,
            },
        };
        let (ok, message) = crate::grpc::privacy_incident_op(
            &engine,
            "privacy-assessment",
            &serde_json::to_string(&assessment).unwrap(),
        );
        assert!(ok, "{message}");

        let deadline_policy = DeadlinePolicy::new(
            "anpd-deadline",
            "resolution-15-2024/v1",
            0,
            "ANPD",
            3,
            20,
            "Resolução CD/ANPD 15/2024",
            BusinessCalendar::default(),
        )
        .unwrap();
        let deadline_request = serde_json::json!({
            "incident_id": "incident-anpd-1",
            "triggered_at": 0,
            "policy": deadline_policy,
        });
        let (ok, deadline_response) = crate::grpc::privacy_incident_op(
            &engine,
            "privacy-deadline",
            &deadline_request.to_string(),
        );
        assert!(ok, "{deadline_response}");
        let deadline_id = serde_json::from_str::<serde_json::Value>(&deadline_response).unwrap()
            ["deadline"]["deadline_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let export_policy = PrivacyExportPolicy::new(
            "anpd-export",
            "2026.1",
            0,
            [
                "assessment".into(),
                "incident".into(),
                "affected_data".into(),
                "mitigation".into(),
                "timeline".into(),
            ]
            .into_iter()
            .collect::<BTreeSet<String>>(),
            BTreeSet::new(),
        )
        .unwrap();
        let package_request = serde_json::json!({
            "assessment_id": "assessment-anpd-1",
            "deadline_id": deadline_id,
            "export_id": "incident-anpd-1",
            "data": IncidentPackageData {
                summary: "credential disclosure under investigation".into(),
                affected_assets: vec!["portal".into()],
                affected_data: BTreeMap::from([("category".into(), "credential".into())]),
                mitigation_actions: vec!["credential rotation".into()],
                timeline: vec![evidence_ref],
                evidence_anchor_ids: vec!["anchor-1".into()],
            },
            "export_policy": export_policy,
        });
        let (ok, package_response) = crate::grpc::privacy_incident_op(
            &engine,
            "privacy-package",
            &package_request.to_string(),
        );
        assert!(ok, "{package_response}");
        let expected = dir.path().join("compliance/exports/anpd/incident-anpd-1");
        assert!(expected.join("evidence-manifest.json").is_file());
        assert!(expected.join("privacy-sanitization.json").is_file());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&package_response).unwrap()["receipt"]
                ["submission_state"],
            "awaiting_human_authorization"
        );

        let (ok, state) = crate::grpc::privacy_incident_op(&engine, "privacy-state", "");
        assert!(ok, "{state}");
        let state: serde_json::Value = serde_json::from_str(&state).unwrap();
        assert_eq!(state["assessments"].as_array().unwrap().len(), 1);
        assert_eq!(state["deadlines"].as_array().unwrap().len(), 1);
        assert_eq!(state["exports"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn admin_prepares_and_imports_a_signed_air_gap_anchor_without_raw_events() {
        use heraclitus_compliance::{stamp_deferred_request, BundleSignatureScheme};

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        engine
            .append(Episode::new(
                "evidence-source",
                EventKind::Observation,
                b"raw evidence must stay here".to_vec(),
            ))
            .unwrap();
        let v6 = engine.log.v6_arc().unwrap();
        v6.seal_active().unwrap();
        let sealed = v6.manifest().segments_v2[0].clone();

        let prepare = serde_json::json!({
            "lsn_start": sealed.first_lsn,
            "lsn_end": sealed.last_lsn,
            "created_at_hlc": 42,
        });
        let (ok, request_json) = crate::grpc::deferred_anchor_op(
            &engine,
            "deferred-anchor-prepare",
            &prepare.to_string(),
        );
        assert!(ok, "{request_json}");
        assert!(
            !request_json.contains("raw evidence"),
            "a fronteira air-gap transportou conteúdo bruto"
        );
        let request: DeferredAnchorRequest = serde_json::from_str(&request_json).unwrap();

        let export_signer = SoftKeySigner::generate("offline-zone");
        let response_signer = SoftKeySigner::generate("connected-zone");
        let signed_request = SignedDeferredAnchorRequest::sign(
            request,
            &export_signer,
            BundleSignatureScheme::P256Development,
        )
        .unwrap();
        let response_key = response_signer
            .sign_snapshot(b"key-discovery")
            .unwrap()
            .public_key_sec1;
        let policy = DeferredTransferPolicy {
            policy_id: "air-gap-transfer".into(),
            version: "2026.1".into(),
            approved_export_key_digests: [
                *blake3::hash(&signed_request.signature.public_key).as_bytes()
            ]
            .into_iter()
            .collect(),
            approved_response_key_digests: [*blake3::hash(&response_key).as_bytes()]
                .into_iter()
                .collect(),
            allowed_signature_schemes: [BundleSignatureScheme::P256Development]
                .into_iter()
                .collect(),
            max_timestamp_token_bytes: 1024 * 1024,
        };
        let tsa = LocalTsa::generate("ACT-dev");
        let signed_response = stamp_deferred_request(
            &signed_request,
            &policy,
            &tsa,
            &response_signer,
            BundleSignatureScheme::P256Development,
        )
        .unwrap();
        let import = serde_json::json!({
            "signed_request": signed_request,
            "signed_response": signed_response,
            "policy": policy,
        });
        let (ok, imported) =
            crate::grpc::deferred_anchor_op(&engine, "deferred-anchor-import", &import.to_string());
        assert!(ok, "{imported}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&imported).unwrap()["anchor"]
                ["validation_state"],
            "development_only"
        );

        let (ok, anchors) = crate::grpc::deferred_anchor_op(&engine, "deferred-anchors", "");
        assert!(ok, "{anchors}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&anchors).unwrap()["anchors"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    /// Auditoria 2026-09-05, vaga 2 (R31): o commit A06 (b4b8831) tornou o
    /// replay TOLERANTE a bifurcacoes — a ancora intrusa deixou de abortar
    /// `DeferredAnchorState::replay` e passou a ficar em `state.forks`. Só que
    /// o RPC `deferred-anchors` serializava EXCLUSIVAMENTE `state.anchors`: o
    /// auditor que antes recebia um erro ruidoso passou a ver uma cadeia
    /// aparentemente imaculada. O par (LSN, EvidenceAnchor) descartado ficava
    /// apenas em memória — o contador `deferred_anchor_forks` do dashboard só
    /// é alcançável pelo REST e nem sequer diz QUAL âncora nem em que LSN.
    /// Numa superfície de prova regulatória, invisível é pior do que ruidoso.
    #[test]
    fn rpc_deferred_anchors_expoe_a_bifurcacao_e_nao_so_a_cadeia() {
        use heraclitus_compliance::{
            import_deferred_response, stamp_deferred_request, BundleSignatureScheme,
            EvidenceCommitment,
        };

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            storage_format: heraclitus_core::StorageFormat::V6,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        engine
            .append(Episode::new(
                "evidence-source",
                EventKind::Observation,
                b"prova bruta que nunca atravessa a fronteira".to_vec(),
            ))
            .unwrap();
        let v6 = engine.log.v6_arc().unwrap();
        v6.seal_active().unwrap();
        let sealed = v6.manifest().segments_v2[0].clone();

        let export_signer = SoftKeySigner::generate("offline-zone");
        let response_signer = SoftKeySigner::generate("connected-zone");
        let response_key = response_signer
            .sign_snapshot(b"key-discovery")
            .unwrap()
            .public_key_sec1;
        let tsa = LocalTsa::generate("ACT-dev");
        let assinar = |hlc: u64| {
            SignedDeferredAnchorRequest::sign(
                DeferredAnchorRequest::new(
                    EvidenceCommitment::from_log(
                        engine.log.as_ref(),
                        sealed.first_lsn,
                        sealed.last_lsn,
                        hlc,
                    )
                    .unwrap(),
                    // `previous_anchor_digest` a None nas DUAS: é exactamente
                    // isto que a corrida de A06 deixava no log.
                    None,
                )
                .unwrap(),
                &export_signer,
                BundleSignatureScheme::P256Development,
            )
            .unwrap()
        };

        let primeira_assinada = assinar(42);
        let policy = DeferredTransferPolicy {
            policy_id: "air-gap-transfer".into(),
            version: "2026.1".into(),
            approved_export_key_digests: [
                *blake3::hash(&primeira_assinada.signature.public_key).as_bytes()
            ]
            .into_iter()
            .collect(),
            approved_response_key_digests: [*blake3::hash(&response_key).as_bytes()]
                .into_iter()
                .collect(),
            allowed_signature_schemes: [BundleSignatureScheme::P256Development]
                .into_iter()
                .collect(),
            max_timestamp_token_bytes: 1024 * 1024,
        };
        let carimbar = |assinada: &SignedDeferredAnchorRequest| {
            stamp_deferred_request(
                assinada,
                &policy,
                &tsa,
                &response_signer,
                BundleSignatureScheme::P256Development,
            )
            .unwrap()
        };

        let import = serde_json::json!({
            "signed_request": primeira_assinada,
            "signed_response": carimbar(&primeira_assinada),
            "policy": policy,
        });
        let (ok, imported) =
            crate::grpc::deferred_anchor_op(&engine, "deferred-anchor-import", &import.to_string());
        assert!(ok, "{imported}");

        // A gémea que a corrida gravaria. `persist` recusá-la-ia — essa guarda
        // NÃO se enfraquece — por isso a âncora entra directamente no log, que
        // é o único sítio de onde nada volta a sair.
        let segunda_assinada = assinar(43);
        let bifurcada =
            import_deferred_response(&segunda_assinada, &carimbar(&segunda_assinada), &policy)
                .unwrap();
        let mut episodio = Episode::new(
            "gov-compliance",
            EventKind::Custom("ComplianceEvidenceAnchor".into()),
            serde_json::to_vec(&bifurcada).unwrap(),
        );
        // As duas condições que `DeferredAnchorState::replay` exige para sequer
        // olhar para o episódio (deferred.rs).
        episodio
            .attrs
            .insert("compliance.generated".into(), "true".into());
        let lsn_da_bifurcada = EpisodeLog::append(engine.log.as_ref(), episodio).unwrap();

        let (ok, payload) = crate::grpc::deferred_anchor_op(&engine, "deferred-anchors", "");
        assert!(ok, "{payload}");
        let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(
            payload["anchors"].as_array().unwrap().len(),
            1,
            "a cadeia mantém o primeiro ramo: {payload}"
        );
        let forks = payload["forks"].as_array().unwrap();
        assert_eq!(
            forks.len(),
            1,
            "a bifurcação não chegou ao auditor pelo gRPC: {payload}"
        );
        // O par serializa como [lsn, anchor]: sem o LSN o auditor sabe que houve
        // bifurcação mas não onde, e a âncora descartada continua irrastreável.
        assert_eq!(forks[0][0], serde_json::json!(lsn_da_bifurcada));
        assert_eq!(
            forks[0][1]["anchor_id"],
            serde_json::json!(bifurcada.anchor_id)
        );
    }

    #[test]
    fn admin_verifies_and_activates_a_server_owned_offline_model_bundle() {
        use heraclitus_compliance::{build_signed_model_bundle, BundleSignatureScheme};

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let root = engine
            .compliance_export_dir("model-bundles", "sentinel-investigator-v1")
            .unwrap();
        for directory in ["model", "tokenizer", "sbom"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("model/weights.bin"), b"weights-v1").unwrap();
        std::fs::write(root.join("tokenizer/vocab.json"), b"{\"a\":1}").unwrap();
        std::fs::write(root.join("sbom/sbom.json"), b"{\"spdx\":true}").unwrap();

        let signer = SoftKeySigner::generate("model-release-office");
        let signed = build_signed_model_bundle(
            &root,
            ModelManifest {
                model_id: "sentinel-investigator".into(),
                version: "v1".into(),
                artifact_digest: [0; 32],
                tokenizer_digest: [0; 32],
                runtime_id: "onnxruntime".into(),
                runtime_version: "1.22".into(),
                quantization: None,
                approved_by: "security-office".into(),
            },
            &signer,
            BundleSignatureScheme::P256Development,
        )
        .unwrap();
        signed.write_metadata(&root).unwrap();
        let policy = ModelBundlePolicy {
            policy_id: "offline-models".into(),
            version: "2026.1".into(),
            allowed_models: ["sentinel-investigator".into()].into_iter().collect(),
            approved_runtimes: [("onnxruntime".into(), ["1.22".into()].into_iter().collect())]
                .into_iter()
                .collect(),
            approved_signer_key_digests: [*blake3::hash(&signed.signature.public_key).as_bytes()]
                .into_iter()
                .collect(),
            allowed_signature_schemes: [BundleSignatureScheme::P256Development]
                .into_iter()
                .collect(),
        };
        let request = serde_json::json!({
            "bundle_id": "sentinel-investigator-v1",
            "policy": policy,
        });
        let (ok, activation) =
            crate::grpc::model_bundle_op(&engine, "model-bundle-activate", &request.to_string());
        assert!(ok, "{activation}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&activation).unwrap()["bundle"]["model"]
                ["model_id"],
            "sentinel-investigator"
        );

        let (ok, bundles) = crate::grpc::model_bundle_op(&engine, "model-bundles", "");
        assert!(ok, "{bundles}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&bundles)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}

#[cfg(test)]
mod testes_security_events_spec0071 {
    use super::*;
    use heraclitus_telemetry_health::{SecurityEventFilter, SECURITY_EVENT_SCHEMA};

    fn motor() -> (tempfile::TempDir, Engine) {
        let temp = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: temp.path().to_path_buf(),
            ..Default::default()
        };
        let engine = Engine::open(&config).unwrap();
        (temp, engine)
    }

    fn facto_de_seguranca(categoria: &str, outcome: &str, severidade: u8) -> Episode {
        let mut e = Episode::new(
            "forge-bridge",
            EventKind::Observation,
            b"{\"operational\":true}".to_vec(),
        );
        for (k, v) in [
            ("security_schema", SECURITY_EVENT_SCHEMA.to_string()),
            ("security_category", categoria.to_string()),
            ("security_event_type", "login".to_string()),
            ("security_outcome", outcome.to_string()),
            ("security_severity", severidade.to_string()),
            ("security_tenant_id", "tenant-a".to_string()),
            ("security_datasource_id", "identity".to_string()),
        ] {
            e.attrs.insert(k.to_string(), v);
        }
        e
    }

    /// SPEC-0071 §3 — o evento canonico passa a ser consultavel do lado do
    /// banco, tipado e filtravel. Antes disto os attrs `security_*` estavam no
    /// log e nao havia como perguntar nada sobre eles.
    #[test]
    fn os_eventos_canonicos_sao_filtraveis_e_um_facto_legado_nao_entra() {
        let (_t, engine) = motor();
        engine
            .append(facto_de_seguranca("authentication", "failure", 7))
            .unwrap();
        engine
            .append(facto_de_seguranca("authentication", "success", 2))
            .unwrap();
        engine
            .append(facto_de_seguranca("network", "failure", 9))
            .unwrap();
        // Um facto legado, sem bloco `security`: nao pode entrar na vista.
        engine
            .append(Episode::new(
                "collector",
                EventKind::Observation,
                b"sem seguranca".to_vec(),
            ))
            .unwrap();

        let todos = engine
            .security_events(&SecurityEventFilter::default(), None, 100)
            .unwrap();
        assert_eq!(todos.len(), 3, "o facto legado nao devia projectar");

        let falhas_de_auth = engine
            .security_events(
                &SecurityEventFilter {
                    category: Some("authentication".into()),
                    outcome: Some("failure".into()),
                    ..Default::default()
                },
                None,
                100,
            )
            .unwrap();
        assert_eq!(falhas_de_auth.len(), 1);
        assert_eq!(falhas_de_auth[0].severity, Some(7));

        let graves = engine
            .security_events(
                &SecurityEventFilter {
                    severidade_minima: Some(8),
                    ..Default::default()
                },
                None,
                100,
            )
            .unwrap();
        assert_eq!(graves.len(), 1);
        assert_eq!(graves[0].category, "network");
    }

    /// A vista e DERIVADA: reconstruir `AS OF LSN n` da o que estava la nesse
    /// ponto, e nao o que se acrescentou depois.
    #[test]
    fn a_vista_e_reconstruivel_as_of_lsn() {
        let (_t, engine) = motor();
        let primeiro = engine
            .append(facto_de_seguranca("authentication", "failure", 7))
            .unwrap();
        engine
            .append(facto_de_seguranca("network", "failure", 9))
            .unwrap();

        let ate_ao_primeiro = engine
            .security_events(&SecurityEventFilter::default(), Some(primeiro + 1), 100)
            .unwrap();
        assert_eq!(
            ate_ao_primeiro.len(),
            1,
            "AS OF nao pode ver o que veio depois"
        );
        assert_eq!(ate_ao_primeiro[0].lsn, primeiro);

        let agora = engine
            .security_events(&SecurityEventFilter::default(), None, 100)
            .unwrap();
        assert_eq!(agora.len(), 2);
    }

    #[test]
    fn as_contagens_agrupam_por_dimensao() {
        let (_t, engine) = motor();
        engine
            .append(facto_de_seguranca("authentication", "failure", 7))
            .unwrap();
        engine
            .append(facto_de_seguranca("authentication", "failure", 5))
            .unwrap();
        engine
            .append(facto_de_seguranca("network", "success", 1))
            .unwrap();

        let c = engine.security_event_counts(None).unwrap();
        assert_eq!(c.total, 3);
        assert_eq!(c.por_categoria["authentication"], 2);
        assert_eq!(c.por_categoria["network"], 1);
        assert_eq!(c.por_outcome["failure"], 2);
        assert_eq!(c.por_datasource["identity"], 3);
        assert_eq!(c.esquema_desconhecido, 0);
    }

    #[test]
    fn o_limite_e_respeitado() {
        let (_t, engine) = motor();
        for _ in 0..10 {
            engine
                .append(facto_de_seguranca("authentication", "failure", 7))
                .unwrap();
        }
        let poucos = engine
            .security_events(&SecurityEventFilter::default(), None, 3)
            .unwrap();
        assert_eq!(poucos.len(), 3);
    }

    /// Auditoria recursiva 2026-10-03, iteração 1 — com mais eventos do que o
    /// limite, os mais recentes têm de continuar alcançáveis: a varredura a
    /// partir de `desde` devolve o que vem depois, e não outra vez os primeiros.
    #[test]
    fn a_varredura_a_partir_de_um_lsn_alcanca_os_eventos_recentes() {
        let (_t, engine) = motor();
        let mut lsns = Vec::new();
        for _ in 0..10 {
            lsns.push(
                engine
                    .append(facto_de_seguranca("authentication", "failure", 7))
                    .unwrap(),
            );
        }
        let filtro = SecurityEventFilter::default();
        let primeiros = engine.security_events(&filtro, None, 3).unwrap();
        assert_eq!(
            primeiros.iter().map(|v| v.lsn).collect::<Vec<_>>(),
            lsns[..3].to_vec()
        );
        let ultimos = engine
            .security_events_desde(&filtro, lsns[7], None, 100)
            .unwrap();
        assert_eq!(
            ultimos.iter().map(|v| v.lsn).collect::<Vec<_>>(),
            lsns[7..].to_vec(),
            "o evento mais recente tem de ser alcançável"
        );
    }
}

impl Engine {
    /// SPEC-0071 §8 — aplica um comando de caso ao log.
    ///
    /// Reconstrói o estado, valida a revisão esperada e a idempotência, e só
    /// depois apende. A ordem importa: apender primeiro e validar depois
    /// deixaria no log comandos em conflito, que a reconstrução teria de
    /// aprender a ignorar — e um log que precisa de saber ignorar-se a si
    /// próprio deixa de ser canónico.
    ///
    /// Devolve `(lsn, aplicado)`. `aplicado = false` é a repetição idempotente
    /// da §8.3: o comando já tinha entrado, nada foi escrito, e o LSN é o da
    /// entrada original.
    pub fn case_command(
        &self,
        envelope: &heraclitus_case::CaseEnvelope,
    ) -> Result<(Lsn, bool), HeraclitusError> {
        envelope
            .validar()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;

        // Auditoria 2026-09-05, A02 — a validação abaixo só vale se o par
        // (ler revisão → apender) for ATÓMICO para este `case_id`. Sem o
        // guard, dois comandos concorrentes liam a mesma revisão, ambos
        // passavam a comparação `expected_revision != e.revision` e ambos
        // entravam no log; a reconstrução aplicava o primeiro e rejeitava o
        // segundo com `Err(Conflito)` a cada leitura, para sempre. Num log
        // append-only não há forma de retirar o segundo: o caso ficava
        // ilegível de forma irreparável. O guard vive até depois do `append`
        // por isso mesmo. Só um lock (largado no fim da função), portanto sem
        // aninhamento e sem risco de deadlock — o `append` daqui não é o
        // idempotente, não toca em `idempotency_locks`.
        let _guarda = self.case_shard(&envelope.case_id).lock().unwrap();

        let (estado, lsn_do_comando) = self.case_state_interno(&envelope.case_id, None)?;

        // Idempotência antes de tudo (§8.3): um cliente que repete por timeout
        // traz a revisão que tinha quando tentou.
        if let Some(lsn) = lsn_do_comando.get(&envelope.command_id) {
            return Ok((*lsn, false));
        }

        match &estado {
            Some(e) => {
                if envelope.expected_revision != e.revision {
                    return Err(HeraclitusError::Config(
                        heraclitus_case::CaseError::Conflito {
                            case_id: envelope.case_id.clone(),
                            esperada: envelope.expected_revision,
                            actual: e.revision,
                        }
                        .to_string(),
                    ));
                }
                // Revisão do commit 48035c8 — `CaseState::aplicar` passou a
                // recusar um segundo `CaseOpened` (JaAberto), mas aqui só se
                // comparava a revisão: o comando entrava no log, o cliente
                // ouvia "aplicado" e `reconstruir` saltava-o em silêncio. O
                // ensaio sobre uma cópia aplica na fronteira do comando as
                // MESMAS regras que a reconstrução vai aplicar ao ler.
                e.clone()
                    .aplicar(envelope)
                    .map_err(|erro| HeraclitusError::Config(erro.to_string()))?;
            }
            None => {
                if !matches!(
                    envelope.event,
                    heraclitus_case::CaseEvent::CaseOpened { .. }
                ) {
                    return Err(HeraclitusError::Config(
                        heraclitus_case::CaseError::Inexistente(envelope.case_id.clone())
                            .to_string(),
                    ));
                }
                if envelope.expected_revision != 0 {
                    return Err(HeraclitusError::Config(
                        heraclitus_case::CaseError::Conflito {
                            case_id: envelope.case_id.clone(),
                            esperada: envelope.expected_revision,
                            actual: 0,
                        }
                        .to_string(),
                    ));
                }
            }
        }

        let episode = envelope
            .para_episodio()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        let lsn = self.append(episode)?;
        Ok((lsn, true))
    }

    /// O estado de um caso, `AS OF LSN`. `None` se o caso nunca foi aberto.
    pub fn case_state(
        &self,
        case_id: &str,
        as_of_lsn: Option<Lsn>,
    ) -> Result<Option<heraclitus_case::CaseState>, HeraclitusError> {
        Ok(self.case_state_interno(case_id, as_of_lsn)?.0)
    }

    /// Reconstrói, devolvendo também onde cada `command_id` entrou — que é o
    /// que permite a repetição idempotente devolver o LSN original em vez de
    /// um LSN novo.
    fn case_state_interno(
        &self,
        case_id: &str,
        as_of_lsn: Option<Lsn>,
    ) -> Result<
        (
            Option<heraclitus_case::CaseState>,
            std::collections::BTreeMap<String, Lsn>,
        ),
        HeraclitusError,
    > {
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut envelopes: Vec<heraclitus_case::CaseEnvelope> = Vec::new();
        let mut onde: std::collections::BTreeMap<String, Lsn> = std::collections::BTreeMap::new();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (lsn, episode) in linhas {
                if let Some(env) = heraclitus_case::do_episodio(&episode) {
                    if env.case_id == case_id {
                        onde.entry(env.command_id.clone()).or_insert(lsn);
                        envelopes.push(env);
                    }
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        let estado = heraclitus_case::reconstruir(case_id, &envelopes)
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        Ok((estado, onde))
    }

    /// Lista os `case_id` conhecidos até ao LSN exclusivo.
    pub fn case_ids(&self, as_of_lsn: Option<Lsn>) -> Result<Vec<String>, HeraclitusError> {
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut ids = std::collections::BTreeSet::new();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (_, episode) in linhas {
                if let Some(id) = episode.attrs.get("case.id") {
                    ids.insert(id.clone());
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(ids.into_iter().collect())
    }
}

#[cfg(test)]
mod testes_case_spec0071 {
    use super::*;
    use heraclitus_case::{CaseEnvelope, CaseEvent, CasePriority, CaseStatus, SlaDeadlines};

    fn motor() -> (tempfile::TempDir, Engine) {
        let temp = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: temp.path().to_path_buf(),
            ..Default::default()
        };
        (temp, Engine::open(&config).unwrap())
    }

    fn sla() -> SlaDeadlines {
        SlaDeadlines {
            policy_version: "sla-v1".into(),
            triage_due_micros: Some(1_000),
            investigation_due_micros: None,
            containment_due_micros: None,
            review_due_micros: None,
            regulatory_due_micros: None,
        }
    }

    fn abrir(cmd: &str) -> CaseEnvelope {
        CaseEnvelope::novo(
            "case-1",
            cmd,
            0,
            "analista-a",
            "sinal do Sentinel",
            CaseEvent::CaseOpened {
                title: "Acessos falhados".into(),
                priority: CasePriority::High,
                opened_by: "analista-a".into(),
                sla: sla(),
            },
        )
    }

    #[test]
    fn um_caso_abre_e_le_se_pelo_log() {
        let (_t, engine) = motor();
        let (_lsn, aplicado) = engine.case_command(&abrir("c1")).unwrap();
        assert!(aplicado);

        let estado = engine.case_state("case-1", None).unwrap().unwrap();
        assert_eq!(estado.revision, 1);
        assert_eq!(estado.title, "Acessos falhados");
        assert_eq!(estado.status, CaseStatus::Open);
        assert_eq!(engine.case_ids(None).unwrap(), vec!["case-1".to_string()]);
    }

    /// §8.3 — repetir o comando devolve o LSN ORIGINAL e nao escreve nada.
    #[test]
    fn repetir_o_comando_nao_escreve_segunda_vez() {
        let (_t, engine) = motor();
        let (lsn1, aplicado1) = engine.case_command(&abrir("c1")).unwrap();
        let head_depois = engine.head();

        let (lsn2, aplicado2) = engine.case_command(&abrir("c1")).unwrap();
        assert!(aplicado1 && !aplicado2);
        assert_eq!(lsn1, lsn2, "a repeticao devolve o LSN original");
        assert_eq!(engine.head(), head_depois, "e nao acrescenta ao log");
    }

    /// §8.3 — conflito EXPLICITO, e o comando NAO entra no log.
    ///
    /// Validar antes de apender e o que impede o log de ficar com comandos em
    /// conflito que a reconstrucao teria de aprender a ignorar.
    #[test]
    fn uma_revisao_divergente_e_recusada_e_nao_suja_o_log() {
        let (_t, engine) = motor();
        engine.case_command(&abrir("c1")).unwrap();
        let head_antes = engine.head();

        let atrasado = CaseEnvelope::novo(
            "case-1",
            "c2",
            0, // ja e 1
            "analista-b",
            "fechar",
            CaseEvent::CaseClosed {
                resolution: "engano".into(),
            },
        );
        let erro = engine.case_command(&atrasado).unwrap_err();
        assert!(erro.to_string().contains("conflito de revisão"), "{erro}");
        assert_eq!(
            engine.head(),
            head_antes,
            "o comando em conflito nao entrou"
        );
    }

    /// Revisão do commit 48035c8 — um segundo `CaseOpened` com a revisão
    /// CERTA passava a comparação de revisão, entrava no log e o cliente
    /// ouvia "aplicado"; a reconstrução saltava-o depois (JaAberto). Tem de
    /// ser recusado ANTES de apender, sem tocar no SLA original.
    #[test]
    fn um_segundo_case_opened_e_recusado_e_nao_suja_o_log() {
        let (_t, engine) = motor();
        engine.case_command(&abrir("c1")).unwrap();
        let head_antes = engine.head();

        let reabrir = CaseEnvelope::novo(
            "case-1",
            "c2",
            1, // revisão corrente: só o JaAberto o pode travar
            "analista-b",
            "reabrir do zero",
            CaseEvent::CaseOpened {
                title: "Titulo forjado".into(),
                priority: CasePriority::Low,
                opened_by: "analista-b".into(),
                sla: sla(),
            },
        );
        let erro = engine.case_command(&reabrir).unwrap_err();
        assert!(erro.to_string().contains("já foi aberto"), "{erro}");
        assert_eq!(engine.head(), head_antes, "o segundo CaseOpened nao entrou");
        let estado = engine.case_state("case-1", None).unwrap().unwrap();
        assert_eq!(estado.title, "Acessos falhados");
        assert_eq!(estado.revision, 1);
    }

    #[test]
    fn um_comando_sobre_um_caso_inexistente_e_recusado() {
        let (_t, engine) = motor();
        let solto = CaseEnvelope::novo(
            "case-nao-existe",
            "c1",
            0,
            "p",
            "r",
            CaseEvent::CaseClosed {
                resolution: "?".into(),
            },
        );
        assert!(engine.case_command(&solto).is_err());
    }

    /// O estado e DERIVADO: `AS OF` um LSN antigo nao ve o que veio depois.
    #[test]
    fn o_estado_e_reconstruivel_as_of_lsn() {
        let (_t, engine) = motor();
        let (lsn_abertura, _) = engine.case_command(&abrir("c1")).unwrap();
        engine
            .case_command(&CaseEnvelope::novo(
                "case-1",
                "c2",
                1,
                "analista-a",
                "resolvido",
                CaseEvent::CaseClosed {
                    resolution: "falso positivo".into(),
                },
            ))
            .unwrap();

        let agora = engine.case_state("case-1", None).unwrap().unwrap();
        assert_eq!(agora.status, CaseStatus::Closed);

        let antes = engine
            .case_state("case-1", Some(lsn_abertura + 1))
            .unwrap()
            .unwrap();
        assert_eq!(
            antes.status,
            CaseStatus::Open,
            "AS OF nao pode ver o fecho que veio depois"
        );
    }

    /// ENVENENAMENTO PERMANENTE (auditoria 2026-09-05, A02).
    ///
    /// `case_command` lia o estado e apendia sem seccao critica nenhuma. Dois
    /// POST /cases concorrentes (cada pedido corre no seu `spawn_blocking`)
    /// liam a MESMA revisao, ambos validavam OK e ambos entravam no log. A
    /// partir dai `reconstruir` aplica o primeiro (revisao +1) e o segundo,
    /// cuja `expected_revision` ja nao bate, devolve `Err(Conflito)` — PARA
    /// SEMPRE, porque o log e append-only e nao ha como retirar o segundo. O
    /// caso morre nos dois sentidos: o GET responde 500 e todo o comando
    /// seguinte falha na leitura antes de chegar a apender.
    ///
    /// O teste nao mede latencia nem contagens: mede se o caso continua
    /// LEGIVEL depois da corrida, que e o invariante que se perdia.
    #[test]
    fn dois_comandos_concorrentes_na_mesma_revisao_nao_envenenam_o_caso() {
        let (_t, engine) = motor();

        // Varias rondas com case_id distintos: a janela e estreita e uma so
        // tentativa apanha-a de forma pouco fiavel.
        for ronda in 0..25 {
            let caso = format!("case-corrida-{ronda}");
            engine
                .case_command(&CaseEnvelope::novo(
                    &caso,
                    "abrir",
                    0,
                    "analista-a",
                    "sinal do Sentinel",
                    CaseEvent::CaseOpened {
                        title: "Acessos falhados".into(),
                        priority: CasePriority::High,
                        opened_by: "analista-a".into(),
                        sla: sla(),
                    },
                ))
                .unwrap();

            // Dois comandos DISTINTOS (command_id diferentes, logo a guarda de
            // idempotencia nao os cobre) validados contra a MESMA revisao 1.
            let a = CaseEnvelope::novo(
                &caso,
                "cmd-a",
                1,
                "analista-a",
                "dono",
                CaseEvent::CaseOwnerAssigned {
                    owner: "analista-a".into(),
                },
            );
            let b = CaseEnvelope::novo(
                &caso,
                "cmd-b",
                1,
                "analista-b",
                "titulo",
                CaseEvent::CaseTitleChanged {
                    title: "Acessos falhados (revisto)".into(),
                },
            );

            let porta = std::sync::Barrier::new(2);
            let (r_a, r_b) = std::thread::scope(|s| {
                let ta = s.spawn(|| {
                    porta.wait();
                    engine.case_command(&a)
                });
                let tb = s.spawn(|| {
                    porta.wait();
                    engine.case_command(&b)
                });
                (ta.join().unwrap(), tb.join().unwrap())
            });

            let aplicados = [&r_a, &r_b]
                .iter()
                .filter(|r| matches!(r, Ok((_, true))))
                .count();
            assert_eq!(
                aplicados, 1,
                "ronda {ronda}: exactamente UM comando pode aplicar sobre a revisao 1 \
                 (r_a={r_a:?}, r_b={r_b:?})"
            );

            let estado = engine
                .case_state(&caso, None)
                .unwrap_or_else(|e| panic!("ronda {ronda}: o caso ficou ILEGIVEL para sempre: {e}"))
                .unwrap();
            assert_eq!(
                estado.revision, 2,
                "ronda {ronda}: uma abertura + um comando aplicado = revisao 2"
            );
        }
    }
}

impl Engine {
    /// SPEC-0071 §7 — aplica um comando do Content Hub ao log.
    ///
    /// Valida contra o estado reconstruído ANTES de apender, pela mesma razão
    /// dos casos: um log que aceita comandos que a spec proíbe obriga a
    /// reconstrução a saber ignorá-los, e um log que se ignora a si próprio
    /// deixa de ser canónico.
    pub fn content_command(
        &self,
        envelope: &heraclitus_content::ContentEnvelope,
    ) -> Result<Lsn, HeraclitusError> {
        envelope
            .validar()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        // Auditoria recursiva 2026-10-03, iteração 1 — a mesma corrida que
        // A02 fechou em `case_command`. A validação abaixo só vale se o par
        // (reconstruir → apender) for atómico: sem o guard, dois comandos
        // concorrentes validavam contra o MESMO estado, ambos recebiam
        // `Ok(lsn)`, e `reconstruir` ignorava depois o perdedor (p.ex. um
        // rollout que chega atrás de uma revogação) — o cliente ouvia
        // "aplicado" sobre um comando que nunca tem efeito. O guard vive até
        // depois do `append`; é o único lock tomado aqui e o `append` não é
        // o idempotente, logo sem aninhamento nem risco de deadlock.
        let _guarda = self.content_lock.lock().unwrap();
        let mut estado = self.content_state(None)?;
        estado
            .aplicar(envelope)
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        let episode = envelope
            .para_episodio()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        self.append(episode)
    }

    /// O estado do Content Hub, `AS OF LSN`.
    pub fn content_state(
        &self,
        as_of_lsn: Option<Lsn>,
    ) -> Result<heraclitus_content::ContentState, HeraclitusError> {
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut envelopes = Vec::new();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (_, episode) in linhas {
                if let Some(env) = heraclitus_content::do_episodio(&episode) {
                    envelopes.push(env);
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(heraclitus_content::reconstruir(&envelopes))
    }
}

#[cfg(test)]
mod testes_content_spec0071 {
    use super::*;
    use heraclitus_content::{ContentEnvelope, ContentEvent, ContentRef, TenantRollout};

    fn motor() -> (tempfile::TempDir, Engine) {
        let temp = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: temp.path().to_path_buf(),
            ..Default::default()
        };
        (temp, Engine::open(&config).unwrap())
    }

    fn artefacto(id: &str) -> ContentRef {
        ContentRef {
            content_id: id.into(),
            version: "1.0.0".into(),
            digest: "ab".repeat(32),
        }
    }

    /// SUCESSO FALSO (auditoria recursiva 2026-10-03, iteração 1).
    ///
    /// `content_command` reconstruía o estado, validava e apendia sem secção
    /// crítica nenhuma — a mesma corrida que A02 fechou nos casos. Um Revoked
    /// e um RolloutChanged concorrentes viam ambos o artefacto Publicado,
    /// ambos validavam e ambos entravam no log (Revoke primeiro). O cliente
    /// do rollout recebia `Ok(lsn)`, mas `reconstruir` descarta o seu comando
    /// em silêncio (`Revogado`), e o estado AS OF o próprio LSN devolvido
    /// não mostra o rollout que lhe foi confirmado.
    ///
    /// O invariante medido: um comando confirmado com `Ok(lsn)` tem efeito
    /// no estado AS OF esse LSN. Com os dois serializados, ou o rollout entra
    /// antes da revogação (e é visível no seu LSN), ou é recusado.
    #[test]
    fn rollout_concorrente_com_revogacao_nao_e_confirmado_sem_efeito() {
        let (_t, engine) = motor();

        // Lastro no log: alarga a janela entre a reconstrução (que varre o
        // log todo) e o append, para a corrida ser apanhada de forma fiável
        // no código antigo.
        for i in 0..2_000 {
            engine
                .append(Episode::new(
                    "lastro",
                    EventKind::Custom("Lastro".into()),
                    format!("e{i}").into_bytes(),
                ))
                .unwrap();
        }

        for ronda in 0..25 {
            let x = artefacto(&format!("conector-{ronda}"));
            engine
                .content_command(&ContentEnvelope::novo(
                    format!("pub-{ronda}"),
                    "publisher",
                    "publicar",
                    ContentEvent::Published {
                        artefacto: x.clone(),
                        publisher: "forge".into(),
                        signing_key: "ed25519:k".into(),
                    },
                ))
                .unwrap();

            let revogar = ContentEnvelope::novo(
                format!("rev-{ronda}"),
                "operador-a",
                "comprometido",
                ContentEvent::Revoked {
                    artefacto: x.clone(),
                    reason: "chave comprometida".into(),
                },
            );
            let activar = ContentEnvelope::novo(
                format!("roll-{ronda}"),
                "operador-b",
                "activar",
                ContentEvent::RolloutChanged {
                    artefacto: x.clone(),
                    tenant_id: "tenant-t".into(),
                    rollout: TenantRollout::Active,
                    datasources: Vec::new(),
                },
            );

            let porta = std::sync::Barrier::new(2);
            let (r_rev, r_roll) = std::thread::scope(|s| {
                let ta = s.spawn(|| {
                    porta.wait();
                    engine.content_command(&revogar)
                });
                let tb = s.spawn(|| {
                    porta.wait();
                    engine.content_command(&activar)
                });
                (ta.join().unwrap(), tb.join().unwrap())
            });

            r_rev.unwrap_or_else(|e| panic!("ronda {ronda}: a revogação nunca falha: {e}"));
            if let Ok(lsn) = r_roll {
                let estado = engine.content_state(Some(lsn + 1)).unwrap();
                assert!(
                    estado.esta_activo(&x, "tenant-t"),
                    "ronda {ronda}: rollout confirmado em {lsn} mas sem efeito AS OF esse LSN"
                );
            }
            // Em qualquer ordem, a revogação ganha no fim.
            assert!(!engine
                .content_state(None)
                .unwrap()
                .esta_activo(&x, "tenant-t"));
        }
    }
}
