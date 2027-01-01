//! SPEC-015/021 — consenso Raft real (openraft 0.9), atrás da feature
//! `replication`.
//!
//! (`result_large_err` é inerente ao `StorageError` do openraft — silenciado.)
#![allow(clippy::result_large_err)]
//!
//! O upgrade prometido pelo header deste crate: **eleição de líder, commit por
//! quórum e failover automático**, provados pelos testes de cluster in-process
//! no fundo deste ficheiro. A tese do SPEC-015 é preservada por construção:
//!
//! - **Só bytes de episódios viajam** (`AppData = Vec<u8>` — o bincode do
//!   `Episode`, exatamente o que o log grava em disco, dentro de um envelope
//!   que só acrescenta o relógio do líder; ver [`episode_bytes`]). Nenhuma
//!   view, matriz ou índice atravessa a rede.
//! - **O `ts_hlc` é carimbado no apply, igual em todos os nós**:
//!   `max(ts_anterior + 1, relógio_da_entrada)`. Ver [`carimbo_deterministico`].
//! - **Cada nó aplica ao seu próprio `heraclitus_log::Log`** via
//!   `append_replicated` (LSN denso local) e hidrata as suas views localmente
//!   — soberania local absoluta.
//! - **Ack só depois do quórum**: `client_write` devolve apenas quando a
//!   maioria persistiu; sem quórum não há ack (testado).
//!
//! Honestidade de escopo (o que isto ainda NÃO é):
//! - o *raft-log* pode ser em memória ([`MemRaftLog`], referência p/ testes) OU
//!   **durável em disco** ([`crate::durable::FileRaftLog`], com recuperação de
//!   restart provada — ver `durable_node_survives_restart_*`);
//! - o transporte pode ser o router in-process com links cortáveis
//!   ([`Router`], determinístico para testes de partição/failover) OU um
//!   **transporte de rede TCP real** ([`crate::net`], consenso sobre sockets —
//!   eleição, replicação e failover provados na rede);
//! - snapshots: a lógica (build/install de episódios crus, skip de prefixo
//!   idempotente) é testada por round-trip direto E pelo fluxo REAL do openraft
//!   (`lagging_follower_catches_up_via_install_snapshot`: o líder purga o log e
//!   um seguidor atrasado apanha via `install_snapshot`).

use heraclitus_core::Episode;
use heraclitus_log::{AnyLog, EpisodeLog};
use openraft::error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable};
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, LogState, RaftLogStorage, RaftStateMachine, Snapshot};
use openraft::{
    BasicNode, Entry, EntryPayload, LogId, RaftLogReader, RaftNetwork, RaftNetworkFactory,
    RaftSnapshotBuilder, SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::ops::RangeBounds;
use std::sync::{Arc, Mutex};

const BINCODE_CFG: bincode::config::Configuration = bincode::config::standard();

openraft::declare_raft_types!(
    /// Config de tipos do cluster Heraclitus: a app data é o bincode do
    /// `Episode` (os mesmos bytes do log em disco) no envelope de
    /// [`episode_bytes`], e a resposta é o LSN denso que o nó atribuiu ao
    /// aplicar.
    pub TypeConfig:
        D = Vec<u8>,
        R = u64,
        // O log inteiro, em ficheiro só quando há quem o receba. Os transportes
        // enviam-no em pedaços pelo `InstallSnapshotRequest`.
        SnapshotData = Fotografia,
        AsyncRuntime = Tempo,
);

pub use crate::fotografia::Fotografia;
#[cfg(feature = "simulacao")]
pub use crate::simulacao::Tempo;
#[cfg(not(feature = "simulacao"))]
pub use openraft::TokioRuntime as Tempo;

pub type NodeId = <TypeConfig as openraft::RaftTypeConfig>::NodeId;
pub type HeraclitusRaft = openraft::Raft<TypeConfig>;

// ─────────────────────────────────────────────────────────────────────────
// Raft-log em memória (termos, votos, entradas ainda não aplicadas)
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct MemLogInner {
    entries: BTreeMap<u64, Entry<TypeConfig>>,
    committed: Option<LogId<NodeId>>,
    vote: Option<Vote<NodeId>>,
    last_purged: Option<LogId<NodeId>>,
}

/// Armazenamento do raft-log. Deliberadamente em memória (v1): o estado
/// APLICADO é durável (vive no `heraclitus_log::Log` de cada nó); o raft-log
/// durável em disco é o próximo milestone.
#[derive(Debug, Clone, Default)]
pub struct MemRaftLog {
    inner: Arc<Mutex<MemLogInner>>,
}

impl RaftLogReader<TypeConfig> for MemRaftLog {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.entries.range(range).map(|(_, e)| e.clone()).collect())
    }
}

impl RaftLogStorage<TypeConfig> for MemRaftLog {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let inner = self.inner.lock().unwrap();
        let last = inner
            .entries
            .values()
            .next_back()
            .map(|e| e.log_id)
            .or(inner.last_purged);
        Ok(LogState {
            last_purged_log_id: inner.last_purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.inner.lock().unwrap().vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().unwrap().vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.inner.lock().unwrap().committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().unwrap().committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<TypeConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
    {
        {
            let mut inner = self.inner.lock().unwrap();
            for e in entries {
                inner.entries.insert(e.log_id.index, e);
            }
        }
        // Memória = "flushed" imediato. Quando o raft-log for para disco, o
        // callback só dispara depois do fsync — é ELE que gate o ack de quórum.
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.split_off(&log_id.index);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.entries = inner.entries.split_off(&(log_id.index + 1));
        inner.last_purged = Some(log_id);
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// State machine: aplicar = append_replicated no heraclitus-log local
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct SmState {
    applied: Option<LogId<NodeId>>,
    membership: StoredMembership<NodeId, BasicNode>,
    snapshot_idx: u64,
    /// Nº de episódios já aplicados, isto é, os que DEVEM estar no log. Uma
    /// entrada simples vale um, um lote vale os que tem, uma recusada vale zero.
    /// Chave da recuperação de restart: se `log.head() > normals`, os episódios
    /// a mais foram aplicados num crash sem que o meta fosse gravado ⇒ o openraft
    /// vai re-aplicar essas entradas e nós saltamos o append (idempotência).
    normals: u64,
    /// Transiente: quantos re-appends de Normal saltar por já estarem em disco.
    skip_normals: u64,
    /// Transiente: o `ts_hlc` do último episódio do log, o "anterior" do
    /// [`carimbo_deterministico`]. `None` = por ler: relê-se da cauda do log
    /// no apply seguinte (arranque, `install_snapshot`, `skip_normals`). Não
    /// vai para o `sm_meta`: o log é a verdade, e é igual em todos os nós.
    ultimo_ts: Option<u64>,
    /// O snapshot corrente: o meta e quantos episódios do log ele cobre.
    current_snapshot: Option<(SnapshotMeta<NodeId, BasicNode>, u64)>,
    /// Contador para nomes únicos dos ficheiros de snapshot.
    ficheiros: u64,
}

/// Snapshot durável do estado da máquina (para recuperação de restart).
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct SmMeta {
    applied: Option<LogId<NodeId>>,
    membership: StoredMembership<NodeId, BasicNode>,
    snapshot_idx: u64,
    normals: u64,
}

/// A máquina de estados do consenso É o log de episódios local: aplicar uma
/// entrada Normal = decodificar o `Episode`, carimbar-lhe o `ts_hlc`
/// ([`carimbo_deterministico`]) e fazer `append_replicated` com o próximo LSN
/// denso. Entradas Blank/Membership não produzem episódios — por isso os LSNs
/// dos episódios ficam densos mesmo com ruído de eleição no meio.
///
/// Com `sm_dir = Some(_)` a máquina é DURÁVEL: grava `(applied, membership,
/// normals)` num sidecar a cada batch de apply e recupera-o no restart. O log de
/// episódios já é durável; este sidecar fecha a lacuna do `applied`/membership
/// para o nó reiniciar sem re-aplicar (duplicar) nem perder.
/// Callback chamado após CADA episódio ser aplicado ao log — e só em appends
/// genuínos, nunca nas re-aplicações idempotentes de restart (`skip_normals`).
/// Permite ao host (ex.: o `heraclitus-server`) indexar o episódio nas suas
/// views derivadas de forma SÍNCRONA com o apply, preservando read-your-writes.
pub type ApplyHook = Arc<dyn Fn(heraclitus_core::Lsn, &Episode) + Send + Sync>;

/// Barreira do host executada à volta de (avaliar condições + gravar no
/// log + hook de indexação), como um todo.
///
/// Auditoria recursiva 2027-01-01 (#8): o hook de indexação corria sem a
/// barreira que o append local segura (`index_gate` do Engine). Um
/// rebuild/shred/checkpoint concorrente podia cair entre o episódio
/// entrar no log e ser indexado: o rebuild aplicava-o a partir do log e
/// o hook aplicava-o outra vez (activation duplicada, attr a perder
/// episódios no shred). Só pôr a barreira no hook não fecha a janela —
/// tem de cobrir o append também, e é a máquina de estados quem sabe
/// onde ele começa. O callback recebe o trabalho e corre-o sob a
/// barreira que o host escolher.
pub type ApplyGate = Arc<dyn Fn(&mut dyn FnMut()) + Send + Sync>;

/// Quem responde "a condição verifica-se agora?" no apply. Todos os nós têm de
/// dar a mesma resposta sobre o mesmo log.
pub type ConditionHook = Arc<
    dyn Fn(&heraclitus_core::condicao::Condicao) -> Result<bool, heraclitus_core::HeraclitusError>
        + Send
        + Sync,
>;

/// Até onde a máquina de estados já está no disco; `None` se ela parou com um
/// erro. O raft-log segue isto para não se esquecer de nada antes do tempo (ver
/// [`crate::durable::FileRaftLog::seguindo`]).
pub type Aplicado = tokio::sync::watch::Receiver<Option<Option<LogId<NodeId>>>>;

/// Resposta de uma entrada que foi comitada mas não gravou nada, porque a
/// condição dela já não se verificava.
const RECUSADA: u64 = u64::MAX - 1;

/// A condição tem forma que o índice de atributos sabe avaliar? Espelha
/// `valor_indexavel` do index-attr (valores saltados pelo ingest e o
/// limite de comprimento) e a validação de entrada do servidor — sem
/// depender do crate do índice. O campo da chave de idempotência é a
/// exceção: o índice guarda-o sempre, mesmo com valor "true"/"0".
fn condicao_avaliavel(c: &heraclitus_core::condicao::Condicao) -> bool {
    const SALTADOS: &[&str] = &["", "0", "-1", "nao", "sim", "true", "false", "null", "none"];
    if c.atributo.is_empty() || c.valor.is_empty() || c.valor != c.valor.trim() {
        return false;
    }
    if c.atributo == "__heraclitus_idempotency_key" {
        return c.valor.len() <= 80;
    }
    c.valor.len() <= 80 && !SALTADOS.iter().any(|v| v.eq_ignore_ascii_case(&c.valor))
}

#[derive(Clone)]
pub struct EpisodeStateMachine {
    log: Arc<AnyLog>,
    state: Arc<Mutex<SmState>>,
    sm_dir: Option<std::path::PathBuf>,
    on_apply: Option<ApplyHook>,
    on_condition: Option<ConditionHook>,
    on_gate: Option<ApplyGate>,
    /// Directório temporário dos snapshots da máquina em memória (sem
    /// `sm_dir`), criado no primeiro uso e apagado quando a máquina morre.
    snapshots_tmp: Arc<Mutex<Option<tempfile::TempDir>>>,
    aplicado: Arc<tokio::sync::watch::Sender<Option<Option<LogId<NodeId>>>>>,
}

impl EpisodeStateMachine {
    /// Máquina em memória (sem durabilidade do `applied`/membership).
    pub fn new(log: Arc<AnyLog>) -> Self {
        Self {
            log,
            state: Arc::new(Mutex::new(SmState::default())),
            sm_dir: None,
            on_apply: None,
            on_condition: None,
            on_gate: None,
            snapshots_tmp: Arc::default(),
            aplicado: Arc::new(tokio::sync::watch::Sender::new(Some(None))),
        }
    }

    /// O que o snapshot de agora cobre, para [`pronto_a_descartar`].
    pub fn fotografado(&self) -> Fotografado {
        Fotografado(self.state.clone())
    }

    /// Regista quem avalia as condições (ver [`ConditionHook`]).
    pub fn with_condition_hook(mut self, hook: ConditionHook) -> Self {
        self.on_condition = Some(hook);
        self
    }

    /// Regista um hook invocado após cada episódio aplicado (ver [`ApplyHook`]).
    pub fn with_apply_hook(mut self, hook: ApplyHook) -> Self {
        self.on_apply = Some(hook);
        self
    }

    /// Regista a barreira do host (ver [`ApplyGate`]).
    pub fn with_apply_gate(mut self, gate: ApplyGate) -> Self {
        self.on_gate = Some(gate);
        self
    }

    /// Corre `trabalho` sob a barreira do host, se houver.
    fn sob_gate<T>(&self, trabalho: impl FnOnce() -> T) -> T {
        match &self.on_gate {
            None => trabalho(),
            Some(gate) => {
                let mut trabalho = Some(trabalho);
                let mut resultado = None;
                gate(&mut || {
                    if let Some(t) = trabalho.take() {
                        resultado = Some(t());
                    }
                });
                resultado.expect("a barreira tem de correr o trabalho uma vez")
            }
        }
    }

    /// Máquina DURÁVEL: recupera `(applied, membership, normals)` do sidecar em
    /// `sm_dir` e calcula `skip_normals = head_de_episódios − normals` (os
    /// episódios que ficaram em disco num crash antes de o meta ser gravado).
    pub fn open_durable(
        log: Arc<AnyLog>,
        sm_dir: impl AsRef<std::path::Path>,
    ) -> Result<Self, StorageError<NodeId>> {
        let sm_dir = sm_dir.as_ref().to_path_buf();
        heraclitus_core::ficheiros::criar_pastas(&sm_dir)
            .map_err(|e| StorageError::from(StorageIOError::read(Self::io_err(e))))?;
        let (meta, mut sidecar_existia) = Self::load_sm_meta(&sm_dir)?;
        // Os episódios já em disco além do que o meta registou = aplicados num
        // crash sem meta gravado; o openraft vai re-enviá-los e nós saltamos.
        let head = log.head();
        if !sidecar_existia && head == 0 {
            // O sidecar fica no disco antes do primeiro episódio: um nó que
            // morresse entre os dois ficava com um log não-vazio e sem sidecar,
            // e nunca mais arrancava (achado pelo simulador).
            Self::gravar_sm_meta(&sm_dir, &meta)?;
            sidecar_existia = true;
        }
        // PRIMEIRO ARRANQUE DURÁVEL SOBRE UM LOG NÃO-VAZIO.
        //
        // Toda esta máquina de estados assume que POSSUI o log a partir do
        // LSN 0: `install_snapshot` usa `lsn = índice` e carimba
        // `normals = head`; o ramo de `skip_normals` no `apply` devolve
        // `normals - 1` como o LSN do episódio saltado. Se o sidecar está
        // ausente (primeiro arranque) mas o log já tem episódios, esses
        // episódios NÃO vieram do raft — são escritas locais, tipicamente de um
        // arranque anterior em que a replicação não subiu (ver o guarda
        // equivalente em heraclitus-server, que recusa servir escrita local
        // quando a replicação está configurada).
        //
        // Continuar calcularia `skip_normals = head` e DESCARTARIA em silêncio
        // os primeiros `head` episódios que o cluster replicasse, com o cliente
        // a receber "aplicado" sobre LSNs que apontam para dados locais alheios.
        // Divergência permanente entre réplicas. Recusar arrancar é a única
        // resposta segura: o operador arranca a replicação sobre um log vazio,
        // ou faz bootstrap por snapshot.
        if !sidecar_existia && head > 0 {
            return Err(StorageError::from(StorageIOError::read(Self::io_err(
                format!(
                    "primeiro arranque de replicação sobre um log não-vazio (head={head}):                      estes episódios não foram produzidos pelo raft e seriam descartados.                      Arranque a replicação sobre um log vazio, ou faça bootstrap por snapshot."
                ),
            ))));
        }
        // INVARIANTE DE DURABILIDADE: o meta NUNCA pode estar à frente do log.
        // Sob `FsyncPolicy::GroupCommit` (o DEFAULT) um crash na janela pode
        // deixar `sm_meta` (fsynced) à frente de um episódio ainda não
        // group-committed. Antes isto era escondido por `saturating_sub` ⇒ os
        // episódios em falta nunca eram re-aplicados (divergência SILENCIOSA).
        // Falhar ALTO (como o caminho de meta-corrompido) é a postura segura.
        if head < meta.normals {
            return Err(StorageError::from(StorageIOError::read(Self::io_err(
                format!(
                "state-machine à frente do log (normals={} > head={}): crash na janela de fsync. \
                 Recupere de um snapshot, ou use FsyncPolicy::Always sob replicação.",
                meta.normals, head
            ),
            ))));
        }
        let skip_normals = head - meta.normals;
        // O snapshot corrente vive só em memória (o openraft reconstrói-o
        // quando precisa): ficheiros de um processo anterior são lixo.
        let _ = heraclitus_core::mundo::fs::remove_dir_all(sm_dir.join("snapshots"));
        Ok(Self {
            log,
            on_apply: None,
            on_condition: None,
            on_gate: None,
            state: Arc::new(Mutex::new(SmState {
                applied: meta.applied,
                membership: meta.membership,
                snapshot_idx: meta.snapshot_idx,
                normals: meta.normals,
                skip_normals,
                ultimo_ts: None,
                current_snapshot: None,
                ficheiros: 0,
            })),
            sm_dir: Some(sm_dir),
            snapshots_tmp: Arc::default(),
            aplicado: Arc::new(tokio::sync::watch::Sender::new(Some(meta.applied))),
        })
    }

    /// Devolve `(meta, existia)`. O `existia` distingue "primeiro arranque
    /// durável" (sidecar ausente) de "recuperação de um nó que já foi raft" —
    /// uma distinção que decide se um log não-vazio é legítimo ou corrupção.
    fn load_sm_meta(dir: &std::path::Path) -> Result<(SmMeta, bool), StorageError<NodeId>> {
        match heraclitus_core::mundo::fs::read(dir.join("sm_meta.bin")) {
            // Escrito atomicamente (tmp+rename) — nunca meio-escrito. Um decode
            // que falhe = corrupção real: FALHAR ALTO em vez de repor um
            // `applied`/membership vazio em silêncio (recuperação incorreta).
            Ok(bytes) => bincode::serde::decode_from_slice(&bytes, BINCODE_CFG)
                .map(|(m, _)| (m, true))
                .map_err(|e| {
                    StorageError::from(StorageIOError::read(Self::io_err(format!(
                        "sm_meta.bin corrompido (recusa arrancar): {e}"
                    ))))
                }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((SmMeta::default(), false)),
            Err(e) => Err(StorageError::from(StorageIOError::read(Self::io_err(
                format!("sm_meta.bin existe mas não pôde ser lido: {e}"),
            )))),
        }
    }

    /// Onde ficam os ficheiros dos snapshots: `sm_dir/snapshots` numa máquina
    /// durável, um directório temporário próprio numa máquina em memória.
    fn dir_snapshots(&self) -> Result<std::path::PathBuf, StorageError<NodeId>> {
        let erro = |e: std::io::Error| StorageError::from(StorageIOError::write(Self::io_err(e)));
        if let Some(dir) = &self.sm_dir {
            let snapshots = dir.join("snapshots");
            heraclitus_core::ficheiros::criar_pastas(&snapshots).map_err(erro)?;
            return Ok(snapshots);
        }
        let mut tmp = self.snapshots_tmp.lock().unwrap();
        if tmp.is_none() {
            *tmp = Some(tempfile::tempdir().map_err(erro)?);
        }
        Ok(tmp.as_ref().unwrap().path().to_path_buf())
    }

    fn ficheiro_novo(&self, st: &mut SmState) -> Result<std::path::PathBuf, StorageError<NodeId>> {
        st.ficheiros += 1;
        Ok(self
            .dir_snapshots()?
            .join(format!("snapshot-{}.bin", st.ficheiros)))
    }

    fn fotografar(&self, st: &mut SmState, total: u64) -> Result<Fotografia, StorageError<NodeId>> {
        let caminho = self.ficheiro_novo(st)?;
        Ok(Fotografia::do_log(self.log.clone(), total, caminho))
    }

    /// Persiste o meta da máquina de forma atómica (tmp+rename+fsync). Chamado
    /// no fim de cada batch de apply, DEPOIS de os episódios estarem em disco.
    fn persist_sm_meta(&self, st: &SmState) -> Result<(), StorageError<NodeId>> {
        // O meta conta episódios: têm de estar no disco antes dele. Com
        // `GroupCommit` ainda podiam não estar, e um corte de energia deixava o
        // nó sem arrancar (achado pelo simulador). Se já estão, não custa nada.
        if let Some(ultimo) = st.normals.checked_sub(1) {
            match self.log.so_v6() {
                Ok(l) => l.persistir_ate(ultimo),
                Err(_) => self.log.flush(),
            }
            .map_err(|e| StorageError::from(StorageIOError::write(Self::io_err(e))))?;
        }
        if let Some(dir) = &self.sm_dir {
            Self::gravar_sm_meta(
                dir,
                &SmMeta {
                    applied: st.applied,
                    membership: st.membership.clone(),
                    snapshot_idx: st.snapshot_idx,
                    normals: st.normals,
                },
            )?;
        }
        self.aplicado.send_replace(Some(st.applied));
        Ok(())
    }

    /// O que esta máquina já tem no disco. Ver [`Aplicado`].
    pub fn aplicado(&self) -> Aplicado {
        self.aplicado.subscribe()
    }

    fn gravar_sm_meta(dir: &std::path::Path, meta: &SmMeta) -> Result<(), StorageError<NodeId>> {
        let bytes = bincode::serde::encode_to_vec(meta, BINCODE_CFG)
            .map_err(|e| StorageError::from(StorageIOError::write(Self::io_err(e))))?;
        let tmp = dir.join("sm_meta.bin.tmp");
        {
            use std::io::Write;
            let mut f = heraclitus_core::mundo::fs::File::create(&tmp)
                .map_err(|e| StorageError::from(StorageIOError::write(Self::io_err(e))))?;
            f.write_all(&bytes)
                .and_then(|_| f.sync_all())
                .map_err(|e| StorageError::from(StorageIOError::write(Self::io_err(e))))?;
        }
        heraclitus_core::ficheiros::substituir(&tmp, dir.join("sm_meta.bin"))
            .map_err(|e| StorageError::from(StorageIOError::write(Self::io_err(e))))?;
        // Torna o rename durável (a entrada de diretório) — mesma razão do
        // `FileRaftLog`: sem isto um crash pode reverter o `applied` recuperado.
        crate::durable::fsync_dir(dir)
            .map_err(|e| StorageError::from(StorageIOError::write(Self::io_err(e))))?;
        Ok(())
    }

    /// Aplica um lote: todos os episódios, seguidos, ou nenhum. Condições,
    /// gravação e indexação correm sob a barreira do host (ver
    /// [`ApplyGate`]): sem ela, um rebuild/shred entre avaliar a condição
    /// e indexar decidia sobre um índice e gravava sobre outro.
    fn aplicar_lote(&self, st: &mut SmState, bytes: &[u8]) -> Result<u64, String> {
        self.sob_gate(|| self.aplicar_lote_sem_gate(st, bytes))
    }

    fn aplicar_lote_sem_gate(&self, st: &mut SmState, bytes: &[u8]) -> Result<u64, String> {
        let (mut episodios, condicoes, relogio) = decode_lote(bytes)?;
        let (Some(primeiro), n) = (episodios.first().map(|e| e.id), episodios.len() as u64) else {
            return Ok(RECUSADA);
        };
        if st.skip_normals > 0 {
            // Já esteve aqui antes de uma queda. Se gravou, o episódio que está a
            // seguir no log é o dele, e estão lá todos (o log não guarda meio
            // lote); se não é, é porque foi recusado.
            let inicio = st.normals;
            let gravou = matches!(self.log.read(inicio), Ok(Some((_, e))) if e.id == primeiro);
            st.ultimo_ts = None;
            if !gravou {
                return Ok(RECUSADA);
            }
            st.skip_normals = st.skip_normals.checked_sub(n).ok_or("lote a meio no log")?;
            st.normals += n;
            return Ok(inicio);
        }
        for c in &condicoes {
            // Auditoria recursiva 2027-01-01 (#8): condição que o índice
            // não sabe avaliar só era recusada à entrada do pedido. Já
            // comitada no raft-log (líder antigo, AppendEntries injetado),
            // o hook lia "não existe" em todos os nós e gravava por cima
            // da condição — ou, a errar, parava todos os nós para sempre.
            // A forma é função determinística da entrada, logo recusar
            // aqui decide igual em todos os nós e não envenena a fila.
            // Um erro do hook por causa local/transitória continua fatal
            // de propósito: recusar nesse caso divergiria os nós.
            if !condicao_avaliavel(c) {
                return Ok(RECUSADA);
            }
            let avaliar = self
                .on_condition
                .as_ref()
                .ok_or("gravação com condição num nó que não as sabe avaliar")?;
            if !avaliar(c).map_err(|e| e.to_string())? {
                return Ok(RECUSADA);
            }
        }
        let lsn = self.log.head();
        let mut anterior = match st.ultimo_ts {
            Some(ts) => ts,
            None => self.ts_da_cauda(lsn)?,
        };
        for e in &mut episodios {
            anterior = carimbo_deterministico(anterior, relogio);
            e.ts_hlc = anterior;
        }
        match <[Episode; 1]>::try_from(episodios) {
            // Um só não precisa de nada que os formatos antigos não tenham.
            // Já sob a barreira (aplicar_lote): sem gate outra vez, que um
            // RwLock de leitura recursivo pode encravar com um escritor à espera.
            Ok(so) => self.gravar_sem_gate(lsn, Vec::from(so))?,
            Err(episodios) => {
                let gravados = self
                    .log
                    .so_v6()
                    .and_then(|l| l.append_lote_replicado(lsn, episodios))
                    .map_err(|e| e.to_string())?;
                if let Some(hook) = &self.on_apply {
                    gravados.iter().for_each(|(lsn, e)| hook(*lsn, e));
                }
            }
        }
        st.normals += n;
        st.ultimo_ts = Some(anterior);
        Ok(lsn)
    }

    /// Grava episódios seguidos, já carimbados, e avisa o hook. Quem confirma que
    /// estão no disco é o `persist_sm_meta`, no fim: até lá o raft-log tem-nos.
    /// Append + hook sob a barreira do host (ver [`ApplyGate`]).
    fn gravar(&self, lsn: heraclitus_core::Lsn, episodios: Vec<Episode>) -> Result<(), String> {
        self.sob_gate(|| self.gravar_sem_gate(lsn, episodios))
    }

    fn gravar_sem_gate(
        &self,
        lsn: heraclitus_core::Lsn,
        episodios: Vec<Episode>,
    ) -> Result<(), String> {
        match self.log.so_v6() {
            Ok(l) => {
                let gravados = l
                    .append_replicados(lsn, episodios)
                    .map_err(|e| e.to_string())?;
                if let Some(hook) = &self.on_apply {
                    gravados.iter().for_each(|(lsn, e)| hook(*lsn, e));
                }
            }
            Err(_) => {
                for (lsn, e) in (lsn..).zip(episodios) {
                    self.log
                        .append_replicated(lsn, e.clone())
                        .map_err(|e| e.to_string())?;
                    if let Some(hook) = &self.on_apply {
                        hook(lsn, &e);
                    }
                }
            }
        }
        Ok(())
    }

    /// A entrada que se vai saltar tem de ser a que já está gravada nesse LSN. Se
    /// não é, este log não é o do cluster, e continuar escondia-o.
    fn conferir_saltado(&self, lsn: heraclitus_core::Lsn, bytes: &[u8]) -> Result<(), String> {
        let (ep, _) = decode_entrada(bytes)?;
        match self.log.read(lsn) {
            Ok(Some((_, gravado))) if gravado.id == ep.id => Ok(()),
            Ok(_) => Err(format!(
                "o LSN {lsn} deste nó não é o episódio que o cluster lá tem ({})",
                ep.id
            )),
            Err(e) => Err(format!("LSN {lsn} ilegível: {e}")),
        }
    }

    /// O `ts_hlc` do último episódio do log (0 num log vazio): o "anterior"
    /// do carimbo quando a máquina ainda não o tem em memória. Todos os
    /// episódios do log vieram do raft (`open_durable` recusa um log com
    /// escritas locais), logo esta cauda é a mesma em todos os nós.
    fn ts_da_cauda(&self, head: heraclitus_core::Lsn) -> Result<u64, String> {
        if head == 0 {
            return Ok(0);
        }
        match self.log.read(head - 1) {
            Ok(Some((_, ep))) => Ok(ep.ts_hlc),
            Ok(None) => Err(format!(
                "cauda do log ilegível: o LSN {} (head {head}) não existe",
                head - 1
            )),
            Err(e) => Err(format!("cauda do log ilegível: {e}")),
        }
    }

    fn io_err(e: impl std::fmt::Display) -> openraft::AnyError {
        openraft::AnyError::error(e.to_string())
    }
}

impl RaftSnapshotBuilder<TypeConfig> for EpisodeStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<NodeId>> {
        // Um snapshot heraclitiano = os episódios crus [0, head) — a mesma
        // matéria que viaja na replicação normal; nada derivado.
        //
        // CORRETUDE (openraft corre build_snapshot SPAWNADO em paralelo com o
        // worker de `apply` — worker.rs: "the builder must hold a consistent
        // view or a lock that prevents writes"): seguramos `state` durante TODO
        // o build, e `apply` também o segura à volta do append+applied. Assim o
        // par (conjunto de episódios, last_log_id) é capturado ATÓMICO — sem
        // este lock, um apply intercalado geraria um snapshot rasgado (bytes com
        // N episódios mas meta a apontar N±1). Nenhum `.await` é retido sob o
        // guard, logo não há await-holding-lock nem deadlock.
        let mut st = self.state.lock().unwrap();
        st.snapshot_idx += 1;
        let meta = SnapshotMeta {
            last_log_id: st.applied,
            last_membership: st.membership.clone(),
            snapshot_id: format!(
                "{}-{}",
                st.applied.map(|l| l.index).unwrap_or(0),
                st.snapshot_idx
            ),
        };
        // Só os episódios que `applied` cobre. Depois de uma queda o log pode ter
        // mais (`skip_normals`), que ainda vão voltar pelo raft: levá-los aqui
        // fazia quem instala o snapshot aplicá-los duas vezes, e as réplicas
        // divergiam para sempre (achado pelo simulador).
        let total = st.normals;
        let snapshot = self.fotografar(&mut st, total)?;
        st.current_snapshot = Some((meta.clone(), total));
        Ok(Snapshot {
            meta,
            snapshot: Box::new(snapshot),
        })
    }
}

impl RaftStateMachine<TypeConfig> for EpisodeStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let st = self.state.lock().unwrap();
        Ok((st.applied, st.membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<u64>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
    {
        let mut out = Vec::new();
        let mut st = self.state.lock().unwrap();
        // Segura `state` à volta de todo o batch (append_replicated + applied)
        // para que o build_snapshot concorrente (spawnado pelo openraft) nunca
        // veja um par (episódios, applied) rasgado. Corpo síncrono — nenhum
        // `.await` sob o guard.
        for entry in entries {
            let resp = match entry.payload {
                EntryPayload::Blank => u64::MAX,
                EntryPayload::Membership(ref m) => {
                    st.membership = StoredMembership::new(Some(entry.log_id), m.clone());
                    u64::MAX
                }
                EntryPayload::Normal(ref bytes) if e_lote(bytes) => {
                    self.aplicar_lote(&mut st, bytes).map_err(|e| {
                        StorageError::from(StorageIOError::apply(entry.log_id, Self::io_err(e)))
                    })?
                }
                EntryPayload::Normal(ref bytes) => {
                    st.normals += 1;
                    if st.skip_normals > 0 {
                        // Re-aplicação de um Normal cujo episódio JÁ está em disco
                        // (aplicado num crash antes de o meta ser gravado). Salta
                        // o append — idempotência que evita duplicar episódios.
                        st.skip_normals -= 1;
                        // O episódio saltado já tem o seu carimbo em disco; o
                        // anterior do próximo carimbo relê-se da cauda.
                        st.ultimo_ts = None;
                        let lsn = st.normals - 1; // o LSN denso que este episódio já tem
                        self.conferir_saltado(lsn, bytes).map_err(|e| {
                            StorageError::from(StorageIOError::apply(entry.log_id, Self::io_err(e)))
                        })?;
                        lsn
                    } else {
                        let falha = |e: String| {
                            StorageError::from(StorageIOError::apply(entry.log_id, Self::io_err(e)))
                        };
                        let (mut ep, relogio) = decode_entrada(bytes).map_err(falha)?;
                        let lsn = self.log.head();
                        let anterior = match st.ultimo_ts {
                            Some(ts) => ts,
                            None => self.ts_da_cauda(lsn).map_err(falha)?,
                        };
                        // Uma entrada antiga (sem envelope) não traz relógio:
                        // conta o `ts_hlc` que o episódio trouxer, tipicamente 0.
                        ep.ts_hlc = carimbo_deterministico(anterior, relogio.unwrap_or(ep.ts_hlc));
                        let ts = ep.ts_hlc;
                        // O hook corre síncrono com o apply ⇒ read-your-writes,
                        // e recebe o episódio JÁ carimbado (a activation usa
                        // `ts_hlc >> 16` como instante de acesso).
                        self.gravar(lsn, vec![ep]).map_err(falha)?;
                        st.ultimo_ts = Some(ts);
                        lsn
                    }
                }
            };
            st.applied = Some(entry.log_id);
            out.push(resp);
        }
        // O `persist_sm_meta` espera que os episódios estejam no disco, todos de
        // uma vez, e só depois grava o meta ⇒ o meta nunca fica à frente dos episódios (o que perderia um
        // episódio no restart). Se um crash acontecer aqui, `skip_normals`
        // recupera no próximo open.
        self.persist_sm_meta(&st)?;
        Ok(out)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Fotografia>, StorageError<NodeId>> {
        let caminho = self.ficheiro_novo(&mut self.state.lock().unwrap())?;
        let f = Fotografia::por_receber(caminho).map_err(erro_de_snapshot)?;
        Ok(Box::new(f))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, BasicNode>,
        mut snapshot: Box<Fotografia>,
    ) -> Result<(), StorageError<NodeId>> {
        let feito = match snapshot.em_ficheiro().await {
            Ok(f) => self.instalar(meta, f),
            Err(e) => Err(erro_de_snapshot(e)),
        };
        if feito.is_err() {
            // O raft-log pode estar à espera desta máquina.
            self.aplicado.send_replace(None);
        }
        feito
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<NodeId>> {
        let mut st = self.state.lock().unwrap();
        let Some((meta, total)) = st.current_snapshot.clone() else {
            return Ok(None);
        };
        Ok(Some(Snapshot {
            meta,
            snapshot: Box::new(self.fotografar(&mut st, total)?),
        }))
    }
}

impl EpisodeStateMachine {
    fn instalar(
        &self,
        meta: &SnapshotMeta<NodeId, BasicNode>,
        mut ficheiro: heraclitus_core::mundo::fs::File,
    ) -> Result<(), StorageError<NodeId>> {
        use std::io::{Seek, SeekFrom};
        // Lido em streaming: uns episódios de cada vez, nunca o snapshot inteiro.
        ficheiro
            .seek(SeekFrom::Start(0))
            .map_err(erro_de_snapshot)?;
        let mut entrada = std::io::BufReader::new(ficheiro);
        let total: u64 = bincode::serde::decode_from_std_read(&mut entrada, BINCODE_CFG)
            .map_err(erro_de_snapshot)?;
        // O log local é append-only: instalar = acrescentar apenas os episódios
        // que ainda faltam (o prefixo já presente é, por determinismo, igual).
        // Os episódios do snapshot vêm do log do líder JÁ carimbados pelo
        // apply dele, que é o carimbo que este nó teria calculado: grava-se tal
        // como vem, sem re-carimbar e sem envelope (o snapshot leva episódios
        // do log, não entradas do raft).
        let mut st = self.state.lock().unwrap();
        let ja_tinha = self.log.head();
        let escrita = |e: String| StorageError::from(StorageIOError::write(Self::io_err(e)));
        // Vários episódios por gravação, e o disco confirma-se no fim.
        let mut juntos: Vec<Episode> = Vec::new();
        let mut bytes = 0;
        for lsn in 0..total {
            let ep_bytes: Vec<u8> = bincode::serde::decode_from_std_read(&mut entrada, BINCODE_CFG)
                .map_err(erro_de_snapshot)?;
            // O último que este nó já tem confere-se: o log aceita-o só se for igual.
            if lsn + 1 < ja_tinha {
                continue;
            }
            let (ep, _): (Episode, usize) =
                bincode::serde::decode_from_slice(&ep_bytes, BINCODE_CFG)
                    .map_err(|e| StorageError::from(StorageIOError::read(Self::io_err(e))))?;
            if lsn < ja_tinha {
                self.log
                    .append_replicated(lsn, ep)
                    .map_err(|e| escrita(e.to_string()))?;
                continue;
            }
            // Um lote tudo-ou-nada fica sempre inteiro numa gravação. Partido, uma
            // queda a meio deixava meio lote confirmado no disco, e o arranque
            // recusava-o como ficheiro mexido (achado pelo simulador).
            let fecha = heraclitus_log::posicao_no_lote(&ep).is_none_or(|(i, n)| i >= n);
            bytes += ep_bytes.len();
            juntos.push(ep);
            // CRÍTICO: um episódio entregue por snapshot também dispara o hook,
            // senão o nó que apanha via install_snapshot fica com os episódios no
            // log mas SEM os indexar nas views (queries erradas até ao próximo
            // boot/rebuild). Só os recém-acrescentados (lsn >= head), nunca o
            // prefixo já presente.
            if lsn + 1 == total || fecha && (juntos.len() >= 512 || bytes >= 1 << 20) {
                bytes = 0;
                let juntos = std::mem::take(&mut juntos);
                self.gravar(lsn + 1 - juntos.len() as u64, juntos)
                    .map_err(escrita)?;
            }
        }
        st.applied = meta.last_log_id;
        st.membership = meta.last_membership.clone();
        // `normals` é o que `applied` cobre, e isso é o que o snapshot traz. Se o
        // log já tinha mais, de antes de uma queda, esses voltam pelo raft.
        st.normals = total;
        st.skip_normals = self.log.head() - total;
        // A cauda mudou por fora do apply: o anterior do próximo carimbo relê-se.
        st.ultimo_ts = None;
        st.current_snapshot = Some((meta.clone(), total));
        self.persist_sm_meta(&st)
    }
}

/// Até onde vai o snapshot de um nó.
#[derive(Clone)]
pub struct Fotografado(Arc<Mutex<SmState>>);

impl Fotografado {
    /// Quantos episódios tem, e o índice da última entrada do raft que cobre.
    fn agora(&self) -> Option<(u64, u64)> {
        let st = self.0.lock().unwrap();
        let (meta, total) = st.current_snapshot.as_ref()?;
        Some((*total, meta.last_log_id?.index))
    }
}

/// Prepara um nó para apagar conteúdo que saiu por ordens anteriores ao LSN `ate`.
///
/// O snapshot tem de cobrir essas ordens: feito antes e enviado depois, levava as
/// faltas sem a ordem que as explica, e o nó que o instalasse decidia escritas
/// condicionais sobre outro estado. E o que o raft guarda para reenviar também tem o
/// conteúdo, por isso deita-se fora até aí. `false` se ainda não deu.
pub async fn pronto_a_descartar(
    raft: &HeraclitusRaft,
    fotografado: &Fotografado,
    ate: heraclitus_core::Lsn,
) -> Result<bool, String> {
    let cobre = || fotografado.agora().filter(|(total, _)| *total >= ate);
    if cobre().is_none() {
        raft.trigger()
            .snapshot()
            .await
            .map_err(|e| format!("snapshot: {e}"))?;
        for _ in 0..100 {
            if cobre().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    let Some((_, indice)) = cobre() else {
        return Ok(false);
    };
    // Só está pronto depois de limpo: a limpeza espera por quem ainda está a receber
    // esse troço, e pedir outra por cima da primeira podia pedi-la mais atrás.
    let limpo = || raft.metrics().borrow().purged.map_or(0, |p| p.index) >= indice;
    if limpo() {
        return Ok(true);
    }
    raft.trigger()
        .purge_log(indice)
        .await
        .map_err(|e| format!("limpar o log do consenso: {e}"))?;
    for _ in 0..100 {
        if limpo() {
            return Ok(true);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Ok(false)
}

fn erro_de_snapshot(e: impl std::fmt::Display) -> StorageError<NodeId> {
    StorageError::from(StorageIOError::read(openraft::AnyError::error(
        e.to_string(),
    )))
}

// ─────────────────────────────────────────────────────────────────────────
// Router de rede in-process com links cortáveis (determinístico p/ testes)
// ─────────────────────────────────────────────────────────────────────────

#[derive(Default)]
struct RouterInner {
    targets: BTreeMap<NodeId, HeraclitusRaft>,
    /// Links DIRECIONAIS cortados: (origem, destino).
    down: BTreeSet<(NodeId, NodeId)>,
}

/// Router in-process: cada RPC invoca diretamente o `Raft` do nó destino.
/// Cortar links simula partição/kill de líder de forma determinística — o
/// análogo do `sim.partition()` do turmoil, mas dentro do runtime do openraft.
#[derive(Clone, Default)]
pub struct Router {
    inner: Arc<Mutex<RouterInner>>,
}

impl Router {
    pub fn new() -> Self {
        Self::default()
    }

    /// Regista o handle do nó (depois do `Raft::new` — o router resolve o
    /// ovo-e-galinha entre factory e handles com mutabilidade interior).
    pub fn register(&self, id: NodeId, raft: HeraclitusRaft) {
        self.inner.lock().unwrap().targets.insert(id, raft);
    }

    /// Corta/repõe um link direcional.
    pub fn set_link(&self, from: NodeId, to: NodeId, up: bool) {
        let mut inner = self.inner.lock().unwrap();
        if up {
            inner.down.remove(&(from, to));
        } else {
            inner.down.insert((from, to));
        }
    }

    /// Isola um nó por completo (todos os links de/para ele) — "kill" lógico.
    pub fn isolate(&self, node: NodeId) {
        let mut inner = self.inner.lock().unwrap();
        let ids: Vec<NodeId> = inner.targets.keys().copied().collect();
        for other in ids {
            if other != node {
                inner.down.insert((node, other));
                inner.down.insert((other, node));
            }
        }
    }

    pub fn heal_all(&self) {
        self.inner.lock().unwrap().down.clear();
    }

    fn conn(&self, from: NodeId, to: NodeId) -> Result<HeraclitusRaft, Unreachable> {
        let inner = self.inner.lock().unwrap();
        if inner.down.contains(&(from, to)) {
            return Err(Unreachable::new(&std::io::Error::other(format!(
                "link {from}->{to} particionado"
            ))));
        }
        inner.targets.get(&to).cloned().ok_or_else(|| {
            Unreachable::new(&std::io::Error::other(format!("nó {to} não registrado")))
        })
    }
}

/// Factory de rede de UM nó (sabe o seu próprio id de origem).
pub struct RouterNode {
    pub id: NodeId,
    pub router: Router,
}

impl RaftNetworkFactory<TypeConfig> for RouterNode {
    type Network = RouterConnection;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        RouterConnection {
            from: self.id,
            target,
            router: self.router.clone(),
        }
    }
}

#[derive(Clone)]
pub struct RouterConnection {
    from: NodeId,
    target: NodeId,
    router: Router,
}

impl RaftNetwork<TypeConfig> for RouterConnection {
    async fn full_snapshot(
        &mut self,
        vote: Vote<NodeId>,
        snapshot: Snapshot<TypeConfig>,
        cancel: impl std::future::Future<Output = openraft::error::ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<
        openraft::raft::SnapshotResponse<NodeId>,
        openraft::error::StreamingError<TypeConfig, openraft::error::Fatal<NodeId>>,
    > {
        crate::fotografia::enviar(
            self,
            vote,
            snapshot,
            cancel,
            option,
            std::time::Duration::from_millis(50),
        )
        .await
    }

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let raft = self
            .router
            .conn(self.from, self.target)
            .map_err(RPCError::Unreachable)?;
        raft.append_entries(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        let raft = self
            .router
            .conn(self.from, self.target)
            .map_err(RPCError::Unreachable)?;
        raft.install_snapshot(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let raft = self
            .router
            .conn(self.from, self.target)
            .map_err(RPCError::Unreachable)?;
        raft.vote(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Montagem de um nó de consenso
// ─────────────────────────────────────────────────────────────────────────

/// Um nó do cluster: o handle raft + o log de episódios local durável.
pub struct ConsensusNode {
    pub id: NodeId,
    pub raft: HeraclitusRaft,
    pub log: Arc<AnyLog>,
}

/// Cria um nó de consenso a partir de um raft-log e uma máquina de estados já
/// construídos, e regista-o no router. É o construtor genérico que suporta
/// tanto o modo em-memória como o durável.
pub async fn spawn_node_with<LS>(
    id: NodeId,
    log: Arc<AnyLog>,
    router: &Router,
    config: Arc<openraft::Config>,
    store: LS,
    sm: EpisodeStateMachine,
) -> Result<ConsensusNode, Box<dyn std::error::Error>>
where
    LS: RaftLogStorage<TypeConfig>,
{
    let raft = HeraclitusRaft::new(
        id,
        config,
        RouterNode {
            id,
            router: router.clone(),
        },
        store,
        sm,
    )
    .await?;
    router.register(id, raft.clone());
    Ok(ConsensusNode { id, raft, log })
}

/// Nó em-memória (raft-log volátil): o caminho de referência para testes de
/// consenso. Config de eleição curta para determinismo.
pub async fn spawn_node(
    id: NodeId,
    log: Arc<AnyLog>,
    router: &Router,
    config: Arc<openraft::Config>,
) -> Result<ConsensusNode, Box<dyn std::error::Error>> {
    let sm = EpisodeStateMachine::new(log.clone());
    spawn_node_with(id, log, router, config, MemRaftLog::default(), sm).await
}

/// Nó **totalmente durável**: raft-log em [`crate::durable::FileRaftLog`]
/// (`raft_dir`) + `applied`/membership da máquina em `sm_dir`. Sobrevive a
/// restart sem re-aplicar (duplicar) nem perder — ver o teste `restart_*`.
pub async fn spawn_node_durable(
    id: NodeId,
    log: Arc<AnyLog>,
    router: &Router,
    config: Arc<openraft::Config>,
    raft_dir: impl AsRef<std::path::Path>,
    sm_dir: impl AsRef<std::path::Path>,
) -> Result<ConsensusNode, Box<dyn std::error::Error>> {
    let sm = EpisodeStateMachine::open_durable(log.clone(), sm_dir)?;
    let store = crate::durable::FileRaftLog::open(raft_dir)?.seguindo(&sm);
    spawn_node_with(id, log, router, config, store, sm).await
}

// ─────────────────────────────────────────────────────────────────────────
// Entrada Normal: envelope com o relógio do líder + carimbo no apply
// ─────────────────────────────────────────────────────────────────────────
//
// Auditoria 2026-10-16, B3: o caminho replicado nunca carimbava o HLC. O
// `append_replicated` preserva o `ts_hlc` recebido, e o que chegava era o
// `Episode::new` cru, com 0. Resultado: `ts_hlc = 0` em todos os nós, `AS OF
// TIMESTAMP` a devolver sempre o head, a activation a registar tudo no
// instante 0, `min/max_hlc` dos segmentos a 0.
//
// Carimbar no líder antes de propor não chega: propostas concorrentes entram
// no raft-log por uma ordem que não é a dos carimbos, e o `ts` deixava de ser
// monótono por índice raft (logo por LSN). Por isso o líder só põe o relógio
// físico na entrada, e é a máquina de estados que carimba, no apply, em ordem
// de índice e com a mesma regra em todos os nós.

/// Abertura do envelope v1 de uma entrada Normal.
///
/// O primeiro byte é `0xFF`, que nunca abre o bincode de um `Episode`: o
/// primeiro campo (`id`, um ULID) começa com um varint, e no formato
/// `standard()` do bincode um varint começa em `0..=250` ou num dos marcadores
/// `251..=254`; o `255` não é usado. Uma entrada antiga, o bincode cru do
/// episódio como viajava até aqui, distingue-se assim sem ambiguidade e
/// continua a aplicar (ver [`decode_entrada`]).
const ENVELOPE_MAGIC: [u8; 4] = [0xFF, b'H', b'T', b'S'];
const ENVELOPE_V1: u8 = 1;
/// magic (4) + versão (1) + relógio do líder, u64 little-endian (8).
const ENVELOPE_HEADER: usize = 13;

/// O relógio físico deste nó no layout do HLC (`ms << 16`, contador a 0).
fn relogio_fisico_hlc() -> u64 {
    heraclitus_core::mundo::relogio::agora()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_millis() as u64) << 16)
        .unwrap_or(0)
}

/// Serializa um episódio para o formato que viaja no consenso: o bincode do
/// disco (a rede transporta apenas bytes do log, SPEC-015) num envelope que
/// lhe junta o relógio físico de quem propõe. Só o líder consegue propor (um
/// seguidor recebe `ForwardToLeader` e a entrada não existe), logo o relógio
/// que fica no raft-log é o do líder.
///
/// O `ts_hlc` do episódio não conta, tal como no `append` autónomo: quem o
/// carimba é a máquina de estados, no apply ([`carimbo_deterministico`]).
pub fn episode_bytes(ep: &Episode) -> Vec<u8> {
    episode_bytes_com_relogio(ep, relogio_fisico_hlc())
}

/// Como [`episode_bytes`], com o relógio dado (layout do HLC, `ms << 16`).
pub fn episode_bytes_com_relogio(ep: &Episode, relogio_hlc: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENVELOPE_HEADER + 64 + ep.content.len());
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.push(ENVELOPE_V1);
    out.extend_from_slice(&relogio_hlc.to_le_bytes());
    bincode::serde::encode_into_std_write(ep, &mut out, BINCODE_CFG)
        .expect("Episode é sempre serializável");
    out
}

/// Decodifica uma entrada Normal em `(episódio, relógio do líder)`. Uma
/// entrada antiga, sem envelope, não traz relógio (`None`).
///
/// Um envelope de versão desconhecida é erro, e não um fallback: aplicar uma
/// entrada que este nó não entende divergiria dos nós que a entendem.
fn decode_entrada(bytes: &[u8]) -> Result<(Episode, Option<u64>), String> {
    let decode = |b: &[u8]| {
        bincode::serde::decode_from_slice::<Episode, _>(b, BINCODE_CFG)
            .map(|(ep, _)| ep)
            .map_err(|e| e.to_string())
    };
    if bytes.first() != Some(&ENVELOPE_MAGIC[0]) {
        return Ok((decode(bytes)?, None));
    }
    if bytes.len() < ENVELOPE_HEADER || bytes[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC {
        return Err("entrada raft com envelope truncado ou magic inválido".into());
    }
    if bytes[4] != ENVELOPE_V1 {
        return Err(format!(
            "entrada raft com envelope v{} (este nó só conhece o v{ENVELOPE_V1})",
            bytes[4]
        ));
    }
    let relogio = u64::from_le_bytes(bytes[5..ENVELOPE_HEADER].try_into().expect("8 bytes"));
    Ok((decode(&bytes[ENVELOPE_HEADER..])?, Some(relogio)))
}

/// Um lote com as suas condições. Nós mais antigos param nesta entrada em vez de
/// a saltarem: o cluster tem de estar todo na mesma versão antes de a usar.
const ENVELOPE_LOTE: u8 = 2;

fn e_lote(bytes: &[u8]) -> bool {
    bytes.starts_with(&ENVELOPE_MAGIC) && bytes.get(4) == Some(&ENVELOPE_LOTE)
}

/// Como [`episode_bytes`], para vários episódios que entram todos ou nenhum, e
/// só se as `condicoes` se verificarem quando a entrada for aplicada.
pub fn lote_bytes(
    episodios: &[Episode],
    condicoes: &[heraclitus_core::condicao::Condicao],
) -> Result<Vec<u8>, heraclitus_core::HeraclitusError> {
    let ser = |e: String| heraclitus_core::HeraclitusError::Serialization(e);
    // As condições vão em JSON: o alcance não é um tipo que o bincode saiba ler.
    let condicoes = serde_json::to_vec(condicoes).map_err(|e| ser(e.to_string()))?;
    let mut out = Vec::new();
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.push(ENVELOPE_LOTE);
    out.extend_from_slice(&relogio_fisico_hlc().to_le_bytes());
    bincode::serde::encode_into_std_write((condicoes, episodios), &mut out, BINCODE_CFG)
        .map_err(|e| ser(e.to_string()))?;
    Ok(out)
}

type Lote = (Vec<Episode>, Vec<heraclitus_core::condicao::Condicao>, u64);

fn decode_lote(bytes: &[u8]) -> Result<Lote, String> {
    let relogio = bytes
        .get(5..ENVELOPE_HEADER)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or("entrada raft com lote truncado")?;
    let ((condicoes, episodios), _): ((Vec<u8>, Vec<Episode>), usize) =
        bincode::serde::decode_from_slice(&bytes[ENVELOPE_HEADER..], BINCODE_CFG)
            .map_err(|e| e.to_string())?;
    let condicoes = serde_json::from_slice(&condicoes).map_err(|e| e.to_string())?;
    Ok((episodios, condicoes, relogio))
}

/// O carimbo do apply: `max(ts_anterior + 1, relógio_da_entrada)`.
///
/// É o `Hlc::now` com o relógio físico local trocado pelo da entrada. Depende
/// só do estado replicado (o `ts_hlc` do episódio anterior no log) e da entrada
/// (o relógio que o líder lá pôs), logo dá o MESMO valor em todos os nós, e é
/// estritamente crescente por LSN, o contrato de que `lsn_for_timestamp` (AS OF
/// TIMESTAMP) depende. Um líder novo com o relógio atrasado não faz o `ts`
/// recuar: avança o contador lógico até o relógio físico o alcançar. Satura em
/// `u64::MAX` em vez de dar a volta, como o `Hlc::now`.
pub fn carimbo_deterministico(anterior: u64, relogio_da_entrada: u64) -> u64 {
    relogio_da_entrada.max(anterior.saturating_add(1))
}

// ── API de alto nível para hosts (ex.: heraclitus-server) ────────────────────
// Encapsula o openraft para que o host não precise de o importar.

/// Config de produção do cluster (heartbeat/eleição sensatos).
pub fn production_config() -> Arc<openraft::Config> {
    Arc::new(
        openraft::Config {
            heartbeat_interval: 250,
            election_timeout_min: 750,
            election_timeout_max: 1500,
            // A omissão são 200 ms, e no último pedaço contam também com a
            // instalação do snapshot inteiro: com um log grande o líder desistia
            // sempre antes do fim e recomeçava do princípio.
            install_snapshot_timeout: 600_000,
            snapshot_max_chunk_size: 1 << 20,
            ..Default::default()
        }
        .validate()
        .expect("config de raft válida"),
    )
}

/// Resultado de submeter uma escrita ao cluster.
pub enum SubmitOutcome {
    /// Comitado por quórum e aplicado localmente; LSN denso deste nó.
    Applied(heraclitus_core::Lsn),
    /// Comitado, e a condição não se verificava: nada foi gravado.
    Refused,
    /// Este nó não é o líder — escrever no líder indicado (se conhecido). A
    /// escrita não entrou nem vai entrar: pode repetir-se noutro nó.
    NotLeader(Option<NodeId>),
}

/// Recusa a entrada que o log do consenso não guarda. É um limite do pedido e não
/// uma avaria: repetir igual dá o mesmo.
pub fn cabe_no_consenso(entrada: &[u8]) -> Result<(), heraclitus_core::HeraclitusError> {
    let teto = crate::durable::MAX_ENTRADA_BYTES;
    if entrada.len() <= teto {
        return Ok(());
    }
    Err(heraclitus_core::HeraclitusError::Query(format!(
        "a escrita ocupa {} bytes e o grupo de servidores aceita até {teto} de cada vez: \
         divida o lote, ou mande o conteúdo em partes",
        entrada.len()
    )))
}

/// Submete um episódio (já serializado) ao líder do raft. Traduz o
/// `ForwardToLeader` do openraft num `NotLeader` limpo; outros erros → `Err`.
pub async fn submit_episode(
    raft: &HeraclitusRaft,
    bytes: Vec<u8>,
) -> Result<SubmitOutcome, String> {
    use openraft::error::ClientWriteError;
    cabe_no_consenso(&bytes).map_err(|e| e.to_string())?;
    // O openraft responde `ForwardToLeader` em dois casos opostos: recusou a
    // escrita à entrada, ou aceitou-a e perdeu a liderança antes de a comitar. No
    // segundo a entrada pode estar noutro nó e vir a ser comitada, e quem
    // repetisse gravava duas vezes (achado pelo simulador). Só é recusa certa se
    // este nó não foi líder em momento nenhum entre a pergunta e a resposta, e
    // para o ter sido o voto dele tinha de mudar.
    let papel = || {
        let m = raft.metrics().borrow().clone();
        (m.state.is_leader(), m.vote)
    };
    let antes = papel();
    match raft.client_write(bytes).await {
        Ok(resp) if resp.data == RECUSADA => Ok(SubmitOutcome::Refused),
        Ok(resp) => Ok(SubmitOutcome::Applied(resp.data)),
        Err(RaftError::APIError(ClientWriteError::ForwardToLeader(f))) => {
            if antes.0 || papel() != antes {
                return Err(
                    "este nó perdeu a liderança durante a gravação: ela pode ter \
                     entrado ou não; confira antes de repetir"
                        .into(),
                );
            }
            Ok(SubmitOutcome::NotLeader(f.leader_id))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Inicializa o cluster (nó semente) a partir de um mapa `node_id -> endereço`.
pub async fn initialize_cluster(
    raft: &HeraclitusRaft,
    members: &BTreeMap<NodeId, String>,
) -> Result<(), String> {
    let m: BTreeMap<NodeId, BasicNode> = members
        .iter()
        .map(|(id, addr)| (*id, BasicNode::new(addr)))
        .collect();
    raft.initialize(m).await.map_err(|e| e.to_string())
}

/// Estado resumido do nó: `(líder atual, papel textual)`.
pub fn node_status(raft: &HeraclitusRaft) -> (Option<NodeId>, String) {
    let m = raft.metrics().borrow().clone();
    (m.current_leader, format!("{:?}", m.state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs_equivalent;
    use heraclitus_core::{EventKind, FsyncPolicy};
    use std::time::Duration;

    fn test_config() -> Arc<openraft::Config> {
        cfg_with(|_| {})
    }

    /// Config base (eleição curta p/ determinismo) com um ajuste opcional.
    fn cfg_with(tweak: impl FnOnce(&mut openraft::Config)) -> Arc<openraft::Config> {
        let mut c = openraft::Config {
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            ..Default::default()
        };
        tweak(&mut c);
        Arc::new(c.validate().unwrap())
    }

    fn ep(i: u64) -> Episode {
        Episode::new(
            "cluster",
            EventKind::Observation,
            format!("acked-{i}").into_bytes(),
        )
    }

    async fn three_nodes() -> (Vec<ConsensusNode>, Router, Vec<tempfile::TempDir>) {
        three_nodes_cfg(test_config()).await
    }

    async fn three_nodes_cfg(
        cfg: Arc<openraft::Config>,
    ) -> (Vec<ConsensusNode>, Router, Vec<tempfile::TempDir>) {
        let router = Router::new();
        let mut nodes = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let log = Arc::new(
                AnyLog::open(
                    crate::formato_de_teste(),
                    dir.path(),
                    1 << 20,
                    FsyncPolicy::Always,
                )
                .unwrap(),
            );
            nodes.push(spawn_node(id, log, &router, cfg.clone()).await.unwrap());
            dirs.push(dir);
        }
        let members: BTreeMap<NodeId, BasicNode> = (0..3)
            .map(|i| (i, BasicNode::new(format!("node-{i}"))))
            .collect();
        nodes[0].raft.initialize(members).await.unwrap();
        (nodes, router, dirs)
    }

    /// Espera até haver líder e devolve-o. `Wait::metrics` devolve o snapshot de
    /// métricas que satisfez o predicado, logo `current_leader` é sempre `Some`.
    async fn wait_leader(nodes: &[ConsensusNode]) -> NodeId {
        nodes[0]
            .raft
            .wait(Some(Duration::from_secs(10)))
            .metrics(|m| m.current_leader.is_some(), "há líder eleito")
            .await
            .expect("nenhum líder eleito em 10s")
            .current_leader
            .unwrap()
    }

    /// Espera por um líder DIFERENTE de `old`, observado por um nó que não é o
    /// `old` (o `old` pode estar isolado). Prova de failover.
    async fn wait_new_leader(nodes: &[ConsensusNode], old: NodeId) -> NodeId {
        let survivor = nodes.iter().find(|n| n.id != old).unwrap();
        survivor
            .raft
            .wait(Some(Duration::from_secs(10)))
            .metrics(
                |m| matches!(m.current_leader, Some(l) if l != old),
                "novo líder ≠ antigo",
            )
            .await
            .expect("nenhum novo líder em 10s")
            .current_leader
            .unwrap()
    }

    /// Escreve resolvendo o líder atual, com retry tolerante a `ForwardToLeader`
    /// (uma re-eleição espontânea entre resolver o líder e escrever não deve
    /// fazer o teste flakear). Devolve `(lsn_denso, raft_index)` do write acked.
    async fn write_to_leader(nodes: &[ConsensusNode], data: Vec<u8>) -> (u64, u64) {
        for _ in 0..40 {
            let leader = wait_leader(nodes).await;
            match nodes[leader as usize].raft.client_write(data.clone()).await {
                Ok(resp) => return (resp.data, resp.log_id.index),
                Err(_) => tokio::time::sleep(Duration::from_millis(30)).await,
            }
        }
        panic!("write não aceite após retries");
    }

    /// Espera que todos os nós apliquem pelo menos até `idx` (o índice raft do
    /// último write ACKED — vindo da resposta, nunca das metrics assíncronas).
    async fn wait_all_applied(nodes: &[ConsensusNode], idx: u64) {
        for n in nodes {
            n.raft
                .wait(Some(Duration::from_secs(10)))
                .applied_index_at_least(Some(idx), "todos aplicam")
                .await
                .unwrap();
        }
    }

    /// O gate básico do consenso — e a tese SPEC-015 completa: 3 nós elegem um
    /// líder, N writes acked por quórum aplicam-se a TODOS os logs de episódios
    /// com LSNs densos, os logs são byte-equivalentes, e as views derivadas
    /// (GraphIndex) hidratadas LOCALMENTE em cada nó têm `state_hash`
    /// bit-idêntico — só bytes do log viajaram, nunca uma view.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cluster_elects_commits_and_applies_identically() {
        let (nodes, _router, _dirs) = three_nodes().await;
        wait_leader(&nodes).await;

        // Um DAG causal: cada episódio referencia os 1-2 anteriores.
        let mut prev: Vec<heraclitus_core::EventId> = Vec::new();
        let mut last_index = 0u64;
        for i in 0..30 {
            let mut e = ep(i);
            if let Some(&p) = prev.last() {
                e.parents.push(p);
            }
            if prev.len() >= 2 {
                e.parents.push(prev[prev.len() - 2]);
            }
            prev.push(e.id);
            // A resposta traz o LSN denso local — denso apesar das entradas
            // Blank/Membership do raft não gerarem episódios. O helper tolera
            // uma re-eleição espontânea (ForwardToLeader) sem flakear.
            let (dense, idx) = write_to_leader(&nodes, episode_bytes(&e)).await;
            assert_eq!(dense, i, "LSN denso atribuído pela state machine");
            last_index = idx;
        }

        // Sincroniza pelo índice raft do último write ACKED (da resposta, não
        // das metrics assíncronas — usar metrics aqui era um flake real).
        wait_all_applied(&nodes, last_index).await;

        for n in &nodes {
            assert_eq!(n.log.head(), 30, "nó {} tem os 30 episódios", n.id);
        }
        assert!(logs_equivalent(&nodes[0].log, &nodes[1].log).unwrap());
        assert!(logs_equivalent(&nodes[1].log, &nodes[2].log).unwrap());

        // SPEC-021 amarrado ao consenso: cada nó hidrata a SUA view de grafo do
        // SEU log local; os três `state_hash` têm de ser bit-idênticos.
        use heraclitus_index_graph::GraphIndex;
        use heraclitus_views::View;
        let hash_of = |log: &AnyLog| {
            let mut g = GraphIndex::new();
            for (lsn, e) in log.scan(0, u64::MAX).unwrap() {
                g.apply(lsn, &e);
            }
            g.state_hash()
        };
        let (h0, h1, h2) = (
            hash_of(&nodes[0].log),
            hash_of(&nodes[1].log),
            hash_of(&nodes[2].log),
        );
        assert_eq!(h0, h1, "view derivada do nó 1 ≡ nó 0, bit a bit");
        assert_eq!(h1, h2, "view derivada do nó 2 ≡ nó 1, bit a bit");
    }

    /// THE failover gate (a promessa do header): o líder morre (isolado), a
    /// maioria elege OUTRO líder, os writes continuam, e depois do heal o
    /// antigo líder converge — zero writes acked perdidos.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn leader_kill_triggers_failover_and_heals_without_acked_loss() {
        let (nodes, router, _dirs) = three_nodes().await;
        let old_leader = wait_leader(&nodes).await;

        // 10 writes acked antes da morte do líder.
        let mut last_index = 0u64;
        for i in 0..10 {
            let (_d, idx) = write_to_leader(&nodes, episode_bytes(&ep(i))).await;
            last_index = idx;
        }
        wait_all_applied(&nodes, last_index).await; // cluster em sincronia total

        // "Kill": isolar o líder de todos (não recebe nem envia nada).
        router.isolate(old_leader);

        // A maioria sobrevivente (2/3) elege um novo líder — failover real.
        let new_leader = wait_new_leader(&nodes, old_leader).await;
        assert_ne!(new_leader, old_leader, "failover real: líder diferente");

        // O cluster continua vivo: mais 10 writes acked no novo líder.
        for i in 10..20 {
            let (_d, idx) = nodes[new_leader as usize]
                .raft
                .client_write(episode_bytes(&ep(i)))
                .await
                .map(|r| (r.data, r.log_id.index))
                .unwrap();
            last_index = idx;
        }

        // Heal: o antigo líder regressa como seguidor e converge ao índice do
        // último write ACKED (da resposta, não das metrics assíncronas).
        router.heal_all();
        wait_all_applied(&nodes, last_index).await;

        for n in &nodes {
            assert_eq!(n.log.head(), 20, "nó {}: zero acked perdidos", n.id);
        }
        assert!(logs_equivalent(&nodes[0].log, &nodes[1].log).unwrap());
        assert!(logs_equivalent(&nodes[1].log, &nodes[2].log).unwrap());
    }

    /// A prova de que o ack é REAL: um líder que fica em MINORIA (isolado dos
    /// outros dois, que retêm o quórum) NUNCA pode confirmar um write. Depois do
    /// heal ele reintegra-se como seguidor, o seu write não-comitado é
    /// descartado (nenhum episódio fantasma entra no log), e um write fresco
    /// pelo líder atual comita nos três — o cluster está inteiro outra vez.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn isolated_minority_leader_cannot_ack_and_rejoins_cleanly() {
        let (nodes, router, _dirs) = three_nodes().await;
        let leader_id = wait_leader(&nodes).await;

        // 5 writes acked pelo cluster inteiro (todos em sincronia).
        let mut last = 0u64;
        for i in 0..5 {
            let (_d, idx) = write_to_leader(&nodes, episode_bytes(&ep(i))).await;
            last = idx;
        }
        wait_all_applied(&nodes, last).await;

        // Isola o líder. Os dois seguidores mantêm quórum (2/3) e elegem um novo
        // líder entre si; o líder antigo passa a ser uma minoria de um.
        router.isolate(leader_id);
        let isolated = &nodes[leader_id as usize];
        let head_before = isolated.log.head();
        assert_eq!(head_before, 5);

        // Um write submetido à minoria isolada NUNCA alcança quórum ⇒ nunca é
        // acked. 2s é folgado vs o heartbeat de 50ms.
        let pending = tokio::time::timeout(
            Duration::from_secs(2),
            isolated.raft.client_write(episode_bytes(&ep(99))),
        )
        .await;
        assert!(
            !matches!(pending, Ok(Ok(_))),
            "a minoria isolada NUNCA pode confirmar um write"
        );
        assert_eq!(
            isolated.log.head(),
            head_before,
            "nada aplicado sem quórum — sem falso ack, sem estado fantasma"
        );

        // Heal: o líder antigo reintegra-se como seguidor. Um write fresco pelo
        // líder ATUAL tem de comitar nos três; o `ep(99)` não-comitado é
        // descartado e NÃO aparece no log de ninguém (head = 5 originais + 1).
        router.heal_all();
        let (_d, idx) = write_to_leader(&nodes, episode_bytes(&ep(5))).await;
        wait_all_applied(&nodes, idx).await;
        for n in &nodes {
            assert_eq!(
                n.log.head(),
                6,
                "nó {}: 5 originais + 1 pós-heal; o ep(99) fantasma não entrou",
                n.id
            );
        }
        assert!(logs_equivalent(&nodes[0].log, &nodes[1].log).unwrap());
        assert!(logs_equivalent(&nodes[1].log, &nodes[2].log).unwrap());
    }

    /// Contrato de redirecionamento: um write num NÃO-líder devolve
    /// `ForwardToLeader` com o hint do líder correto. É a base de que qualquer
    /// transporte real (o milestone gRPC) vai depender.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn write_to_follower_is_redirected_to_leader() {
        use openraft::error::ClientWriteError;
        let (nodes, _router, _dirs) = three_nodes().await;
        let leader_id = wait_leader(&nodes).await;
        // Garante que os seguidores já conhecem o líder atual.
        wait_all_applied(&nodes, 0).await;

        let follower = nodes.iter().find(|n| n.id != leader_id).unwrap();
        let err = follower
            .raft
            .client_write(episode_bytes(&ep(0)))
            .await
            .unwrap_err();
        match err {
            RaftError::APIError(ClientWriteError::ForwardToLeader(f)) => {
                assert_eq!(
                    f.leader_id,
                    Some(leader_id),
                    "redireciona para o líder correto"
                );
            }
            other => panic!("esperava ForwardToLeader, veio {other:?}"),
        }
    }

    /// Dois failovers consecutivos: isolar o 1.º líder, eleger o 2.º, curar,
    /// depois isolar o líder ATUAL e eleger o 3.º — o cluster mantém-se
    /// disponível e os três logs convergem. Cobre estado residual no router,
    /// termos/votos que têm de progredir à segunda, e um nó reintegrado a
    /// voltar a participar/vencer eleições.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_consecutive_failovers_keep_the_cluster_available() {
        let (nodes, router, _dirs) = three_nodes().await;
        let l1 = wait_leader(&nodes).await;
        let (_d, i0) = write_to_leader(&nodes, episode_bytes(&ep(0))).await;
        wait_all_applied(&nodes, i0).await;

        // 1.º failover.
        router.isolate(l1);
        let l2 = wait_new_leader(&nodes, l1).await;
        assert_ne!(l2, l1);
        router.heal_all(); // l1 reintegra-se como seguidor
        let (_d, i1) = write_to_leader(&nodes, episode_bytes(&ep(1))).await;
        wait_all_applied(&nodes, i1).await;

        // 2.º failover: isola o líder ATUAL (l2, ou um l1 re-eleito).
        let cur = wait_leader(&nodes).await;
        router.isolate(cur);
        let l3 = wait_new_leader(&nodes, cur).await;
        assert_ne!(l3, cur);
        router.heal_all();
        let (_d, i2) = write_to_leader(&nodes, episode_bytes(&ep(2))).await;
        wait_all_applied(&nodes, i2).await;

        for n in &nodes {
            assert_eq!(
                n.log.head(),
                3,
                "nó {}: 3 writes através de 2 failovers",
                n.id
            );
        }
        assert!(logs_equivalent(&nodes[0].log, &nodes[1].log).unwrap());
        assert!(logs_equivalent(&nodes[1].log, &nodes[2].log).unwrap());
    }

    /// Snapshot round-trip DIRETO (determinístico, sem depender das heurísticas
    /// de disparo do openraft): build_snapshot num nó com 10 episódios →
    /// install_snapshot num nó vazio reconstrói o log byte-a-byte; reinstalar é
    /// idempotente (o skip de prefixo `lsn < head` funciona). Cobre o caminho
    /// que o header afirma que "funciona" e exercita o lock de consistência.
    /// Auditoria 2026-10-16, O7 (item 7 do backlog): o snapshot vai para um
    /// ficheiro em streaming, com os MESMOS bytes do formato anterior — o
    /// `bincode(Vec<Vec<u8>>)` montado em memória —, para nós de versões
    /// diferentes continuarem a trocar snapshots num upgrade gradual. Cada
    /// `get_current_snapshot` dá um handle novo, lido desde o início.
    #[tokio::test]
    async fn snapshot_em_ficheiro_tem_os_bytes_do_formato_anterior() {
        use openraft::{CommittedLeaderId, LogId};
        use tokio::io::AsyncReadExt;

        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                dir.path(),
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        let mut sm = EpisodeStateMachine::new(log.clone());
        let entradas: Vec<Entry<TypeConfig>> = (0..300)
            .map(|i| Entry {
                log_id: LogId::new(CommittedLeaderId::new(1, 0), i + 1),
                payload: EntryPayload::Normal(episode_bytes(&ep(i))),
            })
            .collect();
        sm.apply(entradas).await.unwrap();

        // O formato anterior, calculado como era: tudo em memória.
        let antigos: Vec<Vec<u8>> = log
            .scan_capped(0, log.head(), usize::MAX)
            .unwrap()
            .iter()
            .map(|(_, e)| bincode::serde::encode_to_vec(e, BINCODE_CFG).unwrap())
            .collect();
        let mut esperado = bincode::serde::encode_to_vec(&antigos, BINCODE_CFG).unwrap();
        // E o fecho, que uma versão anterior não lê.
        let resumo = blake3::hash(&esperado);
        esperado.extend_from_slice(b"HRCLSNAP");
        esperado.extend_from_slice(resumo.as_bytes());

        let mut construido = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let mut lidos = Vec::new();
        construido.snapshot.read_to_end(&mut lidos).await.unwrap();
        assert!(lidos == esperado);
        for _ in 0..2 {
            let mut corrente = sm.get_current_snapshot().await.unwrap().unwrap();
            let mut bytes = Vec::new();
            corrente.snapshot.read_to_end(&mut bytes).await.unwrap();
            assert!(bytes == esperado);
        }
    }

    #[tokio::test]
    async fn snapshot_build_and_install_reconstructs_episode_log() {
        use openraft::{CommittedLeaderId, LogId};

        let mk_entries = |n: u64| -> Vec<Entry<TypeConfig>> {
            (0..n)
                .map(|i| Entry {
                    log_id: LogId::new(CommittedLeaderId::new(1, 0), i + 1),
                    payload: EntryPayload::Normal(episode_bytes(&ep(i))),
                })
                .collect()
        };

        // Nó fonte: aplica 10 episódios e constrói um snapshot.
        let src_dir = tempfile::tempdir().unwrap();
        let src_log = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                src_dir.path(),
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        let mut src = EpisodeStateMachine::new(src_log.clone());
        src.apply(mk_entries(10)).await.unwrap();
        assert_eq!(src_log.head(), 10);
        let snap = src
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        assert_eq!(
            snap.meta.last_log_id.unwrap().index,
            10,
            "meta consistente com o applied"
        );

        // Nó destino vazio COM hook: o install_snapshot tem de disparar o hook
        // para cada episódio entregue — senão o nó apanharia o log mas não
        // indexaria as views (queries erradas). Contamos os disparos.
        use std::sync::atomic::{AtomicU64, Ordering};
        let hook_fires = Arc::new(AtomicU64::new(0));
        let hc = hook_fires.clone();
        let dst_dir = tempfile::tempdir().unwrap();
        let dst_log = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                dst_dir.path(),
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        let mut dst = EpisodeStateMachine::new(dst_log.clone()).with_apply_hook(Arc::new(
            move |_lsn, _ep| {
                hc.fetch_add(1, Ordering::SeqCst);
            },
        ));
        dst.install_snapshot(&snap.meta, snap.snapshot)
            .await
            .unwrap();
        assert_eq!(dst_log.head(), 10, "install reconstrói os 10 episódios");
        assert_eq!(
            hook_fires.load(Ordering::SeqCst),
            10,
            "o hook indexa os 10 do snapshot"
        );
        assert!(logs_equivalent(&src_log, &dst_log).unwrap());

        // Reinstalar é idempotente — o skip de prefixo não duplica NEM re-dispara
        // o hook para o prefixo já presente.
        let snap2 = src
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        dst.install_snapshot(&snap2.meta, snap2.snapshot)
            .await
            .unwrap();
        assert_eq!(dst_log.head(), 10, "reinstalar não duplica episódios");
        assert_eq!(
            hook_fires.load(Ordering::SeqCst),
            10,
            "prefixo já presente não re-indexa"
        );
        assert!(logs_equivalent(&src_log, &dst_log).unwrap());
    }

    /// **Durabilidade ponta-a-ponta**: um nó totalmente durável (raft-log em
    /// `FileRaftLog` + `applied`/membership em sidecar) que reinicia recupera do
    /// disco — re-lidera com o voto durável, NÃO re-aplica (não duplica) os
    /// episódios já em disco, não perde nenhum, e continua a servir writes. É a
    /// prova de que o consenso sobrevive a um restart de processo.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn durable_node_survives_restart_without_dup_or_loss() {
        let root = tempfile::tempdir().unwrap();
        let log_dir = root.path().join("episodes");
        let raft_dir = root.path().join("raft");
        let sm_dir = root.path().join("sm");
        let cfg = test_config();

        // ── Vida 1: arranca, inicializa (cluster de 1), escreve 5 episódios. ──
        let last_index = {
            let router = Router::new();
            let log = Arc::new(
                AnyLog::open(
                    crate::formato_de_teste(),
                    &log_dir,
                    1 << 20,
                    FsyncPolicy::Always,
                )
                .unwrap(),
            );
            let node = spawn_node_durable(0, log.clone(), &router, cfg.clone(), &raft_dir, &sm_dir)
                .await
                .unwrap();
            node.raft
                .initialize(BTreeMap::from([(0u64, BasicNode::new("n0"))]))
                .await
                .unwrap();
            node.raft
                .wait(Some(Duration::from_secs(10)))
                .metrics(|m| m.current_leader == Some(0), "auto-eleição")
                .await
                .unwrap();
            let mut last = 0;
            for i in 0..5 {
                let r = node.raft.client_write(episode_bytes(&ep(i))).await.unwrap();
                assert_eq!(r.data, i, "LSN denso i");
                last = r.log_id.index;
            }
            assert_eq!(log.head(), 5);
            // Encerramento limpo + libertação de TODAS as referências ao Log
            // (para o reabrir na vida 2 sem conflito de ficheiro).
            node.raft.shutdown().await.unwrap();
            drop(node);
            drop(log);
            drop(router);
            last
        };

        // ── Vida 2: reabre do disco. Nada em memória sobreviveu. ──
        let router = Router::new();
        let log = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                &log_dir,
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        assert_eq!(log.head(), 5, "os 5 episódios estavam duráveis no log");
        let node = spawn_node_durable(0, log.clone(), &router, cfg.clone(), &raft_dir, &sm_dir)
            .await
            .unwrap();

        // Re-lidera usando o VOTO/termo durável e recupera o applied — sem
        // re-aplicar os 5 episódios que já estão em disco.
        node.raft
            .wait(Some(Duration::from_secs(10)))
            .metrics(|m| m.current_leader == Some(0), "re-eleição pós-restart")
            .await
            .unwrap();
        assert_eq!(log.head(), 5, "restart NÃO duplicou episódios");

        // Continua a servir: um novo write comita e a sequência de LSN densos
        // continua exatamente onde estava (5) — sem buraco, sem repetição.
        let r = node.raft.client_write(episode_bytes(&ep(5))).await.unwrap();
        assert!(
            r.log_id.index > last_index,
            "o raft-log avançou do ponto durável"
        );
        assert_eq!(r.data, 5, "LSN denso continua a sequência (0..5)");
        assert_eq!(log.head(), 6, "5 recuperados + 1 novo");
    }

    /// Um primeiro arranque durável sobre um log que JÁ tem episódios recusa
    /// arrancar, em vez de descartar em silêncio os episódios que o cluster
    /// replicasse.
    ///
    /// A máquina de estados assume que possui o log a partir do LSN 0
    /// (`install_snapshot` usa `lsn = índice`, `apply` devolve `normals - 1`).
    /// Episódios pré-existentes só podem ser escritas locais de um arranque em
    /// que a replicação não subiu; continuar calcularia `skip_normals = head` e
    /// saltaria os `head` primeiros episódios replicados, com o cliente a
    /// receber "aplicado" sobre LSNs de dados locais alheios. Divergência
    /// permanente. A resposta segura é recusar.
    #[tokio::test]
    async fn primeiro_arranque_sobre_log_nao_vazio_recusa() {
        let root = tempfile::tempdir().unwrap();
        let log_dir = root.path().join("episodes");
        let sm_dir = root.path().join("sm");

        // Três escritas LOCAIS diretas, sem replicação nenhuma.
        let log = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                &log_dir,
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        for i in 0..3 {
            log.append(ep(i)).unwrap();
        }
        assert_eq!(log.head(), 3);

        // Primeiro arranque durável (sidecar ausente) sobre esse log: recusa.
        let r = EpisodeStateMachine::open_durable(log.clone(), &sm_dir);
        assert!(
            r.is_err(),
            "arrancar replicação sobre 3 episódios locais tem de recusar, não descartá-los"
        );
        let msg = format!("{}", r.err().unwrap());
        assert!(msg.contains("não-vazio") || msg.contains("head=3"), "{msg}");

        // Sanidade: sobre um log VAZIO o mesmo arranque é aceite.
        drop(log);
        let vazio_dir = root.path().join("vazio");
        let sm2 = root.path().join("sm2");
        let vazio = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                &vazio_dir,
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        assert!(EpisodeStateMachine::open_durable(vazio, &sm2).is_ok());
    }

    /// O `on_apply` dispara para cada episódio aplicado no cluster (a base do
    /// wiring no servidor: indexar as views ao replicar), e SÓ para appends
    /// genuínos — as re-aplicações de restart não o re-disparam.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn apply_hook_fires_for_each_replicated_episode() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let seen = Arc::new(AtomicU64::new(0));
        let last_lsn = Arc::new(AtomicU64::new(u64::MAX));

        let router = Router::new();
        let cfg = test_config();
        let mut nodes = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let log = Arc::new(
                AnyLog::open(
                    crate::formato_de_teste(),
                    dir.path(),
                    1 << 20,
                    FsyncPolicy::Always,
                )
                .unwrap(),
            );
            // Cada nó tem o seu hook; contamos os do nó 0.
            let (seen_c, last_c) = (seen.clone(), last_lsn.clone());
            let sm = if id == 0 {
                EpisodeStateMachine::new(log.clone()).with_apply_hook(Arc::new(move |lsn, _ep| {
                    seen_c.fetch_add(1, Ordering::SeqCst);
                    last_c.store(lsn, Ordering::SeqCst);
                }))
            } else {
                EpisodeStateMachine::new(log.clone())
            };
            nodes.push(
                spawn_node_with(id, log, &router, cfg.clone(), MemRaftLog::default(), sm)
                    .await
                    .unwrap(),
            );
            dirs.push(dir);
        }
        let members: BTreeMap<NodeId, BasicNode> = (0..3)
            .map(|i| (i, BasicNode::new(format!("n{i}"))))
            .collect();
        nodes[0].raft.initialize(members).await.unwrap();
        let leader = wait_leader(&nodes).await;

        let mut last = 0u64;
        for i in 0..12 {
            let (_d, idx) = nodes[leader as usize]
                .raft
                .client_write(episode_bytes(&ep(i)))
                .await
                .map(|r| (r.data, r.log_id.index))
                .unwrap();
            last = idx;
        }
        wait_all_applied(&nodes, last).await;

        // O nó 0 aplicou os 12 episódios ⇒ 12 disparos do hook, último LSN = 11.
        assert_eq!(seen.load(Ordering::SeqCst), 12, "um disparo por episódio");
        assert_eq!(last_lsn.load(Ordering::SeqCst), 11, "LSN denso do último");
    }

    /// **Transferência de snapshot pelo openraft real** (fecha a última lacuna do
    /// header): um seguidor fica tão atrasado que o líder já PURGOU do seu
    /// raft-log as entradas que ele precisa ⇒ o openraft envia-lhe um
    /// `install_snapshot` em vez de `append_entries`. O seguidor reconstrói o log
    /// de episódios do snapshot e converge — o `install_snapshot` da
    /// `EpisodeStateMachine` corre agora no fluxo real, não só em round-trip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lagging_follower_catches_up_via_install_snapshot() {
        // `max_in_snapshot_log_to_keep = 0` ⇒ o purge pode remover tudo até ao
        // ponto do snapshot, forçando o caminho de snapshot para quem ficar atrás.
        let cfg = cfg_with(|c| c.max_in_snapshot_log_to_keep = 0);
        let (nodes, router, _dirs) = three_nodes_cfg(cfg).await;
        let leader_id = wait_leader(&nodes).await;
        let follower_id = (0..3).find(|&i| i != leader_id).unwrap();

        // Isola o seguidor-cobaia; o líder + o outro seguidor mantêm quórum.
        router.set_link(leader_id, follower_id, false);
        router.set_link(follower_id, leader_id, false);

        // 25 writes acked SEM o seguidor isolado (quórum 2/3).
        let mut last = 0u64;
        for i in 0..25 {
            let (_d, idx) = nodes[leader_id as usize]
                .raft
                .client_write(episode_bytes(&ep(i)))
                .await
                .map(|r| (r.data, r.log_id.index))
                .unwrap();
            last = idx;
        }

        // Força um snapshot no líder e purga o raft-log até esse ponto: as
        // entradas que o seguidor atrasado precisa DEIXAM de existir como log.
        nodes[leader_id as usize]
            .raft
            .trigger()
            .snapshot()
            .await
            .unwrap();
        nodes[leader_id as usize]
            .raft
            .wait(Some(Duration::from_secs(10)))
            .metrics(
                |m| m.snapshot.map(|s| s.index >= last).unwrap_or(false),
                "líder construiu snapshot",
            )
            .await
            .unwrap();
        nodes[leader_id as usize]
            .raft
            .trigger()
            .purge_log(last)
            .await
            .unwrap();

        // Cura o link: o seguidor está a ~0, mas o log do líder já não tem as
        // entradas antigas ⇒ o openraft manda-lhe um snapshot.
        router.set_link(leader_id, follower_id, true);
        router.set_link(follower_id, leader_id, true);

        // O seguidor recebe e instala o snapshot (metrics.snapshot passa a Some)
        // e converge ao head do líder.
        nodes[follower_id as usize]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(
                |m| m.snapshot.map(|s| s.index >= last).unwrap_or(false),
                "seguidor instalou o snapshot recebido",
            )
            .await
            .unwrap();

        assert_eq!(
            nodes[follower_id as usize].log.head(),
            25,
            "o seguidor reconstruiu os 25 episódios via install_snapshot"
        );
        assert!(logs_equivalent(
            &nodes[leader_id as usize].log,
            &nodes[follower_id as usize].log
        )
        .unwrap());
    }

    // ── B3 (auditoria 2026-10-16): carimbo determinístico do ts_hlc ──────────

    fn ts_de(log: &AnyLog) -> Vec<u64> {
        log.scan(0, u64::MAX)
            .unwrap()
            .iter()
            .map(|(_, e)| e.ts_hlc)
            .collect()
    }

    fn log_temporario() -> (tempfile::TempDir, Arc<AnyLog>) {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(
            AnyLog::open(
                crate::formato_de_teste(),
                dir.path(),
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        (dir, log)
    }

    /// Entrada Normal com índice raft `idx` (termo 1, líder 0).
    fn normal(idx: u64, bytes: Vec<u8>) -> Entry<TypeConfig> {
        Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 0), idx),
            payload: EntryPayload::Normal(bytes),
        }
    }

    /// Relógio em ms no layout do HLC.
    fn ms(m: u64) -> u64 {
        m << 16
    }

    /// GATE B3: a sonda `sonda_ts_hlc_replicado` da auditoria com a asserção
    /// invertida. Antes os 5 episódios tinham `ts_hlc = [0,0,0,0,0]` nos três
    /// nós. Agora: > 0, estritamente crescentes, iguais nos três, e com o
    /// relógio físico do momento da escrita.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ts_hlc_replicado_carimbado_monotono_e_igual_nos_tres_nos() {
        let (nodes, _router, _dirs) = three_nodes().await;
        wait_leader(&nodes).await;
        let antes = relogio_fisico_hlc();
        let mut last = 0;
        for i in 0..5 {
            let (_d, idx) = write_to_leader(&nodes, episode_bytes(&ep(i))).await;
            last = idx;
        }
        let depois = relogio_fisico_hlc();
        wait_all_applied(&nodes, last).await;

        let ts0 = ts_de(&nodes[0].log);
        assert_eq!(ts0.len(), 5);
        assert!(ts0.iter().all(|t| *t > 0), "ts_hlc a 0: {ts0:?}");
        assert!(
            ts0.windows(2).all(|w| w[0] < w[1]),
            "ts_hlc não estritamente crescente por LSN: {ts0:?}"
        );
        // Nada aqui avança o contador lógico 65536 vezes no mesmo ms, por isso
        // o campo físico fica dentro da janela das escritas.
        assert!(
            ts0.iter()
                .all(|t| (antes >> 16) <= (t >> 16) && (t >> 16) <= (depois >> 16)),
            "ts_hlc fora do relógio físico [{antes}, {depois}]: {ts0:?}"
        );
        for n in &nodes[1..] {
            assert_eq!(ts_de(&n.log), ts0, "nó {} carimbou diferente do nó 0", n.id);
        }
        assert!(logs_equivalent(&nodes[0].log, &nodes[1].log).unwrap());
        assert!(logs_equivalent(&nodes[1].log, &nodes[2].log).unwrap());
    }

    /// A regra `max(anterior + 1, relógio)` aplicada por duas máquinas
    /// independentes às mesmas entradas dá os mesmos carimbos, e um relógio que
    /// recua ou repete (líder novo atrasado, ou duas propostas no mesmo ms) não
    /// faz o ts recuar: avança o contador lógico. O `ts_hlc` que o episódio
    /// traga dentro do envelope não conta.
    #[tokio::test]
    async fn carimbo_deterministico_com_relogio_a_recuar() {
        let relogios = [ms(1000), ms(900), ms(1000), ms(5000), ms(5000)];
        // As MESMAS entradas para os dois nós (cada `ep(i)` tem um ULID novo).
        let entradas: Vec<Entry<TypeConfig>> = relogios
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let mut e = ep(i as u64);
                e.ts_hlc = u64::MAX / 2; // o proponente não manda no carimbo
                normal(i as u64 + 1, episode_bytes_com_relogio(&e, *r))
            })
            .collect();
        let esperado = vec![ms(1000), ms(1000) + 1, ms(1000) + 2, ms(5000), ms(5000) + 1];

        let (_da, log_a) = log_temporario();
        let (_db, log_b) = log_temporario();
        let mut a = EpisodeStateMachine::new(log_a.clone());
        let mut b = EpisodeStateMachine::new(log_b.clone());
        // Lotes diferentes nos dois nós: o carimbo não pode depender de como o
        // openraft agrupa as entradas.
        a.apply(entradas.clone()).await.unwrap();
        b.apply(entradas[..2].to_vec()).await.unwrap();
        b.apply(entradas[2..].to_vec()).await.unwrap();

        assert_eq!(ts_de(&log_a), esperado);
        assert_eq!(ts_de(&log_b), esperado);
        assert!(logs_equivalent(&log_a, &log_b).unwrap());
    }

    /// Compatibilidade: uma entrada gravada antes do envelope (o bincode cru do
    /// episódio, num raft-log durável ou em trânsito) continua a aplicar, e é
    /// carimbada pela mesma regra com o `ts_hlc` que trouxer como relógio. Um
    /// envelope de versão desconhecida falha alto em vez de aplicar às cegas.
    #[tokio::test]
    async fn entrada_antiga_sem_envelope_continua_a_aplicar() {
        let antiga = |i: u64| bincode::serde::encode_to_vec(ep(i), BINCODE_CFG).unwrap();
        assert_ne!(
            antiga(0)[0],
            ENVELOPE_MAGIC[0],
            "o bincode de um Episode não pode abrir com o byte do envelope"
        );

        let (_d, log) = log_temporario();
        let mut sm = EpisodeStateMachine::new(log.clone());
        sm.apply(vec![
            normal(1, antiga(0)),
            normal(2, episode_bytes_com_relogio(&ep(1), ms(7000))),
            normal(3, antiga(2)),
        ])
        .await
        .unwrap();
        assert_eq!(ts_de(&log), vec![1, ms(7000), ms(7000) + 1]);
        let conteudos: Vec<Vec<u8>> = log
            .scan(0, u64::MAX)
            .unwrap()
            .into_iter()
            .map(|(_, e)| e.content)
            .collect();
        assert_eq!(
            conteudos,
            vec![
                b"acked-0".to_vec(),
                b"acked-1".to_vec(),
                b"acked-2".to_vec()
            ]
        );

        let mut futuro = episode_bytes_com_relogio(&ep(3), ms(8000));
        futuro[4] = 2;
        assert!(
            sm.apply(vec![normal(4, futuro)]).await.is_err(),
            "envelope v2 aplicado por um nó que só conhece o v1"
        );
        assert_eq!(log.head(), 3, "nada aplicado da entrada recusada");
    }

    /// Depois de um restart o "anterior" relê-se da cauda do log, incluindo
    /// quando há re-aplicações a saltar (`skip_normals`: episódios em disco
    /// cujo meta não chegou a ser gravado). O episódio saltado mantém o
    /// carimbo que já tinha, e o seguinte continua a sequência a partir dele.
    #[tokio::test]
    async fn carimbo_retoma_da_cauda_depois_de_restart_com_skip_normals() {
        let root = tempfile::tempdir().unwrap();
        let sm_dir = root.path().join("sm");
        let (_d, log) = log_temporario();

        let e1 = normal(1, episode_bytes_com_relogio(&ep(0), ms(1000)));
        let e2 = normal(2, episode_bytes_com_relogio(&ep(1), ms(2000)));
        let e3 = normal(3, episode_bytes_com_relogio(&ep(2), ms(3000)));
        let e4 = normal(4, episode_bytes_com_relogio(&ep(3), ms(10)));

        {
            let mut sm = EpisodeStateMachine::open_durable(log.clone(), &sm_dir).unwrap();
            sm.apply(vec![e1, e2]).await.unwrap();
            std::fs::copy(sm_dir.join("sm_meta.bin"), root.path().join("meta-2")).unwrap();
            sm.apply(vec![e3.clone()]).await.unwrap();
        }
        assert_eq!(ts_de(&log), vec![ms(1000), ms(2000), ms(3000)]);
        // Crash simulado: o episódio 3 ficou em disco, o meta ficou no 2.
        std::fs::copy(root.path().join("meta-2"), sm_dir.join("sm_meta.bin")).unwrap();

        let mut sm = EpisodeStateMachine::open_durable(log.clone(), &sm_dir).unwrap();
        // O openraft re-entrega o 3 (saltado) e depois o 4, com um relógio muito
        // atrasado: tem de ficar logo a seguir ao carimbo do 3, que está no log.
        let lsns = sm.apply(vec![e3, e4]).await.unwrap();
        assert_eq!(lsns, vec![2, 3]);
        assert_eq!(
            ts_de(&log),
            vec![ms(1000), ms(2000), ms(3000), ms(3000) + 1]
        );
    }

    /// `install_snapshot` grava os episódios com os carimbos do líder, e o
    /// próximo apply no nó que instalou continua a sequência exatamente como
    /// no líder: os dois ficam iguais também depois do snapshot. O seguidor já
    /// tinha aplicado um prefixo antes do snapshot, por isso o "anterior" que
    /// tinha em memória fica velho com a instalação e tem de ser relido.
    #[tokio::test]
    async fn install_snapshot_preserva_carimbos_e_o_seguinte_continua_igual() {
        let entradas: Vec<Entry<TypeConfig>> = (0..5)
            .map(|i| normal(i + 1, episode_bytes_com_relogio(&ep(i), ms(100 + i))))
            .collect();
        let (_ds, src_log) = log_temporario();
        let mut src = EpisodeStateMachine::new(src_log.clone());
        src.apply(entradas.clone()).await.unwrap();
        let snap = src
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();

        let (_dd, dst_log) = log_temporario();
        let mut dst = EpisodeStateMachine::new(dst_log.clone());
        dst.apply(entradas[..2].to_vec()).await.unwrap();
        dst.install_snapshot(&snap.meta, snap.snapshot)
            .await
            .unwrap();
        assert_eq!(ts_de(&dst_log), ts_de(&src_log), "snapshot re-carimbou");

        // A entrada seguinte, com relógio atrasado, nos dois nós.
        let seguinte = normal(6, episode_bytes_com_relogio(&ep(5), ms(1)));
        src.apply(vec![seguinte.clone()]).await.unwrap();
        dst.apply(vec![seguinte]).await.unwrap();
        assert_eq!(*ts_de(&src_log).last().unwrap(), ms(104) + 1);
        assert_eq!(ts_de(&dst_log), ts_de(&src_log));
        assert!(logs_equivalent(&src_log, &dst_log).unwrap());
    }
    /// Auditoria recursiva 2027-01-01 (#8): uma condição que o índice não
    /// sabe avaliar (`valor = "true"`, saltado pelo ingest) só era recusada
    /// à entrada do pedido. Uma entrada assim já comitada no raft-log (líder
    /// antigo, ou AppendEntries injetado) era avaliada pelo hook como
    /// "não existe" em todos os nós e gravava — ou, com o hook a errar,
    /// parava todos os nós para sempre (entrada venenosa). A forma inválida
    /// é função determinística da entrada: recusa-se no apply, igual em
    /// todos os nós, e a entrada seguinte aplica.
    #[tokio::test]
    async fn condicao_inavaliavel_e_recusada_no_apply_sem_envenenar() {
        let (_dir, log) = log_temporario();
        let mut sm =
            EpisodeStateMachine::new(log.clone()).with_condition_hook(Arc::new(|_| Ok(true)));
        let condicao = heraclitus_core::condicao::Condicao {
            atributo: "doc_id".into(),
            valor: "true".into(),
            ultimo: None,
            alcance: Vec::new(),
        };
        let lote = lote_bytes(&[ep(1)], &[condicao]).unwrap();
        let resp = sm.apply(vec![normal(1, lote)]).await.unwrap();
        assert_eq!(resp, vec![RECUSADA], "lote com condição inavaliável gravou");
        assert_eq!(log.head(), 0);
        // Não envenena: a entrada seguinte aplica normalmente.
        let resp = sm
            .apply(vec![normal(2, episode_bytes(&ep(2)))])
            .await
            .unwrap();
        assert_eq!(resp, vec![0]);
        assert_eq!(log.head(), 1);
    }
}
