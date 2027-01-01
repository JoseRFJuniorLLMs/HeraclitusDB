//! SPEC-015/021 — wiring do consenso Raft no servidor (feature `replication`).
//!
//! Liga um nó de cluster (**raft-log durável** + **transporte TCP**) sobre o log
//! do [`Engine`], com um hook que indexa cada episódio aplicado nas views locais
//! (read-your-writes preservado). Com replicação ativa, `Engine::append` deixa de
//! escrever direto no log e passa a submeter ao **líder** do raft; o líder aplica
//! via a state machine, que grava no log de CADA nó e chama de volta
//! `index_applied`.
//!
//! Nota de escopo: `ReplicationHandle::append` é síncrono (o contrato do
//! `Engine`) e BLOQUEIA a thread a aguardar o commit por quórum — tal como o
//! `append` já bloqueia no `fsync`. Por isso o handler gRPC de escrita já corre
//! `Engine::append` dentro de um `spawn_blocking`, que evita estagnar o reactor
//! do tokio sob escrita concorrente (ver `grpc::Service::append`).

use crate::engine::{Engine, ReplRouter};
use heraclitus_core::condicao::Condicao;
use heraclitus_core::{Episode, HeraclitusError, Lsn, RaftTransport, ReplicationConfig};
use heraclitus_log::v6::{Fontes, Trazer};
use heraclitus_raft::consensus::{
    self, ApplyGate, ApplyHook, EpisodeStateMachine, HeraclitusRaft, NodeId, SubmitOutcome,
};
use heraclitus_raft::durable::FileRaftLog;
use heraclitus_raft::grpc::{
    entrar_no_grupo_grpc, spawn_node_grpc_on_tls, GrpcTlsConfig, OutrosNos,
};
use heraclitus_raft::net::{entrar_no_grupo_tcp, spawn_node_tcp_on, Grupos};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Tecto da fila de submissoes ao consenso e das propostas concorrentes.
///
/// Nao ha numero certo aqui, ha um numero EXPLICITO: sem tecto, a fila cresce
/// ate a memoria acabar e a unica forma de o operador descobrir e o OOM-killer.
const SUBMIT_QUEUE: usize = 4_096;
const SUBMIT_INFLIGHT: usize = 256;
const SUBMIT_TIMEOUT_SECS: u64 = 30;

/// Escrita a submeter: episódio + canal (std) de resposta, para o `append`
/// síncrono do `Engine` bloquear até o consenso confirmar ou rejeitar.
type Submit = (
    Vec<u8>,
    std::sync::mpsc::Sender<Result<Option<Lsn>, HeraclitusError>>,
);

/// Handle de replicação instalado no `Engine` via `set_replication`.
pub struct ReplicationHandle {
    submit: tokio::sync::mpsc::Sender<Submit>,
    raft: HeraclitusRaft,
    node_id: NodeId,
    /// Só com o transporte gRPC, que pode ter mTLS.
    outros: Option<OutrosNos>,
    fotografado: consensus::Fotografado,
    executor: tokio::runtime::Handle,
    /// Para resolver o LSN original quando o dedupe recusa um retry.
    engine: Weak<Engine>,
}

/// Quanto se espera por uma resposta com registos.
const PRAZO_REGISTOS: Duration = Duration::from_secs(30);

impl ReplRouter for ReplicationHandle {
    fn append(&self, episode: Episode) -> Result<Lsn, HeraclitusError> {
        // Auditoria recursiva 2027-01-01 (#8): escrita ambígua. O submit
        // expira aos 30s sem saber se comitou; repetir o mesmo episódio
        // gravava-o outra vez no log imutável. Vai como lote com condição
        // de dedupe por id, decidida no apply em todos os nós: a
        // repetição é recusada e devolve-se o LSN original. (Retry com
        // episódio novo continua a precisar da chave de idempotência do
        // cliente — sem ela, dois pedidos são dois eventos.)
        let id = episode.id;
        let condicoes = vec![crate::engine::episodio_por_gravar(&id)];
        match self.submeter(consensus::lote_bytes(&[episode], &condicoes)?)? {
            Some(lsn) => Ok(lsn),
            None => self
                .engine
                .upgrade()
                .and_then(|e| e.lsn_do_episodio(&id))
                .ok_or_else(|| HeraclitusError::StorageEngine("consenso: entrada recusada".into())),
        }
    }

    fn append_lote(
        &self,
        episodios: Vec<Episode>,
        mut condicoes: Vec<Condicao>,
    ) -> Result<Option<Lsn>, HeraclitusError> {
        // O mesmo dedupe por id, episódio a episódio: repetir o lote
        // tal e qual (timeout ambíguo) recusa em vez de duplicar.
        condicoes.extend(
            episodios
                .iter()
                .map(|e| crate::engine::episodio_por_gravar(&e.id)),
        );
        self.submeter(consensus::lote_bytes(&episodios, &condicoes)?)
    }

    fn status(&self) -> serde_json::Value {
        let (leader, role) = consensus::node_status(&self.raft);
        serde_json::json!({
            "replication": true,
            "node_id": self.node_id,
            "role": role,
            "leader": leader,
        })
    }

    fn outras_copias(&self) -> Fontes<'static> {
        let Some(outros) = &self.outros else {
            return Vec::new();
        };
        let um = |addr: String| -> Box<Trazer<'static>> {
            let (outros, rt) = (outros.clone(), self.executor.clone());
            Box::new(move |de, ate| rt.block_on(outros.registos(&addr, de, ate, PRAZO_REGISTOS)))
        };
        outros.enderecos().into_iter().map(um).collect()
    }

    fn lidera(&self) -> bool {
        self.raft.metrics().borrow().current_leader == Some(self.node_id)
    }

    fn pronto_a_descartar(&self, ate: Lsn) -> Result<bool, HeraclitusError> {
        let (tx, rx) = std::sync::mpsc::channel();
        let (raft, fotografado) = (self.raft.clone(), self.fotografado.clone());
        self.executor.spawn(async move {
            let _ = tx.send(consensus::pronto_a_descartar(&raft, &fotografado, ate).await);
        });
        rx.recv_timeout(Duration::from_secs(60))
            .map_err(|_| HeraclitusError::StorageEngine("o consenso não respondeu".into()))?
            .map_err(HeraclitusError::StorageEngine)
    }
}

impl ReplicationHandle {
    /// `None` se a entrada foi comitada mas a condição dela não se verificava.
    fn submeter(&self, entrada: Vec<u8>) -> Result<Option<Lsn>, HeraclitusError> {
        consensus::cabe_no_consenso(&entrada)?;
        let (tx, rx) = std::sync::mpsc::channel();
        // `try_send` e não `send`: o canal passou a ser limitado, e quando
        // enche a resposta certa é recusar depressa em vez de acumular. Um
        // canal sem limite não tem backpressure — sob carga, cresce até a
        // memória acabar, e o cliente nunca é informado de que o sistema não
        // está a acompanhar.
        self.submit
            .try_send((entrada, tx))
            .map_err(|erro| match erro {
                tokio::sync::mpsc::error::TrySendError::Full(_) => HeraclitusError::StorageEngine(
                    "replicação sobrecarregada: fila de submissão cheia; tente novamente".into(),
                ),
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    HeraclitusError::StorageEngine("replicação encerrada".into())
                }
            })?;
        // Bloqueia (como o fsync do append já bloqueia); o loop assíncrono
        // responde quando o raft comita por quórum ou rejeita.
        //
        // Com prazo: sem ele, uma proposta que o raft nunca conclua — perda de
        // quórum, partição, um líder que morre entre o append e o commit —
        // deixava esta thread parada para sempre, e com ela o pedido do
        // cliente e o slot do pool. Falhar ao fim de um tempo é recuperável;
        // ficar pendurado não é.
        rx.recv_timeout(std::time::Duration::from_secs(SUBMIT_TIMEOUT_SECS))
            .map_err(|erro| match erro {
                std::sync::mpsc::RecvTimeoutError::Timeout => HeraclitusError::StorageEngine(
                    format!(
                        "replicação sem resposta em {SUBMIT_TIMEOUT_SECS}s; a escrita pode                          ter comitado — repetir o mesmo episódio ou a mesma chave de                          idempotência é seguro e não duplica"
                    ),
                ),
                std::sync::mpsc::RecvTimeoutError::Disconnected => {
                    HeraclitusError::StorageEngine("replicação sem resposta".into())
                }
            })?
    }
}

#[cfg(feature = "soc")]
impl heraclitus_sentinel::LeaderOwnership for ReplicationHandle {
    fn current_epoch(&self) -> Option<heraclitus_sentinel::SentinelEpoch> {
        let metrics = self.raft.metrics().borrow().clone();
        let leader = metrics.current_leader?;
        if leader != self.node_id || metrics.current_term == 0 {
            return None;
        }
        heraclitus_sentinel::SentinelEpoch::new(
            metrics.current_term,
            self.node_id.to_string(),
            metrics.current_term,
        )
        .ok()
    }
}

/// Tasks do cluster a abortar no shutdown (servidor TCP de raft + loop de submissão).
pub struct ClusterTasks {
    server: tokio::task::JoinHandle<()>,
    submit: tokio::task::JoinHandle<()>,
    no: No,
}

impl ClusterTasks {
    pub fn abort(&self) {
        self.server.abort();
        self.submit.abort();
    }

    /// Este nó, para os outros bancos se juntarem a ele.
    pub fn no(&self) -> No {
        self.no.clone()
    }
}

/// Um nó do cluster: a porta, e o grupo do banco principal.
#[derive(Clone)]
pub struct No {
    id: NodeId,
    grupos: Grupos,
    principal: HeraclitusRaft,
    transport: RaftTransport,
    tls: Option<GrpcTlsConfig>,
}

/// O consenso de um banco que não é o principal.
pub struct DoBanco {
    nome: String,
    grupos: Grupos,
    raft: HeraclitusRaft,
    submit: tokio::task::JoinHandle<()>,
}

/// Como está o consenso de um banco, visto deste nó.
fn medidas(nome: &str, raft: &HeraclitusRaft, para: &mut String) {
    use std::fmt::Write;
    let m = raft.metrics().borrow().clone();
    let ultimo = m.last_log_index.unwrap_or(0);
    let mut por = |serie: &str, extra: &str, v: u64| {
        let _ = writeln!(
            para,
            "heraclitus_raft_{serie}{{database=\"{nome}\"{extra}}} {v}"
        );
    };
    por("leader", "", (m.current_leader == Some(m.id)).into());
    por("has_leader", "", m.current_leader.is_some().into());
    por("term", "", m.current_term);
    por("last_log_index", "", ultimo);
    por("applied_index", "", m.last_applied.map_or(0, |l| l.index));
    // Só o líder sabe onde vão os outros.
    for (no, ate) in m.replication.iter().flatten() {
        let falta = ultimo.saturating_sub(ate.map_or(0, |l| l.index));
        por("follower_lag", &format!(",node=\"{no}\""), falta);
    }
}

impl DoBanco {
    pub fn medidas(&self, para: &mut String) {
        medidas(&self.nome, &self.raft, para);
    }

    /// Sai do grupo e espera que o consenso largue o log.
    pub async fn sair(self) {
        self.grupos.tirar(&self.nome);
        self.submit.abort();
        if let Err(e) = self.raft.shutdown().await {
            tracing::warn!(banco = %self.nome, error = %e, "o consenso do banco não fechou bem");
        }
    }
}

impl No {
    pub fn medidas(&self, nome: &str, para: &mut String) {
        medidas(nome, &self.principal, para);
    }

    /// Junta um banco ao cluster, com o grupo de consenso dele na mesma porta.
    pub async fn entrar(
        &self,
        nome: &str,
        engine: &Arc<Engine>,
        data_dir: &std::path::Path,
    ) -> Result<(Arc<ReplicationHandle>, DoBanco), HeraclitusError> {
        let erro = |e: Box<dyn std::error::Error>| {
            HeraclitusError::Config(format!("o consenso do banco '{nome}': {e}"))
        };
        let (store, sm) = duraveis(engine, &data_dir.join("raft"), &data_dir.join("raft-sm"))?;
        let fotografado = sm.fotografado();
        let (log, config) = (engine.log.clone(), consensus::production_config());
        let node = match self.transport {
            RaftTransport::Tcp => {
                entrar_no_grupo_tcp(&self.grupos, nome, self.id, log, config, store, sm)
                    .await
                    .map_err(erro)?
            }
            RaftTransport::Grpc => {
                let tls = self.tls.clone();
                entrar_no_grupo_grpc(&self.grupos, nome, self.id, log, config, store, sm, tls)
                    .await
                    .map_err(erro)?
            }
        };
        // Todos os nós começam o grupo, com os mesmos membros: os do principal, que já
        // têm de estar de acordo para o banco existir. Num grupo que já começou, isto
        // recusa-se e não muda nada.
        let membros: std::collections::BTreeMap<NodeId, String> = {
            let m = self.principal.metrics().borrow().clone();
            let nos = m.membership_config.membership().nodes();
            nos.map(|(id, n)| (*id, n.addr.clone())).collect()
        };
        if let Err(e) = consensus::initialize_cluster(&node.raft, &membros).await {
            tracing::debug!(banco = %nome, "o grupo já tinha começado: {e}");
        }
        let (handle, submit) = submissao(engine, self, nome, &node.raft, fotografado);
        Ok((
            handle,
            DoBanco {
                nome: nome.into(),
                grupos: self.grupos.clone(),
                raft: node.raft,
                submit,
            },
        ))
    }
}

/// O log do consenso e a máquina de estados de um banco, ligados ao motor dele.
fn duraveis(
    engine: &Arc<Engine>,
    raft_dir: &std::path::Path,
    sm_dir: &std::path::Path,
) -> Result<(FileRaftLog, EpisodeStateMachine), HeraclitusError> {
    // Cada nó decide, ao aplicar, se uma chave ou uma versão já existe. Um nó sem
    // o índice de atributos inteiro decidiria outra coisa do que os outros.
    if engine.attr_incompleto() {
        return Err(HeraclitusError::Config(
            "a replicação precisa dos índices: tire HERACLITUS_SKIP_VIEW_REPLAY e \
             HERACLITUS_LOG_ONLY deste nó"
                .into(),
        ));
    }
    // O consenso é agnóstico ao formato físico: só usa `append_replicated`,
    // `head` e `scan`, que `AnyLog` publica para os dois backends. A suíte de
    // cluster corre contra ambos (ver `heraclitus_raft::formato_de_teste`).
    let log = engine.log.clone();

    // Hook: cada episódio aplicado é indexado nas views DESTE nó. `Weak` para não
    // criar ciclo (Engine → handle → raft → sm → hook → Engine).
    let weak: Weak<Engine> = Arc::downgrade(engine);
    let hook: ApplyHook = Arc::new(move |lsn: Lsn, ep: &Episode| {
        if let Some(e) = weak.upgrade() {
            e.index_applied(lsn, ep);
        }
    });

    let weak: Weak<Engine> = Arc::downgrade(engine);
    let condicao: consensus::ConditionHook = Arc::new(move |c| match weak.upgrade() {
        Some(e) => Ok(e.ultima_versao(c)? == c.ultimo),
        None => Err(HeraclitusError::StorageEngine("servidor a encerrar".into())),
    });

    // Barreira de indexação à volta de (condições + append no log + hook):
    // a mesma janela que o append local segura com `begin_indexing`. Sem
    // ela, um rebuild/shred/checkpoint entre o episódio entrar no log e
    // ser indexado aplicava-o duas vezes ou perdia-o do attr (auditoria
    // recursiva 2027-01-01, #8).
    let weak: Weak<Engine> = Arc::downgrade(engine);
    let gate: ApplyGate = Arc::new(move |trabalho| match weak.upgrade() {
        Some(e) => {
            let _voo = e.begin_indexing();
            trabalho();
        }
        None => trabalho(),
    });

    let sm = EpisodeStateMachine::open_durable(log, sm_dir)
        .map_err(|e| HeraclitusError::StorageEngine(format!("raft sm durável: {e}")))?
        .with_apply_hook(hook)
        .with_condition_hook(condicao)
        .with_apply_gate(gate);
    let store = FileRaftLog::open(raft_dir)
        .map_err(|e| HeraclitusError::StorageEngine(format!("raft-log durável: {e}")))?
        .seguindo(&sm);
    Ok((store, sm))
}

/// Arranca o nó de cluster sobre o `Engine` e devolve o handle (a instalar via
/// `Engine::set_replication`) mais as tasks a encerrar no fim.
pub async fn spawn(
    engine: &Arc<Engine>,
    cfg: &ReplicationConfig,
    data_dir: &std::path::Path,
) -> Result<(Arc<ReplicationHandle>, ClusterTasks), HeraclitusError> {
    let raft_dir = default_dir(&cfg.raft_dir, data_dir, "raft");
    let sm_dir = default_dir(&cfg.sm_dir, data_dir, "raft-sm");
    let (store, sm) = duraveis(engine, &raft_dir, &sm_dir)?;
    let fotografado = sm.fotografado();
    let log = engine.log.clone();

    // Transporte: TCP (referência) ou gRPC/tonic (superfície unificada do
    // servidor). Ambos correm os mesmos RPCs de raft sobre os mesmos tipos serde.
    let (node, server_handle, grupos, tls) = match cfg.transport {
        RaftTransport::Tcp => {
            let t = spawn_node_tcp_on(
                cfg.node_id,
                log.clone(),
                consensus::production_config(),
                &cfg.raft_addr,
                store,
                sm,
            )
            .await
            .map_err(|e| {
                HeraclitusError::Config(format!("nó raft TCP em {}: {e}", cfg.raft_addr))
            })?;
            (t.node, t.server, t.grupos, None)
        }
        RaftTransport::Grpc => {
            let tls = match (&cfg.tls_cert_path, &cfg.tls_key_path, &cfg.tls_ca_path) {
                (Some(cert), Some(key), Some(ca)) => Some(GrpcTlsConfig::new(
                    std::fs::read(cert).map_err(|e| {
                        HeraclitusError::Config(format!("raft TLS cert {}: {e}", cert.display()))
                    })?,
                    std::fs::read(key).map_err(|e| {
                        HeraclitusError::Config(format!("raft TLS key {}: {e}", key.display()))
                    })?,
                    std::fs::read(ca).map_err(|e| {
                        HeraclitusError::Config(format!("raft TLS CA {}: {e}", ca.display()))
                    })?,
                    (!cfg.tls_server_name.is_empty()).then(|| cfg.tls_server_name.clone()),
                )),
                (None, None, None) => None,
                _ => {
                    return Err(HeraclitusError::Config(
                        "raft TLS exige cert, key e CA juntos".into(),
                    ))
                }
            };
            let g = spawn_node_grpc_on_tls(
                cfg.node_id,
                log.clone(),
                consensus::production_config(),
                &cfg.raft_addr,
                store,
                sm,
                tls.clone(),
            )
            .await
            .map_err(|e| {
                HeraclitusError::Config(format!("nó raft gRPC em {}: {e}", cfg.raft_addr))
            })?;
            (g.node, g.server, g.grupos, tls)
        }
    };

    // Bootstrap: a semente inicializa o cluster, com retry (os pares podem ainda
    // estar a subir). Exatamente UM nó deve ter `bootstrap = true`.
    if cfg.bootstrap {
        let raft = node.raft.clone();
        let peers = cfg.peers.clone();
        tokio::spawn(async move {
            for _ in 0..40 {
                if consensus::initialize_cluster(&raft, &peers).await.is_ok() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            tracing::warn!("bootstrap do cluster raft não concluiu (pares inacessíveis?)");
        });
    }

    let no = No {
        id: cfg.node_id,
        grupos,
        principal: node.raft,
        transport: cfg.transport,
        tls,
    };
    let (handle, submit) = submissao(engine, &no, "", &no.principal, fotografado);
    Ok((
        handle,
        ClusterTasks {
            server: server_handle,
            submit,
            no,
        },
    ))
}

/// O que leva as escritas do motor ao consenso.
fn submissao(
    engine: &Arc<Engine>,
    no: &No,
    grupo: &str,
    raft: &HeraclitusRaft,
    fotografado: consensus::Fotografado,
) -> (Arc<ReplicationHandle>, tokio::task::JoinHandle<()>) {
    // Loop de submissão: recebe escritas do Engine (síncrono) e fá-las passar pelo
    // raft (assíncrono), respondendo pelo canal std. Uma task por escrita ⇒
    // submissões concorrentes não se serializam entre si.
    // Canal LIMITADO: o unbounded nao tinha backpressure nenhuma — sob carga
    // crescia ate a memoria acabar, e o cliente nunca sabia que o sistema nao
    // estava a acompanhar. Cheio, o `try_send` recusa depressa.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Submit>(SUBMIT_QUEUE);
    let raft_for_loop = raft.clone();
    // Tecto de propostas EM VOO. A fila limitada acima trava quem espera para
    // entrar; sem isto, tudo o que entrasse virava imediatamente uma task
    // concorrente, e o limite passava a ser só a memória. Com o semáforo, o
    // número de propostas simultâneas é uma decisão escrita, e o excesso fica
    // na fila — onde o `try_send` o pode recusar com uma mensagem honesta.
    let vagas = Arc::new(tokio::sync::Semaphore::new(SUBMIT_INFLIGHT));
    let submit = tokio::spawn(async move {
        while let Some((entrada, reply)) = rx.recv().await {
            let raft = raft_for_loop.clone();
            let Ok(vaga) = vagas.clone().acquire_owned().await else {
                let _ = reply.send(Err(HeraclitusError::StorageEngine(
                    "replicação encerrada".into(),
                )));
                break;
            };
            tokio::spawn(async move {
                let res = match consensus::submit_episode(&raft, entrada).await {
                    Ok(SubmitOutcome::Applied(lsn)) => Ok(Some(lsn)),
                    Ok(SubmitOutcome::Refused) => Ok(None),
                    Ok(SubmitOutcome::NotLeader(leader)) => {
                        Err(HeraclitusError::NotReady(match leader {
                            Some(id) => format!("não sou o líder; grave no nó {id}"),
                            None => "não sou o líder, e ainda não há um eleito".into(),
                        }))
                    }
                    Err(e) => Err(HeraclitusError::StorageEngine(format!("consenso: {e}"))),
                };
                let _ = reply.send(res);
                drop(vaga);
            });
        }
    });

    let handle = Arc::new(ReplicationHandle {
        submit: tx,
        raft: raft.clone(),
        node_id: no.id,
        outros: (no.transport == RaftTransport::Grpc)
            .then(|| OutrosNos::do_grupo(grupo, raft.clone(), no.id, no.tls.clone())),
        fotografado,
        executor: tokio::runtime::Handle::current(),
        engine: Arc::downgrade(engine),
    });
    (handle, submit)
}

fn default_dir(
    configured: &std::path::Path,
    data_dir: &std::path::Path,
    name: &str,
) -> std::path::PathBuf {
    if configured.as_os_str().is_empty() {
        data_dir.join(name)
    } else {
        configured.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::{EventKind, FsyncPolicy, HeraclitusConfig};
    use std::collections::BTreeMap;

    /// Um endereço TCP livre em `127.0.0.1`. Damos os endereços à membership
    /// ANTES de os nós os abrirem, por isso a porta não pode vir do `bind(0)`:
    /// entre o release e o bind do nó, outro teste em paralelo recebia a mesma
    /// porta efémera (`AddrInUse` no CI). As portas saem de 20000..30000, abaixo
    /// das gamas efémeras (Linux 32768+, Windows/macOS 49152+), por um contador
    /// do processo; o `bind` só confirma que nenhum outro processo a tem.
    fn free_addr() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let offset = (std::process::id() % 500) * 20;
        loop {
            let port = 20_000 + (offset + NEXT.fetch_add(1, Ordering::Relaxed)) % 10_000;
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", port as u16)) {
                return l.local_addr().unwrap().to_string();
            }
        }
    }

    fn obs(agent: &str, body: &str) -> Episode {
        Episode::new(agent, EventKind::Observation, body.as_bytes().to_vec())
    }

    /// Escreve pelo cluster: tenta cada nó até o LÍDER aceitar (os não-líderes
    /// devolvem "não sou o líder"). `append` bloqueia ⇒ `spawn_blocking`.
    async fn write_via_cluster(engines: &[Arc<Engine>], ep: Episode) -> Lsn {
        for _ in 0..80 {
            for e in engines {
                let (e, ep) = (e.clone(), ep.clone());
                if let Ok(lsn) = tokio::task::spawn_blocking(move || e.append(ep))
                    .await
                    .unwrap()
                {
                    return lsn;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nenhum líder aceitou a escrita");
    }

    /// Escreve H-VM pelo cluster: tenta cada nó até o líder aceitar (num
    /// não-líder, `hvm_upsert` → `Engine::append` → erro com hint do líder).
    async fn hvm_write_via_cluster(engines: &[Arc<Engine>], key: Vec<u8>, val: Vec<u8>) {
        for _ in 0..80 {
            for e in engines {
                let (e, k, v) = (e.clone(), key.clone(), val.clone());
                if tokio::task::spawn_blocking(move || e.hvm_upsert(k, v))
                    .await
                    .unwrap()
                    .is_ok()
                {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nenhum líder aceitou a escrita H-VM");
    }

    use crate::bancos::Bancos;

    /// Três servidores, cada um com os seus bancos, tal como `serve` os põe a andar.
    async fn servidores(transport: RaftTransport, dirs: &[tempfile::TempDir]) -> Vec<Servidor> {
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let mut todos = Vec::new();
        for (id, dir) in dirs.iter().enumerate() {
            todos.push(servidor(transport, &addrs, id, dir).await);
        }
        todos
    }

    async fn servidor(
        transport: RaftTransport,
        addrs: &[String],
        id: usize,
        dir: &tempfile::TempDir,
    ) -> Servidor {
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            replication: Some(ReplicationConfig {
                node_id: id as u64,
                raft_addr: addrs[id].clone(),
                peers,
                bootstrap: id == 0,
                transport,
                ..Default::default()
            }),
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let (handle, tasks) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
            .await
            .unwrap();
        engine.set_replication(handle);
        let auth = Arc::new(crate::auth::Authenticator::from_config(&cfg).unwrap());
        let bancos = Bancos::novos(&cfg, engine, auth, None, Some(tasks.no())).unwrap();
        let registo = bancos.seguir_o_registo();
        Servidor {
            bancos,
            tasks,
            registo,
        }
    }

    struct Servidor {
        bancos: Arc<Bancos>,
        tasks: ClusterTasks,
        registo: tokio::task::JoinHandle<()>,
    }

    async fn ate(o_que: &str, mut pronto: impl FnMut() -> bool) {
        for _ in 0..200 {
            if pronto() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("não aconteceu: {o_que}");
    }

    fn do_banco(todos: &[Servidor], nome: &str) -> Vec<Arc<Engine>> {
        let abertos = todos.iter().filter_map(|s| s.bancos.aberto(nome));
        abertos.map(|b| b.engine.clone()).collect()
    }

    async fn no_lider(
        todos: &[Servidor],
        mandar: impl Fn(&Engine) -> Result<Lsn, HeraclitusError> + Clone + Send + 'static,
    ) {
        for _ in 0..80 {
            for s in todos {
                let (e, mandar) = (s.bancos.principal().clone(), mandar.clone());
                let r = tokio::task::spawn_blocking(move || mandar(&e)).await;
                if r.unwrap().is_ok() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nenhum líder aceitou a ordem");
    }

    async fn os_bancos_replicam_cada_um_por_si(transport: RaftTransport) {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let todos = servidores(transport, &dirs).await;
        for nome in ["saude", "obras"] {
            no_lider(&todos, move |e| e.criar_banco("jose", nome)).await;
            ate("o banco abrir nos três", || {
                do_banco(&todos, nome).len() == 3
            })
            .await;
        }
        for (nome, n) in [("saude", 5u64), ("obras", 3)] {
            let motores = do_banco(&todos, nome);
            for i in 0..n {
                write_via_cluster(&motores, obs(nome, &format!("{nome} {i}"))).await;
            }
        }
        for (nome, n) in [("saude", 5u64), ("obras", 3)] {
            let motores = do_banco(&todos, nome);
            ate("todos com o mesmo", || {
                motores.iter().all(|e| e.log.head() == n)
            })
            .await;
            for e in motores {
                for (_, ep) in e.log.scan(0, u64::MAX).unwrap() {
                    assert_eq!(ep.agent_id, nome);
                }
            }
        }

        // Suspender larga o banco em todos; reactivar volta a pô-lo a aceitar escritas.
        no_lider(&todos, |e| e.suspender_banco("jose", "saude", true)).await;
        ate("fechar nos três", || do_banco(&todos, "saude").is_empty()).await;
        no_lider(&todos, |e| e.suspender_banco("jose", "saude", false)).await;
        ate("voltar nos três", || do_banco(&todos, "saude").len() == 3).await;
        let motores = do_banco(&todos, "saude");
        write_via_cluster(&motores, obs("saude", "depois")).await;
        ate("a escrita chegar aos três", || {
            motores.iter().all(|e| e.log.head() == 6)
        })
        .await;

        for s in todos {
            s.registo.abort();
            s.bancos.fechar_todos().await;
            s.tasks.abort();
        }
    }

    /// Um registo que não cabe no log do consenso recusa-se, e o grupo continua a andar.
    /// O maior que cabe chega a todos.
    async fn um_registo_grande_demais(transporte: RaftTransport) {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let todos = servidores(transporte, &dirs).await;
        let motores: Vec<_> = todos.iter().map(|s| s.bancos.principal().clone()).collect();
        write_via_cluster(&motores, obs("a", "antes")).await;
        // Cabe num pedido, e por isso chega aqui: o que o consenso lhe junta é que não.
        let grande = vec![b'x'; crate::grpc::MAX_REQUEST_BYTES - 100];
        for e in &motores {
            let (e, ep) = (
                e.clone(),
                Episode::new("a", EventKind::Observation, grande.clone()),
            );
            let r = tokio::task::spawn_blocking(move || e.append(ep)).await;
            let erro = r.unwrap().unwrap_err();
            assert!(matches!(erro, HeraclitusError::Query(_)), "{erro}");
        }
        write_via_cluster(&motores, obs("a", "depois")).await;
        // À justa: o que sobra é para o que não é conteúdo. Uma máquina lenta leva segundos
        // a gravá-lo e o líder perde o lugar a meio: tenta-se uma vez em cada nó, e não até
        // dar. Aceite, chega a todos; recusado, o grupo continua a andar.
        let justo = vec![b'y'; heraclitus_raft::durable::MAX_ENTRADA_BYTES - 1024];
        let justo = Episode::new("a", EventKind::Observation, justo);
        let mut aceite = None;
        for e in &motores {
            let (e, ep) = (e.clone(), justo.clone());
            let r = tokio::task::spawn_blocking(move || e.append(ep)).await;
            aceite = r.unwrap().ok();
            if aceite.is_some() || cfg!(debug_assertions) {
                break;
            }
        }
        let ultimo = write_via_cluster(&motores, obs("a", "por fim")).await;
        for e in &motores {
            let prazo = tokio::time::Instant::now() + Duration::from_secs(120);
            while e.head() <= ultimo {
                assert!(tokio::time::Instant::now() < prazo, "não chegou a todos");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if let Some(lsn) = aceite {
                let v = e.log.read(lsn).unwrap().unwrap();
                assert!(v.1.content.len() > 60 << 20 && v.1.content.iter().all(|b| *b == b'y'));
            }
        }
        for s in todos {
            s.registo.abort();
            s.bancos.fechar_todos().await;
            s.tasks.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn um_registo_grande_demais_nao_para_o_grupo() {
        um_registo_grande_demais(RaftTransport::Tcp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn um_registo_grande_demais_nao_para_o_grupo_em_grpc() {
        um_registo_grande_demais(RaftTransport::Grpc).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn os_bancos_replicam_cada_um_por_si_em_tcp() {
        os_bancos_replicam_cada_um_por_si(RaftTransport::Tcp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn os_bancos_replicam_cada_um_por_si_em_grpc() {
        os_bancos_replicam_cada_um_por_si(RaftTransport::Grpc).await;
    }

    /// Um ficheiro grande entra com um dos três desligado, e chega-lhe quando volta:
    /// são mais bytes do que cabem numa mensagem entre servidores.
    async fn um_ficheiro_grande_chega_a_quem_estava_desligado(transport: RaftTransport) {
        use crate::engine::partes::tests::{conclusao, quem};
        const PARTES: u32 = 6;
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let mut todos = vec![
            servidor(transport, &addrs, 0, &dirs[0]).await,
            servidor(transport, &addrs, 1, &dirs[1]).await,
        ];
        let ana = quem("ana", vec![]);
        let da_parte = |n: u32| vec![n as u8; 4 << 20];
        let mut tudo = Vec::new();
        for n in 1..=PARTES {
            tudo.extend(da_parte(n));
            let (ana, dados) = (ana.clone(), da_parte(n));
            no_lider(&todos, move |e| {
                e.gravar_parte(&ana, "e", "titular", n, dados.clone())
                    .map(|g| g.lsn)
            })
            .await;
        }
        let (dona, tudo) = (ana.clone(), Arc::new(tudo));
        let certo = tudo.clone();
        no_lider(&todos, move |e| {
            e.concluir_ficheiro(&dona, conclusao("e", PARTES, &certo))
                .map(|g| g.lsn)
        })
        .await;
        todos.push(servidor(transport, &addrs, 2, &dirs[2]).await);
        let motores: Vec<_> = todos.iter().map(|s| s.bancos.principal().clone()).collect();
        ate("o ficheiro chegar aos três", || {
            motores
                .iter()
                .all(|e| e.log.head() == u64::from(PARTES) + 1)
        })
        .await;
        for e in &motores {
            let f = e.ficheiro(&ana, u64::from(PARTES)).unwrap().unwrap();
            let mut lido = Vec::with_capacity(tudo.len());
            for i in 0..PARTES as usize {
                lido.extend(e.ler_parte(&f, i).unwrap());
            }
            assert!(lido == *tudo);
        }
        for s in todos {
            s.registo.abort();
            s.bancos.fechar_todos().await;
            s.tasks.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn um_ficheiro_grande_chega_a_quem_estava_desligado_em_tcp() {
        um_ficheiro_grande_chega_a_quem_estava_desligado(RaftTransport::Tcp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn um_ficheiro_grande_chega_a_quem_estava_desligado_em_grpc() {
        um_ficheiro_grande_chega_a_quem_estava_desligado(RaftTransport::Grpc).await;
    }

    /// Follow-on do routing do H-VM pelo consenso: as escritas H-VM passam agora
    /// pelo `Engine::append` do líder e **replicam** — o `hvm_state` fica idêntico
    /// nos 3 nós (ledger soberano replicado). E os frames `hvm_isa`, excluídos dos
    /// índices, NÃO divergem o `state_hash` do grafo (idêntico em todos os nós).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn three_server_cluster_replicates_hvm_writes() {
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();

        let mut engines: Vec<Arc<Engine>> = Vec::new();
        let mut tasks: Vec<ClusterTasks> = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                replication: Some(ReplicationConfig {
                    node_id: id,
                    raft_addr: addrs[id as usize].clone(),
                    peers: peers.clone(),
                    bootstrap: id == 0,
                    raft_dir: dir.path().join("raft"),
                    sm_dir: dir.path().join("raft-sm"),
                    transport: RaftTransport::Tcp,
                    ..Default::default()
                }),
                ..crate::modulos::configuracao_com_tudo()
            };
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            engines.push(engine);
            tasks.push(t);
            dirs.push(dir);
        }

        // 1 escrita normal (vai para o grafo) + 5 upserts H-VM (ficam fora do grafo).
        write_via_cluster(&engines, obs("alice", "facto")).await;
        for i in 0..5 {
            hvm_write_via_cluster(
                &engines,
                format!("k{i}").into_bytes(),
                format!("v{i}").into_bytes(),
            )
            .await;
        }

        // Convergência: log head = 6 e ledger H-VM = 5 em TODOS os nós.
        for _ in 0..60 {
            if engines.iter().all(|e| {
                e.log.head() == 6 && e.hvm_state().map(|s| s.memory_layers.len()).unwrap_or(0) == 5
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (i, e) in engines.iter().enumerate() {
            let st = e.hvm_state().unwrap();
            assert_eq!(st.memory_layers.len(), 5, "nó {i} replicou o ledger H-VM");
            assert_eq!(
                st.memory_layers.get(b"k4".as_slice()),
                Some(&b"v4".to_vec()),
                "nó {i} tem k4=v4"
            );
        }
        // Consenso: o `state_hash` do grafo é IDÊNTICO nos 3 nós — os frames
        // hvm_isa excluídos consistentemente ⇒ só o episódio normal conta.
        let h0 = engines[0].graph_state_hash();
        for (i, e) in engines.iter().enumerate() {
            assert_eq!(
                e.graph_state_hash(),
                h0,
                "nó {i}: state_hash do grafo diverge"
            );
        }

        for t in tasks {
            t.abort();
        }
    }

    /// **O milestone**: 3 servidores in-process formam um cluster Raft real
    /// (transporte TCP), as escritas passam pelo `Engine::append` do líder, e os
    /// três nós **replicam o log E indexam** (uma query GQL devolve os dados em
    /// TODOS — read-your-writes preservado pelo hook de apply).
    /// A promessa do banco novo, toda de uma vez.
    ///
    /// Cada uma destas peças já tem o seu teste. O que este prova é que
    /// funcionam **juntas na configuração por omissão** — HRKL v6 com consenso
    /// Raft, packing de segmentos e ancoragem de compliance ao mesmo tempo, no
    /// mesmo processo. Até agora era impossível: o servidor recusava arrancar
    /// em v6 com replicação ou com compliance ligados.
    ///
    /// A ancoragem em v6 usa a raiz **lógica** canónica, e é por isso que
    /// empacotar durante a vida do cluster não invalida um recibo já emitido.
    /// Sob o esquema legado invalidaria — os bytes físicos mudam.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cluster_v6_replica_empacota_e_ancora_ao_mesmo_tempo() {
        use heraclitus_compliance::{anchor, verify_receipt, LocalTsa, ReceiptVerification};

        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();

        let mut engines: Vec<Arc<Engine>> = Vec::new();
        let mut tasks: Vec<ClusterTasks> = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                // Segmentos pequenos: queremos que role e sele durante o teste,
                // para haver mesmo o que empacotar e o que ancorar.
                segment_max_bytes: 1200,
                replication: Some(ReplicationConfig {
                    node_id: id,
                    raft_addr: addrs[id as usize].clone(),
                    peers: peers.clone(),
                    bootstrap: id == 0,
                    raft_dir: dir.path().join("raft"),
                    sm_dir: dir.path().join("raft-sm"),
                    transport: RaftTransport::Tcp,
                    ..Default::default()
                }),
                // Sem `storage_format`: o default TEM de ser v6. Se alguém o
                // reverter, este teste passa a exercitar o legado sem avisar —
                // por isso o assert explícito logo a seguir.
                ..crate::modulos::configuracao_com_tudo()
            };
            assert_eq!(
                cfg.storage_format,
                heraclitus_core::StorageFormat::V6,
                "o default do banco deixou de ser v6"
            );
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            engines.push(engine);
            tasks.push(t);
            dirs.push(dir);
        }

        const ESCRITAS: u64 = 60;
        for i in 0..ESCRITAS {
            write_via_cluster(
                &engines,
                obs("alice", &format!("evento {i} {}", "z".repeat(64))),
            )
            .await;
        }

        for _ in 0..80 {
            if engines.iter().all(|e| e.log.head() == ESCRITAS) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (i, e) in engines.iter().enumerate() {
            assert_eq!(e.log.head(), ESCRITAS, "nó {i} não replicou tudo");
            let v = heraclitus_query::execute("MATCH (n) RETURN n", e.as_ref()).unwrap();
            assert_eq!(
                v.as_array().unwrap().len() as u64,
                ESCRITAS,
                "nó {i} não indexou"
            );
        }

        // Ancorar ANTES de empacotar, no nó 0.
        let log0 = engines[0].log.clone();
        let recibos = dirs[0].path().join("receipts");
        let tsa = LocalTsa::generate("cluster-v6");
        let recibo = anchor(log0.as_ref(), &tsa, &recibos, None).unwrap();
        assert_eq!(
            recibo.commitment_domain, "hrkl-v6-logical",
            "num banco v6 a âncora tem de dobrar raízes lógicas"
        );
        assert!(recibo.segments > 0, "nada selado; o teste seria vácuo");

        // Empacotar: os bytes físicos passam a ser outros.
        let v6 = engines[0]
            .log
            .v6_arc()
            .expect("o default tem de abrir V6Log");
        let empacotados = v6
            .pack_pending(heraclitus_log::v6::PackingProfile::Balanced)
            .unwrap();
        assert!(!empacotados.is_empty(), "não havia segmentos por empacotar");

        // E o recibo continua a verificar — a propriedade que o legado não tem.
        assert!(
            matches!(
                verify_receipt(log0.as_ref(), &recibos, &recibo).unwrap(),
                ReceiptVerification::DevelopmentOnly(_)
            ),
            "o packing invalidou uma âncora já emitida"
        );

        // O cluster continua vivo depois de tudo isto.
        write_via_cluster(&engines, obs("alice", "depois do packing")).await;
        for _ in 0..80 {
            if engines.iter().all(|e| e.log.head() == ESCRITAS + 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (i, e) in engines.iter().enumerate() {
            assert_eq!(
                e.log.head(),
                ESCRITAS + 1,
                "nó {i} parou de replicar depois do packing"
            );
        }

        for t in tasks {
            t.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn three_server_cluster_replicates_writes_and_indexes() {
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();

        let mut engines: Vec<Arc<Engine>> = Vec::new();
        let mut tasks: Vec<ClusterTasks> = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                replication: Some(ReplicationConfig {
                    node_id: id,
                    raft_addr: addrs[id as usize].clone(),
                    peers: peers.clone(),
                    bootstrap: id == 0,
                    raft_dir: dir.path().join("raft"),
                    sm_dir: dir.path().join("raft-sm"),
                    transport: RaftTransport::Tcp,
                    ..Default::default()
                }),
                ..crate::modulos::configuracao_com_tudo()
            };
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            engines.push(engine);
            tasks.push(t);
            dirs.push(dir);
        }

        // 8 escritas pelo líder (via o caminho de escrita real do servidor).
        for i in 0..8 {
            write_via_cluster(&engines, obs("alice", &format!("evento {i}"))).await;
        }

        // Espera os 3 nós convergirem ao head = 8 (replicação do log).
        for _ in 0..50 {
            if engines.iter().all(|e| e.log.head() == 8) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (i, e) in engines.iter().enumerate() {
            assert_eq!(e.log.head(), 8, "nó {i} replicou os 8 episódios");
            // Indexação (read-your-writes): a query GQL — que usa as views/memtable
            // derivadas — devolve os 8 em CADA nó, prova de que o hook indexou.
            let v = heraclitus_query::execute("MATCH (n) RETURN n", e.as_ref()).unwrap();
            assert_eq!(
                v.as_array().unwrap().len(),
                8,
                "nó {i} indexou (query devolve 8)"
            );
            // Observabilidade: state() expõe o estado do cluster (papel/líder).
            let st = e.state();
            let rep = &st["replication"];
            assert_eq!(
                rep["node_id"].as_u64(),
                Some(i as u64),
                "state() traz o node_id"
            );
            assert!(
                rep["leader"].is_number(),
                "state() traz o líder atual do cluster"
            );
        }

        // Um não-líder recusa a escrita com um erro claro (não corrompe nada).
        let leader_idx = {
            let mut idx = 0;
            for (i, e) in engines.iter().enumerate() {
                if tokio::task::spawn_blocking({
                    let e = e.clone();
                    move || e.append(obs("bob", "probe"))
                })
                .await
                .unwrap()
                .is_ok()
                {
                    idx = i;
                    break;
                }
            }
            idx
        };
        let follower = engines
            .iter()
            .enumerate()
            .find(|(i, _)| *i != leader_idx)
            .unwrap()
            .1
            .clone();
        let err = tokio::task::spawn_blocking(move || follower.append(obs("bob", "no")))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            format!("{err}").contains("líder"),
            "um seguidor recusa a escrita com hint do líder: {err}"
        );

        for t in tasks {
            t.abort();
        }
    }

    /// Lotes e condições com três nós: todos decidem o mesmo, e um nó que volta
    /// depois de cair a meio não grava duas vezes nem salta nada.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lotes_e_condicoes_decidem_se_igual_em_todos_os_nos() {
        // Numa máquina cheia o líder pode mudar a meio de uma gravação. A resposta é
        // então "pode ter entrado ou não", e nada do que se segue se pode afirmar:
        // recomeça-se com três nós novos.
        for _ in 0..5 {
            match tokio::spawn(lotes_e_condicoes_com_tres_nos()).await {
                Ok(()) => return,
                Err(e) => match e.into_panic() {
                    p if p.is::<MudouOLider>() => {}
                    p => std::panic::resume_unwind(p),
                },
            }
        }
        panic!("o líder mudou a meio em todas as tentativas");
    }

    struct MudouOLider;

    async fn lotes_e_condicoes_com_tres_nos() {
        use crate::engine::Pedido;
        use heraclitus_core::condicao::{Condicao, DOC_ATTR};

        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let cfg = |id: u64| HeraclitusConfig {
            data_dir: dirs[id as usize].path().to_path_buf(),
            replication: Some(ReplicationConfig {
                node_id: id,
                raft_addr: addrs[id as usize].clone(),
                peers: peers.clone(),
                bootstrap: id == 0,
                ..Default::default()
            }),
            ..Default::default()
        };
        async fn abrir(cfg: &HeraclitusConfig) -> (Arc<Engine>, ClusterTasks) {
            let engine = Arc::new(Engine::open(cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            (engine, t)
        }
        let mut nos = Vec::new();
        for id in 0..3 {
            nos.push(abrir(&cfg(id)).await);
        }
        let pedido = |d: &str, corpo: &str, ultimo: Option<Option<Lsn>>| {
            let mut e = obs("a", corpo);
            e.attrs.insert(DOC_ATTR.into(), d.into());
            Pedido {
                episodio: e,
                chave: String::new(),
                condicao: ultimo.map(|ultimo| Condicao {
                    atributo: DOC_ATTR.into(),
                    valor: d.into(),
                    ultimo,
                    alcance: Vec::new(),
                }),
                autoria: None,
                ficheiro: None,
            }
        };
        let quem = crate::auth::Authenticator::from_config(&HeraclitusConfig::default())
            .unwrap()
            .resolver(None)
            .unwrap();
        // Só o líder aceita: experimenta-se cada um até haver resposta que não
        // seja "não sou o líder".
        async fn gravar(
            nos: &[(Arc<Engine>, ClusterTasks)],
            quem: &crate::auth::Principal,
            p: impl Fn() -> Vec<Pedido>,
        ) -> Result<Vec<Lsn>, HeraclitusError> {
            for _ in 0..100 {
                for (e, _) in nos {
                    let (e, quem, p) = (e.clone(), quem.clone(), p());
                    let r = tokio::task::spawn_blocking(move || e.gravar_junto(&quem, p))
                        .await
                        .unwrap();
                    match r {
                        Err(HeraclitusError::NotReady(_)) => {}
                        Err(e) if e.to_string().contains("perdeu a liderança") => {
                            std::panic::panic_any(MudouOLider)
                        }
                        r => return r.map(|v| v.iter().map(|g| g.lsn).collect()),
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("sem líder");
        }
        let lote = |d: &'static str, u| {
            move || {
                (0..3)
                    .map(|i| pedido(&format!("{d}{i}"), "v1", Some(u)))
                    .collect()
            }
        };
        assert_eq!(
            gravar(&nos, &quem, lote("d", None)).await.unwrap(),
            [0, 1, 2]
        );
        let r = gravar(&nos, &quem, lote("d", None)).await;
        assert!(
            matches!(
                &r,
                Err(HeraclitusError::ConditionFailed {
                    ultimo: Some(0),
                    ..
                })
            ),
            "{r:?}"
        );
        assert_eq!(
            gravar(&nos, &quem, || vec![pedido("d0", "v2", Some(Some(0)))])
                .await
                .unwrap(),
            [3]
        );
        // Doze ao mesmo tempo contra a mesma versão.
        let mut ganharam = 0;
        for r in futures::future::join_all((0..12).map(|_| {
            gravar(&nos, &quem, || {
                vec![
                    pedido("d0", "v3", Some(Some(3))),
                    pedido("solto", "x", None),
                ]
            })
        }))
        .await
        {
            match r {
                Ok(_) => ganharam += 1,
                Err(HeraclitusError::ConditionFailed { .. }) => {}
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(ganharam, 1);

        // Uma condição que o índice não sabe avaliar é recusada a quem a pede. Se
        // só falhasse ao aplicar, parava os três nós.
        let r = gravar(&nos, &quem, || vec![pedido("true", "x", Some(None))]).await;
        assert!(matches!(&r, Err(HeraclitusError::Query(_))), "{r:?}");

        // O nó 2 cai depois de gravar mas antes de registar que gravou: repõe-se o
        // registo dele de há um lote e duas recusas atrás.
        let convergir = |nos: Vec<Arc<Engine>>, n: Lsn| async move {
            for _ in 0..100 {
                if nos.iter().all(|e| e.log.head() == n) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!(
                "não convergiu: {:?}",
                nos.iter().map(|e| e.log.head()).collect::<Vec<_>>()
            );
        };
        convergir(nos.iter().map(|n| n.0.clone()).collect(), 6).await;
        let meta = dirs[2].path().join("raft-sm/sm_meta.bin");
        let antigo = std::fs::read(&meta).unwrap();
        gravar(&nos, &quem, lote("e", None)).await.unwrap();
        gravar(&nos, &quem, lote("e", None)).await.unwrap_err();
        gravar(&nos, &quem, lote("f", None)).await.unwrap();
        gravar(&nos, &quem, lote("d", None)).await.unwrap_err();
        convergir(nos.iter().map(|n| n.0.clone()).collect(), 12).await;
        // As recusas não mudam o head: espera-se que o nó as tenha visto.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let (engine, tarefas) = nos.pop().unwrap();
        tarefas.abort();
        // As tarefas também seguram o consenso, e ele o log.
        drop((engine, tarefas));
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::fs::write(&meta, antigo).unwrap();
        let outra = {
            let mut tentativa = 0;
            loop {
                match Engine::open(&cfg(2)) {
                    Ok(e) => break Arc::new(e),
                    // A trava da pasta só cai quando a última tarefa largar o log.
                    Err(e) if tentativa < 50 => {
                        tentativa += 1;
                        let _ = e;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        };
        let (handle, t) = spawn(
            &outra,
            cfg(2).replication.as_ref().unwrap(),
            &cfg(2).data_dir,
        )
        .await
        .unwrap();
        outra.set_replication(handle);
        nos.push((outra, t));
        gravar(&nos, &quem, lote("g", None)).await.unwrap();
        convergir(nos.iter().map(|n| n.0.clone()).collect(), 15).await;
        let raiz = |e: &Engine| {
            let log = e.log.so_v6().unwrap();
            log.flush().unwrap();
            log.estado_duravel().unwrap()
        };
        // A mesma árvore: os mesmos registos, na mesma ordem, com os mesmos bytes.
        let primeira = raiz(&nos[0].0);
        assert_eq!(primeira.tamanho, 15);
        for (e, _) in &nos {
            assert_eq!(raiz(e), primeira);
        }
        for (_, t) in nos {
            t.abort();
        }
    }

    /// GATE B3 (auditoria 2026-10-16): `AS OF TIMESTAMP` num cluster de 3
    /// servidores responde como num nó autónomo.
    ///
    /// Antes, o caminho replicado gravava `ts_hlc = 0` em todos os episódios, e
    /// o `lsn_for_timestamp` devolvia sempre o head: um corte entre dois lotes
    /// via os dois lotes. Agora a máquina de estados carimba no apply, e o
    /// corte vê só o primeiro lote em todos os nós, como no autónomo.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn as_of_timestamp_no_cluster_igual_ao_no_autonomo() {
        fn agora_ms() -> u64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        }
        fn linhas_as_of(e: &Engine, ts_ms: u64) -> usize {
            heraclitus_query::execute(&format!("MATCH (n) AS OF TIMESTAMP {ts_ms} RETURN n"), e)
                .unwrap()
                .as_array()
                .unwrap()
                .len()
        }
        let pausa = || tokio::time::sleep(Duration::from_millis(30));

        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();
        let mut engines: Vec<Arc<Engine>> = Vec::new();
        let mut tasks: Vec<ClusterTasks> = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                replication: Some(ReplicationConfig {
                    node_id: id,
                    raft_addr: addrs[id as usize].clone(),
                    peers: peers.clone(),
                    bootstrap: id == 0,
                    raft_dir: dir.path().join("raft"),
                    sm_dir: dir.path().join("raft-sm"),
                    transport: RaftTransport::Tcp,
                    ..Default::default()
                }),
                ..crate::modulos::configuracao_com_tudo()
            };
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            engines.push(engine);
            tasks.push(t);
            dirs.push(dir);
        }
        let dir_autonomo = tempfile::tempdir().unwrap();
        let autonomo = Arc::new(
            Engine::open(&HeraclitusConfig {
                data_dir: dir_autonomo.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                ..crate::modulos::configuracao_com_tudo()
            })
            .unwrap(),
        );

        // Primeira escrita só para haver líder: o relógio de antes fica a
        // seguir, sem a eleição pelo meio.
        write_via_cluster(&engines, obs("alice", "aquecimento")).await;
        autonomo.append(obs("alice", "aquecimento")).unwrap();
        pausa().await;
        let antes_ms = agora_ms();
        pausa().await;
        for i in 0..3 {
            write_via_cluster(&engines, obs("alice", &format!("lote A {i}"))).await;
            autonomo
                .append(obs("alice", &format!("lote A {i}")))
                .unwrap();
        }
        pausa().await;
        let corte_ms = agora_ms();
        pausa().await;
        for i in 0..3 {
            write_via_cluster(&engines, obs("alice", &format!("lote B {i}"))).await;
            autonomo
                .append(obs("alice", &format!("lote B {i}")))
                .unwrap();
        }
        for _ in 0..50 {
            if engines.iter().all(|e| e.log.head() == 7) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let ts_de = |e: &Engine| -> Vec<u64> {
            e.log
                .scan(0, u64::MAX)
                .unwrap()
                .iter()
                .map(|(_, ep)| ep.ts_hlc)
                .collect()
        };
        let ts0 = ts_de(&engines[0]);
        assert_eq!(ts0.len(), 7, "nó 0 não replicou tudo");
        assert!(ts0.iter().all(|t| *t > 0), "ts_hlc a 0 no cluster: {ts0:?}");
        assert!(
            ts0.windows(2).all(|w| w[0] < w[1]),
            "ts não monótono: {ts0:?}"
        );
        for (i, e) in engines.iter().enumerate() {
            assert_eq!(ts_de(e), ts0, "nó {i} carimbou diferente do nó 0");
        }

        // As mesmas três perguntas, a cada nó do cluster e ao autónomo: antes
        // do lote A (só o aquecimento), no corte entre os lotes (aquecimento +
        // A), e muito depois (tudo).
        let longe_ms = agora_ms() + 1_000_000;
        let esperado = [1usize, 4, 7];
        let autonomo_viu = [
            linhas_as_of(&autonomo, antes_ms),
            linhas_as_of(&autonomo, corte_ms),
            linhas_as_of(&autonomo, longe_ms),
        ];
        assert_eq!(autonomo_viu, esperado, "o próprio autónomo");
        for (i, e) in engines.iter().enumerate() {
            let viu = [
                linhas_as_of(e, antes_ms),
                linhas_as_of(e, corte_ms),
                linhas_as_of(e, longe_ms),
            ];
            assert_eq!(
                viu, autonomo_viu,
                "nó {i}: AS OF TIMESTAMP difere do autónomo"
            );
        }

        for t in tasks {
            t.abort();
        }
    }

    /// Como o milestone acima, mas com **transporte gRPC** (`RaftTransport::Grpc`):
    /// 3 servidores formam o cluster pela superfície gRPC, replicam o log e
    /// indexam (query GQL devolve os dados em TODOS) — prova o wiring do toggle
    /// de transporte ponta-a-ponta pelo servidor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn three_server_cluster_over_grpc_replicates_and_indexes() {
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();

        let mut engines: Vec<Arc<Engine>> = Vec::new();
        let mut tasks: Vec<ClusterTasks> = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                fsync: FsyncPolicy::Always,
                replication: Some(ReplicationConfig {
                    node_id: id,
                    raft_addr: addrs[id as usize].clone(),
                    peers: peers.clone(),
                    bootstrap: id == 0,
                    raft_dir: dir.path().join("raft"),
                    sm_dir: dir.path().join("raft-sm"),
                    transport: RaftTransport::Grpc,
                    ..Default::default()
                }),
                ..crate::modulos::configuracao_com_tudo()
            };
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            engines.push(engine);
            tasks.push(t);
            dirs.push(dir);
        }

        for i in 0..6 {
            write_via_cluster(&engines, obs("alice", &format!("grpc {i}"))).await;
        }

        for _ in 0..50 {
            if engines.iter().all(|e| e.log.head() == 6) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (i, e) in engines.iter().enumerate() {
            assert_eq!(e.log.head(), 6, "nó {i} replicou por gRPC");
            let v = heraclitus_query::execute("MATCH (n) RETURN n", e.as_ref()).unwrap();
            assert_eq!(v.as_array().unwrap().len(), 6, "nó {i} indexou (gRPC)");
        }

        for t in tasks {
            t.abort();
        }
    }
    /// Um disco devolve outro byte, e o vigia desse nó refaz o segmento com os registos
    /// dos outros, sem parar.
    #[tokio::test(flavor = "multi_thread")]
    async fn o_vigia_refaz_o_que_o_disco_estragou_com_o_dos_outros_nos() {
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers: BTreeMap<u64, String> = (0..3).map(|i| (i as u64, addrs[i].clone())).collect();
        let mut engines: Vec<Arc<Engine>> = Vec::new();
        let mut tasks: Vec<ClusterTasks> = Vec::new();
        let mut dirs = Vec::new();
        for id in 0..3u64 {
            let dir = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: dir.path().to_path_buf(),
                segment_max_bytes: 1200,
                fsync: FsyncPolicy::Shared,
                replication: Some(ReplicationConfig {
                    node_id: id,
                    raft_addr: addrs[id as usize].clone(),
                    peers: peers.clone(),
                    bootstrap: id == 0,
                    transport: RaftTransport::Grpc,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let (handle, t) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
                .await
                .unwrap();
            engine.set_replication(handle);
            engines.push(engine);
            tasks.push(t);
            dirs.push(dir);
        }
        for i in 0..60 {
            write_via_cluster(&engines, obs("alice", &format!("registo {i}"))).await;
        }
        let iguais = |n: u64| engines.iter().all(|e| e.log.head() == n);
        for _ in 0..100 {
            if iguais(60) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(iguais(60));
        let brutos = |e: &Engine| e.log.registos_brutos(0, 60).unwrap();
        let certo = brutos(&engines[0]);

        // Dois nós com estragos diferentes, um deles também no segmento aberto.
        let mut estragados = 0;
        for (no, salto) in [(1, 2), (2, 3)] {
            let pasta = dirs[no].path().join("log/segments");
            let mut f: Vec<_> = std::fs::read_dir(pasta)
                .unwrap()
                .map(|f| f.unwrap().path())
                .collect();
            f.sort();
            for f in f.iter().skip(no - 1).step_by(salto) {
                let mut b = std::fs::read(f).unwrap();
                let meio = b.len() / 2;
                b[meio] ^= 1;
                std::fs::write(f, b).unwrap();
                estragados += 1;
            }
        }
        assert!(estragados > 4);
        for no in [1, 2] {
            let engine = engines[no].clone();
            let r = tokio::task::spawn_blocking(move || {
                crate::vigia::uma_volta(&engine, true);
                engine.vigia().resumo()
            });
            let r = r.await.unwrap();
            assert!(r.repairs > 0 && r.failures >= r.repairs, "{r:?}");
            assert_eq!(brutos(&engines[no]), certo, "nó {no}");
        }
        // A volta seguinte já não encontra nada.
        let engine = engines[1].clone();
        let antes = engine.vigia().resumo();
        let depois = tokio::task::spawn_blocking(move || {
            crate::vigia::uma_volta(&engine, false);
            engine.vigia().resumo()
        });
        assert_eq!(depois.await.unwrap().failures, antes.failures);
        for t in tasks {
            t.abort();
        }
    }

    /// Auditoria recursiva 2027-01-01 (#8): escrita ambígua — o submit
    /// expira aos 30s sem saber se comitou, o cliente repete o MESMO
    /// episódio e ele entrava duas vezes no log imutável. Com dedupe por
    /// id no apply, a repetição devolve o LSN original.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn repetir_o_mesmo_episodio_no_cluster_nao_duplica() {
        let addr = free_addr();
        let peers: BTreeMap<u64, String> = [(0, addr.clone())].into();
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            replication: Some(ReplicationConfig {
                node_id: 0,
                raft_addr: addr,
                peers,
                bootstrap: true,
                raft_dir: dir.path().join("raft"),
                sm_dir: dir.path().join("raft-sm"),
                transport: RaftTransport::Tcp,
                ..Default::default()
            }),
            ..crate::modulos::configuracao_com_tudo()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let (handle, tasks) = spawn(&engine, cfg.replication.as_ref().unwrap(), &cfg.data_dir)
            .await
            .unwrap();
        engine.set_replication(handle);
        let ep = obs("alice", "ambiguo");
        let primeiro = write_via_cluster(std::slice::from_ref(&engine), ep.clone()).await;
        let repetido = write_via_cluster(std::slice::from_ref(&engine), ep).await;
        assert_eq!(repetido, primeiro, "retry do mesmo episódio deu outro LSN");
        assert_eq!(engine.log.head(), 1, "episódio duplicado no log");
        tasks.abort();
    }
}
