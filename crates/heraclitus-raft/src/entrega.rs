//! Mandar ao outro nó mais bytes do que cabem no prazo de um batimento.
//!
//! O openraft dá a cada envio de entradas o tempo de um batimento (250 ms) e, se não
//! chegar, manda o mesmo outra vez, do princípio. Uma entrada de 4 MiB numa rede de
//! 100 Mbps nunca chegava: o cluster ficava preso nela e não aceitava mais nada.
//! Entretanto o outro nó não ouvia batimentos e candidatava-se.
//!
//! Aqui, o que é grande vai numa tarefa que sobrevive ao prazo, com batimentos ao
//! lado. Quando o openraft volta a pedir o mesmo, apanha o envio a meio.

use crate::consensus::{NodeId, TypeConfig};
use openraft::error::{
    Fatal, InstallSnapshotError, RPCError, RaftError, ReplicationClosed, StreamingError,
    Unreachable,
};
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    SnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::storage::Snapshot;
use openraft::{AsyncRuntime, BasicNode, EntryPayload, LogId, RaftNetwork, Vote};
use std::future::Future;
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

type Resposta =
    Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>>;

/// Até aqui cabe folgadamente no prazo, e vai directo.
const GRANDE: usize = if cfg!(any(test, feature = "simulacao")) {
    256
} else {
    64 << 10
};

/// Um transporte que leva mensagens de qualquer tamanho.
pub struct ComEntrega<N> {
    fio: N,
    batimento: Duration,
    a_caminho: Option<Envio>,
}

struct Envio {
    vote: Vote<NodeId>,
    prev: Option<LogId<NodeId>>,
    ultima: Option<LogId<NodeId>>,
    /// Largá-lo pára a tarefa.
    resposta: oneshot::Receiver<Resposta>,
    /// Quando se mandou o último batimento que teve resposta.
    ouviu: watch::Receiver<Option<Instant>>,
}

impl<N: RaftNetwork<TypeConfig> + Clone + 'static> ComEntrega<N> {
    pub fn new(fio: N, batimento: Duration) -> Self {
        Self {
            fio,
            batimento,
            a_caminho: None,
        }
    }

    fn lancar(&self, rpc: AppendEntriesRequest<TypeConfig>, bytes: usize) -> Envio {
        let (diz, resposta) = oneshot::channel();
        let (ouvi, ouviu) = watch::channel(None);
        let envio = Envio {
            vote: rpc.vote,
            prev: rpc.prev_log_id,
            ultima: rpc.entries.last().map(|e| e.log_id),
            resposta,
            ouviu,
        };
        let (fio, batimento) = (self.fio.clone(), self.batimento);
        <TypeConfig as openraft::RaftTypeConfig>::AsyncRuntime::spawn(async move {
            let mut diz = diz;
            let r = tokio::select! {
                biased;
                _ = diz.closed() => return,
                r = entregar(fio, rpc, bytes, batimento, ouvi) => r,
            };
            let _ = diz.send(r);
        });
        envio
    }
}

async fn entregar<N: RaftNetwork<TypeConfig> + Clone>(
    mut fio: N,
    rpc: AppendEntriesRequest<TypeConfig>,
    bytes: usize,
    batimento: Duration,
    ouvi: watch::Sender<Option<Instant>>,
) -> Resposta {
    let desistir = |porque: String| {
        let e = std::io::Error::other(porque);
        RPCError::Unreachable(Unreachable::new(&e))
    };
    let sinal = AppendEntriesRequest {
        vote: rpc.vote,
        prev_log_id: rpc.prev_log_id,
        entries: Vec::new(),
        leader_commit: rpc.leader_commit,
    };
    let mut outra = fio.clone();
    let bater = async {
        let mut calado = 0;
        loop {
            tokio::time::sleep(batimento / 4).await;
            let agora = Instant::now();
            let r = outra.append_entries(sinal.clone(), RPCOption::new(batimento));
            match tokio::time::timeout(batimento, r).await {
                Ok(Ok(
                    AppendEntriesResponse::Success | AppendEntriesResponse::PartialSuccess(_),
                )) => {
                    calado = 0;
                    ouvi.send_replace(Some(agora));
                }
                // Já não serve de nada mandar o resto.
                Ok(Ok(r)) => return Ok(r),
                _ => calado += 1,
            }
            if calado == 8 {
                return Err(desistir(
                    "o nó deixou de responder a meio de um envio".into(),
                ));
            }
        }
    };
    // Quem responde aos batimentos está vivo, e espera-se por ele o que for preciso;
    // o tecto é só para uma ligação que morreu sem avisar.
    let tecto = batimento * 20 + Duration::from_millis(bytes as u64 / 64);
    let mandar = tokio::time::timeout(tecto, fio.append_entries(rpc, RPCOption::new(tecto)));
    tokio::select! {
        biased;
        r = mandar => match r {
            Ok(r) => r,
            Err(_) => Err(desistir(format!("{bytes} bytes não chegaram em {tecto:?}"))),
        },
        r = bater => r,
    }
}

impl<N: RaftNetwork<TypeConfig> + Clone + 'static> RaftNetwork<TypeConfig> for ComEntrega<N> {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Resposta {
        let tamanho = |e: &openraft::Entry<TypeConfig>| match &e.payload {
            EntryPayload::Normal(d) => d.len(),
            _ => 0,
        };
        let bytes: usize = rpc.entries.iter().map(tamanho).sum();
        if bytes <= GRANDE {
            return self.fio.append_entries(rpc, option).await;
        }
        let inicio = Instant::now();
        let (prev, ultima) = (rpc.prev_log_id, rpc.entries.last().map(|e| e.log_id));
        // O openraft pode pedir agora mais entradas do que as que vão a caminho. O envio
        // fica sempre em `self`: esta chamada pode ser largada em qualquer `await`.
        let serve = |e: &Envio| e.vote == rpc.vote && e.prev == prev && e.ultima <= ultima;
        if !self.a_caminho.as_ref().is_some_and(serve) {
            self.a_caminho = Some(self.lancar(rpc, bytes));
        }
        let Some(envio) = &mut self.a_caminho else {
            unreachable!("acabou de se pôr")
        };
        let quase = option.hard_ttl() * 3 / 4;
        if let Ok(r) = tokio::time::timeout_at(inicio + quase, &mut envio.resposta).await {
            let ate = envio.ultima;
            self.a_caminho = None;
            return match r {
                Ok(Ok(AppendEntriesResponse::Success)) if ate != ultima => {
                    Ok(AppendEntriesResponse::PartialSuccess(ate))
                }
                Ok(r) => r,
                Err(e) => Err(RPCError::Unreachable(Unreachable::new(&e))),
            };
        }
        let ouviu = envio.ouviu.borrow().is_some_and(|q| q >= inicio);
        if !ouviu || prev.is_none() {
            // O prazo do openraft acaba daqui a pouco, e ele volta a pedir. (Ele também
            // não aceita que se lhe diga "até aqui está certo" de um log vazio.)
            return std::future::pending().await;
        }
        // O nó respondeu a um batimento com este `prev`: até ali o log dele está certo.
        Ok(AppendEntriesResponse::PartialSuccess(prev))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        self.fio.vote(rpc, option).await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        self.fio.install_snapshot(rpc, option).await
    }

    async fn full_snapshot(
        &mut self,
        vote: Vote<NodeId>,
        snapshot: Snapshot<TypeConfig>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<NodeId>, StreamingError<TypeConfig, Fatal<NodeId>>> {
        self.a_caminho = None;
        let batimento = self.batimento;
        crate::fotografia::enviar(&mut self.fio, vote, snapshot, cancel, option, batimento).await
    }
}
