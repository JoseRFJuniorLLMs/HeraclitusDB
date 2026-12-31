//! SPEC-015/021 — transporte **gRPC/tonic** para o consenso (feature `replication`).
//!
//! Espelha [`crate::net`] (TCP), mas sobre gRPC: cada nó corre um serviço tonic
//! `RaftTransport` (3 RPCs unários) e o [`GrpcNetworkFactory`] implementa o
//! `RaftNetwork` do openraft ligando por gRPC ao `addr` que vem na membership.
//! As mensagens carregam o **bincode dos mesmos tipos serde do openraft**
//! (idêntico ao transporte TCP) — é a camada fina de gRPC por cima, não uma
//! re-modelação protobuf dos tipos de raft. Unifica o consenso na mesma
//! superfície gRPC do resto do servidor.
//!
//! Como no TCP, o cliente liga **por pedido** (`GrpcConnection` não retém canal);
//! um pool/keep-alive de canais é uma otimização por fazer. O servidor liga o
//! listener ANTES de devolver (o `addr` já está a aceitar quando o nó existe).
#![allow(clippy::result_large_err)]

use crate::consensus::{
    ConsensusNode, EpisodeStateMachine, HeraclitusRaft, MemRaftLog, NodeId, TypeConfig,
};
use crate::entrega::ComEntrega;
use crate::net::Grupos;
use heraclitus_core::{HeraclitusError, Lsn};
use heraclitus_log::v6::RegistoBruto;
use heraclitus_log::AnyLog;
use heraclitus_proto::raft_v1::{
    raft_transport_client::RaftTransportClient,
    raft_transport_server::{RaftTransport, RaftTransportServer},
    RaftEnvelope,
};
use openraft::error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable};
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{BasicNode, RaftNetwork, RaftNetworkFactory};
use std::sync::Arc;
use tonic::{Request, Response, Status};

const BINCODE_CFG: bincode::config::Configuration = bincode::config::standard();

fn io_err(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

fn encode<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, std::io::Error> {
    bincode::serde::encode_to_vec(v, BINCODE_CFG).map_err(io_err)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, std::io::Error> {
    bincode::serde::decode_from_slice(bytes, BINCODE_CFG)
        .map(|(v, _)| v)
        .map_err(io_err)
}

// ── servidor (serviço tonic) ─────────────────────────────────────────────────

/// Serviço tonic que despacha os RPCs de raft para o `Raft` local.
pub struct RaftTransportSvc {
    grupos: Grupos,
    cifrado: bool,
}

impl RaftTransportSvc {
    /// O grupo a que o pedido se destina, e o corpo dele.
    fn abrir(&self, e: RaftEnvelope) -> Result<(HeraclitusRaft, Vec<u8>), Status> {
        let raft = self
            .grupos
            .de(&e.group)
            .ok_or_else(|| sem_grupo(&e.group))?;
        Ok((raft, corpo(e)))
    }
}

fn sem_grupo(nome: &str) -> Status {
    Status::unavailable(format!("este nó não tem o grupo '{nome}' aberto"))
}

fn corpo(e: RaftEnvelope) -> Vec<u8> {
    if e.group.is_empty() {
        e.payload
    } else {
        e.group_payload
    }
}

fn resposta<T: serde::Serialize>(r: &T) -> Result<Response<RaftEnvelope>, Status> {
    let payload = encode(r).map_err(|e| Status::internal(e.to_string()))?;
    Ok(Response::new(RaftEnvelope {
        payload,
        ..Default::default()
    }))
}

#[tonic::async_trait]
impl RaftTransport for RaftTransportSvc {
    async fn append_entries(
        &self,
        request: Request<RaftEnvelope>,
    ) -> Result<Response<RaftEnvelope>, Status> {
        let (raft, corpo) = self.abrir(request.into_inner())?;
        let req: AppendEntriesRequest<TypeConfig> =
            decode(&corpo).map_err(|e| Status::invalid_argument(e.to_string()))?;
        resposta(&raft.append_entries(req).await)
    }

    async fn vote(&self, request: Request<RaftEnvelope>) -> Result<Response<RaftEnvelope>, Status> {
        let (raft, corpo) = self.abrir(request.into_inner())?;
        let req: VoteRequest<NodeId> =
            decode(&corpo).map_err(|e| Status::invalid_argument(e.to_string()))?;
        resposta(&raft.vote(req).await)
    }

    async fn install_snapshot(
        &self,
        request: Request<RaftEnvelope>,
    ) -> Result<Response<RaftEnvelope>, Status> {
        let (raft, corpo) = self.abrir(request.into_inner())?;
        let req: InstallSnapshotRequest<TypeConfig> =
            decode(&corpo).map_err(|e| Status::invalid_argument(e.to_string()))?;
        resposta(&raft.install_snapshot(req).await)
    }

    async fn records(
        &self,
        request: Request<RaftEnvelope>,
    ) -> Result<Response<RaftEnvelope>, Status> {
        // Os outros RPCs não mostram o que está gravado. Este mostra, e sem mTLS
        // qualquer um que chegasse a este porto o lia.
        let local = request.remote_addr().is_some_and(|a| a.ip().is_loopback());
        if !self.cifrado && !local {
            return Err(Status::permission_denied(
                "os registos só se dão a outro nó com mTLS",
            ));
        }
        let e = request.into_inner();
        let log = self
            .grupos
            .log_de(&e.group)
            .ok_or_else(|| sem_grupo(&e.group))?;
        let (de, ate): (Lsn, Lsn) =
            decode(&corpo(e)).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let registos = tokio::task::spawn_blocking(move || log.registos_brutos(de, ate))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::data_loss(e.to_string()))?;
        resposta(&registos)
    }
}

/// Os outros nós do cluster, para lhes pedir registos de um banco.
#[derive(Clone)]
pub struct OutrosNos {
    raft: HeraclitusRaft,
    id: NodeId,
    grupo: String,
    tls: Option<GrpcTlsConfig>,
}

impl OutrosNos {
    pub fn do_grupo(
        grupo: &str,
        raft: HeraclitusRaft,
        id: NodeId,
        tls: Option<GrpcTlsConfig>,
    ) -> Self {
        Self {
            raft,
            id,
            grupo: grupo.into(),
            tls,
        }
    }

    /// Os endereços deles, segundo o consenso.
    pub fn enderecos(&self) -> Vec<String> {
        let m = self.raft.metrics().borrow().membership_config.clone();
        m.nodes()
            .filter(|(id, _)| **id != self.id)
            .map(|(_, n)| n.addr.clone())
            .collect()
    }

    pub async fn registos(
        &self,
        addr: &str,
        de: Lsn,
        ate: Lsn,
        prazo: std::time::Duration,
    ) -> Result<Vec<RegistoBruto>, HeraclitusError> {
        let mut c = GrpcConnection {
            target: self.id,
            addr: addr.into(),
            grupo: self.grupo.as_str().into(),
            tls: self.tls.clone(),
            canal: None,
        };
        let pedido = c.envelope(encode(&(de, ate))?);
        let resposta = c
            .rpc(prazo, |mut c| async move {
                c.records(Request::new(pedido)).await
            })
            .await
            .map_err(|e| HeraclitusError::Query(format!("{addr}: {e}")))?;
        Ok(decode(&resposta)?)
    }
}

// ── cliente (RaftNetwork) ────────────────────────────────────────────────────

/// Factory de rede gRPC: descobre o destino pelo `addr` da membership.
#[derive(Clone)]
pub struct GrpcTlsConfig {
    pub certificate: Arc<Vec<u8>>,
    pub private_key: Arc<Vec<u8>>,
    pub ca_certificate: Arc<Vec<u8>>,
    pub server_name: Option<String>,
}

impl GrpcTlsConfig {
    pub fn new(
        certificate: Vec<u8>,
        private_key: Vec<u8>,
        ca_certificate: Vec<u8>,
        server_name: Option<String>,
    ) -> Self {
        Self {
            certificate: Arc::new(certificate),
            private_key: Arc::new(private_key),
            ca_certificate: Arc::new(ca_certificate),
            server_name,
        }
    }
}

#[derive(Clone)]
pub struct GrpcNetworkFactory {
    grupo: Arc<str>,
    tls: Option<GrpcTlsConfig>,
    /// De quanto em quanto tempo dar sinal de vida durante um envio demorado.
    batimento: std::time::Duration,
}

impl RaftNetworkFactory<TypeConfig> for GrpcNetworkFactory {
    type Network = ComEntrega<GrpcConnection>;

    async fn new_client(&mut self, target: NodeId, node: &BasicNode) -> Self::Network {
        let fio = GrpcConnection {
            target,
            addr: node.addr.clone(),
            grupo: self.grupo.clone(),
            tls: self.tls.clone(),
            canal: None,
        };
        ComEntrega::new(fio, self.batimento)
    }
}

/// Uma ligação lógica a um nó (openraft chama em série, `&mut self`).
///
/// falta_fazer.md:92, conferido em 2026-10-02: o canal era construído de raiz
/// em CADA RPC — `Endpoint` novo, ligação TCP nova e, com mTLS, handshake TLS
/// novo por cada heartbeat e cada lote de append. O canal tonic já gere
/// reconexão por si; fica em cache e só é largado depois de um erro, para o
/// RPC seguinte voltar a resolver e ligar.
#[derive(Clone)]
pub struct GrpcConnection {
    target: NodeId,
    addr: String,
    grupo: Arc<str>,
    tls: Option<GrpcTlsConfig>,
    canal: Option<RaftTransportClient<tonic::transport::Channel>>,
}

/// Snapshots/lotes de raft podem exceder o default de 4MB do tonic; o transporte
/// TCP permite 256MiB — igualar nos dois sentidos, senão um seguidor atrasado com
/// snapshot grande NUNCA recuperaria por gRPC (mensagem rejeitada para sempre).
const MAX_RAFT_MSG: usize = 256 * 1024 * 1024;

impl GrpcConnection {
    fn envelope(&self, corpo: Vec<u8>) -> RaftEnvelope {
        let group = self.grupo.to_string();
        let (payload, group_payload) = if group.is_empty() {
            (corpo, Vec::new())
        } else {
            (Vec::new(), corpo)
        };
        RaftEnvelope {
            payload,
            group,
            group_payload,
        }
    }

    async fn client(
        &mut self,
    ) -> Result<RaftTransportClient<tonic::transport::Channel>, Unreachable> {
        if let Some(canal) = &self.canal {
            return Ok(canal.clone());
        }
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        let mut endpoint =
            tonic::transport::Endpoint::from_shared(format!("{scheme}://{}", self.addr))
                .map_err(|e| Unreachable::new(&e))?;
        if let Some(tls) = &self.tls {
            let host = self
                .addr
                .rsplit_once(':')
                .map(|(host, _)| host.trim_matches(['[', ']']).to_string())
                .unwrap_or_else(|| self.addr.clone());
            let config = tonic::transport::ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(
                    tls.ca_certificate.as_ref().clone(),
                ))
                .identity(tonic::transport::Identity::from_pem(
                    tls.certificate.as_ref().clone(),
                    tls.private_key.as_ref().clone(),
                ))
                .domain_name(tls.server_name.clone().unwrap_or(host));
            endpoint = endpoint
                .tls_config(config)
                .map_err(|e| Unreachable::new(&e))?;
        }
        let channel = endpoint.connect().await.map_err(|e| Unreachable::new(&e))?;
        let c = RaftTransportClient::new(channel)
            .max_decoding_message_size(MAX_RAFT_MSG)
            .max_encoding_message_size(MAX_RAFT_MSG);
        self.canal = Some(c.clone());
        Ok(c)
    }

    /// Um RPC com prazo `ttl` (o `hard_ttl` do openraft), cobrindo também a
    /// ligação. falta_fazer.md:314: o `RPCOption` era ignorado e não havia
    /// timeout nenhum — um par que aceita a ligação e deixa de responder
    /// prendia o replicador desse par para sempre. Expira como `Unreachable`,
    /// para o openraft recuar e tentar de novo.
    async fn rpc<F, Fut>(
        &mut self,
        ttl: std::time::Duration,
        chamada: F,
    ) -> Result<Vec<u8>, Unreachable>
    where
        F: FnOnce(RaftTransportClient<tonic::transport::Channel>) -> Fut,
        Fut: std::future::Future<Output = Result<tonic::Response<RaftEnvelope>, tonic::Status>>,
    {
        let resultado = tokio::time::timeout(ttl, async {
            let client = self.client().await?;
            chamada(client)
                .await
                .map(|r| r.into_inner().payload)
                .map_err(|s| Unreachable::new(&s))
        })
        .await
        .unwrap_or_else(|_| {
            Err(Unreachable::new(&std::io::Error::other(format!(
                "raft RPC sem resposta em {ttl:?}"
            ))))
        });
        if resultado.is_err() {
            self.canal = None;
        }
        resultado
    }
}

impl RaftNetwork<TypeConfig> for GrpcConnection {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let env =
            self.envelope(encode(&rpc).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?);
        let env = self
            .rpc(option.hard_ttl(), move |mut c| async move {
                c.append_entries(Request::new(env)).await
            })
            .await
            .map_err(RPCError::Unreachable)?;
        let resp: Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>> =
            decode(&env).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        resp.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let env =
            self.envelope(encode(&rpc).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?);
        let env = self
            .rpc(option.hard_ttl(), move |mut c| async move {
                c.vote(Request::new(env)).await
            })
            .await
            .map_err(RPCError::Unreachable)?;
        let resp: Result<VoteResponse<NodeId>, RaftError<NodeId>> =
            decode(&env).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        resp.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        let env =
            self.envelope(encode(&rpc).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?);
        let env = self
            .rpc(option.hard_ttl(), move |mut c| async move {
                c.install_snapshot(Request::new(env)).await
            })
            .await
            .map_err(RPCError::Unreachable)?;
        let resp: Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>> =
            decode(&env).map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        resp.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }
}

// ── montagem de um nó com transporte gRPC ────────────────────────────────────

/// Um nó de consenso ligado por gRPC: o nó + o `addr` do seu servidor + o handle
/// da task servidora (aborta-se no shutdown).
pub struct GrpcNode {
    pub node: ConsensusNode,
    pub addr: String,
    pub server: tokio::task::JoinHandle<()>,
    /// Para outros grupos entrarem na mesma porta, com [`entrar_no_grupo_grpc`].
    pub grupos: Grupos,
}

/// Junta ao nó mais um grupo de consenso, com o seu log e a sua máquina de estados.
#[allow(clippy::too_many_arguments)]
pub async fn entrar_no_grupo_grpc<LS>(
    grupos: &Grupos,
    nome: &str,
    id: NodeId,
    log: Arc<AnyLog>,
    config: Arc<openraft::Config>,
    store: LS,
    sm: EpisodeStateMachine,
    tls: Option<GrpcTlsConfig>,
) -> Result<ConsensusNode, Box<dyn std::error::Error>>
where
    LS: openraft::storage::RaftLogStorage<TypeConfig>,
{
    let rede = GrpcNetworkFactory {
        grupo: nome.into(),
        tls,
        batimento: std::time::Duration::from_millis(config.heartbeat_interval),
    };
    let raft = HeraclitusRaft::new(id, config, rede, store, sm).await?;
    grupos.por(nome, raft.clone(), log.clone());
    Ok(ConsensusNode { id, raft, log })
}

/// Cria um nó com transporte gRPC real. O listener é ligado ANTES de devolver
/// (via `serve_with_incoming` sobre um `TcpListener` já bound) — logo o `addr`
/// devolvido já está a aceitar. `bind_addr = "127.0.0.1:0"` dá porta efémera.
pub async fn spawn_node_grpc_on<LS>(
    id: NodeId,
    log: Arc<AnyLog>,
    config: Arc<openraft::Config>,
    bind_addr: &str,
    store: LS,
    sm: EpisodeStateMachine,
) -> Result<GrpcNode, Box<dyn std::error::Error>>
where
    LS: openraft::storage::RaftLogStorage<TypeConfig>,
{
    spawn_node_grpc_on_tls(id, log, config, bind_addr, store, sm, None).await
}

/// Variante de produção com mTLS. A mesma identidade é usada pelo servidor e
/// pelo cliente Raft; a CA deve ser exclusiva do cluster.
pub async fn spawn_node_grpc_on_tls<LS>(
    id: NodeId,
    log: Arc<AnyLog>,
    config: Arc<openraft::Config>,
    bind_addr: &str,
    store: LS,
    sm: EpisodeStateMachine,
    tls: Option<GrpcTlsConfig>,
) -> Result<GrpcNode, Box<dyn std::error::Error>>
where
    LS: openraft::storage::RaftLogStorage<TypeConfig>,
{
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?.to_string();
    let grupos = Grupos::default();
    let node = entrar_no_grupo_grpc(&grupos, "", id, log, config, store, sm, tls.clone()).await?;
    let svc = RaftTransportSvc {
        grupos: grupos.clone(),
        cifrado: tls.is_some(),
    };
    // Um erro de `accept()` (ex.: EMFILE por exaustão de FDs sob carga) NÃO deve
    // terminar o serve — senão o nó cairia do cluster até restart, sem sinal. O
    // TCP puro (`net::serve`) já recua e continua; aqui saltamos o erro no stream.
    let incoming = incoming_sem_nagle(listener);
    let mut builder = tonic::transport::Server::builder();
    if let Some(tls) = tls {
        let server_tls = tonic::transport::ServerTlsConfig::new()
            .identity(tonic::transport::Identity::from_pem(
                tls.certificate.as_ref().clone(),
                tls.private_key.as_ref().clone(),
            ))
            .client_ca_root(tonic::transport::Certificate::from_pem(
                tls.ca_certificate.as_ref().clone(),
            ));
        builder = builder.tls_config(server_tls)?;
    }
    let server = tokio::spawn(async move {
        let _ = builder
            .add_service(
                RaftTransportServer::new(svc)
                    .max_decoding_message_size(MAX_RAFT_MSG)
                    .max_encoding_message_size(MAX_RAFT_MSG),
            )
            .serve_with_incoming(incoming)
            .await;
    });
    Ok(GrpcNode {
        node,
        addr,
        server,
        grupos,
    })
}

/// Como [`spawn_node_grpc_on`] mas com raft-log em memória — referência p/ testes.
pub async fn spawn_node_grpc(
    id: NodeId,
    log: Arc<AnyLog>,
    config: Arc<openraft::Config>,
    bind_addr: &str,
) -> Result<GrpcNode, Box<dyn std::error::Error>> {
    let sm = EpisodeStateMachine::new(log.clone());
    spawn_node_grpc_on(id, log, config, bind_addr, MemRaftLog::default(), sm).await
}

/// Os sockets aceites pelo transporte gRPC do Raft, com `TCP_NODELAY`.
///
/// SPEC-0073 §31 — também do lado do servidor: o cliente (`net.rs`) já o liga,
/// mas as respostas saíam por sockets aceites com o Nagle ligado, porque o
/// `tcp_nodelay` do builder do tonic não se aplica a um listener nosso. Um erro
/// de `accept()` é saltado em vez de terminar o serve (ver o chamador).
fn incoming_sem_nagle(
    listener: tokio::net::TcpListener,
) -> impl tokio_stream::Stream<Item = Result<tokio::net::TcpStream, std::io::Error>> {
    use tokio_stream::StreamExt as _;
    tokio_stream::wrappers::TcpListenerStream::new(listener).filter_map(|r| {
        r.ok().map(|s| {
            let _ = s.set_nodelay(true);
            Ok(s)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::episode_bytes;
    use crate::logs_equivalent;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy};
    use std::collections::BTreeMap;
    use std::time::Duration;

    #[tokio::test]
    async fn os_sockets_aceites_pelo_transporte_tem_tcp_nodelay() {
        use tokio_stream::StreamExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = incoming_sem_nagle(listener);
        tokio::pin!(incoming);
        let _cliente = tokio::net::TcpStream::connect(addr).await.unwrap();
        let aceite = incoming.next().await.unwrap().unwrap();
        assert!(
            aceite.nodelay().unwrap(),
            "socket aceite pelo transporte Raft com o Nagle ligado"
        );
    }

    fn cfg() -> Arc<openraft::Config> {
        Arc::new(
            openraft::Config {
                heartbeat_interval: 100,
                election_timeout_min: 300,
                election_timeout_max: 600,
                ..Default::default()
            }
            .validate()
            .unwrap(),
        )
    }

    fn ep(i: u64) -> Episode {
        Episode::new(
            "grpc",
            EventKind::Observation,
            format!("grpc-{i}").into_bytes(),
        )
    }

    /// O consenso sobre **gRPC/tonic real**: 3 nós em portas efémeras elegem um
    /// líder, replicam 20 writes e os três logs ficam byte-equivalentes —
    /// pedidos/respostas serializados e trocados por gRPC.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn grpc_cluster_elects_and_replicates_over_tonic() {
        let config = cfg();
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
            nodes.push(
                spawn_node_grpc(id, log, config.clone(), "127.0.0.1:0")
                    .await
                    .unwrap(),
            );
            dirs.push(dir);
        }

        // A membership carrega os endereços gRPC reais.
        let members: BTreeMap<NodeId, BasicNode> = nodes
            .iter()
            .map(|n| (n.node.id, BasicNode::new(&n.addr)))
            .collect();
        nodes[0].node.raft.initialize(members).await.unwrap();

        let leader = nodes[0]
            .node
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader.is_some(), "líder eleito por gRPC")
            .await
            .unwrap()
            .current_leader
            .unwrap();

        let mut last = 0u64;
        for i in 0..20 {
            let r = nodes[leader as usize]
                .node
                .raft
                .client_write(episode_bytes(&ep(i)))
                .await
                .unwrap();
            last = r.log_id.index;
        }

        for n in &nodes {
            n.node
                .raft
                .wait(Some(Duration::from_secs(15)))
                .applied_index_at_least(Some(last), "replicado por gRPC")
                .await
                .unwrap();
        }

        for n in &nodes {
            assert_eq!(
                n.node.log.head(),
                20,
                "nó {} replicou os 20 episódios",
                n.node.id
            );
        }
        assert!(logs_equivalent(&nodes[0].node.log, &nodes[1].node.log).unwrap());
        assert!(logs_equivalent(&nodes[1].node.log, &nodes[2].node.log).unwrap());

        for n in nodes {
            n.server.abort();
        }
    }

    /// Sem mTLS, os registos não se mostram a outra máquina.
    #[tokio::test(flavor = "multi_thread")]
    async fn os_registos_so_se_dao_com_mtls_ou_ca_dentro() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(
            AnyLog::open(
                heraclitus_core::StorageFormat::V6,
                dir.path(),
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        log.append(ep(1)).unwrap();
        let no = spawn_node_grpc(0, log, cfg(), "0.0.0.0:0").await.unwrap();
        let porto = no.addr.rsplit_once(':').unwrap().1.to_string();
        let pedir = |ip: String| {
            let outros = OutrosNos::do_grupo("", no.node.raft.clone(), 0, None);
            let addr = format!("{ip}:{porto}");
            async move { outros.registos(&addr, 0, 1, Duration::from_secs(5)).await }
        };
        assert_eq!(pedir("127.0.0.1".into()).await.unwrap().len(), 1);
        // O endereço desta máquina para fora, se tiver um.
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        if s.connect("192.0.2.1:9").is_ok() {
            let ip = s.local_addr().unwrap().ip();
            if !ip.is_loopback() && !ip.is_unspecified() {
                let e = pedir(ip.to_string()).await.unwrap_err().to_string();
                assert!(e.contains("mTLS"), "{e}");
            }
        }
        no.server.abort();
    }
}
