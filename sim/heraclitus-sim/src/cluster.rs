//! Vários servidores a replicar, com a rede, os discos e os relógios a falhar.
//!
//! Cada nó é o consenso de produção inteiro (openraft, WAL do raft, máquina de
//! estados e log V6) dentro da sua máquina inventada. Só a rede não é a de
//! produção: em vez de TCP ou gRPC, as mensagens passam por [`Rede`], que as
//! atrasa, perde, repete, troca de ordem e corta.
//!
//! A regra:
//!
//! * dois nós nunca aplicam coisas diferentes no mesmo LSN;
//! * uma escrita confirmada está lá no fim, em todos os nós, no LSN que se disse;
//! * uma escrita que o banco disse não ter feito não aparece;
//! * nada aparece duas vezes nem sem ninguém ter pedido;
//! * uma gravação com condição só entra se a condição valia naquele ponto;
//! * passada a tempestade, todos os nós voltam a ligar e ficam iguais.

use crate::log::{Defeito, Relatorio};
use heraclitus_core::condicao::Condicao;
use heraclitus_core::mundo::acaso::Acaso;
use heraclitus_core::mundo::disco::{Disco, Falhas, Queda};
use heraclitus_core::mundo::relogio::Relogio;
use heraclitus_core::mundo::Maquina;
use heraclitus_core::retencao::{descartado, Intervalos, Ordem};
use heraclitus_core::{Episode, EventId, EventKind, FsyncPolicy, Lsn, StorageFormat};
use heraclitus_log::{AnyLog, EpisodeLog};
use heraclitus_raft::consensus::{
    episode_bytes, initialize_cluster, lote_bytes, pronto_a_descartar, submit_episode,
    EpisodeStateMachine, Fotografado, HeraclitusRaft, NodeId, SubmitOutcome, TypeConfig,
};
use heraclitus_raft::durable::FileRaftLog;
use heraclitus_raft::entrega::ComEntrega;
use heraclitus_raft::simulacao::No;
use openraft::error::{Fatal, Unreachable};
use openraft::error::{InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError};
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{BasicNode, RaftNetwork, RaftNetworkFactory, SnapshotPolicy};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{sleep, timeout, Instant};

type R<T = ()> = Result<T, Defeito>;

macro_rules! exigir {
    ($c:expr, $($t:tt)*) => { if !$c { return Err(Defeito(format!($($t)*))); } };
}

const CHAVE: &str = "doc_id";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// ── rede ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Default)]
struct FalhasDeRede {
    perder: f64,
    repetir: f64,
    /// Um atraso muito maior do que os outros: a mensagem chega fora de ordem.
    engasgar: f64,
    atraso_ms: u64,
    /// Bytes por milissegundo que passam entre dois nós, se a rede é lenta. Não é uma
    /// falha: continua assim na calma.
    largura: Option<u64>,
}

struct Fios {
    acaso: Acaso,
    nos: BTreeMap<NodeId, (Arc<No>, HeraclitusRaft)>,
    cortes: BTreeSet<(NodeId, NodeId)>,
    falhas: FalhasDeRede,
    mensagens: u64,
}

#[derive(Clone)]
struct Rede(Arc<Mutex<Fios>>);

/// O que a rede decidiu para uma mensagem e para a resposta dela.
struct Viagem {
    ida: Option<Duration>,
    volta: Option<Duration>,
    repetida: Option<Duration>,
    /// Quem perde a mensagem ou sabe logo, ou fica à espera até ao fim do prazo.
    sabe_logo: bool,
}

impl Rede {
    fn novo(acaso: Acaso) -> Self {
        Self(Arc::new(Mutex::new(Fios {
            acaso,
            nos: BTreeMap::new(),
            cortes: BTreeSet::new(),
            falhas: FalhasDeRede::default(),
            mensagens: 0,
        })))
    }

    fn sortear(&self, bytes: usize) -> Viagem {
        let mut f = self.0.lock().unwrap();
        f.mensagens += 1;
        let p = f.falhas;
        let a = &mut f.acaso;
        let atraso = |a: &mut Acaso| {
            if a.chance(p.perder) {
                None
            } else if a.chance(p.engasgar) {
                Some(ms(a.entre(50, 3_000)))
            } else {
                Some(Duration::from_micros(
                    a.entre(50, 1000 * p.atraso_ms.max(1)),
                ))
            }
        };
        let peso = p.largura.map_or(0, |l| 1000 * bytes as u64 / l);
        Viagem {
            ida: atraso(a).map(|t| t + Duration::from_micros(peso)),
            volta: atraso(a),
            repetida: a.chance(p.repetir).then(|| ms(a.entre(0, 2_000))),
            sabe_logo: a.chance(0.5),
        }
    }

    fn passa(&self, de: NodeId, para: NodeId) -> bool {
        !self.0.lock().unwrap().cortes.contains(&(de, para))
    }

    fn quem(&self, id: NodeId) -> Option<(Arc<No>, HeraclitusRaft)> {
        self.0.lock().unwrap().nos.get(&id).cloned()
    }

    /// Leva `pedido` a `para` e traz a resposta. A entrega não depende de quem
    /// pediu continuar à espera: uma mensagem de que já se desistiu chega à mesma.
    async fn levar<P, T, E, F>(
        &self,
        de: NodeId,
        para: NodeId,
        bytes: usize,
        pedido: P,
        entregar: fn(HeraclitusRaft, P) -> F,
    ) -> Result<T, RPCError<NodeId, BasicNode, RaftError<NodeId, E>>>
    where
        P: Clone + Send + 'static,
        T: Send + 'static,
        E: std::error::Error + Send + 'static,
        F: Future<Output = Result<T, RaftError<NodeId, E>>> + Send + 'static,
    {
        let v = self.sortear(bytes);
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Some(depois) = v.repetida {
            let (rede, pedido) = (self.clone(), pedido.clone());
            tokio::spawn(async move {
                sleep(depois).await;
                rede.entregar(de, para, pedido, entregar).await;
            });
        }
        let rede = self.clone();
        tokio::spawn(async move {
            let Some(ida) = v.ida else { return };
            sleep(ida).await;
            let Some(r) = rede.entregar(de, para, pedido, entregar).await else {
                return;
            };
            let Some(volta) = v.volta else { return };
            sleep(volta).await;
            if rede.passa(para, de) {
                let _ = tx.send(r);
            }
        });
        match rx.await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(RPCError::RemoteError(RemoteError::new(para, e))),
            Err(_) if v.sabe_logo => {
                let e = std::io::Error::other("a ligação caiu");
                Err(if self.passa(de, para) {
                    RPCError::Network(NetworkError::new(&e))
                } else {
                    RPCError::Unreachable(Unreachable::new(&e))
                })
            }
            // O openraft põe prazo a todas as chamadas.
            Err(_) => std::future::pending().await,
        }
    }

    async fn entregar<P, T, E, F>(
        &self,
        de: NodeId,
        para: NodeId,
        pedido: P,
        entregar: fn(HeraclitusRaft, P) -> F,
    ) -> Option<Result<T, RaftError<NodeId, E>>>
    where
        F: Future<Output = Result<T, RaftError<NodeId, E>>>,
    {
        if !self.passa(de, para) {
            return None;
        }
        let (no, raft) = self.quem(para)?;
        match no.correr(entregar(raft, pedido)).await? {
            // Um consenso parado não responde: o processo dele acabou.
            Err(RaftError::Fatal(_)) => None,
            r => Some(r),
        }
    }
}

struct RedeDoNo(NodeId, Rede);
#[derive(Clone)]
struct Ligacao {
    de: NodeId,
    para: NodeId,
    rede: Rede,
}

impl RaftNetworkFactory<TypeConfig> for RedeDoNo {
    type Network = ComEntrega<Ligacao>;

    async fn new_client(&mut self, target: NodeId, _: &BasicNode) -> Self::Network {
        let fio = Ligacao {
            de: self.0,
            para: target,
            rede: self.1.clone(),
        };
        ComEntrega::new(fio, ms(50))
    }
}

impl RaftNetwork<TypeConfig> for Ligacao {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let tamanho = |e: &openraft::Entry<TypeConfig>| match &e.payload {
            openraft::EntryPayload::Normal(d) => d.len(),
            _ => 0,
        };
        let bytes = rpc.entries.iter().map(tamanho).sum();
        self.rede
            .levar(self.de, self.para, bytes, rpc, |r, p| async move {
                r.append_entries(p).await
            })
            .await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        self.rede
            .levar(self.de, self.para, 0, rpc, |r, p| async move {
                r.install_snapshot(p).await
            })
            .await
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        self.rede
            .levar(
                self.de,
                self.para,
                0,
                rpc,
                |r, p| async move { r.vote(p).await },
            )
            .await
    }
}

// ── o que se sabe ───────────────────────────────────────────────────────────

type Resumo = [u8; 32];

fn resumo(e: &Episode) -> Resumo {
    // O carimbo entra: tem de ser igual em todos os nós.
    let mut h = blake3::Hasher::new();
    h.update(&e.ts_hlc.to_le_bytes());
    h.update(&serde_json::to_vec(e).unwrap_or_default());
    *h.finalize().as_bytes()
}

#[derive(Default)]
struct Historia {
    /// Tudo o que algum cliente pediu, com a condição que pôs.
    pedidos: HashMap<EventId, Option<Condicao>>,
    /// O que algum nó aplicou em cada LSN.
    aplicado: BTreeMap<Lsn, (EventId, Resumo)>,
    confirmados: BTreeMap<Lsn, EventId>,
    /// O que alguma ordem de descarte aplicada mandou sair.
    fora: Intervalos,
    /// As ordens nunca saem: são elas que explicam as faltas.
    ordens: BTreeSet<Lsn>,
    /// O documento de cada registo que tem um: sobrevive ao descarte.
    documentos: HashMap<EventId, String>,
    /// O banco disse "não gravei": o motivo.
    negados: HashMap<EventId, &'static str>,
    defeito: Option<String>,
}

impl Historia {
    fn falhou(&mut self, d: String) {
        self.defeito.get_or_insert(d);
    }

    fn aplicou(&mut self, no: NodeId, lsn: Lsn, e: &Episode) {
        if let Some(o) = Ordem::ler(lsn, e) {
            self.fora.unir(&o.saem);
            self.ordens.insert(lsn);
        }
        if descartado(e) {
            // Chegou por snapshot, já sem conteúdo. O identificador tem de ser o mesmo.
            match self.aplicado.get(&lsn) {
                Some((id, _)) if *id == e.id => {}
                _ => self.falhou(format!("nó {no}: a casca do LSN {lsn} é de outro registo")),
            }
            return;
        }
        let r = resumo(e);
        match self.aplicado.get(&lsn) {
            Some((id, visto)) if (id, visto) != (&e.id, &r) => {
                let (id, novo) = (*id, e.id);
                let noutro = self.aplicado.iter().find(|(_, (i, _))| *i == novo);
                let onde = match noutro {
                    Some((l, _)) if *l == lsn => "o mesmo com outro carimbo ou conteúdo".into(),
                    Some((l, _)) => format!("o que os outros têm no LSN {l}"),
                    None => format!("{novo}, que mais ninguém tem"),
                };
                self.falhou(format!(
                    "divergência no LSN {lsn}: o nó {no} aplicou {onde}, e já lá tinha estado {id}"
                ));
            }
            Some(_) => {}
            None => {
                self.aplicado.insert(lsn, (e.id, r));
            }
        }
    }
}

// ── o cluster ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Plano {
    nos: u64,
    segmento: u64,
    fsync: FsyncPolicy,
    /// Um snapshot a cada tantas entradas (0: nunca).
    snapshots: u64,
    guardar_do_raft: u64,
    pedaco: u64,
    /// Operações de disco entre quedas de um nó, em média. 0: não cai sozinho.
    quedas: u64,
    disco: Falhas,
    rede: FalhasDeRede,
    relogio_louco: bool,
    pesos: [u64; 11],
}

impl Plano {
    fn sortear(a: &mut Acaso) -> Self {
        let mut pesos = std::array::from_fn(|_| if a.chance(0.35) { 0 } else { a.entre(1, 6) });
        pesos[0] = a.entre(10, 60);
        let mut disco = Falhas::default();
        if a.chance(0.3) {
            disco.curtas = a.entre(1, 30) as f64 / 100.0;
        }
        match a.ate(6) {
            0 => disco.escrita = 0.002,
            1 => disco.sincronizar = 0.002,
            2 => disco.leitura = 0.001,
            _ => {}
        }
        Self {
            nos: if a.chance(0.8) { 3 } else { 5 },
            segmento: *a
                .escolher(&[1024, 4096, 16 * 1024, 64 * 1024])
                .unwrap_or(&4096),
            fsync: match a.ate(4) {
                0 | 1 => FsyncPolicy::Shared,
                2 => FsyncPolicy::Always,
                _ => FsyncPolicy::GroupCommit { interval_ms: 20 },
            },
            snapshots: if a.chance(0.7) { a.entre(5, 80) } else { 0 },
            guardar_do_raft: a.ate(20),
            pedaco: a.entre(200, 20_000),
            quedas: if a.chance(0.75) {
                a.entre(50, 3_000)
            } else {
                0
            },
            disco,
            rede: FalhasDeRede {
                perder: if a.chance(0.5) {
                    a.entre(1, 20) as f64 / 100.0
                } else {
                    0.0
                },
                repetir: if a.chance(0.5) {
                    a.entre(1, 20) as f64 / 100.0
                } else {
                    0.0
                },
                engasgar: if a.chance(0.4) {
                    a.entre(1, 15) as f64 / 100.0
                } else {
                    0.0
                },
                atraso_ms: a.entre(1, 40),
                largura: a.chance(0.3).then(|| a.entre(5, 60)),
            },
            relogio_louco: a.chance(0.4),
            pesos,
        }
    }

    fn falhas_de_disco(&self) -> bool {
        self.disco.escrita + self.disco.sincronizar + self.disco.leitura > 0.0
    }
}

struct Vivo {
    no: Arc<No>,
    raft: HeraclitusRaft,
    log: Arc<AnyLog>,
    fotografado: Fotografado,
}

struct Servidor {
    id: NodeId,
    disco: Disco,
    maquina: Maquina,
    vivo: Option<Vivo>,
    /// Desligado até aqui.
    ligar_em: Instant,
    /// Tentativas seguidas de arranque que falharam.
    falhados: u64,
}

struct Cluster {
    acaso: Acaso,
    origem: Instant,
    rede: Rede,
    nos: Vec<Servidor>,
    plano: Plano,
    historia: Arc<Mutex<Historia>>,
    config: Arc<openraft::Config>,
    clientes: Vec<tokio::task::JoinHandle<()>>,
    calma: bool,
    n: u64,
    rel: Relatorio,
    contar: bool,
}

pub fn correr(semente: u64, passos: u64, contar: bool) -> R<Relatorio> {
    let mut b = tokio::runtime::Builder::new_current_thread();
    b.enable_time().start_paused(true);
    // O `select!` do tokio baralha os ramos com um acaso seu, que só se pode
    // semear com `--cfg tokio_unstable`. Sem isso, uma semente rara pode dar uma
    // história diferente à segunda vez.
    #[cfg(tokio_unstable)]
    b.rng_seed(tokio::runtime::RngSeed::from_bytes(&semente.to_le_bytes()));
    let rt = b.build().map_err(|e| Defeito(e.to_string()))?;
    // Dentro do tokio, para o instante zero ser já o do relógio dele.
    rt.block_on(async { Cluster::novo(semente, contar).tudo(passos).await })
}

impl Cluster {
    fn novo(semente: u64, contar: bool) -> Self {
        let mut acaso = Acaso::novo(semente ^ 0xC105_7E12);
        let plano = Plano::sortear(&mut acaso);
        let origem = Instant::now();
        let config = openraft::Config {
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            install_snapshot_timeout: 300,
            snapshot_policy: match plano.snapshots {
                0 => SnapshotPolicy::Never,
                n => SnapshotPolicy::LogsSinceLast(n),
            },
            snapshot_max_chunk_size: plano.pedaco,
            max_in_snapshot_log_to_keep: plano.guardar_do_raft,
            replication_lag_threshold: plano.guardar_do_raft + 5,
            ..Default::default()
        };
        let nos = (0..plano.nos)
            .map(|id| Servidor {
                id,
                disco: Disco::novo(acaso.ramo()),
                maquina: Maquina {
                    relogio: Arc::new(Relogio::default()),
                    acaso: Arc::new(Mutex::new(acaso.ramo())),
                },
                vivo: None,
                ligar_em: origem,
                falhados: 0,
            })
            .collect();
        Self {
            rede: Rede::novo(acaso.ramo()),
            acaso,
            origem,
            nos,
            historia: Arc::default(),
            config: Arc::new(config),
            clientes: Vec::new(),
            calma: false,
            n: 0,
            rel: Relatorio::default(),
            contar,
            plano,
        }
    }

    fn dizer(&self, texto: impl FnOnce() -> String) {
        if self.contar {
            println!("{:>9.3}s  {}", self.origem.elapsed().as_secs_f64(), texto());
        }
    }

    async fn tudo(mut self, passos: u64) -> R<Relatorio> {
        self.dizer(|| format!("{:?}", self.plano));
        self.rede.0.lock().unwrap().falhas = self.plano.rede;
        for _ in 0..passos {
            self.passo().await?;
            let pausa = match self.acaso.ate(10) {
                0 => self.acaso.entre(100_000, 1_500_000),
                1..=3 => self.acaso.entre(1_000, 60_000),
                _ => self.acaso.entre(1, 5_000),
            };
            sleep(Duration::from_micros(pausa)).await;
            self.vigiar().await?;
        }
        self.acalmar().await?;
        self.conferir()?;
        let h = self.historia.lock().unwrap();
        self.rel.confirmados = h.confirmados.len() as u64;
        self.rel.mensagens = self.rede.0.lock().unwrap().mensagens;
        let mut rasto = blake3::Hasher::new();
        for (id, r) in h.aplicado.values() {
            rasto.update(id.to_string().as_bytes());
            rasto.update(r);
        }
        for s in &self.nos {
            self.rel.operacoes += s.disco.operacoes();
            rasto.update(&s.disco.rasto().to_le_bytes());
        }
        rasto.update(&self.origem.elapsed().as_nanos().to_le_bytes());
        rasto.update(&self.rel.mensagens.to_le_bytes());
        let b = rasto.finalize();
        self.rel.rasto = u64::from_le_bytes(b.as_bytes()[..8].try_into().expect("8 bytes"));
        Ok(self.rel.clone())
    }

    async fn passo(&mut self) -> R {
        let total: u64 = self.plano.pesos.iter().sum();
        let mut x = self.acaso.ate(total);
        let mut qual = 0;
        for (i, p) in self.plano.pesos.iter().enumerate() {
            if x < *p {
                qual = i;
                break;
            }
            x -= p;
        }
        let quem = self.acaso.ate(self.plano.nos) as usize;
        match qual {
            0 => {
                for _ in 0..self.acaso.entre(1, 6) {
                    self.escrever();
                }
            }
            1 => self.cortar(),
            2 => {
                self.dizer(|| "a rede voltou".into());
                self.rede.0.lock().unwrap().cortes.clear();
            }
            3 => {
                if self.nos[quem].vivo.is_some() {
                    self.dizer(|| format!("nó {quem}: mata-se"));
                    self.nos[quem].disco.desligar();
                }
            }
            4 if self.plano.relogio_louco => {
                let d = self.acaso.entre(0, 7_200_000) as i64 - 3_600_000;
                self.dizer(|| format!("nó {quem}: relógio desviado {d} ms"));
                self.nos[quem].maquina.relogio.desviar(d);
            }
            5 => {
                if let Some(v) = &self.nos[quem].vivo {
                    let raft = v.raft.clone();
                    self.dizer(|| format!("nó {quem}: snapshot"));
                    let _ =
                        v.no.correr(async move { raft.trigger().snapshot().await })
                            .await;
                }
            }
            6 | 7 => self.manutencao(quem)?,
            // Paragem limpa: o processo larga tudo com a máquina ligada.
            8 => {
                if let Some(v) = self.nos[quem].vivo.take() {
                    self.dizer(|| format!("nó {quem}: paragem limpa"));
                    let raft = v.raft.clone();
                    let _ = v.no.correr(async move { raft.shutdown().await }).await;
                    self.enterrar(quem, v, Queda::Processo).await;
                }
            }
            9 => self.mandar_descartar(),
            10 => self.apagar(quem).await?,
            _ => {}
        }
        Ok(())
    }

    /// O que a retenção do servidor faz: uma ordem gravada como outro registo.
    fn mandar_descartar(&mut self) {
        let saem = {
            let h = self.historia.lock().unwrap();
            let Some((&fim, _)) = h.confirmados.last_key_value() else {
                return;
            };
            let mut saem = Intervalos::default();
            let mut lsn = self.acaso.ate(fim + 1);
            for _ in 0..self.acaso.entre(1, 40) {
                if lsn > fim {
                    break;
                }
                if h.aplicado.contains_key(&lsn) && !h.ordens.contains(&lsn) {
                    saem.acrescentar(lsn);
                }
                lsn += self.acaso.entre(1, 3);
            }
            saem
        };
        if saem.is_empty() {
            return;
        }
        self.dizer(|| format!("ordem de descarte: {saem:?}"));
        let ordem = Ordem {
            regra: "sim".into(),
            antes_de_ms: 0,
            saem,
        };
        self.submeter(vec![ordem.episodio()], None);
    }

    /// Um nó cumpre as ordens que já aplicou.
    async fn apagar(&mut self, quem: usize) -> R {
        let Some(v) = &self.nos[quem].vivo else {
            return Ok(());
        };
        let (no, raft, log, f) = (
            v.no.clone(),
            v.raft.clone(),
            v.log.clone(),
            v.fotografado.clone(),
        );
        let semprefalha = self.plano.falhas_de_disco();
        let ordens = no.dentro(|| ordens(&log));
        let Ok(fora) = ordens else { return Ok(()) };
        if fora.is_empty() {
            return Ok(());
        }
        let ate = no.dentro(|| log.head());
        let r = no
            .correr(async move {
                if !pronto_a_descartar(&raft, &f, ate).await? {
                    return Ok(None);
                }
                log.so_v6()
                    .and_then(|l| l.descartar(&fora))
                    .map(Some)
                    .map_err(|e| e.to_string())
            })
            .await;
        self.dizer(|| format!("nó {quem}: apagar o descartado: {r:?}"));
        match r {
            Some(Ok(Some(d))) => self.rel.descartados += d.registos,
            Some(Err(e)) if !no.morto() && !semprefalha => {
                return Err(Defeito(format!("o descarte falhou sem razão: {e}")));
            }
            _ => {}
        }
        Ok(())
    }

    // ── clientes ────────────────────────────────────────────────────────────

    fn episodio(&mut self) -> Episode {
        self.n += 1;
        let a = &mut self.acaso;
        let mut conteudo = vec![0u8; a.entre(0, 300) as usize];
        a.encher(&mut conteudo);
        let mut e = Episode::new(
            format!("agente-{}", a.ate(5)),
            EventKind::Observation,
            conteudo,
        );
        // Fora de uma máquina o id saía do acaso verdadeiro.
        let mut id = [0u8; 16];
        a.encher(&mut id);
        e.id = EventId(ulid::Ulid::from_bytes(id));
        e.attrs.insert("n".into(), self.n.to_string());
        e
    }

    /// Um cliente pede uma gravação ao nó que calhar, de preferência ao líder.
    fn escrever(&mut self) {
        let vivos: Vec<NodeId> = self
            .nos
            .iter()
            .filter(|s| s.vivo.is_some())
            .map(|s| s.id)
            .collect();
        let lider = self.nos.iter().find_map(|s| {
            let v = s.vivo.as_ref()?;
            let m = v.raft.metrics().borrow().clone();
            (m.current_leader == Some(s.id)).then_some(s.id)
        });
        let alvo = match lider {
            Some(l) if self.acaso.chance(0.9) => l,
            _ => match self.acaso.escolher(&vivos) {
                Some(l) => *l,
                None => return,
            },
        };
        let quantos = if self.acaso.chance(0.15) {
            self.acaso.entre(2, 6)
        } else {
            1
        };
        let mut eps: Vec<Episode> = (0..quantos).map(|_| self.episodio()).collect();
        let mut condicao = None;
        if self.acaso.chance(0.2) {
            let valor = format!("doc-{}", self.acaso.ate(3));
            eps[0].attrs.insert(CHAVE.into(), valor.clone());
            // O cliente leu a versão neste nó antes de escrever, ou inventou.
            let ultimo = match &self.nos[alvo as usize].vivo {
                Some(v) if self.acaso.chance(0.8) => {
                    v.no.dentro(|| ultima_versao(&v.log, &valor))
                        .unwrap_or(None)
                }
                _ => Some(self.acaso.ate(50)),
            };
            condicao = Some(Condicao {
                atributo: CHAVE.into(),
                valor,
                ultimo,
                alcance: Vec::new(),
            });
        }
        self.enviar_a(alvo, eps, condicao);
    }

    fn submeter(&mut self, eps: Vec<Episode>, condicao: Option<Condicao>) {
        let lider = self.nos.iter().find_map(|s| {
            let v = s.vivo.as_ref()?;
            let m = v.raft.metrics().borrow().clone();
            (m.current_leader == Some(s.id)).then_some(s.id)
        });
        if let Some(l) = lider {
            self.enviar_a(l, eps, condicao);
        }
    }

    fn enviar_a(&mut self, alvo: NodeId, eps: Vec<Episode>, condicao: Option<Condicao>) {
        let quantos = eps.len();
        let Some((no, raft)) = self.rede.quem(alvo) else {
            return;
        };
        let ids: Vec<EventId> = eps.iter().map(|e| e.id).collect();
        {
            let mut h = self.historia.lock().unwrap();
            for e in &eps {
                if let Some(d) = e.attrs.get(CHAVE) {
                    h.documentos.insert(e.id, d.clone());
                }
            }
            for (i, id) in ids.iter().enumerate() {
                h.pedidos
                    .insert(*id, if i == 0 { condicao.clone() } else { None });
            }
        }
        let bytes = no.dentro(|| {
            if quantos == 1 && condicao.is_none() {
                Ok(episode_bytes(&eps[0]))
            } else {
                lote_bytes(&eps, condicao.as_slice())
            }
        });
        let Ok(bytes) = bytes else { return };
        let historia = self.historia.clone();
        let (contar, origem, n) = (self.contar, self.origem, self.n);
        self.clientes.push(tokio::spawn(async move {
            let r = timeout(
                Duration::from_secs(30),
                no.correr(submit_episode(&raft, bytes)),
            )
            .await;
            let mut h = historia.lock().unwrap();
            let que = match r {
                Ok(Some(Ok(SubmitOutcome::Applied(lsn)))) => {
                    for (i, id) in ids.iter().enumerate() {
                        h.confirmados.insert(lsn + i as u64, *id);
                    }
                    format!("confirmado no LSN {lsn}")
                }
                Ok(Some(Ok(SubmitOutcome::Refused))) => {
                    h.negados.extend(ids.iter().map(|id| (*id, "condição")));
                    "recusado pela condição".into()
                }
                Ok(Some(Ok(SubmitOutcome::NotLeader(l)))) => {
                    h.negados
                        .extend(ids.iter().map(|id| (*id, "não sou o líder")));
                    format!("não é líder ({l:?})")
                }
                Ok(Some(Err(e))) => format!("erro: {e}"),
                Ok(None) => "o nó morreu".into(),
                Err(_) => "sem resposta".into(),
            };
            if contar {
                println!(
                    "{:>9.3}s  escrita {n} no nó {alvo}: {que}",
                    origem.elapsed().as_secs_f64()
                );
            }
        }));
        self.clientes.retain(|c| !c.is_finished());
    }

    // ── estragos ────────────────────────────────────────────────────────────

    fn cortar(&mut self) {
        let n = self.plano.nos;
        let mut cortes = BTreeSet::new();
        match self.acaso.ate(3) {
            // Um só sentido: A ouve B e B não ouve A.
            0 => {
                for _ in 0..self.acaso.entre(1, n) {
                    cortes.insert((self.acaso.ate(n), self.acaso.ate(n)));
                }
            }
            // Um nó sozinho.
            1 => {
                let so = self.acaso.ate(n);
                for o in 0..n {
                    cortes.extend([(so, o), (o, so)]);
                }
            }
            // Dois grupos.
            _ => {
                let lado: Vec<bool> = (0..n).map(|_| self.acaso.chance(0.5)).collect();
                for a in 0..n {
                    for b in 0..n {
                        if lado[a as usize] != lado[b as usize] {
                            cortes.insert((a, b));
                        }
                    }
                }
            }
        }
        self.dizer(|| format!("rede cortada: {cortes:?}"));
        self.rede.0.lock().unwrap().cortes = cortes;
    }

    fn manutencao(&mut self, quem: usize) -> R {
        let Some(v) = &self.nos[quem].vivo else {
            return Ok(());
        };
        let qual = self.acaso.ate(4);
        let r = v.no.dentro(|| {
            let l = v.log.so_v6()?;
            match qual {
                0 => l.seal_active(),
                1 => l.flush(),
                2 => l
                    .pack_pending(heraclitus_log::v6::PackingProfile::Fast)
                    .map(drop),
                _ => l.guardar_a_arvore(),
            }
        });
        self.dizer(|| format!("nó {quem}: manutenção {qual}: {r:?}"));
        match r {
            Err(e) if !v.no.morto() && !self.plano.falhas_de_disco() => {
                Err(Defeito(format!("manutenção {qual} falhou sem razão: {e}")))
            }
            _ => Ok(()),
        }
    }

    // ── vida e morte dos nós ────────────────────────────────────────────────

    async fn enterrar(&mut self, i: usize, v: Vivo, como: Queda) {
        self.rede.0.lock().unwrap().nos.remove(&(i as u64));
        v.no.matar();
        let no = v.no.clone();
        no.dentro(|| drop(v));
        // As tarefas abortadas só largam o que têm quando o tokio lhes toca.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        self.rel.quedas += 1;
        let s = &mut self.nos[i];
        s.disco.religar(como);
        s.disco.nao_cair();
        let fora = if self.calma {
            1
        } else {
            self.acaso.entre(1, 3_000)
        };
        s.ligar_em = Instant::now() + ms(fora);
    }

    /// Dá pelos nós que caíram, enterra-os, e volta a ligar os que já esperaram.
    async fn vigiar(&mut self) -> R {
        for i in 0..self.nos.len() {
            if let Some(v) = &self.nos[i].vivo {
                let m = v.raft.metrics().borrow().clone();
                let parou = match &m.running_state {
                    Ok(()) => None,
                    Err(Fatal::Stopped) => Some("parado".to_string()),
                    Err(e) => Some(e.to_string()),
                };
                if v.no.morto() {
                    let como = if self.acaso.chance(0.7) {
                        Queda::Energia
                    } else {
                        Queda::Processo
                    };
                    self.dizer(|| format!("nó {i}: caiu ({como:?})"));
                    let v = self.nos[i].vivo.take().expect("vivo");
                    self.enterrar(i, v, como).await;
                } else if let Some(e) = parou {
                    self.dizer(|| format!("nó {i}: o consenso parou: {e}"));
                    exigir!(
                        self.plano.falhas_de_disco(),
                        "o consenso do nó {i} parou sem razão: {e}"
                    );
                    let v = self.nos[i].vivo.take().expect("vivo");
                    self.enterrar(i, v, Queda::Processo).await;
                }
            }
            if self.nos[i].vivo.is_none() && Instant::now() >= self.nos[i].ligar_em {
                self.ligar(i).await?;
            }
        }
        match self.historia.lock().unwrap().defeito.take() {
            Some(d) => Err(Defeito(d)),
            None => Ok(()),
        }
    }

    async fn ligar(&mut self, i: usize) -> R {
        let com_falhas = !self.calma && self.nos[i].falhados < 4;
        let s = &self.nos[i];
        s.disco.nao_cair();
        s.disco.falhar(if com_falhas {
            self.plano.disco
        } else {
            Falhas {
                curtas: self.plano.disco.curtas,
                ..Falhas::default()
            }
        });
        if com_falhas && self.plano.quedas > 0 {
            s.disco
                .cair_daqui_a(self.acaso.entre(1, 2 * self.plano.quedas));
        }
        let no = No::ligar(s.maquina.clone(), s.disco.clone(), self.origem);
        let raiz = s.disco.raiz();
        let arranque = arrancar(
            i as u64,
            raiz,
            self.plano.clone(),
            self.config.clone(),
            self.rede.clone(),
            self.historia.clone(),
        );
        match no.correr(arranque).await {
            Some(Ok((raft, log, fotografado))) => {
                self.dizer(|| format!("nó {i}: ligado, com {} registos", log.head()));
                self.rede
                    .0
                    .lock()
                    .unwrap()
                    .nos
                    .insert(i as u64, (no.clone(), raft.clone()));
                if i == 0 {
                    let (raft, n) = (raft.clone(), self.plano.nos);
                    no.lancar(async move {
                        let membros = (0..n).map(|i| (i, format!("no-{i}"))).collect();
                        for _ in 0..40 {
                            if initialize_cluster(&raft, &membros).await.is_ok() {
                                return;
                            }
                            sleep(ms(500)).await;
                        }
                    });
                }
                self.nos[i].falhados = 0;
                self.nos[i].vivo = Some(Vivo {
                    no,
                    raft,
                    log,
                    fotografado,
                });
            }
            r => {
                let caiu = no.morto();
                no.matar();
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                self.rel.quedas += 1;
                let como = if caiu && self.acaso.chance(0.7) {
                    Queda::Energia
                } else {
                    Queda::Processo
                };
                let s = &mut self.nos[i];
                s.disco.religar(como);
                s.disco.nao_cair();
                s.falhados += 1;
                s.ligar_em = Instant::now() + ms(1 + self.acaso.ate(500));
                match r {
                    None => self.dizer(|| format!("nó {i}: caiu a arrancar ({como:?})")),
                    Some(Err(_)) if caiu => {
                        self.dizer(|| format!("nó {i}: caiu a arrancar ({como:?})"))
                    }
                    Some(Err(e)) => {
                        self.dizer(|| format!("nó {i}: não arrancou: {e}"));
                        exigir!(
                            com_falhas && self.plano.falhas_de_disco(),
                            "o nó {i} não volta a ligar: {e}"
                        );
                    }
                    Some(Ok(_)) => unreachable!(),
                }
            }
        }
        Ok(())
    }

    // ── o fim ───────────────────────────────────────────────────────────────

    /// Passa a tempestade: a rede e os discos ficam bons, todos ligam, e o
    /// cluster tem de voltar a trabalhar e de ficar igual em todo o lado.
    async fn acalmar(&mut self) -> R {
        self.dizer(|| "── calma".into());
        self.calma = true;
        {
            let mut f = self.rede.0.lock().unwrap();
            f.cortes.clear();
            f.falhas = FalhasDeRede {
                atraso_ms: 2,
                largura: f.falhas.largura,
                ..FalhasDeRede::default()
            };
        }
        for s in &mut self.nos {
            s.disco.nao_cair();
            s.disco.falhar(Falhas::default());
            s.ligar_em = Instant::now();
        }
        let limite = Instant::now() + Duration::from_secs(180);
        let mut escrito_em = None;
        loop {
            self.vigiar().await?;
            let cabecas: Vec<Option<Lsn>> = self
                .nos
                .iter()
                .map(|s| s.vivo.as_ref().map(|v| v.log.head()))
                .collect();
            let confirmado = self
                .historia
                .lock()
                .unwrap()
                .confirmados
                .keys()
                .next_back()
                .map_or(0, |l| l + 1);
            if let Some(antes) = escrito_em {
                // Uma escrita feita já na calma chegou a todos os nós.
                if confirmado > antes
                    && cabecas.iter().all(|c| *c == cabecas[0])
                    && cabecas[0] >= Some(confirmado)
                {
                    if self.clientes.is_empty() {
                        break;
                    }
                    // Os clientes que ainda esperam têm direito à sua resposta, e o que
                    // ela confirmar também tem de chegar a todos.
                    for c in std::mem::take(&mut self.clientes) {
                        let _ = c.await;
                    }
                    continue;
                }
            } else {
                escrito_em = Some(confirmado);
            }
            if escrito_em.is_some_and(|antes| confirmado <= antes) {
                self.escrever();
            }
            if Instant::now() > limite {
                let estados: Vec<String> = self
                    .nos
                    .iter()
                    .map(|s| match &s.vivo {
                        Some(v) => {
                            let m = v.raft.metrics().borrow().clone();
                            format!(
                                "nó {}: {:?}, mandato {}, líder {:?}, último do raft {:?}, aplicado {:?}, registos {}",
                                s.id, m.state, m.current_term, m.current_leader, m.last_log_index,
                                m.last_applied.map(|l| l.index), v.log.head()
                            )
                        }
                        None => format!("nó {}: desligado", s.id),
                    })
                    .collect();
                return Err(Defeito(format!(
                    "o cluster não volta a trabalhar em 3 minutos de calma: {}",
                    estados.join("; ")
                )));
            }
            sleep(ms(self.acaso.entre(20, 200))).await;
        }
        self.vigiar().await
    }

    fn conferir(&mut self) -> R {
        let h = self.historia.lock().unwrap();
        let mut raizes = BTreeSet::new();
        for s in &self.nos {
            let Some(v) = &s.vivo else {
                return Err(Defeito(format!("o nó {} ficou desligado", s.id)));
            };
            let (tudo, estado) = v.no.dentro(|| -> R<_> {
                let l = &v.log;
                let tudo = l
                    .scan(0, u64::MAX)
                    .map_err(|e| Defeito(format!("nó {}: leitura final: {e}", s.id)))?;
                let l = l.so_v6().map_err(|e| Defeito(e.to_string()))?;
                l.flush()
                    .and_then(|_| l.adiantar_arvore(usize::MAX))
                    .and_then(|_| l.estado_duravel())
                    .map(|e| (tudo, e))
                    .map_err(|e| Defeito(format!("nó {}: estado final: {e}", s.id)))
            })?;
            let mut vistos = BTreeSet::new();
            let mut versoes = Versoes::default();
            let mut anterior = 0;
            for (esperado, (lsn, e)) in tudo.iter().enumerate() {
                exigir!(
                    *lsn == esperado as u64,
                    "nó {}: falta o LSN {esperado}",
                    s.id
                );
                exigir!(vistos.insert(e.id), "nó {}: {} está duas vezes", s.id, e.id);
                exigir!(
                    e.ts_hlc > anterior,
                    "nó {}: o tempo anda para trás no LSN {lsn}",
                    s.id
                );
                anterior = e.ts_hlc;
                if descartado(e) {
                    exigir!(
                        h.aplicado.get(lsn).map(|a| a.0) == Some(e.id) && h.fora.contem(*lsn),
                        "nó {}: o LSN {lsn} perdeu o conteúdo sem ordem, ou é outro",
                        s.id
                    );
                } else {
                    exigir!(
                        h.aplicado.get(lsn) == Some(&(e.id, resumo(e))),
                        "nó {}: o LSN {lsn} não é o que se aplicou",
                        s.id
                    );
                }
                let Some(condicao) = h.pedidos.get(&e.id) else {
                    return Err(Defeito(format!("nó {}: ninguém pediu {}", s.id, e.id)));
                };
                if let Some(porque) = h.negados.get(&e.id) {
                    return Err(Defeito(format!(
                        "o LSN {lsn} tem uma escrita que o banco disse não ter feito ({porque})"
                    )));
                }
                if let Some(c) = condicao {
                    exigir!(
                        versoes.ultima(&c.valor) == c.ultimo,
                        "o LSN {lsn} entrou com a condição {:?} e a versão era {:?}",
                        c.ultimo,
                        versoes.ultima(&c.valor)
                    );
                }
                if let Some(d) = h.documentos.get(&e.id) {
                    versoes.gravou(d, *lsn);
                }
                if let Some(o) = Ordem::ler(*lsn, e) {
                    versoes.sairam(&o.saem);
                }
            }
            for (lsn, id) in &h.confirmados {
                exigir!(
                    tudo.get(*lsn as usize).map(|(_, e)| e.id) == Some(*id),
                    "nó {}: a escrita confirmada no LSN {lsn} perdeu-se",
                    s.id
                );
            }
            raizes.insert((estado.tamanho, estado.raiz));
        }
        exigir!(
            raizes.len() == 1,
            "os nós têm raízes diferentes: {raizes:?}"
        );
        Ok(())
    }
}

/// O que o índice do servidor sabe: em que LSN está cada versão de um documento.
#[derive(Default)]
struct Versoes(HashMap<String, BTreeSet<Lsn>>);

impl Versoes {
    fn gravou(&mut self, documento: &str, lsn: Lsn) {
        self.0.entry(documento.into()).or_default().insert(lsn);
    }

    fn sairam(&mut self, saem: &Intervalos) {
        for v in self.0.values_mut() {
            v.retain(|l| !saem.contem(*l));
        }
    }

    fn ultima(&self, documento: &str) -> Option<Lsn> {
        self.0.get(documento)?.last().copied()
    }

    fn aplicar(&mut self, lsn: Lsn, e: &Episode) {
        if let Some(d) = e.attrs.get(CHAVE) {
            self.gravou(d, lsn);
        }
        if let Some(o) = Ordem::ler(lsn, e) {
            self.sairam(&o.saem);
        }
    }
}

/// O que mandam sair as ordens que estão no log.
fn ordens(log: &AnyLog) -> Result<Intervalos, heraclitus_core::HeraclitusError> {
    let mut fora = Intervalos::default();
    for (lsn, e) in log.scan(0, u64::MAX)? {
        if let Some(o) = Ordem::ler(lsn, &e) {
            fora.unir(&o.saem);
        }
    }
    Ok(fora)
}

fn ultima_versao(
    log: &AnyLog,
    valor: &str,
) -> Result<Option<Lsn>, heraclitus_core::HeraclitusError> {
    let mut v = Versoes::default();
    for (lsn, e) in log.scan(0, u64::MAX)? {
        v.aplicar(lsn, &e);
    }
    Ok(v.ultima(valor))
}

async fn arrancar(
    id: NodeId,
    raiz: PathBuf,
    plano: Plano,
    config: Arc<openraft::Config>,
    rede: Rede,
    historia: Arc<Mutex<Historia>>,
) -> Result<(HeraclitusRaft, Arc<AnyLog>, Fotografado), String> {
    let log = Arc::new(
        AnyLog::open(
            StorageFormat::V6,
            raiz.join("log"),
            plano.segmento,
            plano.fsync.clone(),
        )
        .map_err(|e| format!("log: {e}"))?,
    );
    let sm = EpisodeStateMachine::open_durable(log.clone(), raiz.join("raft-sm"))
        .map_err(|e| format!("máquina de estados: {e}"))?;
    // O servidor tem um índice; aqui um mapa refeito do log faz a vez dele.
    let versoes: Arc<Mutex<Versoes>> = Arc::default();
    for (lsn, e) in log.scan(0, u64::MAX).map_err(|e| e.to_string())? {
        versoes.lock().unwrap().aplicar(lsn, &e);
    }
    let v = versoes.clone();
    let sm = sm
        .with_apply_hook(Arc::new(move |lsn, e| {
            v.lock().unwrap().aplicar(lsn, e);
            historia.lock().unwrap().aplicou(id, lsn, e);
        }))
        .with_condition_hook(Arc::new(move |c| {
            Ok(versoes.lock().unwrap().ultima(&c.valor) == c.ultimo)
        }));
    let fotografado = sm.fotografado();
    let store = FileRaftLog::open(raiz.join("raft"))
        .map_err(|e| format!("raft: {e}"))?
        .seguindo(&sm);
    let raft = HeraclitusRaft::new(id, config, RedeDoNo(id, rede), store, sm)
        .await
        .map_err(|e| format!("consenso: {e}"))?;
    Ok((raft, log, fotografado))
}
