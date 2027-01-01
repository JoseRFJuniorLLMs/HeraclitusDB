//! O snapshot que apanha um nó atrasado: como se faz e como se envia.
//!
//! O log só cresce e nunca muda, por isso um snapshot não precisa de ser copiado
//! para existir: "os primeiros N episódios" diz tudo, e continua a ser verdade
//! daqui a um mês. O openraft pede um snapshot a cada uns milhares de entradas; o
//! ficheiro com os episódios só se escreve quando há mesmo um nó à espera dele, e
//! apaga-se no fim do envio.

use crate::consensus::{NodeId, TypeConfig};
use heraclitus_core::mundo::fs;
use heraclitus_core::retencao::{descartado, Intervalos, Ordem};
use heraclitus_log::AnyLog;
use openraft::error::{Fatal, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::snapshot_transport::{Chunked, SnapshotTransport};
use openraft::network::RPCOption;
use openraft::raft::{AppendEntriesRequest, SnapshotResponse};
use openraft::storage::Snapshot;
use openraft::{RaftNetwork, Vote};
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};

const BINCODE_CFG: bincode::config::Configuration = bincode::config::standard();

#[cfg(feature = "simulacao")]
use crate::simulacao::Ficheiro;
#[cfg(not(feature = "simulacao"))]
use tokio::fs::File as Ficheiro;

/// Depois dos episódios vai isto e o resumo de tudo o que ficou para trás. Um nó de
/// uma versão anterior pára no último episódio e não chega a lê-lo.
const FECHO: &[u8; 8] = b"HRCLSNAP";
const TAMANHO_DO_FECHO: usize = FECHO.len() + 32;

/// O resumo do que se vai recebendo, por ordem.
///
/// Um pedaço que chega fora de ordem, de um envio que já se tinha abandonado, deixava
/// um buraco de zeros no ficheiro: o nó parava ao instalá-lo ou, com azar, ficava com
/// um episódio diferente dos outros nós sem ninguém dar por isso (achado pelo
/// simulador). O openraft só confere o nome do snapshot, que nesses casos é o mesmo.
#[derive(Clone, Default)]
struct Recebido {
    pos: u64,
    resumo: blake3::Hasher,
    /// Os últimos bytes, que podem ser o fecho.
    cauda: Vec<u8>,
}

impl Recebido {
    fn juntar(&mut self, b: &[u8]) {
        self.pos += b.len() as u64;
        self.cauda.extend_from_slice(b);
        let certos = self.cauda.len().saturating_sub(TAMANHO_DO_FECHO);
        self.resumo.update(&self.cauda[..certos]);
        self.cauda.drain(..certos);
    }

    fn conferir(&self) -> io::Result<()> {
        match self.cauda.strip_prefix(&FECHO[..]) {
            // De uma versão que ainda não o punha.
            None => Ok(()),
            Some(r) if r == self.resumo.finalize().as_bytes() => Ok(()),
            Some(_) => Err(io::Error::other("o snapshot não chegou como foi enviado")),
        }
    }
}

/// Os primeiros `total` episódios de um log, em ficheiro só quando alguém os lê;
/// ou o ficheiro onde se está a receber os de outro nó.
pub struct Fotografia {
    origem: Option<(Arc<AnyLog>, u64)>,
    ficheiro: Option<Ficheiro>,
    /// Como estava antes de cada uma das últimas gravações, e como está: o último
    /// pedaço pode vir outra vez, se a resposta se perdeu.
    recebido: VecDeque<Recebido>,
    caminho: ApagarNoFim,
}

struct ApagarNoFim(PathBuf);

impl Drop for ApagarNoFim {
    fn drop(&mut self) {
        // Se ficar para trás, o arranque seguinte limpa a pasta.
        let _ = fs::remove_file(&self.0);
    }
}

impl Fotografia {
    /// `caminho` tem de ser só desta: o ficheiro apaga-se com ela.
    pub fn do_log(log: Arc<AnyLog>, total: u64, caminho: PathBuf) -> Self {
        Self {
            origem: Some((log, total)),
            ficheiro: None,
            recebido: VecDeque::new(),
            caminho: ApagarNoFim(caminho),
        }
    }

    pub fn por_receber(caminho: PathBuf) -> io::Result<Self> {
        let f = abrir(&caminho)?;
        Ok(Self {
            origem: None,
            ficheiro: Some(Ficheiro::from_std(f)),
            recebido: VecDeque::from([Recebido::default()]),
            caminho: ApagarNoFim(caminho),
        })
    }

    /// Escreve o ficheiro, se ainda não existe, sem prender o executor.
    pub async fn preparar(&mut self) -> io::Result<()> {
        let Some((log, total)) = self.origem.clone() else {
            return Ok(());
        };
        let caminho = self.caminho.0.clone();
        let fazer = move || escrever(&log, total, &caminho);
        #[cfg(feature = "simulacao")]
        let f = fazer()?;
        #[cfg(not(feature = "simulacao"))]
        let f = tokio::task::spawn_blocking(fazer)
            .await
            .map_err(io::Error::other)??;
        self.pronto(f);
        Ok(())
    }

    fn pronto(&mut self, f: fs::File) {
        self.ficheiro = Some(Ficheiro::from_std(f));
        self.origem = None;
    }

    /// O ficheiro, para o ler de seguida. Enquanto se lê, `self` tem de viver.
    pub async fn em_ficheiro(&mut self) -> io::Result<fs::File> {
        self.preparar().await?;
        match self.ficheiro.take() {
            Some(f) => Ok(f.into_std().await),
            None => Err(io::Error::other("snapshot já lido")),
        }
    }

    /// Prepara-se para receber a partir de `pos`.
    fn recomecar_em(&mut self, pos: u64) -> io::Result<()> {
        if self.recebido.is_empty() {
            return Ok(());
        }
        if pos == 0 {
            self.recebido = VecDeque::from([Recebido::default()]);
        }
        let Some(i) = self.recebido.iter().rposition(|r| r.pos == pos) else {
            return Err(io::Error::other(format!(
                "um pedaço do snapshot fora de ordem, no byte {pos}"
            )));
        };
        self.recebido.truncate(i + 1);
        Ok(())
    }

    fn recebeu(&mut self, b: &[u8]) {
        if let Some(mut r) = self.recebido.back().cloned() {
            r.juntar(b);
            self.recebido.push_back(r);
            if self.recebido.len() > 8 {
                self.recebido.pop_front();
            }
        }
    }

    fn ficheiro(&mut self) -> io::Result<Pin<&mut Ficheiro>> {
        if let Some((log, total)) = self.origem.clone() {
            // Só quem não passou por `preparar`.
            let f = escrever(&log, total, &self.caminho.0)?;
            self.pronto(f);
        }
        self.ficheiro
            .as_mut()
            .map(Pin::new)
            .ok_or_else(|| io::Error::other("snapshot já lido"))
    }
}

fn abrir(caminho: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(caminho)
}

/// Escreve os primeiros `total` episódios do log, no formato do snapshot —
/// `bincode(Vec<Vec<u8>>)`: o número de episódios e, para cada um, o seu bincode
/// como `Vec<u8>` —, um lote de cada vez. É o formato de sempre, para nós de
/// versões diferentes continuarem a trocar snapshots. Devolve o ficheiro no início.
fn escrever(log: &AnyLog, total: u64, caminho: &Path) -> io::Result<fs::File> {
    let mut saida = io::BufWriter::new(abrir(caminho)?);
    let mut resumo = blake3::Hasher::new();
    let mut por = |bytes: &[u8]| {
        resumo.update(bytes);
        saida.write_all(bytes)
    };
    let codificar =
        |v: &[u8]| bincode::serde::encode_to_vec(v, BINCODE_CFG).map_err(io::Error::other);
    por(&bincode::serde::encode_to_vec(total, BINCODE_CFG).map_err(io::Error::other)?)?;
    let mut esperado = 0u64;
    let (mut cascas, mut mandados) = (Intervalos::default(), Intervalos::default());
    while esperado < total {
        let lote = log
            .scan_ate(esperado, total, 4096, 64 << 20)
            .map_err(io::Error::other)?;
        if lote.is_empty() {
            return Err(io::Error::other(format!(
                "snapshot: o log acabou no LSN {esperado}, antes do {total}"
            )));
        }
        for (lsn, ep) in lote {
            // O `install_snapshot` atribui o LSN pela posição: um buraco
            // desalinhava todos os seguintes.
            if lsn != esperado {
                return Err(io::Error::other(format!(
                    "snapshot: o log saltou do LSN {esperado} para {lsn}"
                )));
            }
            if descartado(&ep) {
                cascas.acrescentar(lsn);
            }
            if let Some(o) = Ordem::ler(lsn, &ep) {
                mandados.unir(&o.saem);
            }
            let ep = bincode::serde::encode_to_vec(&ep, BINCODE_CFG).map_err(io::Error::other)?;
            por(&codificar(&ep)?)?;
            esperado += 1;
        }
    }
    // Quem instala isto fica com o estado do LSN `total`. Se faltasse conteúdo que só
    // uma ordem posterior mandou sair, ficava com outro.
    let mut com_ordem = mandados.clone();
    com_ordem.unir(&cascas);
    if com_ordem != mandados {
        return Err(io::Error::other(format!(
            "snapshot de {total} episódios: a retenção descartou registros depois dele; é preciso outro"
        )));
    }
    saida.write_all(FECHO)?;
    saida.write_all(resumo.finalize().as_bytes())?;
    let mut f = saida.into_inner().map_err(|e| e.into_error())?;
    io::Seek::seek(&mut f, SeekFrom::Start(0))?;
    Ok(f)
}

impl AsyncRead for Fotografia {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().ficheiro()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Fotografia {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let este = self.get_mut();
        let r = este.ficheiro()?.poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            este.recebeu(&buf[..n]);
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().ficheiro()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let este = self.get_mut();
        if let Some(r) = este.recebido.back() {
            r.conferir()?;
        }
        este.ficheiro()?.poll_shutdown(cx)
    }
}

impl AsyncSeek for Fotografia {
    fn start_seek(self: Pin<&mut Self>, para: SeekFrom) -> io::Result<()> {
        let este = self.get_mut();
        if let SeekFrom::Start(pos) = para {
            este.recomecar_em(pos)?;
        }
        este.ficheiro()?.start_seek(para)
    }

    fn poll_complete(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        self.get_mut().ficheiro()?.poll_complete(cx)
    }
}

/// O `full_snapshot` dos nossos transportes: os pedaços de sempre, e entretanto o
/// líder vai dando sinal de vida.
///
/// O openraft não manda batimentos a um nó enquanto lhe envia um snapshot. Se o
/// envio durasse mais do que o prazo de eleição, o nó atrasado dava o líder por
/// morto e candidatava-se; o mandato subia, o líder caía, era reeleito e recomeçava
/// o envio do princípio. O nó nunca apanhava os outros, e o cluster trocava de
/// líder sem parar (achado pelo simulador).
pub async fn enviar<N>(
    rede: &mut N,
    vote: Vote<NodeId>,
    mut snapshot: Snapshot<TypeConfig>,
    cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
    option: RPCOption,
    batimento: Duration,
) -> Result<SnapshotResponse<NodeId>, StreamingError<TypeConfig, Fatal<NodeId>>>
where
    N: RaftNetwork<TypeConfig> + Clone,
{
    let mut outra = rede.clone();
    let bater = async move {
        loop {
            // Não diz nada sobre o log de lá: só que este líder está vivo.
            let sinal = AppendEntriesRequest {
                vote,
                prev_log_id: None,
                entries: Vec::new(),
                leader_commit: None,
            };
            let enviar = outra.append_entries(sinal, RPCOption::new(batimento));
            let _ = tokio::time::timeout(batimento, enviar).await;
            tokio::time::sleep(batimento).await;
        }
    };
    let mandar = async {
        // Um erro de armazenamento parava o consenso neste nó. Isto é só um snapshot
        // que não serve: o openraft volta a tentar, com o que houver nessa altura.
        if let Err(e) = snapshot.snapshot.preparar().await {
            tracing::warn!(erro = %e, "não se conseguiu preparar o snapshot para enviar");
            return Err(StreamingError::Unreachable(Unreachable::new(&e)));
        }
        Chunked::send_snapshot(rede, vote, snapshot, cancel, option).await
    };
    tokio::select! {
        biased;
        r = mandar => r,
        _ = bater => unreachable!("os batimentos não acabam"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy, StorageFormat};
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

    async fn por(f: &mut Fotografia, bytes: &[u8], de: usize, ate: usize) -> io::Result<()> {
        f.seek(SeekFrom::Start(de as u64)).await?;
        f.write_all(&bytes[de..ate]).await
    }

    #[tokio::test]
    async fn um_pedaco_fora_de_ordem_nao_entra_no_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let log = AnyLog::open(
            StorageFormat::V6,
            dir.path().join("log"),
            1 << 20,
            FsyncPolicy::Always,
        );
        let log = Arc::new(log.unwrap());
        for i in 0..50u8 {
            log.append(Episode::new("a", EventKind::Observation, vec![i; 100]))
                .unwrap();
        }
        let mut b = Vec::new();
        let mut enviada = Fotografia::do_log(log, 50, dir.path().join("enviada"));
        enviada.preparar().await.unwrap();
        enviada.read_to_end(&mut b).await.unwrap();
        let (a, c, fim) = (1000, 2000, b.len());
        let nova = || Fotografia::por_receber(dir.path().join("recebida")).unwrap();

        // O mesmo pedaço duas vezes, e do princípio a meio: chega bem.
        let mut f = nova();
        por(&mut f, &b, 0, a).await.unwrap();
        por(&mut f, &b, 0, a).await.unwrap();
        por(&mut f, &b, a, c).await.unwrap();
        por(&mut f, &b, a, c).await.unwrap();
        por(&mut f, &b, c, fim).await.unwrap();
        f.shutdown().await.unwrap();

        // O fim de um envio abandonado, a seguir ao princípio de outro.
        let mut f = nova();
        por(&mut f, &b, 0, a).await.unwrap();
        assert!(por(&mut f, &b, c, fim).await.is_err());
        por(&mut f, &b, a, fim).await.unwrap();
        f.shutdown().await.unwrap();

        // Bytes de outro ficheiro com o mesmo nome.
        let mut trocado = b.clone();
        trocado[1500] ^= 1;
        let mut f = nova();
        por(&mut f, &b, 0, a).await.unwrap();
        por(&mut f, &trocado, a, c).await.unwrap();
        por(&mut f, &b, c, fim).await.unwrap();
        assert!(f.shutdown().await.is_err());

        // De uma versão sem fecho.
        let mut f = nova();
        por(&mut f, &b, 0, fim - TAMANHO_DO_FECHO).await.unwrap();
        f.shutdown().await.unwrap();
    }
}
