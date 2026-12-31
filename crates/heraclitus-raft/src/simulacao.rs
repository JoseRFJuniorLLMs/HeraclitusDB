//! O consenso dentro das máquinas inventadas do `heraclitus-sim`.
//!
//! O openraft lança as suas próprias tarefas. Aqui cada uma fica a pertencer ao
//! nó que a lançou: corre com o relógio, o acaso e o disco dele, e pára no
//! instante em que o disco dele cai, como pararia se faltasse a energia. Só
//! existe com a feature `simulacao`; em produção é o [`openraft::TokioRuntime`]
//! e o `tokio::fs::File` que correm.

use heraclitus_core::mundo::disco::Disco;
use heraclitus_core::mundo::{self, Maquina};
use openraft::{AsyncRuntime, TokioRuntime};
use std::cell::RefCell;
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::task::AbortHandle;
use tokio::time::Instant;

/// Um servidor ligado. Morre uma vez; ligá-lo de novo é fazer outro.
pub struct No {
    maquina: Maquina,
    disco: Disco,
    /// O instante zero do cluster inteiro.
    origem: Instant,
    tarefas: Mutex<Vec<AbortHandle>>,
    morto: AtomicBool,
    morreu: tokio::sync::Notify,
}

thread_local! {
    static ACTUAL: RefCell<Vec<Arc<No>>> = const { RefCell::new(Vec::new()) };
}

/// Já se ligou algum nó inventado neste processo. Com a feature e sem nenhum, como nos
/// testes com todas as features, o consenso corre como em produção.
static HA_NOS: AtomicBool = AtomicBool::new(false);

impl No {
    pub fn ligar(maquina: Maquina, disco: Disco, origem: Instant) -> Arc<Self> {
        HA_NOS.store(true, Ordering::SeqCst);
        Arc::new(Self {
            maquina,
            disco,
            origem,
            tarefas: Mutex::default(),
            morto: AtomicBool::new(false),
            morreu: tokio::sync::Notify::new(),
        })
    }

    pub fn morto(&self) -> bool {
        self.morto.load(Ordering::SeqCst)
    }

    /// Corre `f` dentro da máquina deste nó.
    pub fn dentro<R>(self: &Arc<Self>, f: impl FnOnce() -> R) -> R {
        self.maquina.relogio.acertar(self.origem.elapsed());
        let _m = mundo::entrar(&self.maquina);
        ACTUAL.with(|a| a.borrow_mut().push(self.clone()));
        let r = f();
        ACTUAL.with(|a| a.borrow_mut().pop());
        if self.disco.caido() {
            self.morrer();
        }
        r
    }

    /// Um futuro que só anda dentro deste nó, e que deixa de andar se ele cair.
    pub fn futuro<F: Future>(self: &Arc<Self>, f: F) -> Tarefa<F> {
        Tarefa {
            no: Some(self.clone()),
            f: Some(Box::pin(f)),
        }
    }

    /// Corre `f` até ao fim, ou devolve `None` se o nó morrer antes.
    pub async fn correr<F: Future>(self: &Arc<Self>, f: F) -> Option<F::Output> {
        let mut morte = std::pin::pin!(self.morreu.notified());
        morte.as_mut().enable();
        if self.morto() {
            return None;
        }
        tokio::select! {
            biased;
            _ = morte => None,
            r = self.futuro(f) => Some(r),
        }
    }

    fn morrer(&self) {
        if !self.morto.swap(true, Ordering::SeqCst) {
            self.morreu.notify_waiters();
        }
    }

    pub fn lancar<F>(self: &Arc<Self>, f: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let t = tokio::spawn(self.futuro(f));
        self.tarefas.lock().unwrap().push(t.abort_handle());
        t
    }

    /// Mata o processo: nenhuma tarefa dele volta a correr.
    pub fn matar(&self) {
        self.morrer();
        self.disco.desligar();
        for t in self.tarefas.lock().unwrap().drain(..) {
            t.abort();
        }
    }
}

pub struct Tarefa<F: Future> {
    no: Option<Arc<No>>,
    f: Option<Pin<Box<F>>>,
}

impl<F: Future> Future for Tarefa<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let este = &mut *self;
        let Some(f) = este.f.as_mut() else {
            return Poll::Pending;
        };
        let Some(no) = &este.no else {
            return f.as_mut().poll(cx);
        };
        if no.morto() {
            return Poll::Pending;
        }
        let r = no.dentro(|| f.as_mut().poll(cx));
        if no.morto() {
            return Poll::Pending;
        }
        r
    }
}

impl<F: Future> Drop for Tarefa<F> {
    fn drop(&mut self) {
        // O que a tarefa larga (ficheiros, travas) também é do nó.
        if let (Some(no), Some(f)) = (&self.no, self.f.take()) {
            no.dentro(|| drop(f));
        }
    }
}

/// O tokio, com cada tarefa dentro do nó de quem a lançou.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tempo;

impl AsyncRuntime for Tempo {
    type JoinError = <TokioRuntime as AsyncRuntime>::JoinError;
    type JoinHandle<T: Send + 'static> = <TokioRuntime as AsyncRuntime>::JoinHandle<T>;
    type Sleep = <TokioRuntime as AsyncRuntime>::Sleep;
    type Instant = <TokioRuntime as AsyncRuntime>::Instant;
    type TimeoutError = <TokioRuntime as AsyncRuntime>::TimeoutError;
    type Timeout<R, T: Future<Output = R> + Send> = <TokioRuntime as AsyncRuntime>::Timeout<R, T>;
    type ThreadLocalRng = Sorte;
    type OneshotSender<T: Send> = <TokioRuntime as AsyncRuntime>::OneshotSender<T>;
    type OneshotReceiver<T: Send> = <TokioRuntime as AsyncRuntime>::OneshotReceiver<T>;
    type OneshotReceiverError = <TokioRuntime as AsyncRuntime>::OneshotReceiverError;

    fn spawn<T>(future: T) -> Self::JoinHandle<T::Output>
    where
        T: Future + Send + 'static,
        T::Output: Send + 'static,
    {
        match ACTUAL.with(|a| a.borrow().last().cloned()) {
            Some(no) => no.lancar(future),
            None => tokio::spawn(future),
        }
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        TokioRuntime::sleep(duration)
    }

    fn sleep_until(deadline: Self::Instant) -> Self::Sleep {
        TokioRuntime::sleep_until(deadline)
    }

    fn timeout<R, F: Future<Output = R> + Send>(d: Duration, future: F) -> Self::Timeout<R, F> {
        TokioRuntime::timeout(d, future)
    }

    fn timeout_at<R, F: Future<Output = R> + Send>(
        deadline: Self::Instant,
        future: F,
    ) -> Self::Timeout<R, F> {
        TokioRuntime::timeout_at(deadline, future)
    }

    fn is_panic(join_error: &Self::JoinError) -> bool {
        join_error.is_panic()
    }

    fn thread_rng() -> Self::ThreadLocalRng {
        Sorte
    }

    fn oneshot<T: Send>() -> (Self::OneshotSender<T>, Self::OneshotReceiver<T>) {
        TokioRuntime::oneshot()
    }
}

/// O acaso do nó, para o openraft sortear os prazos das eleições.
pub struct Sorte;

impl rand::RngCore for Sorte {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // Fora de um nó simulado (os testes normais) sorteia o sistema.
        if !mundo::acaso::encher(dest) {
            assert!(!HA_NOS.load(Ordering::SeqCst), "sorteio fora de um nó");
            rand::thread_rng().fill_bytes(dest);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// O ficheiro de um snapshot, lido e escrito no disco inventado do nó. As
/// operações são síncronas: aqui não há fios.
pub struct Ficheiro(mundo::fs::File);

impl Ficheiro {
    pub fn from_std(f: mundo::fs::File) -> Self {
        Self(f)
    }

    pub async fn into_std(self) -> mundo::fs::File {
        self.0
    }
}

impl tokio::io::AsyncRead for Ficheiro {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.0.read(buf.initialize_unfilled())?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Ficheiro {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.write(buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.flush())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl tokio::io::AsyncSeek for Ficheiro {
    fn start_seek(mut self: Pin<&mut Self>, para: SeekFrom) -> io::Result<()> {
        self.0.seek(para).map(drop)
    }

    fn poll_complete(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(self.0.stream_position())
    }
}
