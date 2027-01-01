//! Gravar e selar o índice de atributos sem segurar as escritas.
//!
//! O que se grava é separado do índice num instante ([`AttrIndex::congelar`]) e
//! escrito sem lock nenhum. Quem escreve só espera por passos curtos, que não
//! dependem do tamanho da base.

use heraclitus_core::{HeraclitusError, Lsn};
use heraclitus_index_attr::AttrIndex;
use heraclitus_log::AnyLog;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockWriteGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Chaves que voltam ao ativo de cada vez com o lock na mão: menos de 1 ms.
const CHAVES_POR_PASSO: usize = 256;
/// Uma selagem que falhou (disco cheio) não se repete logo.
const ESPERA_DEPOIS_DE_FALHAR: Duration = Duration::from_secs(10);

pub(super) struct GravadorDoIndice {
    pub(super) attr: Arc<RwLock<AttrIndex>>,
    pub(super) porta: Arc<RwLock<()>>,
    pub(super) log: Arc<AnyLog>,
    pub(super) pasta: PathBuf,
    pub(super) nao_materializado: Arc<AtomicBool>,
    /// Uma gravação de cada vez, e nenhuma enquanto o índice é refeito. Toma-se
    /// antes do `index_gate`.
    vez: Mutex<()>,
    a_selar: AtomicBool,
    falhou: Mutex<Option<Instant>>,
    fio: Mutex<Option<JoinHandle<()>>>,
}

/// O gravador do `Engine`. Ao ser largado espera pela selagem em curso: depois
/// de o `Engine` fechar, ninguém mais escreve na pasta dele.
pub(super) struct FioDoIndice(Arc<GravadorDoIndice>);

impl std::ops::Deref for FioDoIndice {
    type Target = GravadorDoIndice;
    fn deref(&self) -> &GravadorDoIndice {
        &self.0
    }
}

impl Drop for FioDoIndice {
    fn drop(&mut self) {
        if let Some(fio) = abrir(&self.fio).take() {
            let _ = fio.join();
        }
    }
}

fn abrir<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Baixa a marca ao sair, mesmo por pânico.
struct Marca<'a>(&'a AtomicBool);

impl Drop for Marca<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl FioDoIndice {
    pub(super) fn novo(
        attr: Arc<RwLock<AttrIndex>>,
        porta: Arc<RwLock<()>>,
        log: Arc<AnyLog>,
        pasta: PathBuf,
        nao_materializado: Arc<AtomicBool>,
    ) -> Self {
        Self(Arc::new(GravadorDoIndice {
            attr,
            porta,
            log,
            pasta,
            nao_materializado,
            vez: Mutex::new(()),
            a_selar: AtomicBool::new(false),
            falhou: Mutex::new(None),
            fio: Mutex::new(None),
        }))
    }

    /// O segmento ativo passou do teto: sela-o noutro fio. Quem chama é uma
    /// escrita, com a barreira na mão, e não espera por nada.
    pub(super) fn selar_ao_lado(&self) {
        if self.nao_materializado.load(Ordering::Relaxed)
            || abrir(&self.falhou).is_some_and(|t| t.elapsed() < ESPERA_DEPOIS_DE_FALHAR)
            || self.a_selar.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let eu = self.0.clone();
        let fio = std::thread::Builder::new()
            .name("heraclitus-indice".into())
            .spawn(move || {
                let _marca = Marca(&eu.a_selar);
                let falhou = eu.gravar().err();
                if let Some(erro) = &falhou {
                    tracing::warn!(%erro, "o índice de atributos não foi selado; fica em memória");
                }
                *abrir(&eu.falhou) = falhou.map(|_| Instant::now());
            });
        match fio {
            Ok(fio) => *abrir(&self.fio) = Some(fio),
            Err(erro) => {
                self.a_selar.store(false, Ordering::Release);
                tracing::warn!(%erro, "sem fio para selar o índice de atributos");
            }
        }
    }
}

impl GravadorDoIndice {
    /// Enquanto isto existir, ninguém grava o índice.
    pub(super) fn vez(&self) -> MutexGuard<'_, ()> {
        abrir(&self.vez)
    }

    fn indice(&self) -> RwLockWriteGuard<'_, AttrIndex> {
        self.attr.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Um índice gravado nunca pode ir à frente do log: com um corte de energia,
    /// apontava para LSNs que depois eram dados a outros registos.
    pub(super) fn log_no_disco_ate(&self, lsn: Lsn) -> Result<(), HeraclitusError> {
        match self.log.so_v6() {
            Ok(log) => log.persistir_ate(lsn),
            Err(_) => Ok(()), // o formato antigo confirma a cada escrita
        }
    }

    /// Grava o que mudou desde a última vez; se o segmento ativo passou do
    /// teto, sela-o. Quando volta, está tudo no disco.
    pub(super) fn gravar(&self) -> Result<(), HeraclitusError> {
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
        if self.nao_materializado.load(Ordering::Relaxed) {
            tracing::warn!(
                "índice de atributos não materializado (replay saltado no arranque): \
                 checkpoint RECUSADO para não consolidar um buraco permanente"
            );
            return Ok(());
        }
        let _vez = self.vez();
        // Auditoria 2026-09-05, A07 — barreira de consistência. Esperar pelo
        // lado exclusivo do `index_gate` garante que NENHUM append está entre o
        // log e o `index_applied`; tomar o lock do índice ANTES de largar a
        // barreira impede que um append novo se intrometa. Vale também para
        // selar: sem ela, um segmento dizia cobrir um LSN ainda por indexar.
        let gravacao = {
            let voo = self.porta.write().unwrap_or_else(|e| e.into_inner());
            let mut idx = self.indice();
            drop(voo);
            idx.congelar()
        };
        let Some(gravacao) = gravacao else {
            // Nada aplicado desde o último save: o ficheiro em disco já
            // descreve exactamente este estado.
            return Ok(());
        };
        let (gravado, resultado) = match self
            .log_no_disco_ate(gravacao.watermark())
            .and_then(|()| gravacao.gravar(&self.pasta))
        {
            Ok(gravado) => (Some(gravado), Ok(())),
            Err(erro) => (None, Err(erro)),
        };
        // O que já não serve liberta-se depois de largar o lock.
        let largado = self.indice().terminar(gravado);
        drop(largado);
        loop {
            let inicio = Instant::now();
            if !self.indice().juntar(CHAVES_POR_PASSO) {
                return resultado;
            }
            // O `RwLock` dá a vez a quem escreve primeiro: sem folga entre os
            // passos, as gravações dos clientes passavam uma a uma.
            std::thread::sleep(inicio.elapsed() * 4);
        }
    }
}
