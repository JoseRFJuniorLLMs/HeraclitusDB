//! A árvore de histórico ligada ao motor: provas, continuidade e registos tal
//! como estão no disco.

use super::*;
use crate::v6::arvore::{Estado, Hash};
use std::sync::mpsc::{RecvTimeoutError, Sender};
use std::thread::JoinHandle;

const INTERVALO: Duration = Duration::from_secs(30);
/// Quantos registos o arranque acrescenta à árvore antes de responder. O normal
/// é menos de meio minuto de gravações; acima disto (uma base antiga, na
/// primeira vez) fica para quem chamar [`V6Log::adiantar_arvore`].
pub(super) const ADIANTAR_NO_ARRANQUE: usize = 500_000;
const PASSO: usize = 8192;
/// Até aqui, uma árvore estragada refaz-se enquanto quem pediu a prova espera.
const REPARAR_NA_HORA: u64 = 500_000;

/// Um registo como está no log: cifrado, se a base cifra.
#[derive(Debug, Clone)]
pub struct RegistoPersistido {
    pub lsn: Lsn,
    /// Os bytes que o hash canónico cobre. Vazio se o conteúdo foi descartado.
    pub canonico: Vec<u8>,
    /// O hash canónico que o registo tinha, se o conteúdo foi descartado.
    pub descartado: Option<Hash>,
    /// O que abre o compromisso, se o registo está cifrado e a chave existe.
    pub abertura: Option<Abertura>,
}

impl RegistoPersistido {
    /// O hash canónico, que é a folha dele na árvore.
    pub fn folha(&self) -> Hash {
        self.descartado
            .unwrap_or_else(|| hash_canonico(&self.canonico))
    }
}

/// Sal e registo em claro de um registo cifrado.
#[derive(Debug, Clone)]
pub struct Abertura {
    pub sal: Vec<u8>,
    pub canonico: Vec<u8>,
}

/// Um registo e o caminho dele até à raiz de um estado.
#[derive(Debug, Clone)]
pub struct Provado {
    pub registo: RegistoPersistido,
    pub caminho: Vec<Hash>,
}

/// Guarda a árvore em segundo plano. Ela refaz-se do log, portanto isto só
/// decide quanto trabalho fica para o próximo arranque.
pub(super) fn guardar_de_vez_em_quando(
    state: &Arc<Mutex<V6State>>,
    arvore: &Arc<Mutex<Arvore>>,
) -> Result<(Sender<()>, JoinHandle<()>), HeraclitusError> {
    let (stop, wake) = std::sync::mpsc::channel();
    let (state, arvore) = (Arc::downgrade(state), Arc::downgrade(arvore));
    let worker = std::thread::Builder::new()
        .name("hrkl-v6-tree".into())
        .spawn(move || loop {
            let parar = !matches!(wake.recv_timeout(INTERVALO), Err(RecvTimeoutError::Timeout));
            let (Some(state), Some(arvore)) = (state.upgrade(), arvore.upgrade()) else {
                break;
            };
            if let Err(erro) = guardar(&state, &arvore) {
                tracing::warn!(%erro, "não foi possível guardar a árvore de histórico");
            }
            if parar {
                break;
            }
        })?;
    Ok((stop, worker))
}

fn guardar(state: &Mutex<V6State>, arvore: &Mutex<Arvore>) -> Result<(), HeraclitusError> {
    let envenenado = |_| HeraclitusError::StorageEngine("mutex do V6Log envenenado".into());
    let checkpoint = {
        // As duas trancas ao mesmo tempo: a árvore não pode ir à frente do que o
        // log já confirmou.
        let mut state = state.lock().map_err(envenenado)?;
        if state.sync_error.is_some() || state.active.is_none() {
            return Ok(());
        }
        if state.duravel < state.next_lsn {
            state.sincronizar()?;
        }
        let checkpoint = arvore
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("árvore envenenada".into()))?
            .preparar_checkpoint();
        // Avariada: já está no registo, e o arranque trata dela.
        checkpoint.unwrap_or_default()
    };
    checkpoint.map_or(Ok(()), |c| c.gravar())
}

/// Uma volta à base com [`V6Log::conferir_com_a_arvore`].
#[derive(Debug)]
pub struct Passagem {
    proximo: Lsn,
    picos: crate::v6::arvore::Picos,
    trocados: Vec<Lsn>,
    cascas: Vec<Lsn>,
    /// Sem saltos nem registos trocados, a raiz do que se leu é a da árvore.
    inteira: bool,
    nos_estragados: bool,
}

impl Passagem {
    pub fn nova(base: Lsn) -> Self {
        Self {
            proximo: base,
            picos: Default::default(),
            trocados: Vec::new(),
            cascas: Vec::new(),
            inteira: true,
            nos_estragados: false,
        }
    }

    pub fn proximo(&self) -> Lsn {
        self.proximo
    }

    /// Passa por cima de registos que não se conseguem ler.
    pub fn saltar(&mut self, n: u64) {
        self.proximo += n;
        self.inteira = false;
    }

    /// Os registos que não conferiam, desde a última vez que se perguntou.
    pub fn trocados(&mut self) -> Vec<Lsn> {
        std::mem::take(&mut self.trocados)
    }

    /// Os registos sem conteúdo, desde a última vez que se perguntou. Conferem com a
    /// árvore; se alguém os mandou descartar, só quem conhece as ordens o sabe.
    pub fn cascas(&mut self) -> Vec<Lsn> {
        std::mem::take(&mut self.cascas)
    }

    /// A raiz refeita a partir do que se leu, se se leu tudo.
    pub fn raiz(&self) -> Option<Hash> {
        self.inteira.then(|| self.picos.raiz())
    }

    /// Os registos conferem, mas nós da árvore por cima deles não.
    pub fn nos_estragados(&self) -> bool {
        self.nos_estragados
    }
}

impl V6Log {
    fn arvore(&self) -> Result<std::sync::MutexGuard<'_, Arvore>, HeraclitusError> {
        self.arvore
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("árvore envenenada".into()))
    }

    /// Guarda já a árvore, em vez de esperar pelo fio de fundo.
    pub fn guardar_a_arvore(&self) -> Result<(), HeraclitusError> {
        guardar(&self.state, &self.arvore)
    }

    /// Acrescenta à árvore até `max` registos que já estão no log e devolve
    /// quantos ainda faltam. Só tem trabalho numa base que ainda não a tinha.
    pub fn adiantar_arvore(&self, max: usize) -> Result<u64, HeraclitusError> {
        let mut feitos = 0;
        loop {
            let (de, head) = {
                let state = self.lock_state()?;
                (self.arvore()?.proximo_lsn(), state.next_lsn)
            };
            let falta = head.saturating_sub(de);
            if falta == 0 || feitos >= max {
                return Ok(falta);
            }
            let (hashes, _) = self.varrer(de, head, PASSO.min(max - feitos), |lsn, hlc, p| {
                persisted_hasher(lsn, hlc, p)
            })?;
            feitos += hashes.len();
            let mut arvore = self.arvore()?;
            for (lsn, hash) in &hashes {
                if arvore.proximo_lsn() == *lsn {
                    arvore.acrescentar(*lsn, hash);
                }
            }
            if arvore.proximo_lsn() == de {
                // Avariada: `estado` diz porquê a quem pedir uma prova.
                return Ok(falta);
            }
        }
    }

    /// Relê o log inteiro e corrige no ficheiro da árvore os nós que não são os
    /// dele. Devolve quantos eram. Um erro quer dizer que são os registos que
    /// mudaram, ou que não se lêem: nesse caso a árvore fica como estava.
    pub fn reparar_a_arvore(&self) -> Result<u64, HeraclitusError> {
        let mut picos = crate::v6::arvore::Picos::default();
        let mut trocas = Vec::new();
        let mut proximo = self.arvore()?.base();
        loop {
            // Sem a tranca do log não há gravações novas entre a última leitura e
            // a correcção.
            let state = self.lock_state()?;
            let mut arvore = self.arvore()?;
            if proximo == arvore.proximo_lsn() {
                if !arvore.corrigir(&picos, &trocas)? {
                    return Err(corrupt(
                        "árvore de histórico",
                        "os registros que estão no log não são os que foram gravados",
                    ));
                }
                let n = trocas.len() as u64;
                if n > 0 {
                    tracing::warn!(
                        nos = n,
                        "nós estragados da árvore de histórico, refeitos do log"
                    );
                }
                return Ok(n);
            }
            let ate = arvore.proximo_lsn();
            drop((arvore, state));
            let (hashes, _) = self.varrer(proximo, ate, PASSO, |lsn, hlc, p| {
                persisted_hasher(lsn, hlc, p)
            })?;
            let arvore = self.arvore()?;
            for (lsn, hash) in &hashes {
                if *lsn != proximo {
                    return Err(corrupt("árvore de histórico", "faltam registros no log"));
                }
                arvore.comparar_nos(&mut picos, hash, &mut trocas)?;
                proximo += 1;
            }
            if hashes.is_empty() {
                return Err(corrupt("árvore de histórico", "faltam registros no log"));
            }
        }
    }

    /// Há nós da árvore por refazer, numa base grande demais para o fazer na hora.
    pub fn arvore_por_reparar(&self) -> bool {
        self.arvore.lock().is_ok_and(|a| a.estragada())
    }

    /// Faz `f` com a árvore; se ela tiver nós estragados, refá-los e repete.
    fn com_a_arvore<T>(
        &self,
        f: impl Fn(&Arvore) -> Result<T, HeraclitusError>,
    ) -> Result<T, HeraclitusError> {
        {
            let arvore = self.arvore()?;
            let r = f(&arvore);
            if r.is_ok() || !arvore.estragada() {
                return r;
            }
            if arvore.tamanho() > REPARAR_NA_HORA {
                return Err(HeraclitusError::NotReady(
                    "a árvore de histórico está a ser reparada".into(),
                ));
            }
        }
        self.reparar_a_arvore()?;
        f(&*self.arvore()?)
    }

    /// O estado que se pode assinar: tudo o que já está confirmado no disco.
    pub fn estado_duravel(&self) -> Result<Estado, HeraclitusError> {
        let duravel = self.lock_state()?.duravel;
        self.com_a_arvore(|arvore| {
            if arvore.proximo_lsn() < duravel {
                arvore.raiz(0)?;
                return Err(HeraclitusError::NotReady(format!(
                    "a árvore de histórico ainda está a ser construída: {} de {duravel} registros",
                    arvore.proximo_lsn()
                )));
            }
            let tamanho = duravel - arvore.base();
            Ok(Estado {
                base: arvore.base(),
                tamanho,
                raiz: arvore.raiz(tamanho)?,
            })
        })
    }

    /// A raiz quando o log tinha `n` registos.
    pub fn raiz_com(&self, n: u64) -> Result<Hash, HeraclitusError> {
        self.com_a_arvore(|a| a.raiz(n))
    }

    /// A prova de que o estado com `n` registos continua o que tinha `m`.
    pub fn prova_de_consistencia(&self, m: u64, n: u64) -> Result<Vec<Hash>, HeraclitusError> {
        self.com_a_arvore(|a| a.consistencia(m, n))
    }

    /// Lê e prova os registos pedidos contra `estado`. Relê-os do disco: a prova
    /// é do que lá está agora, e não do que se escreveu.
    pub fn provar(&self, lsns: &[Lsn], estado: &Estado) -> Result<Vec<Provado>, HeraclitusError> {
        lsns.iter()
            .map(|&lsn| {
                let registo = self
                    .registo_persistido(lsn)?
                    .ok_or_else(|| HeraclitusError::Query(format!("o LSN {lsn} não existe")))?;
                let indice = lsn.checked_sub(estado.base).ok_or_else(|| {
                    HeraclitusError::Query(format!("o LSN {lsn} é anterior à árvore"))
                })?;
                let hash = registo.folha();
                // Se a folha está certa e o registo não é o dela, mudou o registo.
                let caminho = self.com_a_arvore(|a| {
                    let caminho = a.inclusao(indice, estado.tamanho)?;
                    if !a.confere(lsn, &hash)? {
                        return Err(corrupt(
                            "árvore de histórico",
                            format!("o registro {lsn} não é o que foi gravado"),
                        ));
                    }
                    Ok(caminho)
                })?;
                Ok(Provado { registo, caminho })
            })
            .collect()
    }

    /// O hash canónico do registo `lsn`: o que lá está, ou o que lá esteve.
    pub fn folha(&self, lsn: Lsn) -> Result<Option<Hash>, HeraclitusError> {
        Ok(self.registo_persistido(lsn)?.map(|r| r.folha()))
    }

    /// Relê até `max` registos a seguir aos que `p` já leu e compara-os com a
    /// árvore. Devolve quantos leu. É a conferência do vigia.
    pub fn conferir_com_a_arvore(
        &self,
        p: &mut Passagem,
        max: usize,
    ) -> Result<usize, HeraclitusError> {
        let ate = self.arvore()?.proximo_lsn();
        let (hashes, _) = self.varrer(p.proximo, ate, max, |lsn, hlc, p| {
            Ok((
                persisted_hasher(lsn, hlc, p)?,
                crate::casca::Casca::ler(p).is_some(),
            ))
        })?;
        let arvore = self.arvore()?;
        for (lsn, (hash, casca)) in &hashes {
            if *casca {
                p.cascas.push(*lsn);
            }
            let folha = arvore.confere(*lsn, hash)?;
            if !folha {
                p.trocados.push(*lsn);
            }
            p.inteira &= folha;
            if p.inteira {
                p.nos_estragados |= !arvore.conferir_nos(&mut p.picos, hash)?;
            }
            p.proximo = lsn + 1;
        }
        Ok(hashes.len())
    }

    /// O primeiro LSN a seguir ao segmento que tem `lsn`.
    pub fn fim_do_segmento(&self, lsn: Lsn) -> Result<Lsn, HeraclitusError> {
        let state = self.lock_state()?;
        let segmento = state.manifest.segments_for_lsn_range(lsn, lsn);
        let fim = segmento
            .into_iter()
            .map(|d| d.first_lsn.saturating_add(d.record_count))
            .find(|fim| *fim > lsn);
        Ok(fim.unwrap_or(state.next_lsn))
    }

    /// O registo `lsn` nos bytes canónicos em que foi gravado.
    pub fn registo_persistido(
        &self,
        lsn: Lsn,
    ) -> Result<Option<RegistoPersistido>, HeraclitusError> {
        let (mut v, _) = self.varrer(lsn, lsn.saturating_add(1), 1, |lsn, hlc, payload| {
            if let Some(casca) = crate::casca::Casca::ler(payload) {
                return Ok(RegistoPersistido {
                    lsn,
                    canonico: Vec::new(),
                    descartado: Some(casca.folha),
                    abertura: None,
                });
            }
            let d =
                crate::decode_episode_payload_with_meta(crate::format::FORMAT_VERSION, payload)?;
            Ok(RegistoPersistido {
                lsn,
                canonico: bytes_canonicos(lsn, hlc, d.opaque_meta, &d.episode),
                descartado: None,
                abertura: crate::abrir_compromisso(&d.episode, self.keystore.as_deref())?,
            })
        })?;
        Ok(v.pop().map(|(_, r)| r))
    }
}

pub(crate) fn bytes_canonicos(
    lsn: Lsn,
    record_hlc: u64,
    opaque_meta: [u8; 16],
    episode: &Episode,
) -> Vec<u8> {
    crate::v6::canonical_record_bytes(&crate::v6::CanonicalRecordV1 {
        lsn,
        record_hlc,
        opaque_meta,
        episode,
    })
}

fn hash_canonico(bytes: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(crate::v6::DOMAIN_CANONICAL_RECORD);
    h.update(bytes);
    *h.finalize().as_bytes()
}
