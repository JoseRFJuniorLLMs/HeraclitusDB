//! O vigia: relê a base aos poucos e avisa se o disco mudou.
//!
//! Uma avaria num registo antigo só se descobria no dia em que alguém o pedisse.
//! O vigia percorre a base inteira a ritmo limitado, confere cada registo com a
//! árvore de histórico, e no fim de cada passagem refaz a raiz a partir do que
//! leu. Uma falha vai para o log do processo, para as métricas e, uma vez, para a
//! própria base.
//!
//! Lê pelo sistema de ficheiros: um bloco que o sistema operativo ainda tenha em
//! memória só é lido do disco quando sair de lá.

use crate::engine::Engine;
use heraclitus_core::{Lsn, StorageFormat};
use heraclitus_log::v6::{Passagem, V6Log};
use serde::Serialize;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Registos por leitura. Um segmento por empacotar lê-se desde o início de cada
/// vez, por isso pedaços pequenos sairiam caros.
const PEDACO: usize = 10_000;
/// Quantas falhas diferentes se gravam na base por arranque.
const MAX_GRAVADAS: usize = 100;
/// De quanto em quanto tempo se vê se a árvore de histórico está por refazer.
const OLHAR_PELA_ARVORE: Duration = Duration::from_secs(60);

/// O que o vigia viu desde o arranque.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Resumo {
    pub enabled: bool,
    /// Passagens completas pela base.
    pub passes: u64,
    /// Registos relidos.
    pub records: u64,
    /// Até onde vai a passagem em curso.
    pub position: Lsn,
    /// Falhas diferentes encontradas. Tem de ser zero.
    pub failures: u64,
    pub last_failure: Option<String>,
    /// Segmentos refeitos.
    pub repairs: u64,
    /// Fim da última passagem, em milissegundos desde 1970.
    pub last_pass_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub struct Vigia {
    resumo: Mutex<Resumo>,
    vistas: Mutex<std::collections::BTreeSet<(Lsn, Lsn)>>,
}

/// Enquanto viver, o vigia corre; ao cair, pára.
pub struct Ronda {
    parar: Option<Sender<()>>,
    fio: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Ronda {
    fn drop(&mut self) {
        self.parar.take();
        if let Some(f) = self.fio.take() {
            let _ = f.join();
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Ritmo {
    pub intervalo: Duration,
    pub por_segundo: u64,
    /// Refazer o que estiver estragado, se houver de onde.
    pub reparar: bool,
}

impl Vigia {
    pub fn resumo(&self) -> Resumo {
        self.resumo
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn mudar(&self, f: impl FnOnce(&mut Resumo)) {
        f(&mut self.resumo.lock().unwrap_or_else(|e| e.into_inner()));
    }

    pub fn prometheus(&self) -> String {
        let r = self.resumo();
        format!(
            "heraclitus_scrub_passes_total {}\n\
             heraclitus_scrub_records_total {}\n\
             heraclitus_scrub_failures {}\n\
             heraclitus_scrub_repairs_total {}\n\
             heraclitus_scrub_last_pass_timestamp_seconds {}\n",
            r.passes,
            r.records,
            r.failures,
            r.repairs,
            r.last_pass_ms.unwrap_or(0) / 1000,
        )
    }

    /// Uma falha em `[de, ate)`. Repete-se no log do processo a cada passagem; na
    /// base grava-se uma vez.
    fn falha(&self, engine: &Engine, de: Lsn, ate: Lsn, motivo: &str) {
        tracing::error!(
            from = de,
            to = ate,
            motivo,
            "o vigia encontrou uma falha de integridade"
        );
        let nova = {
            let mut v = self.vistas.lock().unwrap_or_else(|e| e.into_inner());
            v.len() < MAX_GRAVADAS && v.insert((de, ate))
        };
        self.mudar(|r| {
            r.failures += u64::from(nova);
            r.last_failure = Some(format!("[{de}, {ate}): {motivo}"));
        });
        if nova {
            engine.avisar_integridade(de, ate, false, motivo);
        }
    }

    /// Tenta refazer o segmento onde está `lsn`. `true` se ficou bom.
    fn reparar(&self, engine: &Engine, lsn: Lsn) -> bool {
        match engine.reparar(lsn) {
            Ok(Some(r)) => {
                let motivo = format!(
                    "segmento {} refeito; {} registros vieram de outra cópia",
                    r.segmento, r.trazidos
                );
                tracing::warn!(from = r.de, to = r.ate, motivo, "o vigia reparou a base");
                self.mudar(|s| s.repairs += 1);
                engine.avisar_integridade(r.de, r.ate, true, &motivo);
                true
            }
            Ok(None) => false,
            Err(erro) => {
                tracing::error!(lsn, %erro, "não se conseguiu reparar o segmento");
                false
            }
        }
    }
}

/// Lança o fio do vigia. Com `ritmo` vazio só trata da árvore: acaba de a construir
/// numa base que ainda não a tinha, e refá-la se o disco a estragar.
pub fn lancar(engine: &Arc<Engine>, ritmo: Option<Ritmo>) -> Option<Ronda> {
    if engine.log.format() != StorageFormat::V6 {
        return None;
    }
    let log = engine.log.v6_arc()?;
    engine.vigia().mudar(|r| r.enabled = ritmo.is_some());
    let engine = engine.clone();
    let (parar, ordem) = std::sync::mpsc::channel();
    let fio = std::thread::Builder::new()
        .name("heraclitus-scrub".into())
        .spawn(move || {
            if !construir_arvore(&log, &ordem) {
                return;
            }
            loop {
                let inicio = Instant::now();
                if ritmo.is_some_and(|r| !passagem(&engine, &log, r, &ordem)) {
                    return;
                }
                // Entre passagens, olha pela árvore: quem pediu uma prova a uma base
                // grande com a árvore estragada está à espera de que se refaça.
                loop {
                    if log.arvore_por_reparar() {
                        reparar(&log);
                    }
                    let falta = ritmo.map_or(OLHAR_PELA_ARVORE, |r| {
                        r.intervalo.saturating_sub(inicio.elapsed())
                    });
                    if !esperar(&ordem, falta.min(OLHAR_PELA_ARVORE)) {
                        return;
                    }
                    if ritmo.is_some_and(|r| inicio.elapsed() >= r.intervalo) {
                        break;
                    }
                }
            }
        })
        .map_err(|e| tracing::error!(error = %e, "o vigia não arrancou"))
        .ok()?;
    Some(Ronda {
        parar: Some(parar),
        fio: Some(fio),
    })
}

/// `false`: mandaram parar.
fn esperar(ordem: &Receiver<()>, quanto: Duration) -> bool {
    ordem.recv_timeout(quanto) == Err(RecvTimeoutError::Timeout)
}

fn reparar(log: &V6Log) {
    if let Err(e) = log.reparar_a_arvore() {
        tracing::error!(error = %e, "a árvore de histórico não se pôde refazer do log");
    }
}

fn construir_arvore(log: &V6Log, ordem: &Receiver<()>) -> bool {
    let mut antes = u64::MAX;
    loop {
        match log.adiantar_arvore(50_000) {
            Ok(0) => return true,
            Ok(falta) if falta < antes => {
                if antes == u64::MAX || antes / 1_000_000 != falta / 1_000_000 {
                    tracing::info!(falta, "a construir a árvore de histórico");
                }
                antes = falta;
            }
            // Não avança: está avariada, e quem pedir uma prova lê o porquê.
            Ok(falta) => {
                tracing::error!(falta, "a árvore de histórico não avança");
                return true;
            }
            Err(e) => {
                tracing::error!(error = %e, "não foi possível construir a árvore de histórico");
                return true;
            }
        }
        if !esperar(ordem, Duration::from_millis(20)) {
            return false;
        }
    }
}

/// Uma volta à base. `false`: mandaram parar.
fn passagem(engine: &Engine, log: &V6Log, ritmo: Ritmo, ordem: &Receiver<()>) -> bool {
    let vigia = engine.vigia();
    let estado = match log.estado_duravel() {
        Ok(e) => e,
        Err(e) => {
            // Uma árvore que não responde é, ela mesma, o que há a dizer.
            vigia.falha(engine, 0, 0, &e.to_string());
            return true;
        }
    };
    let fim = estado.base + estado.tamanho;
    let mut p = Passagem::nova(estado.base);
    let mut pedaco = PEDACO;
    // Até onde já se tentou reparar: cada segmento uma vez por volta.
    let mut tentado = 0;
    while p.proximo() < fim {
        let (de, inicio) = (p.proximo(), Instant::now());
        let max = pedaco.min((fim - de) as usize);
        let lidos = match log.conferir_com_a_arvore(&mut p, max) {
            Ok(0) => {
                vigia.falha(engine, de, fim, "faltam registros no disco");
                break;
            }
            Ok(n) => n,
            // Parte o pedaço até chegar ao primeiro registo que não se lê.
            Err(_) if max > 1 => {
                pedaco = max / 2;
                max
            }
            // Daí para a frente o segmento não se consegue seguir.
            Err(e) => {
                let ate = log.fim_do_segmento(de).unwrap_or(de + 1).min(fim);
                vigia.falha(engine, de, ate, &e.to_string());
                if ritmo.reparar && de >= tentado {
                    tentado = ate;
                    if vigia.reparar(engine, de) {
                        pedaco = PEDACO;
                        continue;
                    }
                }
                p.saltar(ate - de);
                pedaco = PEDACO;
                1
            }
        };
        for lsn in p.trocados() {
            vigia.falha(
                engine,
                lsn,
                lsn + 1,
                "o registro não confere com a árvore de histórico",
            );
            if ritmo.reparar && lsn >= tentado {
                tentado = log.fim_do_segmento(lsn).unwrap_or(lsn + 1);
                vigia.reparar(engine, lsn);
            }
        }
        // Uma casca não mexe em raiz nenhuma: só o log diz se foi mandada fazer.
        for lsn in p.cascas() {
            if !engine.descartado(lsn) {
                vigia.falha(
                    engine,
                    lsn,
                    lsn + 1,
                    "o conteúdo do registro foi retirado sem uma ordem da retenção",
                );
                if ritmo.reparar && lsn >= tentado {
                    tentado = log.fim_do_segmento(lsn).unwrap_or(lsn + 1);
                    vigia.reparar(engine, lsn);
                }
            }
        }
        vigia.mudar(|r| {
            r.records += lidos as u64;
            r.position = p.proximo();
        });
        let devido = Duration::from_secs_f64(lidos as f64 / ritmo.por_segundo.max(1) as f64);
        if !esperar(ordem, devido.saturating_sub(inicio.elapsed())) {
            return false;
        }
    }
    if p.nos_estragados() || p.raiz().is_some_and(|raiz| raiz != estado.raiz) {
        vigia.falha(
            engine,
            estado.base,
            fim,
            "os registros estão certos, mas o arquivo da árvore de histórico não",
        );
        reparar(log);
    }
    vigia.mudar(|r| {
        r.passes += 1;
        r.last_pass_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis() as u64);
    });
    true
}

#[cfg(test)]
const DEPRESSA: Ritmo = Ritmo {
    intervalo: Duration::from_secs(3600),
    por_segundo: u64::MAX,
    reparar: true,
};

/// Uma volta inteira, já, para os testes.
#[cfg(test)]
pub(crate) fn uma_volta(engine: &Engine, reparar: bool) {
    let ritmo = Ritmo {
        reparar,
        ..DEPRESSA
    };
    let (_vivo, ordem) = std::sync::mpsc::channel();
    let log = engine.log.v6_arc().expect("v6");
    assert!(passagem(engine, &log, ritmo, &ordem));
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind, HeraclitusConfig};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::Path;

    fn abrir(dir: &Path) -> Arc<Engine> {
        let cfg = HeraclitusConfig {
            data_dir: dir.into(),
            ..Default::default()
        };
        Arc::new(Engine::open(&cfg).unwrap())
    }

    fn encher(engine: &Engine, n: usize) {
        for i in 0..n {
            let texto = format!("conteúdo fictício número {i}");
            let e = Episode::new("a", EventKind::Observation, texto.into_bytes());
            engine.append(e).unwrap();
        }
    }

    fn uma_volta(engine: &Engine) {
        super::uma_volta(engine, true);
    }

    fn trocar(ficheiro: &Path, onde: impl Fn(&[u8]) -> usize) {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(ficheiro)
            .unwrap();
        let mut b = Vec::new();
        f.read_to_end(&mut b).unwrap();
        let i = onde(&b);
        f.seek(SeekFrom::Start(i as u64)).unwrap();
        f.write_all(&[b[i] ^ 1]).unwrap();
    }

    fn avisos(engine: &Engine) -> usize {
        let v = engine.log.scan(0, engine.log.head()).unwrap_or_default();
        let e_aviso = |k: &EventKind| matches!(k, EventKind::Custom(k) if k == "IntegrityAlert");
        v.iter().filter(|(_, e)| e_aviso(&e.kind)).count()
    }

    #[test]
    fn base_sa_da_a_volta_sem_avisos() {
        let dir = tempfile::tempdir().unwrap();
        let engine = abrir(dir.path());
        uma_volta(&engine);
        encher(&engine, 25);
        uma_volta(&engine);
        let r = engine.vigia().resumo();
        assert_eq!((r.passes, r.records, r.failures), (2, 25, 0), "{r:?}");
        assert_eq!(r.position, 25);
        assert_eq!(avisos(&engine), 0);
    }

    #[test]
    fn um_byte_trocado_no_disco_e_descoberto() {
        let dir = tempfile::tempdir().unwrap();
        let engine = abrir(dir.path());
        encher(&engine, 25);
        let log = engine.log.v6_arc().unwrap();
        log.selar_se_mais_antigo(Duration::ZERO).unwrap().unwrap();
        let alvo = "número 13".as_bytes();
        let segmento = std::fs::read_dir(dir.path().join("log"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .chain(
                std::fs::read_dir(dir.path().join("log/segments"))
                    .into_iter()
                    .flatten()
                    .map(|e| e.unwrap().path()),
            )
            // Em Windows a trava não se lê enquanto a base está aberta.
            .filter(|p| p.is_file() && !p.ends_with(".heraclitus.lock"))
            .find(|p| std::fs::read(p).unwrap().windows(10).any(|w| w == alvo))
            .expect("o segmento");
        trocar(&segmento, |b| {
            b.windows(10).position(|w| w == alvo).unwrap() + 9
        });
        uma_volta(&engine);
        uma_volta(&engine);
        let r = engine.vigia().resumo();
        assert_eq!(r.failures, 1, "{r:?}");
        // Diz onde começa, e o que vem depois do segmento continua conferido.
        assert!(r.last_failure.unwrap().starts_with("[13, 25)"));
        assert_eq!(r.position, 26);
        let ultimo = engine.log.read(25).unwrap().unwrap();
        assert!(matches!(ultimo.1.kind, EventKind::Custom(k) if k == "IntegrityAlert"));
        assert_eq!(engine.log.head(), 26, "um aviso só, e não um por volta");
        assert!(engine
            .prometheus_metrics()
            .unwrap()
            .contains("heraclitus_scrub_failures 1"));
    }

    /// Quem mexe no disco pode trocar um registo por uma casca sem mudar raiz nenhuma.
    #[test]
    fn um_descarte_sem_ordem_e_um_alarme() {
        let dir = tempfile::tempdir().unwrap();
        let engine = abrir(dir.path());
        encher(&engine, 25);
        let log = engine.log.v6_arc().unwrap();
        log.descartar(&vec![(3, 5)].try_into().unwrap()).unwrap();
        uma_volta(&engine);
        let r = engine.vigia().resumo();
        assert_eq!(r.failures, 2, "{r:?}");
        assert!(r.last_failure.unwrap().contains("sem uma ordem"));
    }

    #[test]
    fn a_arvore_estragada_tambem_e_descoberta() {
        let dir = tempfile::tempdir().unwrap();
        let engine = abrir(dir.path());
        encher(&engine, 25);
        drop(engine);
        let engine = abrir(dir.path());
        // Depois do cabeçalho vêm as folhas 0 e 1, e o nó por cima delas.
        trocar(&dir.path().join("log/tree.hrkt"), |_| 64 + 2 * 32);
        uma_volta(&engine);
        let r = engine.vigia().resumo();
        assert_eq!(r.failures, 1);
        assert!(r.last_failure.unwrap().contains("o arquivo da árvore"));
        // E refaz-se do log: a volta seguinte já não acha nada, nem num arranque novo.
        drop(engine);
        let engine = abrir(dir.path());
        uma_volta(&engine);
        assert_eq!(engine.vigia().resumo().failures, 0);
    }

    #[test]
    fn o_fio_corre_e_para_quando_o_largam() {
        let dir = tempfile::tempdir().unwrap();
        let engine = abrir(dir.path());
        encher(&engine, 5);
        let ronda = lancar(&engine, Some(DEPRESSA)).unwrap();
        let ate = Instant::now() + Duration::from_secs(10);
        while engine.vigia().resumo().passes == 0 && Instant::now() < ate {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(engine.vigia().resumo().passes, 1);
        drop(ronda);
        assert_eq!(Arc::strong_count(&engine), 1);
    }
}
