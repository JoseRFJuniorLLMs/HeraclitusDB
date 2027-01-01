//! O laço que leva registos da base para o destino.
//!
//! Só se avança depois de o destino confirmar, e a posição fica do lado dele (no
//! PostgreSQL, na mesma transação) ou num ficheiro. Uma falha pode fazer repetir uma
//! entrega; nunca salta nenhuma, e a ordem é a do log.

use crate::aviso::Aviso;
use crate::registo::{Filtro, Marca, Registo, CONSULTA};
use heraclitus_client::{Client, Servidor};
use serde::Serialize;
use serde_json::value::RawValue;
use std::future::Future;
use std::time::{Duration, Instant};

/// Bytes por lote, mais ou menos.
const MAX_BYTES: usize = 8 << 20;
/// Quanto se espera por mais um registo antes de fechar um lote.
const JUNTAR: Duration = Duration::from_millis(5);
/// De quantos em quantos registos que não interessam se guarda a posição, e de
/// quanto em quanto tempo.
const SALTADOS: usize = 5_000;
const GUARDAR: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum Falha {
    /// Passa: volta-se a tentar, daqui a tanto tempo se o destino o disser.
    Passageira(String, Option<Duration>),
    /// O destino diz que não a estes registos.
    Recusado(String),
    /// Continuar estragava alguma coisa. Precisa de alguém.
    Fatal(String),
}

pub fn passa(m: impl Into<String>) -> Falha {
    Falha::Passageira(m.into(), None)
}

/// O que se entrega de uma vez.
#[derive(Debug, Serialize)]
pub struct Lote<'a> {
    pub database: &'a str,
    /// Nunca vem vazio, a não ser só para avançar a posição.
    pub records: &'a [Registo],
    /// O pacote de evidência destes registos, para o `heraclitus-verify`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Box<RawValue>>,
}

/// Para onde vão os registos.
pub trait Destino {
    /// Até onde já foi entregue.
    fn ultima(&mut self) -> impl Future<Output = Result<Option<Marca>, Falha>> + Send;

    /// `Ok` é o destino ter confirmado o lote, e a posição ter ficado em `ate`.
    fn entregar(
        &mut self,
        lote: &Lote<'_>,
        ate: &Marca,
    ) -> impl Future<Output = Result<(), Falha>> + Send;

    /// Põe de parte um registo que o destino não aceita, e avança.
    fn recusar(
        &mut self,
        registo: &Registo,
        motivo: &str,
        ate: &Marca,
    ) -> impl Future<Output = Result<(), Falha>> + Send;
}

#[derive(Debug, Clone, clap::Args)]
pub struct Opcoes {
    #[command(flatten)]
    pub filtro: Filtro,
    /// Registos por entrega, no máximo.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub batch: u32,
    /// Onde começar da primeira vez: um LSN, ou `now` para só entregar o que se gravar
    /// daqui em diante. Depois disso retoma-se sempre onde se parou.
    #[arg(long, default_value = "0")]
    pub from: String,
    /// Ao fim de tantas recusas do mesmo registo, põe-no de parte e segue. Sem isto,
    /// espera: nada passa à frente de um registo que não foi entregue.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    pub park_after: Option<u32>,
}

/// Espera crescente entre tentativas, até meio minuto.
#[derive(Default)]
struct Espera(u32);

impl Espera {
    async fn dormir(&mut self, pedido: Option<Duration>) {
        let nossa = Duration::from_millis(250 << self.0.min(7)).min(Duration::from_secs(30));
        self.0 += 1;
        let pedido = pedido.unwrap_or_default().min(Duration::from_secs(3600));
        tokio::time::sleep(nossa.max(pedido)).await;
    }
}

/// A base, como está na chave pública dela.
async fn nome_da_base(c: &mut Client) -> Result<String, Falha> {
    let r = c.signed_state(0).await.map_err(|s| passa(s.message()))?;
    let j: serde_json::Value = serde_json::from_str(&r).map_err(|e| passa(e.to_string()))?;
    let nome = j["state"].as_str().and_then(|n| n.lines().next());
    nome.map(str::to_string)
        .ok_or_else(|| passa("o servidor não disse que base é"))
}

pub struct Entrega<'a, D> {
    pub servidor: &'a Servidor,
    pub destino: D,
    pub opcoes: Opcoes,
    /// Juntar a cada lote o pacote de evidência. Pedi-lo é uma consulta, que o servidor
    /// pode auditar: essas não se entregam, ou cada entrega dava origem a outra.
    pub provas: bool,
    pub aviso: Aviso,
}

impl<D: Destino> Entrega<'_, D> {
    /// Corre até precisar de alguém. Devolve porquê.
    pub async fn correr(&mut self) -> String {
        let mut espera = Espera::default();
        loop {
            let antes = Instant::now();
            match self.sessao().await {
                Falha::Fatal(m) | Falha::Recusado(m) => {
                    self.aviso.parou(&m).await;
                    return m;
                }
                Falha::Passageira(m, quando) => {
                    if antes.elapsed() > Duration::from_secs(60) {
                        espera = Espera::default();
                    }
                    tracing::warn!(motivo = %m, "a ligação falhou; tenta-se outra vez");
                    self.aviso.falhou(&m).await;
                    espera.dormir(quando).await;
                }
            }
        }
    }

    /// Uma ligação à base, até falhar.
    async fn sessao(&mut self) -> Falha {
        match self.uma_sessao().await {
            Ok(nunca) => match nunca {},
            Err(f) => f,
        }
    }

    async fn uma_sessao(&mut self) -> Result<std::convert::Infallible, Falha> {
        let mut c = self.servidor.ligar().await.map_err(passa)?;
        let base = nome_da_base(&mut c).await?;
        // O LSN que o próximo registo vai ter.
        let proximo = c.snapshot().await.map_err(|s| passa(s.message()))?;
        let mut ultima = self.destino.ultima().await?;
        if ultima.is_none() {
            let inicio = match &*self.opcoes.from {
                "now" => proximo,
                n => n.parse().ok().filter(|n| *n <= proximo).ok_or_else(|| {
                    Falha::Fatal(format!("--from {n}: a base só vai no {proximo}"))
                })?,
            };
            // Fica já guardado: se cair antes da primeira entrega, volta a este ponto.
            if inicio > 0 {
                let marca = Marca {
                    database: base.clone(),
                    lsn: inicio - 1,
                    event_id: String::new(),
                };
                self.guardar(&base, &marca).await?;
                ultima = Some(marca);
            }
        }
        let inicio = match &ultima {
            None => 0,
            Some(m) if m.database != base => {
                return Err(Falha::Fatal(format!(
                    "este destino já recebeu registros da base {}, e o servidor é a {base}",
                    m.database
                )))
            }
            Some(m) if m.lsn >= proximo => {
                return Err(Falha::Fatal(format!(
                    "já se entregou até ao LSN {}, e a base só tem {proximo} registros: foi \
                     restaurada de uma cópia mais antiga? O destino tem registros que ela já não tem",
                    m.lsn
                )))
            }
            Some(m) if m.event_id.is_empty() => m.lsn + 1,
            // O último entregue vem outra vez, só para ver se ainda é o mesmo.
            Some(m) => m.lsn,
        };
        let mut fio = c
            .subscribe_durable(inicio)
            .await
            .map_err(|s| passa(s.message()))?;
        if let Some(m) = ultima.filter(|m| !m.event_id.is_empty()) {
            let r = Self::receber(&mut fio).await?;
            if r.lsn != m.lsn {
                return Err(Falha::Fatal(format!(
                    "esta credencial deixou de ver o último registro entregue, o do LSN {}: não se \
                     consegue saber se a base ainda é a mesma",
                    m.lsn
                )));
            }
            if r.event_id != m.event_id {
                return Err(Falha::Fatal(format!(
                    "o registro do LSN {} já não é o que se entregou: a base foi restaurada ou \
                     refeita. O destino tem registros que ela já não tem",
                    m.lsn
                )));
            }
        }
        tracing::info!(%base, desde = inicio, "a entregar");
        // Passou por registos que não interessam, e a posição ainda não foi guardada.
        let mut por_guardar: Option<(Marca, usize)> = None;
        let mut guardado = Instant::now();
        // Uma falha a meio de um lote: entrega-se primeiro o que já se leu.
        let mut depois: Option<Falha> = None;
        loop {
            if let Some(f) = depois.take() {
                return Err(f);
            }
            let cheio = por_guardar.as_ref().is_some_and(|(_, n)| *n >= SALTADOS);
            let falta = match cheio {
                true => Duration::ZERO,
                false => GUARDAR.saturating_sub(guardado.elapsed()),
            };
            let Ok(primeiro) = tokio::time::timeout(falta, Self::receber(&mut fio)).await else {
                match por_guardar.take() {
                    Some((ate, _)) => self.guardar(&base, &ate).await?,
                    // Nada para entregar, e a ligação está boa.
                    None => self.aviso.correu(0).await,
                }
                guardado = Instant::now();
                continue;
            };
            let primeiro = primeiro?;
            let mut peso = primeiro.peso();
            let mut lidos = vec![primeiro];
            while lidos.len() < self.opcoes.batch as usize && peso < MAX_BYTES {
                match tokio::time::timeout(JUNTAR, Self::receber(&mut fio)).await {
                    Err(_) => break,
                    Ok(Err(f)) => {
                        depois = Some(f);
                        break;
                    }
                    Ok(Ok(r)) => {
                        peso += r.peso();
                        lidos.push(r);
                    }
                }
            }
            let Some(ate) = lidos.last().map(|r| r.marca(&base)) else {
                continue;
            };
            let n = lidos.len();
            lidos.retain(|r| self.opcoes.filtro.serve(r) && !(self.provas && r.kind == CONSULTA));
            if lidos.is_empty() {
                por_guardar = Some((ate, por_guardar.map_or(0, |(_, antes)| antes) + n));
                continue;
            }
            por_guardar = None;
            self.entregar(&mut c, &base, &lidos, &ate).await?;
            guardado = Instant::now();
        }
    }

    async fn receber(
        fio: &mut heraclitus_client::tonic::Streaming<heraclitus_client::EventMessage>,
    ) -> Result<Registo, Falha> {
        match fio.message().await {
            Ok(Some(m)) => Registo::ler(&m.episode_json)
                .map_err(|e| Falha::Fatal(format!("o servidor mandou um registro ilegível: {e}"))),
            Ok(None) => Err(passa("o servidor fechou a ligação")),
            Err(s) => Err(passa(s.message())),
        }
    }

    /// Avança a posição sem entregar nada: os registos não interessavam.
    async fn guardar(&mut self, base: &str, ate: &Marca) -> Result<(), Falha> {
        let nada = Lote {
            database: base,
            records: &[],
            evidence: None,
        };
        self.insistir(&nada, ate).await
    }

    /// Só volta com o lote confirmado, ou com uma falha que não é do destino.
    async fn entregar(
        &mut self,
        c: &mut Client,
        base: &str,
        registos: &[Registo],
        ate: &Marca,
    ) -> Result<(), Falha> {
        let lote = self.lote(c, base, registos).await?;
        match self.insistir(&lote, ate).await {
            Err(Falha::Recusado(m)) if registos.len() > 1 => {
                tracing::warn!(motivo = %m, "o destino recusou o lote; vai um a um");
            }
            Err(Falha::Recusado(m)) => return self.recusado(&lote, m, ate).await,
            r => return r,
        }
        for r in registos {
            let lote = self.lote(c, base, std::slice::from_ref(r)).await?;
            let marca = r.marca(base);
            match self.insistir(&lote, &marca).await {
                Err(Falha::Recusado(m)) => self.recusado(&lote, m, &marca).await?,
                r => r?,
            }
        }
        if registos.last().is_some_and(|r| r.lsn != ate.lsn) {
            self.guardar(base, ate).await?;
        }
        Ok(())
    }

    async fn lote<'b>(
        &self,
        c: &mut Client,
        base: &'b str,
        registos: &'b [Registo],
    ) -> Result<Lote<'b>, Falha> {
        let evidence = if self.provas {
            let lsns: Vec<u64> = registos.iter().map(|r| r.lsn).collect();
            let p = c.prove(&lsns).await.map_err(|s| passa(s.message()))?;
            Some(RawValue::from_string(p).map_err(|e| passa(e.to_string()))?)
        } else {
            None
        };
        Ok(Lote {
            database: base,
            records: registos,
            evidence,
        })
    }

    /// Insiste enquanto a falha for das que passam.
    async fn insistir(&mut self, lote: &Lote<'_>, ate: &Marca) -> Result<(), Falha> {
        let mut espera = Espera::default();
        loop {
            match self.destino.entregar(lote, ate).await {
                Ok(()) => {
                    self.aviso.correu(lote.records.len()).await;
                    return Ok(());
                }
                Err(Falha::Passageira(m, quando)) => {
                    tracing::warn!(motivo = %m, lsn = ate.lsn, "o destino não confirmou; repete-se");
                    self.aviso.falhou(&m).await;
                    espera.dormir(quando).await;
                }
                Err(f) => return Err(f),
            }
        }
    }

    /// O destino disse que não a este registo.
    async fn recusado(&mut self, lote: &Lote<'_>, m: String, ate: &Marca) -> Result<(), Falha> {
        let mut motivo = m;
        let mut espera = Espera::default();
        let mut vezes = 1;
        loop {
            let [r] = lote.records else {
                return Err(passa("lote inesperado"));
            };
            if self.opcoes.park_after.is_some_and(|n| vezes >= n) {
                tracing::error!(lsn = r.lsn, motivo = %motivo, "registro posto de parte");
                self.destino.recusar(r, &motivo, ate).await?;
                self.aviso.de_parte(r.lsn, &motivo).await;
                return Ok(());
            }
            tracing::error!(
                lsn = r.lsn, motivo = %motivo, vezes,
                "o destino recusa este registro; nada passa à frente dele"
            );
            let m = format!("o destino recusa o registro do LSN {}: {motivo}", r.lsn);
            self.aviso.falhou(&m).await;
            espera.dormir(None).await;
            match self.insistir(lote, ate).await {
                Err(Falha::Recusado(m)) => motivo = m,
                r => return r,
            }
            vezes += 1;
        }
    }
}
