//! Dizer a alguém que a entrega parou, e que voltou.

use heraclitus_core::data::iso_ms_utc;
use heraclitus_http::aviso::Destino;
use std::time::{Duration, Instant};

/// De quanto em quanto tempo se escreve no diário o que se entregou.
const RESUMO: Duration = Duration::from_secs(60);

pub struct Aviso {
    /// A quem se avisa; sem isto, só no diário.
    destino: Option<Destino>,
    /// O que identifica esta entrega num aviso.
    nome: String,
    limite: Duration,
    parada_desde: Option<Instant>,
    avisado: bool,
    resumo: (Instant, usize),
}

impl Aviso {
    pub fn novo(destino: Option<Destino>, nome: String, limite: Duration) -> Self {
        Self {
            destino,
            nome,
            limite,
            parada_desde: None,
            avisado: false,
            resumo: (Instant::now(), 0),
        }
    }

    async fn mandar(&self, evento: &str, texto: String) {
        let Some(d) = &self.destino else { return };
        let agora = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let corpo = serde_json::json!({
            "event": evento,
            "severity": if evento == "recovered" { "info" } else { "critical" },
            "delivery": self.nome,
            "text": format!("Entrega do HeraclitusDB para {}: {texto}", self.nome),
            "at": iso_ms_utc(agora),
        });
        if let Err(e) = d.enviar(&corpo).await {
            tracing::error!(error = %e, evento, "o aviso não foi entregue");
        }
    }

    pub async fn falhou(&mut self, motivo: &str) {
        let desde = *self.parada_desde.get_or_insert_with(Instant::now);
        if !self.avisado && desde.elapsed() >= self.limite {
            self.avisado = true;
            let ha = desde.elapsed().as_secs();
            self.mandar("stalled", format!("parada há {ha} segundos: {motivo}"))
                .await;
        }
    }

    pub async fn correu(&mut self, registos: usize) {
        self.parada_desde = None;
        if std::mem::take(&mut self.avisado) {
            self.mandar("recovered", "voltou a entregar".into()).await;
        }
        self.resumo.1 += registos;
        if self.resumo.0.elapsed() >= RESUMO {
            if self.resumo.1 > 0 {
                let segundos = self.resumo.0.elapsed().as_secs();
                tracing::info!(registos = self.resumo.1, segundos, "entregues");
            }
            self.resumo = (Instant::now(), 0);
        }
    }

    pub async fn de_parte(&mut self, lsn: u64, motivo: &str) {
        self.parada_desde = None;
        self.avisado = false;
        self.mandar(
            "parked",
            format!("o registro do LSN {lsn} foi posto de parte: {motivo}"),
        )
        .await;
    }

    pub async fn parou(&mut self, motivo: &str) {
        self.mandar("stopped", format!("parou e precisa de alguém: {motivo}"))
            .await;
    }
}
