//! O lado HTTP: aceita, guarda na fila e responde logo.

use crate::fila::{Cheia, Fila};
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use heraclitus_proto::json::{ler_eventos, Evento};
use serde_json::{json, Value};
use std::sync::Arc;

pub struct Porta {
    pub fila: Arc<Fila>,
    /// BLAKE3 do token que se exige a quem envia.
    pub token: Option<blake3::Hash>,
    pub pseudonimos: Option<crate::envio::Pseudonimos>,
}

pub fn rotas(porta: Arc<Porta>) -> Router {
    Router::new()
        .route("/v1/events", post(receber))
        .route("/healthz", get(|| async { "ok" }))
        .route("/status", get(estado))
        .layer(DefaultBodyLimit::max(64 << 20))
        .with_state(porta)
}

fn erro(c: StatusCode, nome: &str, mensagem: impl Into<String>) -> Response {
    let corpo = json!({"error": nome, "message": mensagem.into()});
    (c, Json(corpo)).into_response()
}

impl Porta {
    /// A comparação de hashes do blake3 é em tempo constante.
    fn autorizado(&self, h: &HeaderMap) -> bool {
        let Some(esperado) = &self.token else {
            return true;
        };
        h.get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| blake3::hash(t.trim().as_bytes()) == *esperado)
    }
}

async fn estado(State(p): State<Arc<Porta>>, h: HeaderMap) -> Response {
    if !p.autorizado(&h) {
        return erro(StatusCode::UNAUTHORIZED, "unauthenticated", "falta o token");
    }
    Json(json!({"pending": p.fila.pendentes(), "rejected": p.fila.rejeitados()})).into_response()
}

/// Uma chave para cada evento que não a traga. Quem precise de repetir um pedido
/// sem duplicar tem de mandar a sua.
fn com_chave(e: &mut Evento) {
    if e.idempotency_key.is_empty() {
        e.idempotency_key = format!("intake:{}", ulid::Ulid::new());
    }
}

/// O mesmo corpo do `/v1/events` do servidor. 202: está em disco, e há de chegar
/// à base.
async fn receber(
    State(p): State<Arc<Porta>>,
    h: HeaderMap,
    corpo: Result<Json<Value>, JsonRejection>,
) -> Response {
    if !p.autorizado(&h) {
        return erro(StatusCode::UNAUTHORIZED, "unauthenticated", "falta o token");
    }
    let lido = corpo
        .map_err(|e| e.body_text())
        .and_then(|Json(v)| ler_eventos(v));
    let (mut eventos, atomico) = match lido {
        Ok(l) => l,
        Err(e) => return erro(StatusCode::BAD_REQUEST, "invalid_argument", e),
    };
    if let ([um], Some(k)) = (&mut eventos[..], h.get("idempotency-key")) {
        if um.idempotency_key.is_empty() {
            um.idempotency_key = k.to_str().unwrap_or_default().into();
        }
    }
    if eventos.is_empty() || eventos.len() > crate::envio::MAX_LOTE {
        let m = format!("um pedido leva de 1 a {} eventos", crate::envio::MAX_LOTE);
        return erro(StatusCode::BAD_REQUEST, "invalid_argument", m);
    }
    for (i, e) in eventos.iter_mut().enumerate() {
        com_chave(e);
        // O comprovante só existe quando a base gravar.
        if e.receipt {
            let m = format!("events[{i}]: a fila não devolve comprovantes; peça-o depois à base");
            return erro(StatusCode::BAD_REQUEST, "invalid_argument", m);
        }
        if let Err(m) = e.clone().pedido() {
            let m = format!("events[{i}]: {m}");
            return erro(StatusCode::BAD_REQUEST, "invalid_argument", m);
        }
    }
    // Antes da fila: também ela fica em disco.
    if let Some(p) = &p.pseudonimos {
        for e in &mut eventos {
            e.agent_id = p.de(&e.agent_id);
        }
    }
    let chaves: Vec<_> = eventos.iter().map(|e| e.idempotency_key.clone()).collect();
    let fila = p.fila.clone();
    let r = tokio::task::spawn_blocking(move || fila.acrescentar(eventos, atomico)).await;
    match r {
        Ok(Ok(())) => {
            let corpo = json!({"queued": chaves.len(), "idempotency_keys": chaves});
            (StatusCode::ACCEPTED, Json(corpo)).into_response()
        }
        Ok(Err(Cheia::Limite)) => erro(
            StatusCode::SERVICE_UNAVAILABLE,
            "queue_full",
            "a fila encheu: a base está parada há muito tempo",
        ),
        Ok(Err(Cheia::Disco(e))) => {
            tracing::error!(erro = %e, "não foi possível gravar na fila");
            erro(
                StatusCode::INSUFFICIENT_STORAGE,
                "storage",
                "não foi possível guardar",
            )
        }
        Err(e) => erro(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()),
    }
}
