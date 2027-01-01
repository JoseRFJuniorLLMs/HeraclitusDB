//! A testemunha por HTTP. Não pede credenciais: um estado sem a assinatura da base
//! não vai a lado nenhum, e as respostas não têm nada de secreto.

use crate::{Recusa, Testemunha};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use std::sync::Arc;

const MAX_PEDIDO: usize = 64 * 1024;

pub fn rotas(t: Arc<Testemunha>) -> Router {
    Router::new()
        .route("/add-checkpoint", post(testemunhar))
        // Fora do protocolo comum: poupa a quem testemunha seguir trocas à mão.
        .route("/heraclitusdb/add-rotation", post(trocar))
        .route("/:origem/checkpoint", get(estado))
        .layer(DefaultBodyLimit::max(MAX_PEDIDO))
        .with_state(t)
}

/// Toca no disco: fora do reactor.
async fn fora<T: Send + 'static>(
    t: Arc<Testemunha>,
    f: impl FnOnce(&Testemunha) -> Result<T, Recusa> + Send + 'static,
) -> Result<T, Recusa> {
    tokio::task::spawn_blocking(move || f(&t))
        .await
        .unwrap_or_else(|e| Err(Recusa::Avaria(e.to_string())))
}

fn recusar(r: Recusa) -> Response {
    let codigo = match &r {
        Recusa::Ilegivel(_) => StatusCode::BAD_REQUEST,
        Recusa::Desconhecida => StatusCode::NOT_FOUND,
        Recusa::NaoAssinado(_) => StatusCode::FORBIDDEN,
        Recusa::NaoContinua(_) => StatusCode::UNPROCESSABLE_ENTITY,
        Recusa::OutroTamanho(n) => {
            let tipo = [(header::CONTENT_TYPE, "text/x.tlog.size")];
            return (StatusCode::CONFLICT, tipo, format!("{n}\n")).into_response();
        }
        Recusa::Avaria(m) => {
            // O motivo pode dizer caminhos deste computador.
            tracing::error!(motivo = %m, "não foi possível testemunhar");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    tracing::warn!(codigo = codigo.as_u16(), motivo = %r, "pedido recusado");
    (codigo, format!("{r}\n")).into_response()
}

async fn testemunhar(State(t): State<Arc<Testemunha>>, corpo: String) -> Response {
    match fora(t, move |t| t.testemunhar(&corpo)).await {
        Ok(linha) => linha.into_response(),
        Err(r) => recusar(r),
    }
}

async fn trocar(State(t): State<Arc<Testemunha>>, corpo: String) -> Response {
    match fora(t, move |t| t.trocar_chave(&corpo)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(r) => recusar(r),
    }
}

async fn estado(State(t): State<Arc<Testemunha>>, Path(origem): Path<String>) -> Response {
    match fora(t, move |t| t.estado(&origem)).await {
        Ok(Some(nota)) => nota.into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(r) => recusar(r),
    }
}
