//! A entrada por HTTP: gravar, consultar e provar em JSON, para quem não fala
//! gRPC.
//!
//! Cada rota chama o serviço gRPC no mesmo processo, com a mesma credencial. As
//! regras (papéis, alcance, idempotência, meta-auditoria) são as de lá, e não uma
//! segunda versão delas.

use super::*;
use crate::grpc::{Service as Grpc, MAX_REQUEST_BYTES};
use axum::extract::rejection::JsonRejection;
use heraclitus_proto::json::{ler, Corpo};
use heraclitus_proto::v1::{self as pb, heraclitus_server::Heraclitus};
use std::time::Duration;
use tokio_stream::StreamExt;
use tonic::Code;

#[path = "ficheiros.rs"]
mod ficheiros;

pub(super) fn rotas(engine: Arc<Engine>, servico: Grpc) -> Router<Arc<Engine>> {
    use axum::routing::post;
    Router::new()
        .route("/v1/events", post(eventos).get(seguir))
        .route("/v1/admin", post(administrar))
        .route("/v1/query", post(consultar))
        .route("/v1/prove", post(provar))
        .route("/v1/state", get(estado))
        .route("/v1/authors", post(declarar))
        .route("/v1/authors/*name", get(autor))
        .merge(ficheiros::rotas())
        .layer(Extension(Arc::new(servico)))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        // Uma recusa por alcance só se sabe depois de o serviço responder.
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let engine = engine.clone();
            async move {
                let quem = req.extensions().get::<Principal>().cloned();
                let recusa = recusa_rest(&req, quem.as_ref());
                let resposta = next.run(req).await;
                if resposta.status() == StatusCode::FORBIDDEN {
                    crate::recusas::registar(&engine, recusa).await;
                }
                resposta
            }
        }))
}

/// O pedido gRPC equivalente, com quem já se autenticou à entrada.
fn pedido<T>(principal: Principal, corpo: T) -> tonic::Request<T> {
    let mut r = tonic::Request::new(corpo);
    r.extensions_mut().insert(principal);
    r
}

fn nome_do_erro(s: &tonic::Status) -> (StatusCode, &'static str) {
    match s.code() {
        Code::InvalidArgument | Code::OutOfRange => (StatusCode::BAD_REQUEST, "invalid_argument"),
        Code::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
        Code::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
        Code::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        Code::AlreadyExists => (StatusCode::CONFLICT, "idempotency_conflict"),
        Code::FailedPrecondition => (StatusCode::PRECONDITION_FAILED, "condition_failed"),
        Code::ResourceExhausted => (StatusCode::TOO_MANY_REQUESTS, "resource_exhausted"),
        Code::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    }
}

fn erro(s: tonic::Status) -> Response {
    let (http, nome) = nome_do_erro(&s);
    let corpo = serde_json::json!({"error": nome, "message": s.message()});
    (http, Json(corpo)).into_response()
}

fn mau(mensagem: String) -> Response {
    erro(tonic::Status::invalid_argument(mensagem))
}

/// Um documento JSON que o serviço devolve em texto.
fn embutir(texto: &str) -> serde_json::Value {
    serde_json::from_str(texto).unwrap_or_else(|_| texto.into())
}

fn gravado(r: &pb::AppendResponse) -> serde_json::Value {
    let mut j = serde_json::json!({
        "lsn": r.lsn,
        "event_id": r.event_id,
        "deduplicated": r.deduplicated,
    });
    if !r.receipt.is_empty() {
        j["receipt"] = embutir(&r.receipt);
    }
    j
}

/// `POST /v1/events`: um evento, ou `{"events": [...], "atomic": true}`.
///
/// 201 quando gravou, 200 quando a chave de idempotência já tinha gravado. Ambos
/// só depois de o registo estar no disco, segundo a política de fsync.
async fn eventos(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    cabecalhos: axum::http::HeaderMap,
    corpo: Result<Json<serde_json::Value>, JsonRejection>,
) -> Response {
    let corpo = match corpo.map_err(|e| e.body_text()).and_then(|Json(v)| ler(v)) {
        Ok(c) => c,
        Err(e) => return mau(e),
    };
    let (novo, corpo) = match corpo {
        Corpo::Um(mut r) => {
            if let Some(k) = cabecalhos.get("idempotency-key") {
                match k.to_str() {
                    Ok(k) if r.idempotency_key.is_empty() || r.idempotency_key == k => {
                        r.idempotency_key = k.into();
                    }
                    _ => return mau("o cabeçalho Idempotency-Key contradiz o corpo".into()),
                }
            }
            match servico.append(pedido(principal, *r)).await {
                Ok(r) => (!r.get_ref().deduplicated, gravado(r.get_ref())),
                Err(s) => return erro(s),
            }
        }
        Corpo::Lote(l) => match servico.append_batch(pedido(principal, l)).await {
            Ok(r) => {
                let r = r.into_inner();
                let mut j = serde_json::json!({
                    "results": r.results.iter().map(gravado).collect::<Vec<_>>(),
                });
                if !r.receipt.is_empty() {
                    j["receipt"] = embutir(&r.receipt);
                }
                (r.results.iter().any(|r| !r.deduplicated), j)
            }
            Err(s) => return erro(s),
        },
    };
    let codigo = if novo {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    (codigo, Json(corpo)).into_response()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Desde {
    #[serde(default)]
    from_lsn: u64,
    #[serde(default)]
    durable: bool,
}

/// `GET /v1/events?from_lsn=N`: o log a partir dali e, quando acaba, o que for
/// entrando. Uma linha de JSON por registo, com o conteúdo em texto (`hex:...` se não
/// for UTF-8); uma linha em branco de vez em quando diz
/// que a ligação continua viva. Se alguma coisa falha, a última linha traz `error`.
/// Com `durable=true`, cada registo só sai depois de estar no disco.
async fn seguir(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    desde: Result<axum::extract::Query<Desde>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Desde { from_lsn, durable } = match desde {
        Ok(axum::extract::Query(d)) => d,
        Err(e) => return mau(e.body_text()),
    };
    let pedido = pedido(principal, pb::SubscribeRequest { from_lsn, durable });
    let registos = match servico.subscribe(pedido).await {
        Ok(r) => r.into_inner(),
        Err(s) => return erro(s),
    };
    let calado = tokio::time::interval(Duration::from_secs(15));
    let linhas = registos.timeout_repeating(calado).map(|r| {
        Ok::<_, std::convert::Infallible>(match r {
            Err(_) => "\n".into(),
            Ok(Ok(m)) => m.episode_json + "\n",
            Ok(Err(s)) => {
                let (_, nome) = nome_do_erro(&s);
                let fim = serde_json::json!({"error": nome, "message": s.message()});
                format!("{fim}\n")
            }
        })
    });
    (
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        axum::body::Body::from_stream(linhas),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Ordem {
    op: String,
    /// Texto, ou o documento JSON que a operação espera.
    #[serde(default)]
    arg: serde_json::Value,
}

/// `POST /v1/admin` com `{"op": "...", "arg": ...}`: as mesmas operações do gRPC.
async fn administrar(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    corpo: Result<Json<Ordem>, JsonRejection>,
) -> Response {
    let Json(Ordem { op, arg }) = match corpo {
        Ok(c) => c,
        Err(e) => return mau(e.body_text()),
    };
    let arg = match arg {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s,
        outro => outro.to_string(),
    };
    match servico
        .admin(pedido(principal, pb::AdminRequest { op, arg }))
        .await
    {
        Ok(r) => {
            let r = r.into_inner();
            let corpo = serde_json::json!({"ok": r.ok, "message": embutir(&r.message)});
            Json(corpo).into_response()
        }
        Err(s) => erro(s),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Consulta {
    gql: String,
}

/// `POST /v1/query` com `{"gql": "..."}`.
async fn consultar(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    corpo: Result<Json<Consulta>, JsonRejection>,
) -> Response {
    let Json(Consulta { gql }) = match corpo {
        Ok(c) => c,
        Err(e) => return mau(e.body_text()),
    };
    match servico
        .query(pedido(principal, pb::QueryRequest { gql }))
        .await
    {
        Ok(r) => json_cru(r.into_inner().json),
        Err(s) => erro(s),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Prova {
    lsns: Vec<u64>,
    #[serde(default)]
    witnessed: bool,
}

/// `POST /v1/prove` com `{"lsns": [1, 2]}`: o pacote de evidência. Com
/// `"witnessed": true`, contra o último estado que as testemunhas assinaram.
async fn provar(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    corpo: Result<Json<Prova>, JsonRejection>,
) -> Response {
    let Json(Prova { lsns, witnessed }) = match corpo {
        Ok(c) => c,
        Err(e) => return mau(e.body_text()),
    };
    match servico
        .prove(pedido(principal, pb::ProveRequest { lsns, witnessed }))
        .await
    {
        Ok(r) => json_cru(r.into_inner().json),
        Err(s) => erro(s),
    }
}

#[derive(serde::Deserialize)]
struct Conhecido {
    #[serde(default)]
    known_size: u64,
    #[serde(default)]
    witnessed: bool,
}

/// `GET /v1/state?known_size=N`: o estado assinado, e a prova de que continua o
/// que tinha N registos. Com `witnessed=true`, o último com testemunhas.
async fn estado(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    axum::extract::Query(Conhecido {
        known_size,
        witnessed,
    }): axum::extract::Query<Conhecido>,
) -> Response {
    let pergunta = pb::SignedStateRequest {
        known_size,
        witnessed,
    };
    match servico.signed_state(pedido(principal, pergunta)).await {
        Ok(r) => json_cru(r.into_inner().json),
        Err(s) => erro(s),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaracao {
    statement: String,
}

/// `POST /v1/authors` com `{"statement": "..."}`: uma mudança assinada na chave de
/// um autor.
async fn declarar(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    corpo: Result<Json<Declaracao>, JsonRejection>,
) -> Response {
    let Json(Declaracao { statement: note }) = match corpo {
        Ok(c) => c,
        Err(e) => return mau(e.body_text()),
    };
    match servico
        .submit_author_key(pedido(principal, pb::AuthorKeyStatement { note }))
        .await
    {
        Ok(r) if r.get_ref().deduplicated => Json(gravado(r.get_ref())).into_response(),
        Ok(r) => (StatusCode::CREATED, Json(gravado(r.get_ref()))).into_response(),
        Err(s) => erro(s),
    }
}

/// `GET /v1/authors/{nome}`: as chaves que esse autor já teve, e de quando a quando.
async fn autor(
    Extension(servico): Extension<Arc<Grpc>>,
    Extension(principal): Extension<Principal>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    match servico
        .author_keys(pedido(principal, pb::AuthorKeysRequest { name }))
        .await
    {
        Ok(r) => json_cru(r.into_inner().json),
        Err(s) => erro(s),
    }
}

fn json_cru(texto: String) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], texto).into_response()
}
