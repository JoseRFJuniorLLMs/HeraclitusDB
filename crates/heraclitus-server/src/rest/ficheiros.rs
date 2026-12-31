//! `/v1/files`: ficheiros em partes por HTTP.
//!
//! ```text
//! PUT  /v1/files/{envio}/parts/{n}?agent_id=...   os bytes da parte n (a partir de 1)
//! GET  /v1/files/{envio}/parts                    as que já chegaram
//! POST /v1/files/{envio}                          confere e grava o registo
//! GET  /v1/files/{lsn}/content                    o ficheiro, com Range
//! ```

use super::*;
use axum::body::{Body, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, Query};
use tokio_stream::StreamExt;

pub(super) fn rotas() -> Router<Arc<Engine>> {
    use axum::routing::{post, put};
    Router::new()
        .route("/v1/files/:id", post(concluir))
        .route("/v1/files/:id/parts", get(partes))
        .route("/v1/files/:id/parts/:n", put(parte))
        .route("/v1/files/:id/content", get(conteudo))
}

#[derive(serde::Deserialize)]
struct Dono {
    agent_id: String,
}

async fn parte(
    State(engine): State<Arc<Engine>>,
    Extension(principal): Extension<Principal>,
    Path((upload_id, number)): Path<(String, u32)>,
    Query(Dono { agent_id }): Query<Dono>,
    corpo: Result<Bytes, BytesRejection>,
) -> Response {
    let data = match corpo {
        Ok(b) => b.to_vec(),
        Err(e) => return mau(e.body_text()),
    };
    let r = pb::PutPartRequest {
        upload_id,
        agent_id,
        number,
        data,
    };
    match Grpc::new(engine).put_part(pedido(principal, r)).await {
        Ok(r) => {
            let r = r.into_inner();
            Json(serde_json::json!({
                "number": number, "lsn": r.lsn, "deduplicated": r.deduplicated,
            }))
            .into_response()
        }
        Err(s) => erro(s),
    }
}

async fn partes(
    State(engine): State<Arc<Engine>>,
    Extension(principal): Extension<Principal>,
    Path(upload_id): Path<String>,
) -> Response {
    let r = pb::ListPartsRequest { upload_id };
    match Grpc::new(engine).list_parts(pedido(principal, r)).await {
        Ok(r) => Json(serde_json::json!({ "parts": r.into_inner().numbers })).into_response(),
        Err(s) => erro(s),
    }
}

/// Os campos de um evento, sem conteúdo, e `file`.
#[derive(serde::Deserialize)]
struct Conclusao {
    file: DoFicheiro,
    #[serde(flatten)]
    evento: serde_json::Map<String, serde_json::Value>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DoFicheiro {
    parts: u32,
    size: u64,
    sha256: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    media_type: String,
}

async fn concluir(
    State(engine): State<Arc<Engine>>,
    Extension(principal): Extension<Principal>,
    Path(upload_id): Path<String>,
    corpo: Result<Json<Conclusao>, JsonRejection>,
) -> Response {
    let Json(Conclusao { file, evento }) = match corpo {
        Ok(c) => c,
        Err(e) => return mau(e.body_text()),
    };
    let record = match ler(evento.into()) {
        Ok(Corpo::Um(r)) => *r,
        Ok(Corpo::Lote(_)) => return mau("um ficheiro é um registo só".into()),
        Err(e) => return mau(e),
    };
    let r = pb::CompleteFileRequest {
        upload_id,
        record: Some(record),
        parts: file.parts,
        size: file.size,
        sha256: file.sha256,
        name: file.name,
        media_type: file.media_type,
    };
    match Grpc::new(engine).complete_file(pedido(principal, r)).await {
        Ok(r) => {
            let r = r.into_inner();
            let codigo = if r.deduplicated {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (codigo, Json(gravado(&r))).into_response()
        }
        Err(s) => erro(s),
    }
}

/// O intervalo pedido por `Range: bytes=a-b`, `a-` ou `-n`. `None` se não há
/// cabeçalho ou se não é destes: aí manda-se o ficheiro inteiro, como o HTTP prevê.
fn intervalo(v: Option<&str>, tamanho: u64) -> Option<Result<(u64, u64), ()>> {
    let v = v?.strip_prefix("bytes=")?;
    let (a, b) = v.split_once('-').filter(|_| !v.contains(','))?;
    let (de, ate) = match (a.trim(), b.trim()) {
        ("", n) => (tamanho.saturating_sub(n.parse().ok()?), tamanho),
        (a, "") => (a.parse().ok()?, tamanho),
        (a, b) => (
            a.parse().ok()?,
            b.parse::<u64>().ok()?.saturating_add(1).min(tamanho),
        ),
    };
    Some(if de < ate { Ok((de, ate)) } else { Err(()) })
}

/// O nome num `Content-Disposition`, sem nada que um cabeçalho não aceite.
fn anexo(nome: &str) -> String {
    let mut codificado = String::new();
    for b in nome.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            codificado.push(b as char);
        } else {
            codificado.push_str(&format!("%{b:02X}"));
        }
    }
    format!("attachment; filename*=UTF-8''{codificado}")
}

async fn conteudo(
    State(engine): State<Arc<Engine>>,
    Extension(principal): Extension<Principal>,
    Path(lsn): Path<u64>,
    cabecalhos: axum::http::HeaderMap,
) -> Response {
    let servico = Grpc::new(engine);
    let f = match servico.abrir_ficheiro(principal, lsn).await {
        Ok(f) => f,
        Err(s) => return erro(s),
    };
    let tamanho = f.ficheiro.size;
    let pedido = cabecalhos.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (codigo, (de, ate)) = match intervalo(pedido, tamanho) {
        None => (StatusCode::OK, (0, tamanho)),
        Some(Ok(i)) => (StatusCode::PARTIAL_CONTENT, i),
        Some(Err(())) => {
            let total = [(header::CONTENT_RANGE, format!("bytes */{tamanho}"))];
            return (StatusCode::RANGE_NOT_SATISFIABLE, total).into_response();
        }
    };
    let mut r = Response::builder()
        .status(codigo)
        // O tipo é o que quem enviou disse. Nunca se deixa o browser abri-lo na
        // origem do banco: baixa-se.
        .header(header::CONTENT_DISPOSITION, anexo(&f.ficheiro.name))
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, format!("\"{}\"", f.ficheiro.sha256))
        .header(header::CONTENT_LENGTH, ate - de);
    if codigo == StatusCode::PARTIAL_CONTENT {
        let troco = format!("bytes {de}-{}/{tamanho}", ate - 1);
        r = r.header(header::CONTENT_RANGE, troco);
    }
    let tipo = header::HeaderValue::from_str(&f.ficheiro.media_type)
        .ok()
        .filter(|t| !t.is_empty())
        .unwrap_or(header::HeaderValue::from_static("application/octet-stream"));
    let dados = servico
        .servir_ficheiro(f, de, ate)
        .map(|p| p.map_err(|s| std::io::Error::other(s.message().to_owned())));
    r.header(header::CONTENT_TYPE, tipo)
        .body(Body::from_stream(dados))
        .unwrap_or_else(|e| erro(tonic::Status::internal(e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_intervalos_do_http() {
        let i = |v| intervalo(Some(v), 100);
        assert_eq!(intervalo(None, 100), None);
        assert_eq!(i("bytes=0-9"), Some(Ok((0, 10))));
        assert_eq!(i("bytes=90-"), Some(Ok((90, 100))));
        assert_eq!(i("bytes=-10"), Some(Ok((90, 100))));
        assert_eq!(i("bytes=-1000"), Some(Ok((0, 100))));
        assert_eq!(i("bytes=50-1000"), Some(Ok((50, 100))));
        assert_eq!(i("bytes=100-"), Some(Err(())));
        assert_eq!(i("bytes=9-0"), Some(Err(())));
        for inteiro in ["bytes=0-1,5-6", "linhas=0-1", "bytes=a-b"] {
            assert_eq!(i(inteiro), None, "{inteiro}");
        }
        assert_eq!(
            anexo("a b\"\r\n.pdf"),
            "attachment; filename*=UTF-8''a%20b%22%0D%0A.pdf"
        );
    }
}
