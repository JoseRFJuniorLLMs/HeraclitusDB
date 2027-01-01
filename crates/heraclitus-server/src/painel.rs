//! O painel: uma página que mostra a situação da base, o histórico de um
//! documento e as provas. Desligado até `panel = true`.
//!
//! A página em si não tem dados e abre sem credencial; tudo o que mostra vem de
//! `/v1` e `/stats`, com a credencial que a pessoa escrever e o que ela pode ver.

use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

const PAGINA: &str = include_str!("../../../ui/painel/index.html");
const ESTILO: &str = include_str!("../../../ui/painel/painel.css");
const PROGRAMA: &str = include_str!("../../../ui/painel/painel.js");

fn servir(tipo: &'static str, corpo: impl IntoResponse) -> Response {
    let cabecalhos = [
        (header::CONTENT_TYPE, tipo),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (cabecalhos, corpo).into_response()
}

/// `fuso`: os minutos à frente de UTC em que a base lê datas sem fuso; a página
/// mostra-as da mesma maneira.
pub fn rotas(fuso: i32) -> Router {
    let pagina = PAGINA.replace("data-fuso=\"0\"", &format!("data-fuso=\"{fuso}\""));
    Router::new()
        .route(
            "/painel",
            get(move || {
                let pagina = pagina.clone();
                async { servir("text/html; charset=utf-8", pagina) }
            }),
        )
        .route(
            "/painel/painel.css",
            get(|| async { servir("text/css; charset=utf-8", ESTILO) }),
        )
        .route(
            "/painel/painel.js",
            get(|| async { servir("text/javascript; charset=utf-8", PROGRAMA) }),
        )
}
