//! Minimal admin REST (axum) — a thin layer over the same engine.

use crate::auth::{Authenticator, Principal};
use crate::engine::Engine;
use axum::{
    extract::{Extension, Path, Query, Request, State},
    http::{header, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use heraclitus_core::AccessRole;
use heraclitus_sentinel::{IncidentFilter, IncidentState, SentinelRuntime};
use serde::Deserialize;
use std::sync::Arc;

/// Se `POST /titular/:id/eliminar` esta autorizado. Vem da config
/// (`rest_allow_erasure`), `false` por omissao.
///
/// Viaja como `Extension` do router e nao como `static` de processo: era um
/// `AtomicBool` global, portanto dois routers no mesmo processo (testes, ou uma
/// segunda instancia embebida) partilhavam o flag e o ultimo a ser construido
/// decidia pelos dois. Configuracao de um router pertence ao router.
#[derive(Debug, Clone, Copy)]
struct ErasureAllowed(bool);

/// Comparação em tempo constante (R17): o tempo não depende do prefixo
/// coincidente, fechando o side-channel de timing do `==` de strings. O
/// comprimento continua observável — inevitável e inócuo (o segredo não é o
/// comprimento). Partilhada pelo Basic (REST) e pelo Bearer (gRPC, `lib.rs`).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Base64 padrão (RFC 4648, com padding) — só para montar o valor esperado do
/// header `Authorization: Basic ...`; evita puxar uma dependência para 15 linhas.
fn b64(input: &[u8]) -> String {
    const AB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(AB[(n >> 18) as usize & 63] as char);
        out.push(AB[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            AB[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            AB[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Constrói o router; com `basic_auth = Some("user:pass")` TODAS as rotas
/// exigem `Authorization: Basic ...` (comparação de string constante contra o
/// valor esperado — nunca se descodifica input do cliente).
pub fn router(
    engine: Arc<Engine>,
    basic_auth: Option<String>,
    cors_origins: Vec<String>,
    allow_erasure: bool,
) -> Router {
    router_with_sentinel(engine, None, basic_auth, cors_origins, allow_erasure, None)
}

/// Build the REST surface with an optional live Sentinel handle.  The legacy
/// [`router`] entry point remains unchanged for embedded hosts that do not
/// start Sentinel; the server passes the handle here so the read-only
/// `/sentinel/*` endpoints cannot outlive the worker set accidentally.
pub fn router_with_sentinel(
    engine: Arc<Engine>,
    sentinel: Option<Arc<SentinelRuntime>>,
    basic_auth: Option<String>,
    cors_origins: Vec<String>,
    allow_erasure: bool,
    autenticador: Option<Arc<Authenticator>>,
) -> Router {
    let routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/stats", get(stats))
        .route("/metrics", get(metrics))
        .route("/state", get(state))
        .route("/compliance/status", get(compliance_status))
        .route("/telemetry/health", get(telemetry_health))
        // SPEC-0071 §3 — o evento canonico de seguranca, do lado do banco.
        .route("/security/events", get(security_events))
        .route("/security/events/counts", get(security_event_counts))
        // SPEC-0071 §8 — Case Management. Nao ha rota que MUTE um caso: o
        // POST acrescenta um comando ao log e o GET reconstroi.
        .route("/cases", get(case_list).post(case_command))
        .route("/cases/:id", get(case_state))
        // SPEC-0071 §7 — Content Hub.
        .route("/content", get(content_state).post(content_command))
        .route("/verify", get(verify))
        .route("/verify/:segment", get(verify_segment))
        // Fluxo ao vivo de appends (SSE). O log já emitia cada append
        // confirmado num broadcast interno; faltava só quem o expusesse.
        .route("/live/events", get(live_events))
        // LGPD art. 18: pegada do titular, acessos aos dados dele, e eliminacao.
        .route("/replay", get(replay).post(replay_post))
        .route("/fontes", get(fontes))
        .route("/fontes/:id", get(fonte_detalhe))
        .route("/atributos", get(atributos))
        .route("/diff", get(diff))
        .route("/titular/:id", get(titular))
        .route("/titular/:id/acessos", get(titular_acessos))
        .route(
            "/titular/:id/eliminar",
            axum::routing::post(titular_eliminar),
        )
        // M20 — H-VM sovereignty ledger (SPEC-025-adjacente). KV durável no log.
        .route("/hvm/state", get(hvm_state))
        .route("/hvm/upsert", axum::routing::post(hvm_upsert))
        .route("/hvm/delete", axum::routing::post(hvm_delete))
        .route("/hvm/checkpoint", axum::routing::post(hvm_checkpoint))
        // SPEC-0045 §88 — Sentinel status/incident views.  The checkpoint is
        // an auditable derived write; response actions remain unavailable
        // until durable approval/executor wiring.
        .route("/sentinel/status", get(sentinel_status))
        .route(
            "/sentinel/checkpoint",
            axum::routing::post(sentinel_checkpoint),
        )
        .route("/sentinel/incidents", get(sentinel_incidents))
        .route("/sentinel/incidents/:id", get(sentinel_incident))
        .route(
            "/sentinel/incidents/:id/evidence",
            get(sentinel_incident_evidence),
        )
        .route("/sentinel/incidents/:id/why", get(sentinel_incident_why))
        .route(
            "/sentinel/incidents/:id/approve",
            axum::routing::post(sentinel_approve),
        )
        .route(
            "/sentinel/incidents/:id/deny",
            axum::routing::post(sentinel_deny),
        )
        .route("/sentinel/actions", get(sentinel_actions))
        .route("/sentinel/actions/:id", get(sentinel_action))
        .route("/sentinel/dashboard", get(sentinel_dashboard));
    // SPEC-016 (feature `analytics`): data plane Flight — o log inteiro como um
    // stream Arrow IPC, legível por pyarrow/Polars/DuckDB sem parsing por linha.
    #[cfg(feature = "analytics")]
    let routes = routes
        .route("/flight/events", get(flight_events))
        .route("/sql", axum::routing::post(sql));
    // Cold tier (feature `tier`): lista de segmentos selados + demote.
    #[cfg(feature = "tier")]
    let routes = routes
        .route("/tier/sealed", get(tier_sealed))
        .route("/tier/demote", axum::routing::post(tier_demote))
        .route("/tier/receipts", get(tier_receipts))
        .route("/tier/fetch/:segment", get(tier_fetch));
    let routes = routes
        .with_state(engine.clone())
        .layer(Extension(sentinel))
        .layer(Extension(ErasureAllowed(allow_erasure)));

    // A meta-auditoria fica DENTRO da autenticação (camada aplicada antes =
    // mais interior): só corre para pedidos autenticados e já vê o
    // `Principal` que a auth resolveu.
    let auditado = aplicar_meta_auditoria(routes, engine.clone());
    let protegido = aplicar_auth(
        auditado,
        PoliticaRest::nova(basic_auth, autenticador),
        engine,
    );
    // O CORS fica por FORA da autenticação: o browser envia o preflight
    // `OPTIONS` sem credenciais nenhumas, portanto se a auth o apanhasse
    // primeiro devolveria 401 e o pedido real nem chegava a ser feito.
    aplicar_cors(protegido, cors_origins)
}

/// Quem esta a chamar o REST, segundo a AUTENTICACAO — nao segundo o corpo do
/// pedido.
///
/// O Basic auth desta superficie tem uma unica credencial partilhada, portanto
/// isto nao distingue pessoas; distingue "alguem que provou conhecer a
/// credencial" de "ninguem provou nada". Para um registo de aprovacao humana
/// essa distincao ja e o essencial, e e honesta sobre o que sabe.
#[derive(Clone, Debug)]
pub struct IdentidadeRest(pub String);

/// Papel exigido por (metodo, caminho), espelhando `grpc.rs`.
///
/// # A omissao e Admin, de proposito
///
/// Tal como no gRPC (`_ => AccessRole::Admin`), uma rota que ninguem
/// classifique fica **protegida**, nao exposta. Era exactamente o contrario que
/// produzia o defeito que isto corrige: o REST nao classificava rota nenhuma,
/// portanto todas ficavam abertas — incluindo escritas duraveis e operacoes que
/// o gRPC reserva a Admin.
///
/// `None` significa "sem papel nenhum": so o `/healthz`, que as sondas de
/// liveness tem de alcancar sem credenciais.
fn papel_exigido(metodo: &Method, caminho: &str) -> Option<AccessRole> {
    let segmentos: Vec<&str> = caminho.split('/').filter(|s| !s.is_empty()).collect();
    let escrita = matches!(
        *metodo,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    match segmentos.as_slice() {
        ["healthz"] => None,
        // Leituras — o mesmo conjunto que o gRPC classifica como Auditor.
        ["metrics"] | ["stats"] | ["state"] | ["atributos"] | ["diff"] | ["sql"] => {
            Some(AccessRole::Auditor)
        }
        ["verify", ..] | ["compliance", "status"] | ["live", "events"] => Some(AccessRole::Auditor),
        ["fontes", ..] | ["flight", "events"] => Some(AccessRole::Auditor),
        ["telemetry", "health"] | ["security", "events", ..] => Some(AccessRole::Auditor),
        // `/cases` e `/content` seguem a forma do `/replay`: o mesmo caminho
        // serve uma leitura e uma escrita duravel. A escrita e um `append` como
        // outro qualquer, logo Writer — nao Admin.
        ["cases", ..] | ["content"] if !escrita => Some(AccessRole::Auditor),
        ["cases"] | ["content"] => Some(AccessRole::Writer),
        // `/replay` e a unica rota com dois metodos e dois papeis: o GET e a
        // prova em seco; o POST reconstroi as views — o que o gRPC chama
        // `rebuild` e reserva a Admin.
        ["replay"] if !escrita => Some(AccessRole::Auditor),
        ["replay"] => Some(AccessRole::Admin),
        ["titular", _, "eliminar"] => Some(AccessRole::Admin),
        ["titular", ..] => Some(AccessRole::Auditor),
        ["hvm", "state"] => Some(AccessRole::Auditor),
        // Escritas duraveis no log: `append` e Writer no gRPC.
        ["hvm", ..] => Some(AccessRole::Writer),
        ["sentinel", "incidents", _, "approve"] | ["sentinel", "incidents", _, "deny"] => {
            Some(AccessRole::Admin)
        }
        ["sentinel", "checkpoint"] => Some(AccessRole::Admin),
        ["sentinel", ..] => Some(AccessRole::Auditor),
        ["tier", "demote"] => Some(AccessRole::Admin),
        ["tier", ..] => Some(AccessRole::Auditor),
        _ => Some(AccessRole::Admin),
    }
}

/// Base64 padrao, descodificacao — para separar `utilizador:segredo` do Basic.
///
/// Ate aqui esta superficie so CODIFICAVA, comparando o header contra um valor
/// esperado sem nunca descodificar input do cliente. Com credenciais que
/// carregam papeis isso deixa de chegar: e preciso saber QUEM chama, nao so que
/// conhece um segredo. A descodificacao e estrita — qualquer byte fora do
/// alfabeto rejeita — e o resultado so serve para procurar o principal.
fn b64_decode(entrada: &str) -> Option<Vec<u8>> {
    const AB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = entrada.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for bloco in bytes.chunks(4) {
        let mut valor = 0u32;
        let mut uteis = 3usize;
        for (i, &b) in bloco.iter().enumerate() {
            if b == b'=' {
                // Padding so e legitimo nas duas ultimas posicoes.
                if i < 2 {
                    return None;
                }
                uteis -= 1;
                valor <<= 6;
            } else {
                let idx = AB.iter().position(|&c| c == b)? as u32;
                valor = (valor << 6) | idx;
            }
        }
        for deslocamento in [16u32, 8, 0].iter().take(uteis) {
            out.push(((valor >> deslocamento) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// `Basic <b64(utilizador:segredo)>` para `(utilizador, segredo)`.
fn basic_partes(cabecalho: &str) -> Option<(String, String)> {
    let cru = String::from_utf8(b64_decode(cabecalho.strip_prefix("Basic ")?)?).ok()?;
    // O segredo pode conter ':'; o utilizador nao.
    let (utilizador, segredo) = cru.split_once(':')?;
    Some((utilizador.to_owned(), segredo.to_owned()))
}

/// Como o REST decide QUEM esta a chamar.
///
/// Junta as duas fontes de credenciais que o servidor conhece, por ordem de
/// precedencia, e devolve sempre um `Principal` — nunca um booleano. Era o
/// booleano que estava na raiz do defeito: "autenticado" responde a pergunta
/// errada, porque a pergunta que as rotas precisam de fazer e "com que papel".
#[derive(Clone)]
struct PoliticaRest {
    /// `Basic <b64>` esperado para a credencial UNICA legada (`rest_basic_auth`).
    basic_legado: Option<Arc<String>>,
    utilizador_legado: Arc<String>,
    /// As credenciais com papeis, as mesmas que o gRPC usa.
    autenticador: Option<Arc<Authenticator>>,
}

impl PoliticaRest {
    fn nova(basic_auth: Option<String>, autenticador: Option<Arc<Authenticator>>) -> Self {
        let utilizador_legado = basic_auth
            .as_deref()
            .and_then(|c| c.split(':').next())
            .unwrap_or("rest")
            .to_owned();
        Self {
            basic_legado: basic_auth.map(|c| Arc::new(format!("Basic {}", b64(c.as_bytes())))),
            utilizador_legado: Arc::new(utilizador_legado),
            autenticador,
        }
    }

    /// `None` = recusar. `Some(principal)` = seguir com este papel.
    fn resolver(&self, cabecalho: Option<&str>) -> Option<Principal> {
        // 1. Credencial unica legada. Conserva poder de Admin, como sempre teve
        //    — retirar-lho partiria implantacoes que dependem dela.
        if let Some(esperado) = &self.basic_legado {
            if cabecalho.is_some_and(|v| ct_eq(v.as_bytes(), esperado.as_bytes())) {
                return Some(Principal {
                    name: self.utilizador_legado.as_ref().clone(),
                    roles: Arc::new(vec![AccessRole::Admin]),
                    credencial: None,
                    scopes: Default::default(),
                });
            }
        }
        // 2. Credenciais COM PAPEIS: `Basic <principal>:<token>`. O nome tem de
        //    coincidir com o do principal a que o token pertence — senao o campo
        //    do utilizador seria decorativo e o registo de auditoria passaria a
        //    poder mentir sobre quem chamou.
        if let Some(auth) = self.autenticador.as_ref().filter(|a| a.is_required()) {
            // Qualquer credencial configurada, incluindo auth_token, fecha a
            // via aberta. O token legado usa o principal `legacy-admin`.
            // Com autenticacao configurada ou a credencial e
            // valida, ou recusa-se.
            return cabecalho
                .and_then(basic_partes)
                .and_then(|(utilizador, segredo)| {
                    auth.resolver(Some(&segredo))
                        .filter(|p| p.name == utilizador)
                });
        }
        // 3. Legado configurado e o header nao coincidiu.
        if self.basic_legado.is_some() {
            return None;
        }
        // 4. Nada configurado: aberto, exactamente como o gRPC faz em
        //    `Authenticator::authenticate` quando nao ha credenciais. O nome diz
        //    a verdade — ninguem provou nada — e e ele que fica nos registos de
        //    aprovacao.
        Some(Principal {
            name: "rest-sem-auth".into(),
            roles: Arc::new(vec![AccessRole::Admin]),
            credencial: None,
            scopes: Default::default(),
        })
    }
}

/// Como uma rota é meta-auditada: `None` = não audita, `Some(true)` =
/// `audit_admin`, `Some(false)` = `audit_query`.
///
/// Conferência de 2026-10-02: o `production_mode` exige `audit_queries` e
/// `audit_admin`, mas o REST não chamava nenhum dos dois — `/titular/:id`,
/// `/security/events`, `/flight/events`, as leituras do Sentinel e as
/// escritas pelo REST não deixavam rasto, e `/titular/:id/acessos` (LGPD art.
/// 18) omitia todos os acessos feitos por esta porta.
///
/// Ficam de fora só as sondas operacionais sem dados pessoais, que os painéis
/// consultam a cada poucos segundos: auditá-las encheria o log de ruído sem
/// responder a nenhuma pergunta de "quem leu o quê". O `/sql` audita-se no
/// próprio handler, com o texto da consulta.
fn classe_auditoria(metodo: &Method, caminho: &str) -> Option<bool> {
    let papel = papel_exigido(metodo, caminho)?;
    let segmentos: Vec<&str> = caminho.split('/').filter(|s| !s.is_empty()).collect();
    match segmentos.as_slice() {
        ["metrics"] | ["stats"] | ["state"] | ["telemetry", "health"] => None,
        ["compliance", "status"] | ["sentinel", "status"] | ["sentinel", "dashboard"] => None,
        ["verify", ..] | ["sql"] => None,
        _ => Some(papel == AccessRole::Admin),
    }
}

/// Texto do registo de meta-auditoria: método, caminho e query DESCODIFICADOS.
///
/// Revisão de 2026-10-03: usava-se o caminho cru, codificado em percentagem,
/// enquanto o handler recebe o `Path(id)` descodificado e o
/// `titular_acessos` procura o titular por substring nesse texto — um
/// identificador com qualquer carácter codificado nunca aparecia no relatório
/// de acessos (LGPD art. 18). A query string (p.ex. `?subject_id=`) também
/// não ficava registada.
fn texto_de_auditoria(metodo: &Method, uri: &axum::http::Uri) -> String {
    let mut texto = format!("REST {metodo} {}", decodificar_percentagem(uri.path()));
    if let Some(query) = uri.query() {
        texto.push('?');
        texto.push_str(&decodificar_percentagem(&query.replace('+', " ")));
    }
    texto.chars().take(500).collect()
}

/// Descodificação `%XX` (UTF-8 com perdas); sequências inválidas ficam como
/// estão.
fn decodificar_percentagem(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let alto = (bytes[i + 1] as char).to_digit(16);
            let baixo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (alto, baixo) {
                out.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn aplicar_meta_auditoria(routes: Router, engine: Arc<Engine>) -> Router {
    routes.layer(middleware::from_fn(move |req: Request, next: Next| {
        let engine = engine.clone();
        async move {
            let classe = classe_auditoria(req.method(), req.uri().path());
            let Some(admin) = classe else {
                return next.run(req).await;
            };
            let texto = texto_de_auditoria(req.method(), req.uri());
            let principal = req
                .extensions()
                .get::<Principal>()
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "anonimo".into());
            // Handler e auditoria correm numa tarefa DESACOPLADA do pedido
            // (revisão de 2026-10-03): o hyper larga o futuro do pedido
            // quando o cliente fecha a ligação, mas os efeitos dos handlers
            // correm em `spawn_blocking`, que não se cancela. Com a auditoria
            // no mesmo futuro, desligar a meio deixava o efeito gravado e
            // nenhum registo de quem o fez. Numa tarefa própria, a auditoria
            // acontece sempre que o handler acaba.
            let tarefa = tokio::spawn(async move {
                let resposta = next.run(req).await;
                let ok = resposta.status().is_success();
                // Append bloqueante (fsync em Always): fora do reactor, e
                // aguardado para o registo existir antes de a resposta sair.
                let auditada = tokio::task::spawn_blocking(move || {
                    if admin {
                        engine.audit_admin(&texto, ok, &principal);
                        Ok(())
                    } else {
                        engine
                            .audit_query(&texto, ok, &principal)
                            .map_err(|e| e.to_string())
                    }
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                match auditada {
                    Ok(()) => resposta,
                    Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
                }
            });
            match tarefa.await {
                Ok(resposta) => resposta,
                Err(erro) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("handler interrompido: {erro}"),
                )
                    .into_response(),
            }
        }
    }))
}

fn recusa_rest(req: &Request, principal: Option<&Principal>) -> crate::recusas::Recusa {
    crate::recusas::Recusa {
        superficie: "REST",
        operacao: texto_de_auditoria(req.method(), req.uri()),
        principal: principal.map(|p| p.name.clone()),
        origem: req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip().to_string()),
    }
}

fn aplicar_auth(routes: Router, politica: PoliticaRest, engine: Arc<Engine>) -> Router {
    routes.layer(middleware::from_fn(move |req: Request, next: Next| {
        let politica = politica.clone();
        let engine = engine.clone();
        async move {
            let cabecalho = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            // A pergunta "que papel exige esta rota?" vem PRIMEIRO. Uma rota
            // sem papel nenhum nao pode exigir credencial: o `/healthz` e para
            // sondas de liveness, e um servico que se declara morto porque o
            // monitor nao tem token e pior do que o problema que isto resolve.
            let exigido = papel_exigido(req.method(), req.uri().path());
            let principal = match (exigido, politica.resolver(cabecalho.as_deref())) {
                (None, resolvido) => resolvido.unwrap_or_else(|| Principal {
                    name: "anonimo".into(),
                    roles: Arc::new(Vec::new()),
                    credencial: None,
                    scopes: Default::default(),
                }),
                (Some(_), None) => {
                    let r = recusa_rest(&req, None);
                    crate::recusas::registar(&engine, r).await;
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(header::WWW_AUTHENTICATE, "Basic realm=\"heraclitus\"")
                        .body("unauthorized".into())
                        .unwrap();
                }
                // Nenhuma rota do REST filtra por alcance: para uma credencial
                // limitada, a porta é o gRPC.
                (Some(_), Some(principal)) if !principal.scopes.is_empty() => {
                    let r = recusa_rest(&req, Some(&principal));
                    crate::recusas::registar(&engine, r).await;
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": format!(
                                "a credencial '{}' tem alcance limitado e o REST não o aplica; \
                                 use o gRPC",
                                principal.name
                            )
                        })),
                    )
                        .into_response();
                }
                (Some(papel), Some(principal)) => {
                    if !principal.allows(papel) {
                        let r = recusa_rest(&req, Some(&principal));
                        crate::recusas::registar(&engine, r).await;
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": format!(
                                    "principal '{}' nao possui papel {papel:?}",
                                    principal.name
                                )
                            })),
                        )
                            .into_response();
                    }
                    principal
                }
            };
            let mut req = req;
            req.extensions_mut()
                .insert(IdentidadeRest(principal.name.clone()));
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
    }))
}

#[derive(Debug, Deserialize, Default)]
struct SentinelIncidentQuery {
    state: Option<String>,
    min_severity: Option<u8>,
    subject_kind: Option<String>,
    subject_id: Option<String>,
    incident_id: Option<String>,
    as_of_lsn: Option<u64>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
struct TelemetryHealthQuery {
    tenant_id: Option<String>,
    datasource_id: Option<String>,
    sensor_id: Option<String>,
    as_of_lsn: Option<u64>,
}

/// SPEC-0071 §3 — filtro dos eventos canonicos de seguranca.
#[derive(Debug, Deserialize)]
struct SecurityEventQuery {
    tenant_id: Option<String>,
    datasource_id: Option<String>,
    category: Option<String>,
    outcome: Option<String>,
    min_severity: Option<u8>,
    as_of_lsn: Option<u64>,
    limit: Option<usize>,
    /// Cursor de paginação (inclusive): o `next_from_lsn` da página anterior.
    /// Auditoria recursiva 2026-10-03, iteração 1 — sem ele a varredura
    /// começava sempre no LSN 0 e os eventos recentes ficavam inalcançáveis.
    from_lsn: Option<u64>,
}

fn parse_incident_state(value: &str) -> Option<IncidentState> {
    match value.to_ascii_lowercase().as_str() {
        "new" => Some(IncidentState::New),
        "enriching" => Some(IncidentState::Enriching),
        "investigating" => Some(IncidentState::Investigating),
        "actionproposed" | "action_proposed" => Some(IncidentState::ActionProposed),
        "awaitingapproval" | "awaiting_approval" => Some(IncidentState::AwaitingApproval),
        "contained" => Some(IncidentState::Contained),
        "monitoring" => Some(IncidentState::Monitoring),
        "resolved" => Some(IncidentState::Resolved),
        "falsepositive" | "false_positive" => Some(IncidentState::FalsePositive),
        _ => None,
    }
}

fn incident_filter(query: SentinelIncidentQuery) -> Result<IncidentFilter, String> {
    let state = match query.state.as_deref() {
        None => None,
        Some(value) => Some(
            parse_incident_state(value).ok_or_else(|| "state de incidente inválido".to_string())?,
        ),
    };
    let subject = match (query.subject_kind, query.subject_id) {
        (None, None) => None,
        (Some(kind), Some(id)) if !kind.trim().is_empty() && !id.trim().is_empty() => {
            Some(heraclitus_sentinel::EntityRef {
                kind,
                id,
                name: None,
            })
        }
        _ => return Err("subject_kind e subject_id devem ser fornecidos juntos".into()),
    };
    Ok(IncidentFilter {
        state,
        min_severity: query.min_severity,
        subject,
        as_of_lsn: query.as_of_lsn,
        limit: query.limit,
    })
}

fn sentinel_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "sentinel_unavailable",
            "message": "Sentinel está desabilitado ou não iniciou"
        })),
    )
        .into_response()
}

async fn sentinel_status(Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    Json(serde_json::json!({
        "available": true,
        "status": runtime.status()
    }))
    .into_response()
}

fn rest_admin(
    principal: &Principal,
    operation: &str,
    parameters: serde_json::Value,
    key: Option<String>,
) -> (
    crate::trusted_admin::AdminContext,
    crate::trusted_admin::AdminOperation,
) {
    let ctx = crate::trusted_admin::AdminContext::new(
        principal.name.clone(),
        "local",
        principal
            .roles
            .iter()
            .map(|r| format!("{r:?}").to_lowercase())
            .collect(),
    );
    let key = key.unwrap_or_else(|| ctx.request_id.clone());
    let mut op = crate::trusted_admin::AdminOperation::new(
        key.clone(),
        key,
        crate::trusted_admin::AdminOperationKind::Custom {
            name: operation.into(),
            details: parameters.to_string(),
        },
        "authenticated REST administration",
    );
    op.parameters_digest = blake3::hash(parameters.to_string().as_bytes())
        .to_hex()
        .to_string();
    (ctx, op)
}

async fn sentinel_checkpoint(
    State(engine): State<Arc<Engine>>,
    Extension(principal): Extension<Principal>,
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    // `spawn_blocking`: o `checkpoint()` varre o log e escreve em disco. Corrido
    // directamente no handler, bloqueava uma thread do reactor do tokio — e o
    // reactor tem um número fixo delas, portanto bastam alguns pedidos destes em
    // paralelo para o servidor deixar de aceitar QUALQUER pedido, incluindo os
    // que não tocam no disco. O vizinho `sentinel_incident_why` já fazia isto.
    let (ctx, op) = rest_admin(
        &principal,
        "sentinel-checkpoint",
        serde_json::json!({}),
        None,
    );
    match tokio::task::spawn_blocking(move || {
        engine.execute_admin(&ctx, &op, |_| {
            runtime
                .checkpoint()
                .map_err(|e| heraclitus_core::HeraclitusError::Config(e.to_string()))
        })
    })
    .await
    {
        Ok(Ok(lsn)) => Json(serde_json::json!({ "checkpoint_lsn": lsn })).into_response(),
        Ok(Err(error)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

async fn sentinel_incidents(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Query(query): Query<SentinelIncidentQuery>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    let filter = match incident_filter(query) {
        Ok(filter) => filter,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response()
        }
    };
    // `spawn_blocking` pela mesma razão do `/sentinel/checkpoint`: esta consulta
    // percorre o log e não pode correr no reactor.
    match tokio::task::spawn_blocking(move || runtime.query_incidents(filter))
        .await
        .unwrap_or_else(|erro| Err(heraclitus_sentinel::SentinelError::Config(erro.to_string())))
    {
        Ok(incidents) => Json(serde_json::json!({
            "incidents": incidents,
            "count": incidents.len()
        }))
        .into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

async fn sentinel_incident(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Path(id): Path<String>,
    Query(query): Query<SentinelIncidentQuery>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    // `spawn_blocking`: o ramo `as_of` replaya o log. Ver o comentário do
    // `/sentinel/checkpoint`.
    let result = tokio::task::spawn_blocking(move || {
        if let Some(as_of_lsn) = query.as_of_lsn {
            runtime.incident_as_of(&id, as_of_lsn)
        } else {
            Ok(runtime.get_incident(&id))
        }
    })
    .await
    .unwrap_or_else(|erro| Err(heraclitus_sentinel::SentinelError::Config(erro.to_string())));
    match result {
        Ok(Some(incident)) => Json(incident).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "incident_not_found" })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

async fn sentinel_incident_evidence(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Path(id): Path<String>,
    Query(query): Query<SentinelIncidentQuery>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    // `spawn_blocking` pela mesma razão do handler acima.
    let result = tokio::task::spawn_blocking(move || {
        if let Some(as_of_lsn) = query.as_of_lsn {
            runtime.incident_as_of(&id, as_of_lsn)
        } else {
            Ok(runtime.get_incident(&id))
        }
    })
    .await
    .unwrap_or_else(|erro| Err(heraclitus_sentinel::SentinelError::Config(erro.to_string())));
    match result {
        Ok(Some(incident)) => Json(serde_json::json!({
            "incident_id": incident.incident_id,
            "evidence": incident.evidence
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "incident_not_found" })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct SentinelApprovalBody {
    approval_id: String,
    proposal_id: String,
    /// Opcional, e NAO e o que fica registado. Se vier, tem de coincidir com a
    /// identidade autenticada — um cliente que peca para registar outra pessoa
    /// leva 403 em vez de ser silenciosamente corrigido, para que a tentativa
    /// seja visivel.
    #[serde(default)]
    approver: Option<String>,
    #[serde(default)]
    reason: String,
    /// Chave de idempotência do protocolo administrativo (SPEC-0089). Sem
    /// ela usa-se o `request_id` do contexto — um retry deixa de ser
    /// reconhecido como o mesmo pedido, mas nunca é aplicado em duplicado
    /// sem rasto.
    #[serde(default)]
    idempotency_key: Option<String>,
}

async fn sentinel_approve(
    State(engine): State<Arc<Engine>>,
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Extension(principal): Extension<Principal>,
    Path(incident_id): Path<String>,
    Json(body): Json<SentinelApprovalBody>,
) -> Response {
    sentinel_approval(engine, runtime, principal, incident_id, body, true).await
}

async fn sentinel_deny(
    State(engine): State<Arc<Engine>>,
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Extension(principal): Extension<Principal>,
    Path(incident_id): Path<String>,
    Json(body): Json<SentinelApprovalBody>,
) -> Response {
    sentinel_approval(engine, runtime, principal, incident_id, body, false).await
}

/// Aprovação/recusa humana pelo REST.
///
/// Conferência de 2026-10-02 (SPEC-0089 §2/§6): o gRPC equivalente
/// (`Admin op="sentinel-approve"`) já passava pelo `execute_admin` — intenção
/// durável antes do efeito, idempotência, resultado no log — e pelo
/// `audit_admin`. O REST gravava a aprovação directamente, sem nenhum dos
/// dois: a mesma decisão humana tinha garantias diferentes consoante a porta.
async fn sentinel_approval(
    engine: Arc<Engine>,
    runtime: Option<Arc<SentinelRuntime>>,
    principal: Principal,
    incident_id: String,
    body: SentinelApprovalBody,
    approved: bool,
) -> Response {
    let identidade = IdentidadeRest(principal.name.clone());
    // O `approver` vinha do CORPO: qualquer chamador registava uma aprovacao
    // humana em nome de quem quisesse, e um registo de aprovacao existe
    // precisamente para atribuir responsabilidade. Agora o registado e sempre a
    // identidade autenticada.
    //
    // Esta verificacao vem ANTES da guarda do runtime de proposito: tentar
    // registar uma aprovacao em nome de outra pessoa e um erro do PEDIDO, e a
    // resposta a isso nao pode depender de o sentinel estar ou nao ligado.
    let approver = match crate::auth::vincular_aprovador(body.approver.as_deref(), &identidade.0) {
        Ok(a) => a.to_owned(),
        Err(erro) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": erro })),
            )
                .into_response();
        }
    };
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    let operation = if approved {
        "sentinel-approve"
    } else {
        "sentinel-deny"
    };
    let ctx = crate::trusted_admin::AdminContext::new(
        principal.name.clone(),
        "local",
        principal
            .roles
            .iter()
            .map(|role| format!("{role:?}").to_lowercase())
            .collect(),
    );
    // Os mesmos campos que o gRPC recebe em `arg`, para o digest dos
    // parâmetros descrever o pedido inteiro e não só o nome da operação.
    let details = serde_json::json!({
        "incident_id": incident_id,
        "proposal_id": body.proposal_id,
        "approval_id": body.approval_id,
        "approver": approver,
        "reason": body.reason,
    })
    .to_string();
    let key = body
        .idempotency_key
        .clone()
        .filter(|k| !k.is_empty())
        .unwrap_or_else(|| ctx.request_id.clone());
    let mut op = crate::trusted_admin::AdminOperation::new(
        key.clone(),
        key,
        crate::trusted_admin::AdminOperationKind::Custom {
            name: operation.into(),
            details: details.clone(),
        },
        "authenticated REST sentinel approval",
    );
    op.parameters_digest = blake3::hash(details.as_bytes()).to_hex().to_string();
    // A meta-auditoria é a do middleware (que também vê as recusas antes
    // daqui: aprovador trocado, Sentinel indisponível, corpo inválido —
    // revisão de 2026-10-03). `operation`/`principal` ficam no diário do
    // `execute_admin`.
    let result = tokio::task::spawn_blocking(move || {
        let aprovar = || {
            runtime
                .persist_human_approval_for(
                    &incident_id,
                    &body.proposal_id,
                    &body.approval_id,
                    &approver,
                    approved,
                    &body.reason,
                )
                .map_err(|error| heraclitus_core::HeraclitusError::Config(error.to_string()))
        };
        if engine.is_replicated() {
            // O `execute_admin` recusa SEMPRE em nós replicados (falta o
            // protocolo de reconciliação distribuída). Antes desta ronda o
            // REST aprovava no líder; passar pelo `execute_admin` deixou o
            // cluster sem NENHUMA porta para aprovar ou recusar uma acção do
            // Sentinel (revisão de 2026-10-03). Aqui mantém-se o caminho
            // anterior — a aprovação continua a passar pelo consenso e pela
            // meta-auditoria; só o diário de intenção fica de fora, como no
            // resto da administração em cluster.
            aprovar()
        } else {
            engine.execute_admin(&ctx, &op, |_token| aprovar())
        }
    })
    .await;
    match result {
        Ok(Ok(lsn)) => Json(serde_json::json!({
            "approved": approved,
            "approval_lsn": lsn
        }))
        .into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

fn l4_json(lsn: u64, episode: &heraclitus_core::Episode) -> serde_json::Value {
    serde_json::json!({
        "lsn": lsn,
        "id": episode.id.to_string(),
        "kind": episode.kind.label(),
        "content": bytes_str(&episode.content),
        "attrs": episode.attrs,
        "parents": episode.parents.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
}

async fn sentinel_actions(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Query(query): Query<SentinelIncidentQuery>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    let limit = query.limit.unwrap_or(100).min(10_000);
    // Auditoria recursiva 2026-10-03, iteração 1 — antes pedia-se a
    // `l4_events(None, ..)` as `limit` linhas L4 mais antigas de QUALQUER tipo
    // e só depois se filtravam as acções: o `limit` era gasto por
    // investigações e decisões e as acções recentes nunca apareciam.
    // `action_events` filtra o tipo antes do corte e devolve as mais recentes.
    let result = tokio::task::spawn_blocking(move || {
        runtime.action_events(query.incident_id.as_deref(), query.as_of_lsn, limit)
    })
    .await;
    match result {
        Ok(Ok(rows)) => {
            let actions: Vec<_> = rows
                .into_iter()
                .map(|(lsn, episode)| l4_json(lsn, &episode))
                .collect();
            Json(serde_json::json!({ "actions": actions, "count": actions.len() })).into_response()
        }
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

async fn sentinel_action(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Path(id): Path<String>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    // Auditoria recursiva 2026-10-03, iteração 1 — a procura via
    // `l4_events(None, None, None, 10_000)` + `find` só via as primeiras
    // 10 000 linhas L4 e dava 404 para acções gravadas depois delas;
    // `find_action` percorre o log inteiro em lotes.
    let result = tokio::task::spawn_blocking(move || runtime.find_action(&id)).await;
    match result {
        Ok(Ok(Some((lsn, episode)))) => Json(l4_json(lsn, &episode)).into_response(),
        Ok(Ok(None)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "action_not_found" })),
        )
            .into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

async fn sentinel_incident_why(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
    Path(id): Path<String>,
    Query(query): Query<SentinelIncidentQuery>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    let as_of = query.as_of_lsn;
    let result = tokio::task::spawn_blocking(move || {
        let incident = match as_of {
            Some(lsn) => runtime.incident_as_of(&id, lsn)?,
            None => runtime.get_incident(&id),
        };
        let records = runtime.l4_events(None, Some(&id), as_of, 10_000)?;
        Ok::<_, heraclitus_sentinel::SentinelError>((incident, records))
    })
    .await;
    match result {
        Ok(Ok((Some(incident), records))) => {
            let records: Vec<_> = records
                .iter()
                .map(|(lsn, episode)| l4_json(*lsn, episode))
                .collect();
            Json(serde_json::json!({
                "incident": incident,
                "why": {
                    "evidence": incident.evidence,
                    "risk_score": incident.risk_score,
                    "records": records
                }
            }))
            .into_response()
        }
        Ok(Ok((None, _))) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "incident_not_found" })),
        )
            .into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

async fn sentinel_dashboard(
    Extension(runtime): Extension<Option<Arc<SentinelRuntime>>>,
) -> Response {
    let Some(runtime) = runtime else {
        return sentinel_unavailable();
    };
    let result = tokio::task::spawn_blocking(move || {
        let status = runtime.status();
        let incidents = runtime.current_incidents();
        // Auditoria recursiva 2026-10-03, iteração 1: contar aqui os
        // `SecurityApproval` das primeiras 10 000 linhas L4 dava as decisões
        // humanas JÁ tomadas, não as pendentes, e ignorava as mais recentes.
        // O runtime calcula "pedidas e ainda sem decisão" sobre o log inteiro.
        let approvals = runtime.pending_approvals()?;
        Ok::<_, heraclitus_sentinel::SentinelError>((status, incidents, approvals))
    })
    .await;
    match result {
        Ok(Ok((status, incidents, approvals))) => {
            let active = incidents
                .iter()
                .filter(|incident| {
                    !matches!(
                        incident.state,
                        IncidentState::Resolved | IncidentState::FalsePositive
                    )
                })
                .count();
            let critical = incidents
                .iter()
                .filter(|incident| incident.severity >= 8)
                .count();
            Json(serde_json::json!({
                "status": status,
                "threat_level": if critical > 0 { "critical" } else if active > 0 { "elevated" } else { "normal" },
                "active_incidents": active,
                "critical_incidents": critical,
                "pending_approvals": approvals,
                "incidents": incidents,
                "why_endpoint": "/sentinel/incidents/:id/why"
            }))
            .into_response()
        }
        Ok(Err(error)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": error.to_string() })),
        )
            .into_response(),
    }
}

/// CORS por lista explícita de origens. Vazio ⇒ nenhum cabeçalho, que é o
/// comportamento histórico.
///
/// Escrito à mão em vez de puxar o `tower-http`: são 30 linhas, e a política
/// aqui é restritiva de um modo que a camada genérica tornaria fácil de
/// afrouxar por acidente. **Nunca emite `*`** — este REST tem rotas que
/// escrevem e liga-se a `127.0.0.1`; um wildcard deixaria qualquer página que
/// o operador visitasse falar com a base de dados dele através do browser.
fn aplicar_cors(routes: Router, origens: Vec<String>) -> Router {
    // Validar à entrada em vez de confiar. Uma origem malformada nunca vai
    // casar com o `Origin` que o browser envia, e o sintoma seria o painel a
    // dizer "bloqueado por CORS" com a configuração aparentemente correta —
    // horas a depurar o lado errado. Um `*` aqui seria pior: o operador
    // pensaria tê-lo autorizado e o código ignorá-lo-ia em silêncio.
    let (validas, rejeitadas): (Vec<String>, Vec<String>) = origens.into_iter().partition(|o| {
        // Forma de "serialized origin" (RFC 6454): esquema://host[:porta], sem
        // barra final, sem caminho, sem wildcard.
        (o.starts_with("http://") || o.starts_with("https://"))
            && !o.contains('*')
            && !o.ends_with('/')
            && o.matches('/').count() == 2
    });
    for r in &rejeitadas {
        tracing::warn!(
            origem = %r,
            "rest_cors_origins: entrada IGNORADA — tem de ser esquema://host[:porta], \
             sem barra final e sem `*` (o wildcard nunca é aceite nesta superfície)"
        );
    }
    if validas.is_empty() {
        if !rejeitadas.is_empty() {
            tracing::warn!("rest_cors_origins: nenhuma origem válida — CORS fica DESLIGADO");
        }
        return routes;
    }
    tracing::info!(origens = ?validas, "CORS ativo para estas origens");
    let permitidas = Arc::new(validas);
    routes.layer(middleware::from_fn(move |req: Request, next: Next| {
        let permitidas = permitidas.clone();
        async move {
            let autorizada = req
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .filter(|o| permitidas.iter().any(|p| p == o))
                .map(|o| o.to_string());

            // Preflight: responder aqui, sem tocar no handler.
            if req.method() == axum::http::Method::OPTIONS {
                let mut b = Response::builder().status(StatusCode::NO_CONTENT);
                if let Some(o) = &autorizada {
                    b = b
                        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, o.as_str())
                        .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS")
                        .header(
                            header::ACCESS_CONTROL_ALLOW_HEADERS,
                            "authorization, content-type",
                        )
                        // SEM `Allow-Credentials`, deliberadamente. O painel
                        // envia `Authorization` explicitamente, portanto não
                        // precisa dele. COM ele, bastava o operador ter feito
                        // login uma vez neste servidor no browser: qualquer
                        // página servida na origem autorizada podia então fazer
                        // `fetch(..., {credentials:'include'})`, o browser
                        // anexava sozinho a credencial guardada, e o cabeçalho
                        // tornava a resposta LEGÍVEL — leitura do log inteiro e
                        // escrita por /hvm/*, sem nunca saber a password.
                        .header(header::ACCESS_CONTROL_MAX_AGE, "600")
                        // Sem `Vary: Origin` um intermediário podia servir a
                        // resposta de uma origem autorizada a outra qualquer.
                        .header(header::VARY, "Origin");
                }
                return b.body("".into()).unwrap();
            }

            let mut resp = next.run(req).await;
            if let Some(o) = autorizada {
                let h = resp.headers_mut();
                if let Ok(v) = o.parse() {
                    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
                }
                // `append` e nao `insert`: um handler pode ja ter posto o seu
                // proprio `Vary`, e substitui-lo estragaria a chave de cache dele.
                h.append(header::VARY, "Origin".parse().unwrap());
            }
            resp
        }
    }))
}

/// `GET /live/events` → SSE com **metadados** de cada append confirmado.
///
/// O log já emitia isto: `Log::tail_subscribe` devolve um broadcast alimentado
/// pelo worker a cada registo commitado. Não havia era quem o expusesse.
///
/// ## O que NÃO vai no fluxo, e porquê
///
/// Nem `content` nem os valores dos `attrs`. O broadcast do log transporta o
/// episódio **antes de ser cifrado** — a cifra é aplicada ao payload que vai
/// para o disco, não à cópia que segue para o canal. Ou seja, com
/// `encryption_at_rest` ligado, o que está guardado vai cifrado mas o que passa
/// aqui iria em claro. Reencaminhar isso para um browser desfazia exatamente o
/// que a cifra em repouso e o crypto-shred existem para proteger.
///
/// ## O que vai, e a ressalva que fica
///
/// `lsn`, `agent_id`, `kind`, `bytes` e o instante. É quanto basta para ver
/// ritmo, origem e mistura de tipos.
///
/// **Ressalva séria:** no modelo do Forge o `agent_id` é o **titular** dos
/// dados (`titular:<id>`), não o produtor — é a chave por que o
/// crypto-shred apaga. Está pseudonimizado por HMAC na ponte, portanto não é
/// diretamente identificante, mas é um pseudónimo estável por pessoa. Este
/// endpoint fica atrás da autenticação de administração, o que é proporcional
/// para quem já podia consultar tudo por `/sql` — **mas um painel destes num
/// ecrã de parede tem outra exposição**. Quem o puser à vista deve pensar nisso.
async fn live_events(
    State(engine): State<Arc<Engine>>,
) -> axum::response::Sse<
    impl tokio_stream::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>,
> {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use tokio_stream::StreamExt;

    let rx = engine.log.tail_subscribe();
    let fluxo = tokio_stream::wrappers::BroadcastStream::new(rx).map(|item| {
        let dado = match item {
            Ok((lsn, ep)) => serde_json::json!({
                "lsn": lsn,
                "agent_id": ep.agent_id,
                "kind": rotulo_kind(&ep.kind),
                "bytes": ep.content.len(),
                "attrs": ep.attrs.len(),
                // Como STRING, nao como numero. Um HLC ronda 1,17e17, e o
                // `Number` do JavaScript so e exato ate 2^53 (9,0e15): ao
                // desserializar, os 16 bits do contador logico eram
                // silenciosamente arredondados. Quem comparasse dois `ts_hlc`
                // vindos do painel podia ve-los iguais sendo diferentes — num
                // sistema cuja premissa e a ordem total dos eventos.
                "ts_hlc": ep.ts_hlc.to_string(),
                // O HLC é `(milissegundos << 16) | contador` (core/src/hlc.rs).
                // Enviar já em milissegundos evita que o cliente tenha de
                // deslocar 64 bits — em JavaScript o `>>` é de 32 e truncava.
                "t_ms": ep.ts_hlc >> 16,
            }),
            // O canal tem 4096 de folga. Um cliente mais lento que a ingestão
            // fica para trás e o broadcast descarta — que é o correto numa
            // vista AO VIVO (quer-se o agora, não a fila). Mas tem de ser dito:
            // um painel que silenciosamente salta 200 mil eventos mente sobre
            // o que mostra.
            Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n)) => {
                serde_json::json!({ "saltados": n })
            }
        };
        Ok(Event::default().data(dado.to_string()))
    });

    Sse::new(fluxo).keep_alive(KeepAlive::default())
}

/// Rótulo estável para o tipo de evento. `Custom` já traz o nome; os restantes
/// usam o `Debug` da variante.
fn rotulo_kind(k: &heraclitus_core::EventKind) -> String {
    match k {
        heraclitus_core::EventKind::Custom(s) => s.clone(),
        outro => format!("{outro:?}"),
    }
}

/// `GET /replay[?executar=1]` — prova de reconstrução determinista.
///
/// Sem `executar`, devolve só os hashes atuais: barato, não toca em nada, e
/// serve para comparar com outra instância ou outro momento.
///
/// Com `executar=1`, reconstrói as views a partir do LSN 0 e compara os hashes
/// antes/depois. É caro e mexe nas views vivas — nunca acontece por omissão.
async fn replay(
    State(engine): State<Arc<Engine>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    // Um GET NÃO muta estado. `GET /replay?executar=1` disparava um rebuild
    // completo desde o LSN 0 — trabalho pesado e destrutivo de estado derivado,
    // alcançável por uma simples navegação: uma tag `<img>` numa página
    // qualquer bastava, porque um GET não é protegido por CORS (o browser
    // envia-o e só esconde a resposta) e a auth REST é opcional em loopback.
    //
    // O GET fica com a prova em seco. Quem quer executar usa POST — e recusar
    // explicitamente é melhor do que ignorar o parâmetro em silêncio, porque
    // quem já dependia disto fica a saber, em vez de deixar de reconstruir sem
    // reparar.
    if matches!(
        q.get("executar").map(|s| s.as_str()),
        Some("1") | Some("true")
    ) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(serde_json::json!({
                "error": "executar=1 muta estado e exige POST /replay",
                "hint": "GET /replay devolve a prova sem reconstruir"
            })),
        )
            .into_response();
    }
    replay_executar(State(engine), false).await
}

/// `POST /replay[?executar=1]` — o mesmo, com autorização para reconstruir.
async fn replay_post(
    Extension(principal): Extension<Principal>,
    State(engine): State<Arc<Engine>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let executar = matches!(
        q.get("executar").map(|s| s.as_str()),
        Some("1") | Some("true")
    );
    if !executar {
        return replay_executar(State(engine), false).await;
    }
    let (ctx, op) = rest_admin(
        &principal,
        "rebuild",
        serde_json::json!({"executar":true}),
        q.get("idempotency_key").cloned(),
    );
    match tokio::task::spawn_blocking(move || {
        engine.execute_admin(&ctx, &op, |_| {
            let value = engine.replay_prova(true);
            if value.get("erro").is_some() {
                return Err(heraclitus_core::HeraclitusError::Config(value.to_string()));
            }
            Ok(value)
        })
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        result => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("administrative replay: {result:?}"),
        )
            .into_response(),
    }
}

async fn replay_executar(State(engine): State<Arc<Engine>>, executar: bool) -> Response {
    let out = tokio::task::spawn_blocking(move || engine.replay_prova(executar))
        .await
        .unwrap_or_else(|e| serde_json::json!({ "erro": format!("join: {e}") }));
    Json(out).into_response()
}

/// `GET /fontes` — quem escreve neste log, quanto, e desde/ate quando.
async fn fontes(State(engine): State<Arc<Engine>>) -> Json<serde_json::Value> {
    // `spawn_blocking`: percorre o indice de atributos e o catalogo. Ver o
    // comentario do `/sentinel/checkpoint`.
    Json(
        tokio::task::spawn_blocking(move || engine.fontes())
            .await
            .unwrap_or_else(|e| serde_json::json!({ "error": format!("join: {e}") })),
    )
}

/// `GET /fontes/:id` — características de uma fonte: tipos, campos, principais.
async fn fonte_detalhe(
    State(engine): State<Arc<Engine>>,
    Path(id): Path<String>,
) -> Json<serde_json::Value> {
    let out = tokio::task::spawn_blocking(move || engine.fonte_detalhe(&id, 2_000))
        .await
        .unwrap_or_else(|e| serde_json::json!({ "error": format!("join: {e}") }));
    Json(out)
}

/// `GET /atributos` — campos indexados e cardinalidade (matéria-prima do ROPA).
async fn atributos(State(engine): State<Arc<Engine>>) -> Json<serde_json::Value> {
    // `spawn_blocking` pela mesma razao do `/fontes`.
    Json(
        tokio::task::spawn_blocking(move || engine.atributos())
            .await
            .unwrap_or_else(|e| serde_json::json!({ "error": format!("join: {e}") })),
    )
}

/// `GET /diff?de=&ate=` — o que mudou entre dois instantes do log.
///
/// As pontas aceitam-se em LSN (`de`/`ate`) ou em milissegundos epoch
/// (`de_ms`/`ate_ms`), que sao convertidos por busca binaria sobre o log. A
/// forma por tempo e a que uma pessoa usa; a forma por LSN e a que um auditor
/// cita, porque nao depende de relogios.
///
/// Sem qualquer parametro, a janela e a ultima hora.
async fn diff(
    State(engine): State<Arc<Engine>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Json<serde_json::Value> {
    let num = |k: &str| q.get(k).and_then(|v| v.parse::<u64>().ok());
    let (de_ms, ate_ms, de_lsn, ate_lsn) = (num("de_ms"), num("ate_ms"), num("de"), num("ate"));
    let topo = num("topo").unwrap_or(12).clamp(1, 200) as usize;

    let out = tokio::task::spawn_blocking(move || {
        let head = engine.head();
        let ate = ate_lsn
            .or_else(|| ate_ms.map(|m| engine.lsn_em(m)))
            .unwrap_or(head);
        let de = de_lsn
            .or_else(|| de_ms.map(|m| engine.lsn_em(m)))
            .unwrap_or_else(|| {
                // Sem janela pedida: a ultima hora de INGESTAO. Cair para "desde o
                // inicio" seria pior — num log grande devolve tudo como "novo" e da
                // a impressao de que tudo apareceu agora.
                match engine.ts_ms(ate.saturating_sub(1)) {
                    Some(ms) => engine.lsn_em(ms.saturating_sub(3_600_000)),
                    None => 0,
                }
            });
        engine.diff(de, ate, topo)
    })
    .await
    .unwrap_or_else(|e| serde_json::json!({ "error": format!("join: {e}") }));
    Json(out)
}

/// `GET /titular/:id` — pegada de um titular (LGPD art. 18, I e II).
/// Devolve METADADOS: quantos eventos, de que tipos, desde quando, e se a
/// chave dele ainda existe. Nunca devolve conteudo.
async fn titular(
    State(engine): State<Arc<Engine>>,
    Path(id): Path<String>,
) -> Json<serde_json::Value> {
    // `Engine::titular` toma o RwLock do indice de atributos e faz uma leitura
    // de disco por LSN do titular — trabalho bloqueante que, corrido direto no
    // future do axum, prende uma worker thread do reactor. Todos os outros
    // handlers pesados deste ficheiro ja usam `spawn_blocking`; este era o unico
    // fora do padrao.
    let out = tokio::task::spawn_blocking(move || engine.titular(&id, 50))
        .await
        .unwrap_or_else(|e| serde_json::json!({ "error": format!("join: {e}") }));
    Json(out)
}

/// `GET /titular/:id/acessos` — eventos de auditoria que mencionam este titular.
async fn titular_acessos(
    State(engine): State<Arc<Engine>>,
    Path(id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let out = tokio::task::spawn_blocking(move || engine.titular_acessos(&id, 100))
        .await
        .unwrap_or_else(|e| serde_json::json!({ "error": format!("join: {e}") }));
    // Um relatório incompleto (erro de leitura do log) não pode sair como
    // 200: quem o recebe toma-o pela lista completa de acessos do titular.
    let estado = if out.get("error").is_some() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (estado, Json(out))
}

/// `POST /titular/:id/eliminar` — crypto-shred (LGPD art. 18, VI).
///
/// DESLIGADO por omissao. Ver `HeraclitusConfig::rest_allow_erasure`: a
/// operacao e irreversivel e o REST so tem Basic auth, que nao distingue
/// papeis. Com o interruptor a `false` responde 403 **e diz qual o comando
/// gRPC equivalente**, que passa pelo RBAC — recusar sem indicar o caminho
/// certo so leva a que alguem procure um atalho pior.
///
/// Exige `{"confirmar": "<id>"}` no corpo: um POST acidental nao apaga nada.
async fn titular_eliminar(
    State(engine): State<Arc<Engine>>,
    Extension(erasure): Extension<ErasureAllowed>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(corpo): Json<serde_json::Value>,
) -> (StatusCode, Json<serde_json::Value>) {
    if !erasure.0 {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "eliminacao pelo REST desligada (rest_allow_erasure = false)",
                "alternativa": format!("Admin RPC com op = \"shred:{id}\", que passa pelo RBAC do gRPC"),
            })),
        );
    }
    if corpo.get("confirmar").and_then(|v| v.as_str()) != Some(id.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "confirmacao em falta: o corpo tem de trazer {\"confirmar\": \"<id>\"}",
            })),
        );
    }
    let alvo = id.clone();
    let ctx = crate::trusted_admin::AdminContext::new(
        principal.name,
        "local",
        principal
            .roles
            .iter()
            .map(|role| format!("{role:?}").to_lowercase())
            .collect(),
    );
    let key = corpo
        .get("idempotency_key")
        .and_then(|v| v.as_str())
        .unwrap_or(&ctx.request_id)
        .to_owned();
    let op = crate::trusted_admin::AdminOperation::new(
        key.clone(),
        key,
        crate::trusted_admin::AdminOperationKind::CryptoShred {
            agent_id: alvo.clone(),
        },
        "authenticated REST erasure",
    );
    let r = tokio::task::spawn_blocking(move || {
        engine.execute_admin(&ctx, &op, |token| engine.shred_effect(&alvo, token))
    })
    .await;
    match r {
        Ok(Ok(destruida)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "chave_destruida": destruida,
                "nota": if destruida {
                    "Chave destruida. O log NAO foi alterado: a cadeia Merkle continua a verificar."
                } else {
                    "Nao havia chave para este titular (ja eliminado, ou nunca escreveu)."
                },
            })),
        ),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": format!("join: {e}") })),
        ),
    }
}

/// `GET /flight/events[?as_of=N]` → corpo `application/vnd.apache.arrow.stream`.
#[cfg(feature = "analytics")]
async fn flight_events(
    State(engine): State<Arc<Engine>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let as_of = q.get("as_of").and_then(|v| v.parse::<u64>().ok());
    let log = engine.log.clone();
    // Materialização em spawn_blocking: nunca no executor async.
    let body = tokio::task::spawn_blocking(move || {
        heraclitus_analytics::flight::events_as_single_ipc(&log, as_of)
    })
    .await;
    match body {
        Ok(Ok(bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/vnd.apache.arrow.stream")
            .body(bytes.into())
            .unwrap(),
        Ok(Err(e)) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(format!("flight: {e}").into())
            .unwrap(),
        Err(e) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(format!("join: {e}").into())
            .unwrap(),
    }
}

/// `POST /sql` — corpo JSON `{"sql":"SELECT ... FROM events ...","as_of":123}`
/// (`as_of` opcional). Devolve as linhas como array JSON. Feature `analytics`:
/// SQL OLAP **read-only** (DataFusion) sobre a tabela `events` materializada do
/// log — a via de agregação sancionada pela I4 (não duplicamos o DataFusion).
/// Admin-gated pela mesma Basic Auth do router.
///
/// Caveat: `LogAnalytics::from_log` materializa o log até ao head (ou `as_of`)
/// por chamada — usar `as_of` e `LIMIT`/`WHERE` para consultas grandes.
#[cfg(feature = "analytics")]
async fn sql(
    State(engine): State<Arc<Engine>>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    use axum::response::IntoResponse;
    let Some(query) = body.get("sql").and_then(|v| v.as_str()).map(str::to_owned) else {
        return (StatusCode::BAD_REQUEST, "corpo requer o campo string `sql`").into_response();
    };
    let as_of = body.get("as_of").and_then(|v| v.as_u64());
    // Admissão: cada `/sql` materializa até SQL_MAX_BYTES do log FORA do pool
    // do DataFusion. Sem tecto de concorrência, N pedidos simultâneos
    // multiplicavam esse pico por N (o Flight já tinha o seu semáforo; o SQL
    // não). Recusa imediata em vez de fila: uma fila esconderia a pressão e
    // manteria os pedidos à espera com o corpo já em memória.
    static ADMISSAO: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let Ok(_vaga) = ADMISSAO
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(SQL_MAX_CONCURRENT)))
        .clone()
        .try_acquire_owned()
    else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            format!("SQL ocupado: {SQL_MAX_CONCURRENT} consultas em curso; tente de novo"),
        )
            .into_response();
    };
    let texto = format!("SQL {query}");
    let resultado = run_sql(&engine, query, as_of).await;
    // Meta-auditoria com o TEXTO da consulta (o middleware genérico só vê o
    // caminho): é o SQL que diz que dados foram lidos.
    let ok = resultado.is_ok();
    let auditor = engine.clone();
    let quem = principal.name.clone();
    let auditada = tokio::task::spawn_blocking(move || auditor.audit_query(&texto, ok, &quem))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
    if let Err(e) = auditada {
        return (StatusCode::SERVICE_UNAVAILABLE, e).into_response();
    }
    match resultado {
        Ok(rows) => Json(serde_json::Value::Array(rows)).into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

/// Orçamento de materialização de UM `POST /sql` (admission control).
///
/// Um `tokio::time::timeout` à volta de um `spawn_blocking` **não cancela** a
/// tarefa bloqueante: no timeout o handler devolvia 408 e a materialização
/// CONTINUAVA a alocar em segundo plano, pelo que pedidos sucessivos se
/// empilhavam até ao OOM — o timeout dava a ilusão de proteção sem proteger. O
/// que limita de facto é um teto DENTRO do trabalho bloqueante, que o faz
/// terminar sozinho; daí o orçamento explícito em vez do timeout na construção.
#[cfg(feature = "analytics")]
const SQL_MAX_ROWS: usize = 2_000_000;
/// O mesmo tecto que o `heraclitus_analytics::DEFAULT_MAX_BYTES` documentado
/// (128 MiB). Estava a 256 MiB: com duas sessões admitidas eram ~512 MiB de
/// entrada fora do pool do DataFusion, o dobro do que a matriz de correções
/// declarava.
#[cfg(feature = "analytics")]
const SQL_MAX_BYTES: usize = heraclitus_analytics::DEFAULT_MAX_BYTES;
/// Consultas `/sql` simultâneas admitidas.
#[cfg(feature = "analytics")]
const SQL_MAX_CONCURRENT: usize = 2;

/// Núcleo testável de `POST /sql`: materializa o log em `spawn_blocking` (nunca
/// no executor async) e corre o SQL no DataFusion. Erro de SQL do utilizador =
/// 400; falha interna (scan/join) = 500; orçamento excedido = 413.
#[cfg(feature = "analytics")]
async fn run_sql(
    engine: &Engine,
    query: String,
    as_of: Option<u64>,
) -> Result<Vec<serde_json::Value>, (StatusCode, String)> {
    let log = engine.log.clone();
    let analytics = tokio::task::spawn_blocking(move || {
        heraclitus_analytics::LogAnalytics::from_log_capped(
            &log,
            as_of,
            SQL_MAX_ROWS,
            SQL_MAX_BYTES,
        )
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")))?
    .map_err(|e| match e {
        // Orçamento excedido é erro do PEDIDO (demasiado largo), não do servidor.
        heraclitus_analytics::AnalyticsError::Budget { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, e.to_string())
        }
        other => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("analytics: {other}"),
        ),
    })?;

    // Aqui o timeout é eficaz: `analytics.sql` é um futuro async, que ao ser
    // largado é mesmo cancelado (ao contrário do `spawn_blocking` acima).
    let rows = tokio::time::timeout(std::time::Duration::from_secs(30), analytics.sql(&query))
        .await
        .map_err(|_| {
            (
                StatusCode::REQUEST_TIMEOUT,
                "timeout executando SQL".to_string(),
            )
        })?
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("sql: {e}")))?;

    if rows.len() > 10_000 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "Conjunto de resultados muito grande (> 10.000 linhas). Utilize LIMIT.".to_string(),
        ));
    }

    Ok(rows)
}

// ── M20 H-VM ledger (KV soberano durável no log) ─────────────────────────────

/// Representa bytes do ledger de forma **injetiva e sem perdas**: UTF-8 válido
/// que não comece por `hex:` vai literal (legível — o caso comum, já que
/// `/hvm/upsert` só aceita `key`/`val` string); qualquer outra coisa (bytes
/// não-UTF-8, ou um literal que colidiria com o prefixo) vira `hex:<hex>`.
///
/// Sem isto, `from_utf8_lossy` mapeava bytes distintos para o MESMO string (com
/// `U+FFFD`): duas chaves binárias diferentes colapsavam na mesma chave JSON e
/// uma sobrescrevia a outra ⇒ entradas desapareciam da resposta. O esquema é
/// injetivo (literais e `hex:…` vivem em namespaces disjuntos; o hex é 1-para-1).
pub(crate) fn bytes_str(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) if !s.starts_with("hex:") => s.to_string(),
        _ => {
            use std::fmt::Write;
            let mut out = String::with_capacity(4 + b.len() * 2);
            out.push_str("hex:");
            for byte in b {
                let _ = write!(out, "{byte:02x}");
            }
            out
        }
    }
}

/// Vista JSON do estado do ledger H-VM (usada pelo handler e testável sem HTTP).
/// Chaves e valores são bytes: renderizados via [`hvm_bytes_str`] (UTF-8 legível
/// quando possível, senão `hex:…`), mais os LSNs de consistência.
fn hvm_state_json(engine: &Engine) -> Result<serde_json::Value, String> {
    let state = engine.hvm_state_shared().map_err(|e| format!("hvm: {e}"))?;
    let entries: serde_json::Map<String, serde_json::Value> = state
        .memory_layers
        .iter()
        .map(|(k, v)| (bytes_str(k), serde_json::Value::String(bytes_str(v))))
        .collect();
    Ok(serde_json::json!({
        "current_lsn": state.current_lsn,
        "max_lsn_applied": state.max_lsn_applied,
        "entries": entries,
    }))
}

/// `GET /hvm/state` → o espaço KV do ledger H-VM (M20) + os LSNs, como JSON.
async fn hvm_state(State(engine): State<Arc<Engine>>) -> Response {
    use axum::response::IntoResponse;
    // Replay do ledger é bloqueante → spawn_blocking (nunca no reactor).
    match tokio::task::spawn_blocking(move || hvm_state_json(&engine)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

/// `POST /hvm/upsert` — corpo `{"key":"…","val":"…"}` (UTF-8) → `{"lsn":n}`.
/// Escrita no ledger via `Engine::append` — logo pelo **consenso** quando a
/// replicação está ativa (num não-líder devolve erro com o hint do líder).
async fn hvm_upsert(
    State(engine): State<Arc<Engine>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    use axum::response::IntoResponse;
    let (Some(key), Some(val)) = (
        body.get("key").and_then(|v| v.as_str()),
        body.get("val").and_then(|v| v.as_str()),
    ) else {
        return (
            StatusCode::BAD_REQUEST,
            "corpo requer os campos string `key` e `val`",
        )
            .into_response();
    };
    let (key, val) = (key.as_bytes().to_vec(), val.as_bytes().to_vec());
    match tokio::task::spawn_blocking(move || engine.hvm_upsert(key, val)).await {
        Ok(Ok(lsn)) => Json(serde_json::json!({ "lsn": lsn })).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("hvm: {e}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

/// `POST /hvm/delete` — corpo `{"key":"…"}` → `{"lsn":n}`.
async fn hvm_delete(
    State(engine): State<Arc<Engine>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    use axum::response::IntoResponse;
    let Some(key) = body.get("key").and_then(|v| v.as_str()) else {
        return (StatusCode::BAD_REQUEST, "corpo requer o campo string `key`").into_response();
    };
    let key = key.as_bytes().to_vec();
    match tokio::task::spawn_blocking(move || engine.hvm_delete(key)).await {
        Ok(Ok(lsn)) => Json(serde_json::json!({ "lsn": lsn })).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("hvm: {e}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

/// `POST /hvm/checkpoint` (sem corpo) — materializa o ledger num Bᵋ-tree no
/// caminho do **servidor** (`<data_dir>/hvm.hbt`; NUNCA um caminho do cliente) →
/// `{"ok":true,"path":"…"}`. É o que traz o `heraclitus-btree` ao caminho vivo.
async fn hvm_checkpoint(State(engine): State<Arc<Engine>>) -> Response {
    use axum::response::IntoResponse;
    match tokio::task::spawn_blocking(move || engine.hvm_checkpoint_default()).await {
        Ok(Ok(path)) => {
            Json(serde_json::json!({ "ok": true, "path": path.to_string_lossy() })).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("hvm: {e}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

// ── Cold tier (feature `tier`) ───────────────────────────────────────────────

/// `GET /tier/sealed` → ids dos segmentos selados (candidatos a demote).
#[cfg(feature = "tier")]
async fn tier_sealed(State(engine): State<Arc<Engine>>) -> Response {
    use axum::response::IntoResponse;
    Json(serde_json::json!({ "sealed": engine.sealed_segment_ids() })).into_response()
}

/// `POST /tier/demote` — corpo `{"segment": <id>}` → o `DemotionReceipt` (JSON).
/// Materializa o segmento selado no cold tier (object store local): `.hrkl` +
/// espelho Parquet + recibo Merkle apenso ao log. Recusado com 409 sob
/// replicação (o recibo appenda fora do consenso). Op de manutenção: o replay/
/// upload corre inline (aceitável para admin; não é hot-path).
#[cfg(feature = "tier")]
async fn tier_demote(
    Extension(principal): Extension<Principal>,
    State(engine): State<Arc<Engine>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    use axum::response::IntoResponse;
    // §2.6: o RECIBO já passa pelo consenso (Engine::append), mas o OBJETO cold
    // só é materializado no object store LOCAL deste nó — num cluster, os
    // seguidores teriam o recibo sem o objeto. O guard cai quando o store for
    // partilhado (nuvem via config).
    if engine.is_replicated() {
        return (
            StatusCode::CONFLICT,
            "demote requer object store partilhado sob replicacao",
        )
            .into_response();
    }
    let Some(seg) = body.get("segment").and_then(|v| v.as_u64()) else {
        return (
            StatusCode::BAD_REQUEST,
            "corpo requer o campo inteiro `segment`",
        )
            .into_response();
    };
    // demote faz fs::read + blake3 + encode Parquet + fsync — fora do reactor.
    let (ctx, op) = rest_admin(
        &principal,
        "tier-demote",
        body.clone(),
        body.get("idempotency_key")
            .and_then(|k| k.as_str())
            .map(str::to_owned),
    );
    let res = tokio::task::spawn_blocking(move || {
        engine.execute_admin(&ctx, &op, |_| {
            let receipt =
                tokio::runtime::Handle::current().block_on(engine.demote_segment_any(seg))?;
            Ok(demotion_receipt_json(&receipt))
        })
    })
    .await;
    match res {
        Ok(Ok(r)) => Json(r).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("tier: {e}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

/// `GET /tier/receipts` → recibos de demote no log (o que já foi para o cold tier).
#[cfg(feature = "tier")]
async fn tier_receipts(State(engine): State<Arc<Engine>>) -> Response {
    use axum::response::IntoResponse;
    // Scan do log em spawn_blocking (nunca no reactor).
    match tokio::task::spawn_blocking(move || engine.demotion_receipts_any()).await {
        Ok(Ok(rs)) => {
            let arr: Vec<_> = rs.iter().map(demotion_receipt_json).collect();
            Json(serde_json::json!({ "receipts": arr })).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("tier: {e}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

#[cfg(feature = "tier")]
fn demotion_receipt_json(r: &heraclitus_tier::AnyDemotionReceipt) -> serde_json::Value {
    match r {
        heraclitus_tier::AnyDemotionReceipt::V1(v1) => serde_json::json!({
            "receipt_version": 1,
            "segment_id": v1.segment_id,
            "object_path": v1.object_path,
            "parquet_path": v1.parquet_path,
            "record_count": v1.record_count,
            "min_lsn": v1.min_lsn,
            "max_lsn": v1.max_lsn,
            "logical_root": v1.blake3_root,
        }),
        heraclitus_tier::AnyDemotionReceipt::V2(v2) => serde_json::json!({
            "receipt_version": v2.receipt_version,
            "segment_id": v2.segment_id,
            "generation": v2.generation,
            "object_path": v2.object_path,
            "hrki_path": v2.hrki_path,
            "parquet_path": v2.parquet_path,
            "record_count": v2.record_count,
            "min_lsn": v2.first_lsn,
            "max_lsn": v2.last_lsn,
            "logical_root": v2.logical_root,
            "physical_digest": v2.physical_digest,
            "physical_layout": v2.physical_layout,
            "compression_codec": v2.compression_codec,
        }),
    }
}

/// `GET /tier/fetch/:segment` — recall: busca o segmento demotado do cold tier e
/// devolve os episódios (lsn/agent/kind/content). NÃO reinsere nos índices
/// quentes (recall-on-demand puro; a re-hidratação é follow-up).
#[cfg(feature = "tier")]
async fn tier_fetch(State(engine): State<Arc<Engine>>, Path(segment): Path<u64>) -> Response {
    use axum::response::IntoResponse;
    // fetch_cold_segment faz scan do log + decode do objeto — fora do reactor.
    let res = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(engine.fetch_cold_segment(segment))
    })
    .await;
    match res {
        Ok(Ok(eps)) => {
            let arr: Vec<_> = eps
                .iter()
                .map(|(lsn, e)| {
                    serde_json::json!({
                        "lsn": lsn,
                        "agent_id": e.agent_id,
                        "kind": format!("{:?}", e.kind),
                        "content": bytes_str(&e.content),
                    })
                })
                .collect();
            Json(serde_json::json!({ "segment": segment, "count": arr.len(), "episodes": arr }))
                .into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("tier: {e}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("join: {e}")).into_response(),
    }
}

async fn healthz() -> &'static str {
    "panta rhei"
}

/// `Engine::stats` toma os sete mutexes de índice. O checkpoint segura-os
/// enquanto serializa as views para disco — medido a 2026-09-02 com 8,6 M
/// eventos: 70 s a escrever 1,97 GiB, e um `GET /stats` iniciado dentro dessa
/// janela só respondeu 69,4 s depois. Fora do `spawn_blocking` cada pedido
/// nesse estado prende um fio do reactor durante todo o checkpoint, e um punhado
/// de scrapes de monitorização esgota o pool — os probes de saúde deixam de ser
/// servidos. Mesma razão pela qual `verify` já saiu do reactor.
async fn stats(State(engine): State<Arc<Engine>>) -> Response {
    match tokio::task::spawn_blocking(move || engine.stats()).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "stats_join_failed",
                "message": error.to_string()
            })),
        )
            .into_response(),
    }
}

async fn compliance_status(State(engine): State<Arc<Engine>>) -> Response {
    match tokio::task::spawn_blocking(move || engine.compliance_status()).await {
        Ok(Ok(snapshot)) => Json(snapshot).into_response(),
        Ok(Err(error)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "compliance_status_failed",
                "message": error.to_string()
            })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "compliance_status_join_failed",
                "message": error.to_string()
            })),
        )
            .into_response(),
    }
}

async fn telemetry_health(
    State(engine): State<Arc<Engine>>,
    Query(query): Query<TelemetryHealthQuery>,
) -> Response {
    let as_of_lsn = query.as_of_lsn.unwrap_or_else(|| engine.head());
    // `spawn_blocking`: `telemetry_health_all` toma os locks dos índices e, com
    // `as_of`, reconstrói o estado a partir do log. Ver o comentário do
    // `/sentinel/checkpoint`.
    let result = tokio::task::spawn_blocking(
        move || -> Result<Vec<_>, heraclitus_core::HeraclitusError> {
            Ok(engine
                .try_telemetry_health_all(Some(as_of_lsn))?
                .into_iter()
                .filter(|snapshot| {
                    query
                        .tenant_id
                        .as_ref()
                        .is_none_or(|value| &snapshot.identity.tenant_id == value)
                        && query
                            .datasource_id
                            .as_ref()
                            .is_none_or(|value| &snapshot.identity.datasource_id == value)
                        && query
                            .sensor_id
                            .as_ref()
                            .is_none_or(|value| &snapshot.identity.sensor_id == value)
                })
                .collect())
        },
    )
    .await;
    let sensors = match result {
        Ok(Ok(sensors)) => sensors,
        Ok(Err(error)) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"telemetry_history_unavailable", "message":error.to_string()}))).into_response(),
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"telemetry_query_join_failed", "message":error.to_string()}))).into_response(),
    };
    Json(serde_json::json!({
        "schema": "heraclitus-telemetry-health-snapshot/1.0",
        "as_of_lsn": as_of_lsn,
        "count": sensors.len(),
        "sensors": sensors,
    }))
    .into_response()
}

async fn metrics(
    State(engine): State<Arc<Engine>>,
    Extension(sentinel): Extension<Option<Arc<SentinelRuntime>>>,
) -> Response {
    // `spawn_blocking`: o `prometheus_metrics` percorre o manifesto e conta
    // blocos por segmento. Ver o comentário do `/sentinel/checkpoint` — e este
    // é o handler que um scraper chama de quinze em quinze segundos, para
    // sempre, portanto é o pior de todos para deixar no reactor.
    let metricas = tokio::task::spawn_blocking({
        let engine = engine.clone();
        move || engine.prometheus_metrics()
    })
    .await
    .unwrap_or_else(|erro| {
        Err(heraclitus_core::HeraclitusError::StorageEngine(
            erro.to_string(),
        ))
    });
    match metricas {
        Ok(mut body) => {
            if let Some(runtime) = sentinel {
                let status = runtime.status();
                body.push_str(&format!(
                    concat!(
                        "\nsentinel_events_seen_total {}\n",
                        "sentinel_queue_depth {}\n",
                        "sentinel_queue_overflow_total {}\n",
                        "sentinel_catchup_lag_lsn {}\n",
                        "sentinel_l0_latency_us {}\n",
                        "sentinel_l1_latency_ms {}\n",
                        "sentinel_l2_latency_ms {}\n",
                        "sentinel_l3_latency_ms {}\n",
                        "sentinel_signals_total {}\n",
                        "sentinel_incidents_total {}\n",
                        "sentinel_ai_requests_total {}\n",
                        "sentinel_ai_failures_total {}\n",
                        "sentinel_ai_latency_ms {}\n",
                        "sentinel_ai_tokens_total {}\n",
                        "sentinel_actions_proposed_total {}\n",
                        "sentinel_actions_approved_total {}\n",
                        "sentinel_actions_denied_total {}\n",
                        "sentinel_actions_executed_total {}\n",
                        "sentinel_action_failures_total {}\n"
                    ),
                    status.events_seen_total,
                    status.queue_depth,
                    status.queue_overflow_total,
                    status.detection_lag_lsn,
                    status.l0_latency_us,
                    status.l1_latency_ms,
                    status.l2_latency_ms,
                    status.l3_latency_ms,
                    status.signals_emitted_total,
                    status.incidents_created_total,
                    status.ai_requests_total,
                    status.ai_failures_total,
                    status.ai_latency_ms,
                    status.ai_tokens_total,
                    status.actions_proposed_total,
                    status.actions_approved_total,
                    status.actions_denied_total,
                    status.actions_executed_total,
                    status.action_failures_total,
                ));
            }
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            )
                .into_response()
        }
        Err(error) => (StatusCode::NOT_IMPLEMENTED, error.to_string()).into_response(),
    }
}

/// `heraclitus_state()`: head, segmentos e watermarks — diagnóstico num GET.
///
/// Percorre o manifesto inteiro (1394 segmentos na carga de 2026-09-02) e lê as
/// watermarks das views, portanto compete com o checkpoint pelos mesmos locks.
/// Vale aqui o mesmo que em `stats`: nunca no reactor.
async fn state(State(engine): State<Arc<Engine>>) -> Response {
    match tokio::task::spawn_blocking(move || engine.state()).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "state_join_failed",
                "message": error.to_string()
            })),
        )
            .into_response(),
    }
}

/// Verificação Merkle do log inteiro. `Log::verify` re-lê+re-hasha todos os
/// segmentos → `spawn_blocking` (nunca bloquear o reactor / os probes de saúde).
async fn verify(State(engine): State<Arc<Engine>>) -> (StatusCode, Json<serde_json::Value>) {
    // Uma falha de integridade saía com HTTP **200** e um `{"error": ...}` no
    // corpo. Um cliente que só olhasse ao estado — ou que procurasse campos que
    // ali não vinham — lia isso como sucesso: um painel chegou a escrever
    // "íntegro" por cima de uma corrupção detectada. A deteção de adulteração é
    // a razão de existir deste produto; não pode viajar como 200.
    match tokio::task::spawn_blocking(move || engine.verify()).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": format!("join: {e}") })),
        ),
    }
}

/// Verificação Merkle pontual de um segmento (idem: em `spawn_blocking`).
async fn verify_segment(
    State(engine): State<Arc<Engine>>,
    Path(segment): Path<u64>,
) -> (StatusCode, Json<serde_json::Value>) {
    // Auditoria recursiva 2026-10-03, iteração 1: o `verify` acima já tinha
    // deixado de devolver 200 numa falha de integridade, mas este irmão ficou
    // para trás. Em v6 toda a adulteração de um segmento selado (digest físico
    // catalogado que não bate, relatório lógico falhado, erro de I/O) chega
    // aqui como `Err`, e saía com HTTP 200 e um `{"error": ...}` — um probe que
    // só olhe ao estado lia "segmento íntegro". Mesmo contrato do `verify`.
    match tokio::task::spawn_blocking(move || engine.verify_segment(segment)).await {
        Ok(Ok(v)) => {
            // Auditoria recursiva 2026-10-03, iteração 2: no log Legacy a
            // adulteração de um segmento selado NÃO chega como `Err` —
            // `Log::verify_segment` dobra a corrupção em `valid: false` e
            // devolve `Ok`, pelo que isto saía como 200 enquanto o `/verify`
            // do mesmo ficheiro já dava 500. Só o selado conta: no ativo um
            // `valid: false` pode ser uma cauda ainda a ser escrita, que é
            // exatamente o que o `Log::verify` também deixa de fora. O corpo
            // (raízes computada e guardada) é mantido para diagnóstico.
            let selado_invalido = v["found"] == true && v["sealed"] == true && v["valid"] == false;
            if selado_invalido {
                let mut corpo = v;
                corpo["ok"] = serde_json::Value::Bool(false);
                (StatusCode::INTERNAL_SERVER_ERROR, Json(corpo))
            } else {
                (StatusCode::OK, Json(v))
            }
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": format!("join: {e}") })),
        ),
    }
}

#[cfg(test)]
mod verify_segment_tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig};

    /// Ficheiros físicos (gerações seladas) do segmento `id` em qualquer
    /// subdirectório do data_dir — nome `{id:020}.gNNNN.<layout>.hrkl`.
    fn geracoes_seladas(dir: &std::path::Path, id: u64) -> Vec<std::path::PathBuf> {
        let prefixo = format!("{id:020}.g");
        let mut out = Vec::new();
        let mut pendentes = vec![dir.to_path_buf()];
        while let Some(d) = pendentes.pop() {
            for entrada in std::fs::read_dir(&d).unwrap() {
                let p = entrada.unwrap().path();
                if p.is_dir() {
                    pendentes.push(p);
                    continue;
                }
                let nome = p.file_name().unwrap().to_string_lossy().into_owned();
                if nome.starts_with(&prefixo) && nome.ends_with(".hrkl") {
                    out.push(p);
                }
            }
        }
        out
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: `GET /verify/:segment`
    /// sobre um segmento selado adulterado tem de sair com estado de erro, não
    /// 200. Antes da correção o handler devolvia sempre 200 com `{"error"}`.
    #[tokio::test]
    async fn segmento_adulterado_nao_responde_200() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            segment_max_bytes: 8192, // força sealing rápido
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        for i in 0..500 {
            engine
                .append(Episode::new(
                    "a",
                    EventKind::Observation,
                    format!("evento de enchimento numero {i} para selar o segmento").into_bytes(),
                ))
                .unwrap();
        }
        let sealed = engine.sealed_segment_ids();
        assert!(!sealed.is_empty(), "deve haver >=1 segmento selado");
        let seg = sealed[0];

        // Controlo: o segmento intacto responde 200 e `valid: true`.
        let intacto = verify_segment(State(engine.clone()), Path(seg))
            .await
            .into_response();
        assert_eq!(intacto.status(), StatusCode::OK, "segmento intacto");

        // Adultera um byte a meio de cada geração física do segmento.
        let ficheiros = geracoes_seladas(dir.path(), seg);
        assert!(
            !ficheiros.is_empty(),
            "geração selada do segmento {seg} no disco"
        );
        for f in &ficheiros {
            let mut bytes = std::fs::read(f).unwrap();
            let meio = bytes.len() / 2;
            bytes[meio] ^= 0xFF;
            std::fs::write(f, &bytes).unwrap();
        }

        let adulterado = verify_segment(State(engine.clone()), Path(seg))
            .await
            .into_response();
        assert_eq!(
            adulterado.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "uma adulteração detectada não pode viajar como 200"
        );
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: o mesmo contrato no log
    /// Legacy, onde a adulteração chega como `Ok({"valid": false})` e não como
    /// `Err`. Antes da correção respondia 200.
    #[tokio::test]
    async fn segmento_legacy_adulterado_nao_responde_200() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            segment_max_bytes: 8192, // força sealing rápido
            storage_format: heraclitus_core::StorageFormat::Legacy,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        for i in 0..500 {
            engine
                .append(Episode::new(
                    "a",
                    EventKind::Observation,
                    format!("evento de enchimento numero {i} para selar o segmento").into_bytes(),
                ))
                .unwrap();
        }
        let sealed = engine.sealed_segment_ids();
        assert!(!sealed.is_empty(), "deve haver >=1 segmento selado");
        let seg = sealed[0];

        let intacto = verify_segment(State(engine.clone()), Path(seg))
            .await
            .into_response();
        assert_eq!(intacto.status(), StatusCode::OK, "segmento intacto");

        // Ficheiro Legacy: `{id:020}.hrkl`, em qualquer subdirectório.
        let nome = format!("{seg:020}.hrkl");
        let mut ficheiro = None;
        let mut pendentes = vec![dir.path().to_path_buf()];
        while let Some(d) = pendentes.pop() {
            for entrada in std::fs::read_dir(&d).unwrap() {
                let p = entrada.unwrap().path();
                if p.is_dir() {
                    pendentes.push(p);
                } else if p.file_name().is_some_and(|n| n == nome.as_str()) {
                    ficheiro = Some(p);
                }
            }
        }
        let ficheiro = ficheiro.expect("ficheiro Legacy do segmento selado");

        // Vira um byte a meio (um registo, não o cabeçalho) sem truncar o
        // ficheiro — truncar falharia no Windows se estiver mapeado.
        let len = std::fs::metadata(&ficheiro).unwrap().len();
        let meio = len / 2;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ficheiro)
            .unwrap();
        let mut byte = [0u8; 1];
        f.seek(SeekFrom::Start(meio)).unwrap();
        std::io::Read::read_exact(&mut f, &mut byte).unwrap();
        byte[0] ^= 0xFF;
        f.seek(SeekFrom::Start(meio)).unwrap();
        f.write_all(&byte).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let adulterado = verify_segment(State(engine.clone()), Path(seg))
            .await
            .into_response();
        assert_eq!(
            adulterado.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "uma adulteração detectada no Legacy não pode viajar como 200"
        );
        let corpo = axum::body::to_bytes(adulterado.into_body(), usize::MAX)
            .await
            .unwrap();
        let corpo: serde_json::Value = serde_json::from_slice(&corpo).unwrap();
        assert_eq!(corpo["valid"], false, "o corpo mantém o diagnóstico");
        assert_eq!(corpo["ok"], false);
    }
}

#[cfg(all(test, feature = "analytics"))]
mod sql_tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig};

    fn engine_in(dir: &std::path::Path) -> Engine {
        let cfg = HeraclitusConfig {
            data_dir: dir.to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        Engine::open(&cfg).unwrap()
    }

    /// Gate: a via ligada (`run_sql`) devolve o mesmo que chamar o `LogAnalytics`
    /// de referência diretamente — o wiring nunca altera o resultado. Cobre
    /// também `as_of` e o erro 400 sem pânico.
    #[tokio::test]
    async fn post_sql_group_by_matches_reference() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        for i in 0..12 {
            let e = Episode::new(
                if i % 3 == 0 { "alice" } else { "bob" },
                EventKind::Observation,
                format!("evento {i}").into_bytes(),
            );
            engine.append(e).unwrap();
        }
        let q = "SELECT agent_id, COUNT(*) AS n FROM events GROUP BY agent_id ORDER BY agent_id";

        // Via ligada (o que o handler POST /sql executa).
        let rows = run_sql(&engine, q.to_owned(), None).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["agent_id"], "alice");
        assert_eq!(rows[0]["n"], 4);
        assert_eq!(rows[1]["agent_id"], "bob");
        assert_eq!(rows[1]["n"], 8);

        // Referência: o mesmo SQL direto no LogAnalytics.
        let reference = {
            let log = engine.log.clone();
            let a = heraclitus_analytics::LogAnalytics::from_log(&log, None).unwrap();
            a.sql(q).await.unwrap()
        };
        assert_eq!(rows, reference, "a via ligada difere da referência");

        // Snapshot AS OF: só lsn < 6.
        let as_of = run_sql(
            &engine,
            "SELECT COUNT(*) AS n FROM events".to_owned(),
            Some(6),
        )
        .await
        .unwrap();
        assert_eq!(as_of[0]["n"], 6);

        // SQL inválido = 400, nunca pânico.
        let bad = run_sql(&engine, "SELECT x FROM tabela_inexistente".to_owned(), None).await;
        assert_eq!(bad.unwrap_err().0, StatusCode::BAD_REQUEST);
    }
}

#[cfg(test)]
mod hvm_tests {
    use super::*;
    use heraclitus_core::{FsyncPolicy, HeraclitusConfig};

    fn engine_in(dir: &std::path::Path) -> Engine {
        let cfg = HeraclitusConfig {
            data_dir: dir.to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        Engine::open(&cfg).unwrap()
    }

    /// A vista JSON que o `GET /hvm/state` serve reflete o ledger após
    /// upsert/delete — prova o núcleo do wiring do endpoint sem precisar de HTTP.
    #[test]
    fn hvm_state_json_reflects_the_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        engine
            .hvm_upsert(b"user:1".to_vec(), b"alice".to_vec())
            .unwrap();
        engine
            .hvm_upsert(b"user:2".to_vec(), b"bob".to_vec())
            .unwrap();
        engine.hvm_delete(b"user:1".to_vec()).unwrap();

        let v = hvm_state_json(&engine).unwrap();
        assert_eq!(v["entries"]["user:2"], "bob");
        assert!(
            v["entries"].get("user:1").is_none(),
            "chave apagada não aparece"
        );
        // 3 instruções escritas (upsert/upsert/delete), LSNs 0-indexados ⇒ 2.
        assert!(v["max_lsn_applied"].as_u64().unwrap() >= 2);
    }

    /// Auditoria §6.2: chaves binárias distintas NÃO podem colapsar. Com
    /// `from_utf8_lossy` ambas viravam a mesma string (`U+FFFD`) e uma
    /// sobrescrevia a outra no mapa JSON — uma entrada desaparecia. O esquema
    /// `hex:` é injetivo, por isso as duas sobrevivem com valores próprios.
    #[test]
    fn non_utf8_keys_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        // Dois bytes inválidos em UTF-8, distintos entre si; from_utf8_lossy
        // mapearia ambos para "\u{FFFD}".
        engine.hvm_upsert(vec![0xff], b"um".to_vec()).unwrap();
        engine.hvm_upsert(vec![0xfe], b"dois".to_vec()).unwrap();
        // Valor binário também: deve sair como hex, não corrompido em silêncio.
        engine
            .hvm_upsert(b"bin".to_vec(), vec![0x00, 0xff])
            .unwrap();

        let v = hvm_state_json(&engine).unwrap();
        let entries = v["entries"].as_object().unwrap();
        // As duas chaves binárias sobrevivem, cada uma com o SEU valor.
        assert_eq!(entries["hex:ff"], "um");
        assert_eq!(entries["hex:fe"], "dois");
        assert_eq!(entries.len(), 3, "nenhuma entrada colapsou");
        // Chave UTF-8 continua legível; valor binário vai em hex.
        assert_eq!(entries["bin"], "hex:00ff");
    }

    /// O prefixo `hex:` reservado não pode ser ambíguo: uma chave UTF-8 que já
    /// comece por `hex:` é ela própria codificada, para nunca colidir com a
    /// forma codificada de uma chave binária.
    #[test]
    fn literal_hex_prefix_is_disambiguated() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_in(dir.path());
        // Chave literal "hex:ff" (texto) vs. chave binária 0xff (→ "hex:ff").
        engine
            .hvm_upsert(b"hex:ff".to_vec(), b"literal".to_vec())
            .unwrap();
        engine.hvm_upsert(vec![0xff], b"binario".to_vec()).unwrap();

        let v = hvm_state_json(&engine).unwrap();
        let entries = v["entries"].as_object().unwrap();
        assert_eq!(entries.len(), 2, "as duas não colidem apesar do prefixo");
        // O literal "hex:ff" é re-codificado (hex de b"hex:ff"); o binário 0xff
        // fica "hex:ff". Chaves distintas ⇒ ambas presentes.
        assert_eq!(entries["hex:ff"], "binario");
        assert_eq!(entries["hex:6865783a6666"], "literal");
    }
}

#[cfg(all(test, feature = "tier"))]
mod tier_tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig, StorageFormat};

    /// Demote de um segmento selado produz um recibo verificável e materializa
    /// o objeto cold (.hrkl + Parquet) — prova o wiring do `tier` ponta-a-ponta.
    #[tokio::test]
    async fn demote_sealed_segment_produces_verifiable_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            segment_max_bytes: 8192, // força sealing rápido
            cold_tier_path: dir.path().join("cold"),
            // Este teste cobre o demote v1, que é do LAYOUT LEGADO por
            // definição: os seus recibos são v1 e o espelho é Parquet do
            // caminho antigo. Com o v6 como default, fixar o formato aqui é o
            // que mantém o teste a testar o que diz testar — o equivalente v6
            // é `v6_demote_publica_geracao_receipt_v2_e_faz_recall`.
            storage_format: StorageFormat::Legacy,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..500 {
            engine
                .append(Episode::new(
                    "a",
                    EventKind::Observation,
                    format!("evento de enchimento numero {i} para selar o segmento").into_bytes(),
                ))
                .unwrap();
        }
        let sealed = engine.sealed_segment_ids();
        assert!(!sealed.is_empty(), "deve haver >=1 segmento selado");
        let seg = sealed[0];

        let receipt = engine.demote_segment(seg).await.unwrap();
        assert_eq!(receipt.segment_id, seg);
        assert!(receipt.record_count > 0, "recibo conta registos");
        assert!(receipt.parquet_path.is_some(), "espelho Parquet criado");

        // O recibo verifica: re-computa o Merkle do objeto cold e confere.
        assert!(
            engine.verify_demotion(&receipt).await.unwrap(),
            "recibo verifica"
        );

        // Recall round-trip: o recibo está listado e o segmento busca-se de volta
        // do cold tier (object store) com todos os episódios.
        let receipts = engine.demotion_receipts().unwrap();
        assert!(
            receipts.iter().any(|r| r.segment_id == seg),
            "recibo listado"
        );
        let back = engine.fetch_cold_segment(seg).await.unwrap();
        assert_eq!(
            back.len() as u64,
            receipt.record_count,
            "recall devolve todos os episódios"
        );

        // GUARDA R21 (padrão §2.6, o mesmo do H-VM): o episódio DemotionReceipt
        // — agora appendado pelo Engine::append (caminho unificado) — tem de
        // ficar indexado AO VIVO igual ao que o boot-replay produz, senão o
        // state_hash do grafo diverge entre um nó recém-escrito e um reaberto.
        let live_hash = engine.graph_state_hash();
        drop(engine);
        let engine2 = Engine::open(&cfg).unwrap();
        assert_eq!(
            live_hash,
            engine2.graph_state_hash(),
            "recibo de demote indexado ao vivo ≡ boot-replay (state_hash idêntico)"
        );
    }

    /// SPEC-0050 Fase 6 — a projecção lakehouse vista do servidor.
    ///
    /// O teste de integração do `heraclitus-tier` prova a exportação em si.
    /// Este prova a canalização que o servidor usa: `Engine` em v6 ->
    /// `log.v6_arc()` -> `LakehouseWorker` construído a partir dos campos de
    /// configuração -> métricas do endpoint `/metrics`.
    ///
    /// O que se verifica aqui e em mais lado nenhum é o **atraso de
    /// exportação**: `parquet_export_lag_lsn` é positivo enquanto a fila tem
    /// segmentos e cai a zero quando a tabela apanha o log. Antes desta fase
    /// essa métrica media um pipeline que nunca corria, portanto crescia para
    /// sempre — um número que parecia saúde e era ficção.
    #[tokio::test]
    async fn v6_lakehouse_exporta_e_zera_o_atraso_da_metrica() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().join("v6"),
            storage_format: StorageFormat::V6,
            fsync: FsyncPolicy::Always,
            segment_max_bytes: 4096,
            cold_tier_path: dir.path().join("cold-v6"),
            v6_packing_interval_secs: 0,
            v6_hrki_interval_secs: 0,
            v6_lakehouse_interval_secs: 0,
            v6_lakehouse_path: dir.path().join("lakehouse").to_string_lossy().into_owned(),
            v6_lakehouse_table: "episodios".into(),
            ..Default::default()
        };
        cfg.validate_security().unwrap();
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..200 {
            engine
                .append(Episode::new(
                    "lakehouse",
                    EventKind::Observation,
                    format!("evento-fase6-{i}-{}", "p".repeat(64)).into_bytes(),
                ))
                .unwrap();
        }
        let log = engine.log.v6_arc().unwrap();
        log.seal_active().unwrap();
        log.pack_pending(heraclitus_log::v6::PackingProfile::Balanced)
            .unwrap();

        let atraso_antes = engine.storage_metrics()["parquet_export_lag_lsn"]
            .as_u64()
            .unwrap();
        assert!(
            atraso_antes > 0,
            "com segmentos por exportar o atraso tem de ser positivo"
        );

        std::fs::create_dir_all(&cfg.v6_lakehouse_path).unwrap();
        let worker = heraclitus_tier::LakehouseWorker::open_location(
            &cfg.v6_lakehouse_path,
            cfg.v6_lakehouse_table.clone(),
            log.manifest().storage_namespace_id,
        )
        .unwrap();
        let saidas = worker.export_pending(&log).await.unwrap();
        assert!(!saidas.is_empty(), "nada foi exportado");
        assert!(saidas.iter().all(|s| s.attached));

        let atraso_depois = engine.storage_metrics()["parquet_export_lag_lsn"]
            .as_u64()
            .unwrap();
        assert!(
            atraso_depois < atraso_antes,
            "o atraso não desceu: {atraso_antes} -> {atraso_depois}"
        );
        let manifesto = log.manifest();
        assert_eq!(
            manifesto.exported_through_lsn,
            saidas.iter().map(|s| s.last_lsn).max().unwrap()
        );

        // §209 — a projecção não participa da durabilidade: o log continua a
        // aceitar escritas e a responder a queries depois de exportar.
        let cabeca = engine.snapshot();
        engine
            .append(Episode::new(
                "lakehouse",
                EventKind::Observation,
                b"depois-do-export".to_vec(),
            ))
            .unwrap();
        assert!(engine.snapshot() > cabeca);
    }

    /// Ligar o worker sem destino é erro de arranque, não um default calado.
    #[test]
    fn lakehouse_ligado_sem_destino_e_erro_de_configuracao() {
        let cfg = HeraclitusConfig {
            v6_lakehouse_interval_secs: 60,
            v6_lakehouse_path: String::new(),
            ..Default::default()
        };
        let err = cfg.validate_security().unwrap_err().to_string();
        assert!(err.contains("v6_lakehouse_path"), "{err}");
    }

    #[tokio::test]
    async fn v6_demote_publica_geracao_receipt_v2_e_faz_recall() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().join("v6"),
            storage_format: StorageFormat::V6,
            fsync: FsyncPolicy::Always,
            segment_max_bytes: 420,
            cold_tier_path: dir.path().join("cold-v6"),
            v6_packing_interval_secs: 0,
            v6_hrki_interval_secs: 0,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..60 {
            engine
                .append(Episode::new(
                    if i < 30 { "alice" } else { "bob" },
                    EventKind::Observation,
                    format!("evento-v6-{i}").into_bytes(),
                ))
                .unwrap();
        }
        engine.log.v6_arc().unwrap().seal_active().unwrap();
        let segment = engine.sealed_segment_ids()[0];

        let any = engine.demote_segment_any(segment).await.unwrap();
        let receipt = match any {
            heraclitus_tier::AnyDemotionReceipt::V2(v2) => v2,
            heraclitus_tier::AnyDemotionReceipt::V1(_) => panic!("V6 gerou recibo legado"),
        };
        assert_eq!(receipt.receipt_version, 2);
        assert_eq!(receipt.segment_id, segment);
        assert_eq!(receipt.physical_layout, "PACKED");
        assert!(receipt.object_path.starts_with("canonical/"));
        assert!(engine.verify_demotion_v2(&receipt).await.unwrap());

        let recalled = engine.fetch_cold_segment(segment).await.unwrap();
        assert_eq!(recalled.len() as u64, receipt.record_count);
        assert_eq!(recalled.first().unwrap().0, receipt.first_lsn);
        assert_eq!(recalled.last().unwrap().0, receipt.last_lsn);
        let metrics = engine.storage_metrics();
        assert!(metrics["cold_range_reads"].as_u64().unwrap() >= 2);
        assert!(metrics["cold_bytes_downloaded"].as_u64().unwrap() > 0);

        // Retry não appenda um segundo recibo equivalente.
        let head_after_first = engine.snapshot();
        let retry = engine.demote_segment_any(segment).await.unwrap();
        assert!(matches!(retry, heraclitus_tier::AnyDemotionReceipt::V2(_)));
        assert_eq!(engine.snapshot(), head_after_first);
        assert_eq!(
            engine
                .demotion_receipts_any()
                .unwrap()
                .into_iter()
                .filter(|r| matches!(r, heraclitus_tier::AnyDemotionReceipt::V2(_)))
                .count(),
            1
        );
    }

    /// C2.6 — o tick de compaction reescreve um segmento cold quando a fração
    /// de tombstones semânticos cruza a política, appenda o recibo novo pelo
    /// caminho unificado (§2.6) e é idempotente (2º tick não re-compacta).
    #[tokio::test]
    async fn tier_compaction_tick_rewrites_when_policy_fires() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            segment_max_bytes: 8192,
            cold_tier_path: dir.path().join("cold"),
            // Compaction v1 sobre recibos v1: legado por definição (ver acima).
            storage_format: StorageFormat::Legacy,
            ..Default::default()
        };
        let engine = Engine::open(&cfg).unwrap();
        for i in 0..500 {
            engine
                .append(Episode::new(
                    "a",
                    EventKind::Observation,
                    format!("evento de enchimento numero {i} para selar o segmento").into_bytes(),
                ))
                .unwrap();
        }
        let seg = engine.sealed_segment_ids()[0];
        let receipt = engine.demote_segment(seg).await.unwrap();

        // Tombstona ~metade dos eventos do segmento demotado.
        let cold_events = engine.fetch_cold_segment(seg).await.unwrap();
        let mut tombstoned = 0u64;
        for (i, (_lsn, ep)) in cold_events.iter().enumerate() {
            if i % 2 == 0 {
                let mut t = Episode::new("gc", EventKind::Observation, vec![]);
                t.attrs.insert("tombstone_of".into(), ep.id.to_string());
                engine.append(t).unwrap();
                tombstoned += 1;
            }
        }
        assert!(tombstoned > 0);

        // Política de teste (min_records=1) — a default exige 1024 registos.
        let policy = heraclitus_tier::CompactionPolicy {
            delta_ratio_threshold: 0.3,
            min_records: 1,
        };
        let new = engine.tier_compaction_tick(&policy).await.unwrap();
        assert_eq!(new.len(), 1, "um segmento compactado");
        assert_eq!(
            new[0].dropped, tombstoned,
            "removeu exatamente os tombstonados"
        );
        assert_eq!(
            new[0].record_count + new[0].dropped,
            receipt.record_count,
            "kept + dropped == original"
        );
        assert!(
            engine.verify_demotion(&new[0]).await.unwrap(),
            "recibo novo verifica"
        );

        // O recall do segmento passa a devolver só os sobreviventes.
        let survivors = engine.fetch_cold_segment(seg).await.unwrap();
        assert_eq!(survivors.len() as u64, new[0].record_count);

        // Idempotência: os tombstonados já foram removidos ⇒ 2º tick é no-op.
        let again = engine.tier_compaction_tick(&policy).await.unwrap();
        assert!(
            again.is_empty(),
            "sem lixo novo, nada a compactar: {again:?}"
        );
    }
}

#[cfg(test)]
mod aprovacao_tests {
    use super::*;
    use heraclitus_core::{FsyncPolicy, HeraclitusConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serve o router NUMA porta real. Vai por HTTP de propósito: o defeito que
    /// estes testes protegem não está só na lógica do handler — está também no
    /// facto de o `IdentidadeRest` ter de chegar lá por uma camada
    /// `Extension`. Chamar a função directamente passaria mesmo que a camada
    /// não existisse no router, e nesse caso todas as aprovações respondiam 500
    /// em produção.
    async fn servir(basic_auth: Option<&str>) -> (std::net::SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let app = router_with_sentinel(
            engine,
            None,
            basic_auth.map(str::to_owned),
            Vec::new(),
            false,
            None,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, dir)
    }

    /// POST cru, para não puxar um cliente HTTP só para três testes.
    async fn post(
        addr: std::net::SocketAddr,
        caminho: &str,
        corpo: &str,
        auth: Option<&str>,
    ) -> (u16, String) {
        let mut cabecalhos = format!(
            "POST {caminho} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n",
            corpo.len()
        );
        if let Some(a) = auth {
            cabecalhos.push_str(&format!("Authorization: Basic {}\r\n", b64(a.as_bytes())));
        }
        cabecalhos.push_str("\r\n");
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(cabecalhos.as_bytes()).await.unwrap();
        sock.write_all(corpo.as_bytes()).await.unwrap();
        let mut resposta = Vec::new();
        sock.read_to_end(&mut resposta).await.unwrap();
        let texto = String::from_utf8_lossy(&resposta).into_owned();
        let estado = texto
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (estado, texto)
    }

    const ROTA: &str = "/sentinel/incidents/inc-1/approve";

    /// O defeito: o `approver` vinha do corpo do pedido, portanto qualquer
    /// chamador registava uma aprovação humana em nome de outra pessoa. Um
    /// registo de aprovação existe precisamente para atribuir responsabilidade.
    #[tokio::test]
    async fn aprovador_diferente_da_identidade_e_recusado() {
        let (addr, _dir) = servir(None).await;
        let (estado, corpo) = post(
            addr,
            ROTA,
            r#"{"approval_id":"a1","proposal_id":"p1","approver":"a-directora"}"#,
            None,
        )
        .await;
        assert_eq!(
            estado, 403,
            "forjar o aprovador tem de ser recusado: {corpo}"
        );
        assert!(
            corpo.contains("rest-sem-auth"),
            "a resposta tem de dizer QUAL é a identidade real: {corpo}"
        );
    }

    /// A recusa é uma propriedade do PEDIDO, não do estado do serviço: sem o
    /// sentinel ligado continua a ser 403, e não um 503 que esconderia a
    /// tentativa. (É por isso que a verificação está antes da guarda do
    /// runtime.)
    #[tokio::test]
    async fn a_recusa_nao_depende_do_sentinel_estar_ligado() {
        let (addr, _dir) = servir(None).await;
        let (sem_aprovador, _) = post(
            addr,
            ROTA,
            r#"{"approval_id":"a1","proposal_id":"p1"}"#,
            None,
        )
        .await;
        // Sem sentinel, um pedido HONESTO chega ao 503 — o que prova que o
        // campo deixou de ser obrigatório e que a `Extension` está mesmo
        // montada no router (faltando, isto seria 500).
        assert_eq!(sem_aprovador, 503, "sem `approver` o pedido é legítimo");
    }

    /// Com Basic auth há uma identidade, e é essa que vale. Coincidir passa;
    /// não coincidir continua a ser 403.
    #[tokio::test]
    async fn com_basic_auth_a_identidade_e_o_utilizador_configurado() {
        let (addr, _dir) = servir(Some("auditor:segredo")).await;
        let (coincide, _) = post(
            addr,
            ROTA,
            r#"{"approval_id":"a1","proposal_id":"p1","approver":"auditor"}"#,
            Some("auditor:segredo"),
        )
        .await;
        assert_eq!(coincide, 503, "coincidir com a identidade é legítimo");

        let (difere, corpo) = post(
            addr,
            ROTA,
            r#"{"approval_id":"a1","proposal_id":"p1","approver":"outra-pessoa"}"#,
            Some("auditor:segredo"),
        )
        .await;
        assert_eq!(difere, 403, "{corpo}");
        assert!(corpo.contains("auditor"), "{corpo}");
    }
}

/// SPEC-0071 §3/§4.1 — os eventos canónicos de segurança, tipados e
/// filtráveis, `AS OF LSN`.
///
/// A vista é DERIVADA dos atributos `security_*` que o `bridge.py` escreve; o
/// log continua a ser o único canónico. Reconstruir com `as_of_lsn` dá o que
/// estava lá nesse ponto.
async fn security_events(
    State(engine): State<Arc<Engine>>,
    Query(query): Query<SecurityEventQuery>,
) -> Response {
    let as_of_lsn = query.as_of_lsn.unwrap_or_else(|| engine.head());
    // Tecto: sem ele, um pedido sem `limit` varreria a base inteira para dentro
    // de uma resposta HTTP. 1000 é generoso para um painel e finito para o
    // servidor.
    let limite = query.limit.unwrap_or(200).min(1_000);
    let desde = query.from_lsn.unwrap_or(0);
    let filtro = heraclitus_telemetry_health::SecurityEventFilter {
        tenant_id: query.tenant_id,
        datasource_id: query.datasource_id,
        category: query.category,
        outcome: query.outcome,
        severidade_minima: query.min_severity,
    };
    // `spawn_blocking`: a projecção varre o log em janelas. Ver o comentário do
    // `/sentinel/checkpoint` — uma varredura no reactor bloqueia uma thread que
    // o tokio tem em número fixo.
    //
    // Auditoria recursiva 2026-10-03, iteração 1: pede-se UM evento a mais do
    // que o limite para saber, sem adivinhar, se a página foi cortada. Antes a
    // resposta não o dizia e não havia como passar dos primeiros 1000 — agora
    // `truncated` sinaliza o corte e `next_from_lsn` (o LSN do primeiro evento
    // que ficou de fora) é o `from_lsn` da página seguinte.
    match tokio::task::spawn_blocking(move || {
        engine.security_events_desde(&filtro, desde, Some(as_of_lsn), limite.saturating_add(1))
    })
    .await
    {
        Ok(Ok(mut eventos)) => {
            let next_from_lsn = eventos.get(limite).map(|v| v.lsn);
            eventos.truncate(limite);
            Json(serde_json::json!({
                "schema": heraclitus_telemetry_health::SECURITY_EVENT_SCHEMA,
                "as_of_lsn": as_of_lsn,
                "from_lsn": desde,
                "count": eventos.len(),
                "limit": limite,
                "truncated": next_from_lsn.is_some(),
                "next_from_lsn": next_from_lsn,
                "events": eventos,
            }))
            .into_response()
        }
        Ok(Err(erro)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

/// Contagens por categoria, datasource e outcome — o agregado do painel.
async fn security_event_counts(
    State(engine): State<Arc<Engine>>,
    Query(query): Query<TelemetryHealthQuery>,
) -> Response {
    let as_of_lsn = query.as_of_lsn.unwrap_or_else(|| engine.head());
    match tokio::task::spawn_blocking(move || engine.security_event_counts(Some(as_of_lsn))).await {
        Ok(Ok(contagens)) => Json(serde_json::json!({
            "as_of_lsn": as_of_lsn,
            "counts": contagens,
        }))
        .into_response(),
        Ok(Err(erro)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

/// SPEC-0071 §8 — comandos e leitura de casos.
///
/// O POST aplica um comando; o GET reconstrói o estado `AS OF LSN`. Não há
/// rota que MUTE um caso directamente, e é essa a ausência que interessa: a
/// §8.2 diz que "não existe `UPDATE case SET ...` como fonte de verdade", e a
/// forma de garantir isso é não haver por onde.
async fn case_command(
    State(engine): State<Arc<Engine>>,
    Json(envelope): Json<heraclitus_case::CaseEnvelope>,
) -> Response {
    match tokio::task::spawn_blocking(move || engine.case_command(&envelope)).await {
        Ok(Ok((lsn, aplicado))) => Json(serde_json::json!({
            "lsn": lsn,
            // `false` é a repetição idempotente da §8.3: o comando já tinha
            // entrado, nada foi escrito, e o LSN é o da entrada original.
            "applied": aplicado,
        }))
        .into_response(),
        Ok(Err(erro)) => {
            let texto = erro.to_string();
            // Um conflito de revisão é 409, não 500: é uma resposta legítima a
            // um pedido bem formado, e o cliente sabe o que fazer com ela —
            // reler o estado e tentar outra vez.
            let codigo = if texto.contains("conflito de revisão") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (codigo, Json(serde_json::json!({ "error": texto }))).into_response()
        }
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

async fn case_state(
    State(engine): State<Arc<Engine>>,
    axum::extract::Path(case_id): axum::extract::Path<String>,
    Query(query): Query<TelemetryHealthQuery>,
) -> Response {
    let as_of_lsn = query.as_of_lsn.unwrap_or_else(|| engine.head());
    match tokio::task::spawn_blocking(move || engine.case_state(&case_id, Some(as_of_lsn))).await {
        Ok(Ok(Some(estado))) => Json(serde_json::json!({
            "as_of_lsn": as_of_lsn,
            "case": estado,
        }))
        .into_response(),
        Ok(Ok(None)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "caso não encontrado neste LSN" })),
        )
            .into_response(),
        Ok(Err(erro)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

async fn case_list(
    State(engine): State<Arc<Engine>>,
    Query(query): Query<TelemetryHealthQuery>,
) -> Response {
    let as_of_lsn = query.as_of_lsn.unwrap_or_else(|| engine.head());
    match tokio::task::spawn_blocking(move || engine.case_ids(Some(as_of_lsn))).await {
        Ok(Ok(ids)) => Json(serde_json::json!({
            "as_of_lsn": as_of_lsn,
            "count": ids.len(),
            "cases": ids,
        }))
        .into_response(),
        Ok(Err(erro)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

/// SPEC-0071 §7 — Content Hub. POST acrescenta um comando; GET reconstrói.
async fn content_command(
    State(engine): State<Arc<Engine>>,
    Json(envelope): Json<heraclitus_content::ContentEnvelope>,
) -> Response {
    match tokio::task::spawn_blocking(move || engine.content_command(&envelope)).await {
        Ok(Ok(lsn)) => Json(serde_json::json!({ "lsn": lsn })).into_response(),
        Ok(Err(erro)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

async fn content_state(
    State(engine): State<Arc<Engine>>,
    Query(query): Query<TelemetryHealthQuery>,
) -> Response {
    let as_of_lsn = query.as_of_lsn.unwrap_or_else(|| engine.head());
    match tokio::task::spawn_blocking(move || engine.content_state(Some(as_of_lsn))).await {
        Ok(Ok(estado)) => Json(serde_json::json!({
            "as_of_lsn": as_of_lsn,
            "content": estado,
        }))
        .into_response(),
        Ok(Err(erro)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
        Err(erro) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": erro.to_string() })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod rbac_tests {
    use super::*;
    use heraclitus_core::{AccessCredential, FsyncPolicy, HeraclitusConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn token_legado_tambem_fecha_o_rest() {
        let cfg = HeraclitusConfig {
            auth_token: Some("token-de-teste".into()),
            ..Default::default()
        };
        let auth = Arc::new(Authenticator::from_config(&cfg).unwrap());
        let policy = PoliticaRest::nova(None, Some(auth.clone()));
        assert!(auth.is_required());
        assert!(policy.resolver(None).is_none());
        for invalid in ["legacy-admin:wrong", "ana:token-de-teste", "legacy-admin:"] {
            assert!(policy
                .resolver(Some(&format!("Basic {}", b64(invalid.as_bytes()))))
                .is_none());
        }
        let header = format!("Basic {}", b64(b"legacy-admin:token-de-teste"));
        let principal = policy.resolver(Some(&header)).unwrap();
        assert_eq!(principal.name, "legacy-admin");
        assert!(principal.allows(AccessRole::Admin));
        let both = PoliticaRest::nova(Some("rest:secret".into()), Some(auth));
        assert!(both.resolver(None).is_none());
        assert!(both.resolver(Some(&header)).is_some());
        assert!(both
            .resolver(Some(&format!("Basic {}", b64(b"rest:secret"))))
            .is_some());
    }

    /// O defeito que estes testes fecham: o gRPC exigia um papel em cada
    /// operacao (`auth::require`) e o REST nao tinha autorizacao NENHUMA — uma
    /// unica credencial partilhada, ausente por omissao, e nenhuma nocao de
    /// papel. Rotas que o gRPC reserva a Admin (aprovacoes, `tier/demote`,
    /// `sentinel/checkpoint`) e escritas duraveis que exige a Writer (`/hvm/*`)
    /// ficavam alcancaveis por quem chegasse ao socket.
    fn credenciais() -> Vec<AccessCredential> {
        let cred = |nome: &str, segredo: &str, papeis: Vec<AccessRole>| AccessCredential {
            principal: nome.to_owned(),
            token_blake3: blake3::hash(segredo.as_bytes()).to_hex().to_string(),
            roles: papeis,
            scopes: None,
        };
        vec![
            cred("leitor", "s-leitor", vec![AccessRole::Reader]),
            cred("auditor", "s-auditor", vec![AccessRole::Auditor]),
            cred("escritor", "s-escritor", vec![AccessRole::Writer]),
            cred("chefe", "s-chefe", vec![AccessRole::Admin]),
        ]
    }

    async fn servir(
        com_papeis: bool,
        basic_legado: Option<&str>,
    ) -> (std::net::SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            access_credentials: if com_papeis {
                credenciais()
            } else {
                Vec::new()
            },
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let autenticador = Arc::new(crate::auth::Authenticator::from_config(&cfg).unwrap());
        let app = router_with_sentinel(
            engine,
            None,
            basic_legado.map(str::to_owned),
            Vec::new(),
            false,
            Some(autenticador),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, dir)
    }

    async fn pedir(
        addr: std::net::SocketAddr,
        metodo: &str,
        caminho: &str,
        auth: Option<&str>,
    ) -> u16 {
        let corpo = if metodo == "POST" {
            r#"{"key":"a2V5","val":"dmFs"}"#
        } else {
            ""
        };
        let mut req = format!(
            "{metodo} {caminho} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n",
            corpo.len()
        );
        if let Some(a) = auth {
            req.push_str(&format!("Authorization: Basic {}\r\n", b64(a.as_bytes())));
        }
        req.push_str("\r\n");
        req.push_str(corpo);
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut resposta = Vec::new();
        sock.read_to_end(&mut resposta).await.unwrap();
        String::from_utf8_lossy(&resposta)
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    /// O caso central: com papeis configurados, um Reader NAO escreve e NAO
    /// administra, e um Writer nao administra. Antes disto, qualquer um dos
    /// tres fazia tudo — e sem credencial nenhuma tambem.
    #[tokio::test]
    async fn os_papeis_sao_aplicados_no_rest() {
        let (addr, _dir) = servir(true, None).await;

        // Sem credencial: recusado, e nao apenas nas rotas de escrita.
        assert_eq!(pedir(addr, "POST", "/hvm/upsert", None).await, 401);
        assert_eq!(pedir(addr, "GET", "/stats", None).await, 401);

        // Reader nao alcanca uma escrita duravel (Writer no gRPC)...
        assert_eq!(
            pedir(addr, "POST", "/hvm/upsert", Some("leitor:s-leitor")).await,
            403
        );
        // ...nem uma operacao de Admin.
        assert_eq!(
            pedir(
                addr,
                "POST",
                "/sentinel/checkpoint",
                Some("leitor:s-leitor")
            )
            .await,
            403
        );
        // Writer escreve, mas nao administra.
        assert_ne!(
            pedir(addr, "POST", "/hvm/upsert", Some("escritor:s-escritor")).await,
            403,
            "um Writer tem de passar a porta de /hvm/upsert"
        );
        assert_eq!(
            pedir(
                addr,
                "POST",
                "/sentinel/incidents/i1/approve",
                Some("escritor:s-escritor")
            )
            .await,
            403
        );
        // Admin passa em toda a parte.
        assert_ne!(
            pedir(addr, "POST", "/sentinel/checkpoint", Some("chefe:s-chefe")).await,
            403
        );
        // Auditor le.
        assert_ne!(
            pedir(addr, "GET", "/stats", Some("auditor:s-auditor")).await,
            403
        );
    }

    /// O `/healthz` fica sem papel de proposito: uma sonda de liveness nao
    /// carrega credenciais, e um servico que se declara morto porque o
    /// monitor nao tem token e pior do que o problema que isto resolve.
    #[tokio::test]
    async fn o_healthz_continua_aberto() {
        let (addr, _dir) = servir(true, None).await;
        assert_eq!(pedir(addr, "GET", "/healthz", None).await, 200);
    }

    /// O nome no Basic tem de ser o do principal a que o segredo pertence. Sem
    /// isto o campo do utilizador seria decorativo e o `IdentidadeRest` — que e
    /// o que fica escrito num registo de aprovacao humana — podia mentir.
    #[tokio::test]
    async fn o_utilizador_tem_de_coincidir_com_o_dono_do_segredo() {
        let (addr, _dir) = servir(true, None).await;
        assert_eq!(
            pedir(addr, "GET", "/stats", Some("chefe:s-leitor")).await,
            401,
            "segredo de um principal com o nome de outro"
        );
        assert_eq!(
            pedir(addr, "GET", "/stats", Some("leitor:errado")).await,
            401
        );
    }

    /// Regressao deliberada: SEM credenciais com papeis nada muda. Era a
    /// condicao para esta correccao poder entrar sem parar implantacoes — a
    /// unica configuracao que passa a exigir autenticacao no REST e aquela em
    /// que o operador ja declarou papeis e o REST os ignorava.
    #[tokio::test]
    async fn sem_credenciais_com_papeis_nada_muda() {
        let (addr, _dir) = servir(false, None).await;
        assert_eq!(pedir(addr, "GET", "/stats", None).await, 200);
        assert_ne!(
            pedir(addr, "POST", "/hvm/upsert", None).await,
            401,
            "sem nada configurado o REST continua aberto, como sempre esteve"
        );
    }

    /// A credencial unica legada conserva poder de Admin.
    #[tokio::test]
    async fn a_credencial_legada_continua_a_valer_admin() {
        let (addr, _dir) = servir(false, Some("op:senha")).await;
        assert_eq!(pedir(addr, "GET", "/stats", None).await, 401);
        assert_ne!(pedir(addr, "GET", "/stats", Some("op:senha")).await, 401);
        assert_ne!(
            pedir(addr, "POST", "/sentinel/checkpoint", Some("op:senha")).await,
            403,
            "a credencial legada sempre valeu tudo; retirar-lho partiria quem a usa"
        );
    }

    /// A omissao do mapa e Admin. Uma rota nova que ninguem classifique fica
    /// protegida em vez de exposta — que e o inverso do que produziu o defeito.
    #[test]
    fn a_omissao_do_mapa_de_papeis_e_admin() {
        assert_eq!(
            papel_exigido(&Method::GET, "/rota/que/ainda/nao/existe"),
            Some(AccessRole::Admin)
        );
        assert_eq!(papel_exigido(&Method::GET, "/healthz"), None);
        // O mesmo caminho com dois metodos exige dois papeis diferentes.
        assert_eq!(
            papel_exigido(&Method::GET, "/replay"),
            Some(AccessRole::Auditor)
        );
        assert_eq!(
            papel_exigido(&Method::POST, "/replay"),
            Some(AccessRole::Admin)
        );
        // Parametros de caminho nao confundem a classificacao.
        assert_eq!(
            papel_exigido(&Method::POST, "/sentinel/incidents/abc-123/approve"),
            Some(AccessRole::Admin)
        );
        assert_eq!(
            papel_exigido(&Method::GET, "/sentinel/incidents/abc-123"),
            Some(AccessRole::Auditor)
        );
        assert_eq!(
            papel_exigido(&Method::POST, "/titular/xpto/eliminar"),
            Some(AccessRole::Admin)
        );
        assert_eq!(
            papel_exigido(&Method::GET, "/titular/xpto"),
            Some(AccessRole::Auditor)
        );
        // Rotas que o primeiro mapa nao previa e caiam em Admin por omissao.
        // Fechavam em vez de expor — mas exigir Admin a `/telemetry/health` ou
        // a `/security/events` partia monitorizacao e consulta legitima.
        for leitura in [
            "/telemetry/health",
            "/security/events",
            "/security/events/counts",
            "/cases",
            "/cases/abc",
            "/content",
        ] {
            assert_eq!(
                papel_exigido(&Method::GET, leitura),
                Some(AccessRole::Auditor),
                "{leitura} e uma leitura"
            );
        }
        // As escritas nos mesmos caminhos sao `append`: Writer, como no gRPC.
        for escrita in ["/cases", "/content"] {
            assert_eq!(
                papel_exigido(&Method::POST, escrita),
                Some(AccessRole::Writer),
                "{escrita} POST escreve no log"
            );
        }
    }

    #[test]
    fn o_base64_descodifica_e_rejeita_lixo() {
        assert_eq!(b64_decode(&b64(b"ana:x")).unwrap(), b"ana:x");
        assert_eq!(b64_decode(&b64(b"a")).unwrap(), b"a");
        assert_eq!(b64_decode(&b64(b"ab")).unwrap(), b"ab");
        assert!(b64_decode("!!!!").is_none(), "fora do alfabeto");
        assert!(b64_decode("QQ").is_none(), "comprimento nao multiplo de 4");
        assert!(b64_decode("=QQQ").is_none(), "padding em posicao ilegal");
    }
}

#[cfg(test)]
mod meta_auditoria_tests {
    use super::*;
    use heraclitus_core::{AccessCredential, FsyncPolicy, HeraclitusConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn servir() -> (std::net::SocketAddr, Arc<Engine>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            audit_queries: true,
            audit_admin: true,
            access_credentials: vec![
                AccessCredential {
                    principal: "auditora".into(),
                    token_blake3: blake3::hash(b"s-auditora").to_hex().to_string(),
                    roles: vec![AccessRole::Auditor],
                    scopes: None,
                },
                AccessCredential {
                    principal: "chefe".into(),
                    token_blake3: blake3::hash(b"s-chefe").to_hex().to_string(),
                    roles: vec![AccessRole::Admin],
                    scopes: None,
                },
            ],
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let autenticador = Arc::new(crate::auth::Authenticator::from_config(&cfg).unwrap());
        let app = router_with_sentinel(
            engine.clone(),
            None,
            None,
            Vec::new(),
            false,
            Some(autenticador),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, engine, dir)
    }

    async fn get(addr: std::net::SocketAddr, caminho: &str) -> u16 {
        let req = format!(
            "GET {caminho} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\
             Authorization: Basic {}\r\n\r\n",
            b64(b"auditora:s-auditora")
        );
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut resposta = Vec::new();
        sock.read_to_end(&mut resposta).await.unwrap();
        String::from_utf8_lossy(&resposta)
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    /// Conferência de 2026-10-02: o `production_mode` exige `audit_queries`,
    /// mas o REST não auditava nada — e `/titular/:id/acessos` (LGPD art.
    /// 18) omitia todas as leituras feitas por esta porta.
    #[tokio::test]
    async fn leitura_rest_de_um_titular_aparece_nos_acessos_do_titular() {
        let (addr, engine, _dir) = servir().await;
        assert_eq!(get(addr, "/titular/mariana-ribeiro").await, 200);
        let acessos = {
            let engine = engine.clone();
            tokio::task::spawn_blocking(move || engine.titular_acessos("mariana-ribeiro", 10))
                .await
                .unwrap()
        };
        let lista = acessos["acessos"].as_array().unwrap();
        assert!(
            lista
                .iter()
                .any(|a| a["principal"] == "auditora" && a["ok"] == "true"),
            "a leitura REST tem de ficar registada com a identidade autenticada: {acessos}"
        );
    }

    async fn post_admin(addr: std::net::SocketAddr, caminho: &str, corpo: &str) -> u16 {
        let req = format!(
            "POST {caminho} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Authorization: Basic {}\r\n\r\n{corpo}",
            corpo.len(),
            b64(b"chefe:s-chefe")
        );
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut resposta = Vec::new();
        sock.read_to_end(&mut resposta).await.unwrap();
        String::from_utf8_lossy(&resposta)
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    /// Revisão de 2026-10-03: o texto auditado usava o caminho CODIFICADO; o
    /// relatório de acessos procura o titular descodificado — um id com
    /// qualquer carácter codificado nunca aparecia.
    #[tokio::test]
    async fn titular_com_caracter_codificado_aparece_nos_acessos() {
        let (addr, engine, _dir) = servir().await;
        assert_eq!(get(addr, "/titular/ana%20maria").await, 200);
        let acessos = {
            let engine = engine.clone();
            tokio::task::spawn_blocking(move || engine.titular_acessos("ana maria", 10))
                .await
                .unwrap()
        };
        assert!(
            !acessos["acessos"].as_array().unwrap().is_empty(),
            "a leitura de /titular/ana%20maria tem de aparecer: {acessos}"
        );
    }

    /// Revisão de 2026-10-03: approve/deny estavam fora do middleware e o
    /// handler só auditava depois do `execute_admin` — uma tentativa recusada
    /// ANTES (aprovador trocado, Sentinel indisponível, corpo inválido) não
    /// deixava rasto.
    #[tokio::test]
    async fn aprovacao_recusada_antes_do_protocolo_fica_auditada() {
        let (addr, engine, _dir) = servir().await;
        let antes = engine.head();
        let codigo = post_admin(
            addr,
            "/sentinel/incidents/inc-1/approve",
            r#"{"approval_id":"a","proposal_id":"p","approver":"outra-pessoa"}"#,
        )
        .await;
        assert!(codigo >= 400, "tem de ser recusada: {codigo}");
        assert!(
            engine.head() > antes,
            "a tentativa recusada tem de deixar registo"
        );
    }

    /// As sondas operacionais (sem dados pessoais, consultadas a cada poucos
    /// segundos pelos painéis) não enchem o log de registos de auditoria.
    #[tokio::test]
    async fn sondas_operacionais_nao_sao_meta_auditadas() {
        let (addr, engine, _dir) = servir().await;
        let antes = engine.head();
        for caminho in ["/metrics", "/stats", "/state", "/healthz"] {
            let codigo = get(addr, caminho).await;
            assert!(codigo == 200, "{caminho}: {codigo}");
        }
        assert_eq!(engine.head(), antes, "sondas não podem escrever no log");
    }
}

#[cfg(test)]
mod dashboard_tests {
    use super::*;
    use heraclitus_core::{EventId, FsyncPolicy};
    use heraclitus_log::AnyLog;
    use heraclitus_sentinel::{
        ActionProposal, EntityRef, EvidenceFusion, EvidenceRef, FusionWeights, PolicyDecision,
        SecurityAction, SecurityIncident, SentinelConfig, SentinelMode,
    };

    async fn pending_do_dashboard(runtime: &Arc<SentinelRuntime>) -> u64 {
        let resposta = sentinel_dashboard(Extension(Some(runtime.clone()))).await;
        assert_eq!(resposta.status(), StatusCode::OK);
        let corpo = axum::body::to_bytes(resposta.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&corpo).unwrap();
        json["pending_approvals"].as_u64().unwrap()
    }

    /// Auditoria recursiva 2026-10-03, iteração 1 — o `pending_approvals` do
    /// dashboard contava os `SecurityApproval` (decisões humanas JÁ tomadas):
    /// com três pedidos em aberto mostrava 0 e, depois de todos decididos,
    /// mostrava 3. Tem de mostrar 3 e depois 0.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dashboard_conta_aprovacoes_pendentes_e_nao_decididas() {
        let temp = tempfile::tempdir().unwrap();
        let log = Arc::new(
            AnyLog::open(
                heraclitus_core::StorageFormat::Legacy,
                temp.path().join("log"),
                1 << 20,
                FsyncPolicy::Always,
            )
            .unwrap(),
        );
        let runtime = Arc::new(
            SentinelRuntime::start(
                log,
                SentinelConfig {
                    enabled: true,
                    mode: SentinelMode::Assist,
                    queue_capacity: 8,
                    worker_threads: 1,
                    pipeline_version: 1,
                    catch_up_batch: 32,
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap(),
        );
        let evidence = vec![
            EvidenceRef {
                lsn: 0,
                event_id: EventId::new(),
            },
            EvidenceRef {
                lsn: 1,
                event_id: EventId::new(),
            },
        ];
        let assessment = EvidenceFusion::new(FusionWeights::default(), "v1")
            .unwrap()
            .fuse(
                EntityRef::new("User", "alice"),
                1.0,
                1.0,
                1.0,
                1.0,
                evidence.clone(),
            )
            .unwrap();
        let incident = SecurityIncident {
            incident_id: "inc-1".into(),
            state: IncidentState::New,
            severity: 8,
            risk_score: 1.0,
            subjects: vec![EntityRef::new("User", "alice")],
            signals: vec!["s1".into(), "s2".into()],
            evidence: evidence.clone(),
            first_seen_lsn: 0,
            last_seen_lsn: 0,
            mitre: Vec::new(),
        };
        let mut pedidos = Vec::new();
        for n in 0..3 {
            let proposal = ActionProposal {
                proposal_id: format!("p-{n}"),
                incident_id: "inc-1".into(),
                action: SecurityAction::QuarantineHost {
                    host_id: format!("host-{n}"),
                    ttl_secs: 60,
                },
                rationale: "host containment".into(),
                evidence: evidence.clone(),
                expected_effect: "quarentena temporária".into(),
                requested_ttl: Some(60),
            };
            let (decision, _) = runtime
                .evaluate_and_persist_policy(&incident, &assessment, &proposal)
                .unwrap();
            let PolicyDecision::RequireHumanApproval { approval_id, .. } = decision else {
                panic!("esperava aprovação humana, recebeu {decision:?}");
            };
            pedidos.push((proposal.proposal_id, approval_id));
        }
        assert_eq!(pending_do_dashboard(&runtime).await, 3);

        for (n, (proposta, approval)) in pedidos.iter().enumerate() {
            runtime
                .persist_human_approval_for("inc-1", proposta, approval, "analyst", n == 0, "r")
                .unwrap();
        }
        assert_eq!(pending_do_dashboard(&runtime).await, 0);
        runtime.shutdown();
    }

    fn episodio_l4(kind: &str, attrs: &[(&str, String)]) -> heraclitus_core::Episode {
        let mut episode = heraclitus_core::Episode::new(
            "sentinel",
            heraclitus_core::EventKind::Custom(kind.into()),
            b"{}".to_vec(),
        );
        episode
            .attrs
            .insert("sentinel.generated".into(), "true".into());
        episode
            .attrs
            .insert("sentinel.incident_id".into(), "inc-1".into());
        for (chave, valor) in attrs {
            episode.attrs.insert((*chave).into(), valor.clone());
        }
        episode
    }

    async fn corpo_json(resposta: Response) -> (StatusCode, serde_json::Value) {
        let estado = resposta.status();
        let corpo = axum::body::to_bytes(resposta.into_body(), 1 << 24)
            .await
            .unwrap();
        (estado, serde_json::from_slice(&corpo).unwrap())
    }

    /// Auditoria recursiva 2026-10-03, iteração 1 — `/sentinel/actions`
    /// cortava `limit` sobre as linhas L4 mais antigas de QUALQUER tipo antes
    /// de filtrar as acções (aqui dava `count: 0`), e `/sentinel/actions/:id`
    /// só procurava nas primeiras 10 000 linhas L4 (aqui dava 404 para uma
    /// acção que existe).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sentinel_actions_ve_as_accoes_recentes_depois_de_muito_l4() {
        let temp = tempfile::tempdir().unwrap();
        let log = Arc::new(
            AnyLog::open(
                heraclitus_core::StorageFormat::Legacy,
                temp.path().join("log"),
                64 << 20,
                FsyncPolicy::GroupCommit { interval_ms: 1_000 },
            )
            .unwrap(),
        );
        let runtime = Arc::new(
            SentinelRuntime::start(
                log.clone(),
                SentinelConfig {
                    enabled: true,
                    mode: SentinelMode::Assist,
                    queue_capacity: 8,
                    worker_threads: 1,
                    pipeline_version: 1,
                    catch_up_batch: 32,
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap(),
        );
        for _ in 0..10_001 {
            log.append(episodio_l4("SecurityInvestigation", &[]))
                .unwrap();
        }
        for n in 0..3 {
            log.append(episodio_l4(
                "SecurityActionProposal",
                &[("sentinel.action_proposal_id", format!("p-{n}"))],
            ))
            .unwrap();
        }

        let ids = |json: &serde_json::Value| -> Vec<String> {
            json["actions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    a["attrs"]["sentinel.action_proposal_id"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };
        let (estado, json) = corpo_json(
            sentinel_actions(
                Extension(Some(runtime.clone())),
                Query(SentinelIncidentQuery::default()),
            )
            .await,
        )
        .await;
        assert_eq!(estado, StatusCode::OK);
        assert_eq!(json["count"], 3, "{json}");
        assert_eq!(ids(&json), ["p-0", "p-1", "p-2"]);

        let (estado, json) = corpo_json(
            sentinel_actions(
                Extension(Some(runtime.clone())),
                Query(SentinelIncidentQuery {
                    limit: Some(2),
                    ..Default::default()
                }),
            )
            .await,
        )
        .await;
        assert_eq!(estado, StatusCode::OK);
        assert_eq!(ids(&json), ["p-1", "p-2"], "têm de vir as mais recentes");

        let (estado, json) =
            corpo_json(sentinel_action(Extension(Some(runtime.clone())), Path("p-2".into())).await)
                .await;
        assert_eq!(estado, StatusCode::OK, "{json}");
        assert_eq!(json["attrs"]["sentinel.action_proposal_id"], "p-2");

        let (estado, _) = corpo_json(
            sentinel_action(Extension(Some(runtime.clone())), Path("nao-existe".into())).await,
        )
        .await;
        assert_eq!(estado, StatusCode::NOT_FOUND);
        runtime.shutdown();
    }
}

#[cfg(test)]
mod security_events_tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind, FsyncPolicy, HeraclitusConfig};

    fn facto_de_seguranca() -> Episode {
        let mut e = Episode::new("forge-bridge", EventKind::Observation, b"{}".to_vec());
        for (k, v) in [
            (
                "security_schema",
                heraclitus_telemetry_health::SECURITY_EVENT_SCHEMA,
            ),
            ("security_category", "authentication"),
            ("security_event_type", "login"),
            ("security_outcome", "failure"),
            ("security_severity", "7"),
            ("security_tenant_id", "tenant-a"),
        ] {
            e.attrs.insert(k.to_string(), v.to_string());
        }
        e
    }

    fn consulta(limit: usize, from_lsn: Option<u64>) -> SecurityEventQuery {
        SecurityEventQuery {
            tenant_id: None,
            datasource_id: None,
            category: Some("authentication".into()),
            outcome: Some("failure".into()),
            min_severity: None,
            as_of_lsn: None,
            limit: Some(limit),
            from_lsn,
        }
    }

    async fn pagina(engine: &Arc<Engine>, q: SecurityEventQuery) -> serde_json::Value {
        let resposta = security_events(State(engine.clone()), Query(q)).await;
        assert_eq!(resposta.status(), StatusCode::OK);
        let corpo = axum::body::to_bytes(resposta.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice(&corpo).unwrap()
    }

    fn lsns(pagina: &serde_json::Value) -> Vec<u64> {
        pagina["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["lsn"].as_u64().unwrap())
            .collect()
    }

    /// Auditoria recursiva 2026-10-03, iteração 1 — com mais eventos a bater
    /// no filtro do que o limite, a resposta devolvia sempre os MAIS ANTIGOS,
    /// sem dizer que tinha cortado e sem cursor: o evento mais recente nunca
    /// era alcançável. Agora o corte é sinalizado e `next_from_lsn` pagina até
    /// ao fim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_paginacao_sinaliza_o_corte_e_alcanca_o_evento_mais_recente() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeraclitusConfig {
            data_dir: dir.path().to_path_buf(),
            fsync: FsyncPolicy::Always,
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let mut escritos = Vec::new();
        for _ in 0..5 {
            escritos.push(engine.append(facto_de_seguranca()).unwrap());
        }

        let primeira = pagina(&engine, consulta(2, None)).await;
        assert_eq!(lsns(&primeira), escritos[..2].to_vec());
        assert_eq!(primeira["truncated"], true, "{primeira}");
        assert_eq!(primeira["next_from_lsn"], escritos[2]);

        // Seguir o cursor até ao fim tem de devolver todos, sem repetir nenhum,
        // e a última página não pode dizer que foi cortada.
        let mut vistos = lsns(&primeira);
        let mut cursor = primeira["next_from_lsn"].as_u64();
        let mut ultima = primeira;
        while let Some(c) = cursor {
            ultima = pagina(&engine, consulta(2, Some(c))).await;
            vistos.extend(lsns(&ultima));
            cursor = ultima["next_from_lsn"].as_u64();
        }
        assert_eq!(
            vistos, escritos,
            "o evento mais recente tem de ser alcançável"
        );
        assert_eq!(ultima["truncated"], false, "{ultima}");
        assert!(ultima["next_from_lsn"].is_null());

        // Página exacta: o limite igual ao que existe não é um corte.
        let exacta = pagina(&engine, consulta(5, None)).await;
        assert_eq!(exacta["count"], 5);
        assert_eq!(exacta["truncated"], false, "{exacta}");
    }
}
