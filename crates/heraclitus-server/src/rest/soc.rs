//! Rotas REST do módulo `soc`: Sentinel, saúde de telemetria, eventos de
//! segurança, casos e Content Hub.

use super::*;
use axum::extract::Query;
use heraclitus_sentinel::{IncidentFilter, IncidentState};
use serde::Deserialize;

pub(super) fn rotas(routes: Router<Arc<Engine>>) -> Router<Arc<Engine>> {
    routes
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
        .route("/sentinel/dashboard", get(sentinel_dashboard))
}

pub(super) fn metricas(runtime: &SentinelRuntime, body: &mut String) {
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
    Extension(principal): Extension<Principal>,
    Json(envelope): Json<heraclitus_case::CaseEnvelope>,
) -> Response {
    // Auditoria 2027-01-01: o `principal` do envelope era texto livre —
    // qualquer Writer registava comandos em nome de outro. Como no approve
    // do Sentinel, o nome tem de ser o da identidade autenticada.
    if let Err(erro) =
        crate::auth::vincular_aprovador(Some(envelope.principal.as_str()), &principal.name)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": erro })),
        )
            .into_response();
    }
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
    Extension(principal): Extension<Principal>,
    Json(envelope): Json<heraclitus_content::ContentEnvelope>,
) -> Response {
    // Idem case_command: publish/rollback/revoke em nome de outro, nunca.
    if let Err(erro) =
        crate::auth::vincular_aprovador(Some(envelope.principal.as_str()), &principal.name)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": erro })),
        )
            .into_response();
    }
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
            ..crate::modulos::configuracao_com_tudo()
        };
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let app = router_with_sentinel(
            engine,
            None,
            basic_auth.map(str::to_owned),
            Vec::new(),
            false,
            None,
            Default::default(),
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
            "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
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
            subjects: vec![
                EntityRef::new("User", "alice"),
                EntityRef::new("Host", "host-0"),
                EntityRef::new("Host", "host-1"),
                EntityRef::new("Host", "host-2"),
            ],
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
            ..crate::modulos::configuracao_com_tudo()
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
