//! Operações `sentinel-*` do RPC `Admin` (módulo `soc`).

use crate::modulos::SentinelRuntime;

pub(crate) fn sentinel_op(
    sentinel: Option<&SentinelRuntime>,
    op: &str,
    arg: &str,
    principal: &str,
) -> (bool, String) {
    match op {
        "sentinel-status" => match sentinel {
            Some(runtime) => (
                true,
                serde_json::to_string(&runtime.status()).unwrap_or_default(),
            ),
            None => (false, "sentinel desabilitado".into()),
        },
        "sentinel-incidents" => match sentinel {
            Some(runtime) => {
                match runtime.query_incidents(heraclitus_sentinel::IncidentFilter::default()) {
                    Ok(incidents) => (true, serde_json::to_string(&incidents).unwrap_or_default()),
                    Err(error) => (false, error.to_string()),
                }
            }
            None => (false, "sentinel desabilitado".into()),
        },
        "sentinel-actions" => match sentinel {
            Some(runtime) => match runtime.l4_events(None, None, None, 10_000) {
                Ok(rows) => {
                    let values: Vec<_> = rows
                        .into_iter()
                        .map(|(lsn, episode)| {
                            serde_json::json!({
                                "lsn": lsn,
                                "kind": episode.kind.label(),
                                "attrs": episode.attrs,
                                "content": crate::rest::bytes_str(&episode.content),
                            })
                        })
                        .collect();
                    (true, serde_json::to_string(&values).unwrap_or_default())
                }
                Err(error) => (false, error.to_string()),
            },
            None => (false, "sentinel desabilitado".into()),
        },
        "sentinel-checkpoint" => match sentinel {
            Some(runtime) => match runtime.checkpoint() {
                Ok(lsn) => (true, format!("checkpoint_lsn={lsn}")),
                Err(error) => (false, error.to_string()),
            },
            None => (false, "sentinel desabilitado".into()),
        },
        "sentinel-approve" | "sentinel-deny" => match sentinel {
            Some(runtime) => {
                let body = serde_json::from_str::<serde_json::Value>(&arg);
                let result = body
                    .ok()
                    .and_then(|body| {
                        Some((
                            body.get("incident_id")?.as_str()?.to_owned(),
                            body.get("proposal_id")?.as_str()?.to_owned(),
                            body.get("approval_id")?.as_str()?.to_owned(),
                            body.get("approver")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned),
                            body.get("reason")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                        ))
                    })
                    .ok_or_else(|| {
                        "arg deve conter incident_id, proposal_id e approval_id".to_string()
                    })
                    .and_then(
                        |(incident_id, proposal_id, approval_id, approver, reason)| {
                            // O `approver` vinha do CORPO do pedido: quem
                            // alcancasse esta chamada registava uma
                            // aprovacao humana em nome de qualquer pessoa,
                            // e um registo de aprovacao existe precisamente
                            // para atribuir responsabilidade. Passa a ser
                            // sempre a identidade AUTENTICADA (a mesma que
                            // ja vai para `audit_admin` na linha de baixo —
                            // nao fazia sentido a auditoria saber quem era
                            // e o registo de aprovacao nao saber).
                            //
                            // Se o corpo indicar um aprovador, tem de
                            // coincidir: 403 em vez de correccao silenciosa,
                            // para que a tentativa fique visivel.
                            let approver =
                                crate::auth::vincular_aprovador(approver.as_deref(), principal)?;
                            runtime
                                .persist_human_approval_for(
                                    &incident_id,
                                    &proposal_id,
                                    &approval_id,
                                    approver,
                                    op == "sentinel-approve",
                                    &reason,
                                )
                                .map(|lsn| format!("approval_lsn={lsn}"))
                                .map_err(|error| error.to_string())
                        },
                    );
                match result {
                    Ok(message) => (true, message),
                    Err(error) => (false, error),
                }
            }
            None => (false, "sentinel desabilitado".into()),
        },
        _ => (false, format!("unknown admin op: {op}")),
    }
}
