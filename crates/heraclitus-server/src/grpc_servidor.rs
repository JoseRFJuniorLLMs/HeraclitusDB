//! Administrar o servidor pelo RPC `Admin`: bancos, utilizadores e retenção.

use crate::auth::Principal;
use crate::bancos::Bancos;
use crate::engine::registo::UtilizadorRegistado;
use crate::engine::retencao::Regra;
use crate::Engine;
use heraclitus_core::config::{BANCO_PRINCIPAL, TODOS_OS_BANCOS};
use heraclitus_core::{AccessCredential, AccessRole, AccessScope, HeraclitusError};
use serde_json::json;
use std::sync::Arc;

/// As que só lêem: chega o papel de auditor.
pub const DE_LEITURA: [&str; 4] = ["databases", "users", "retention", "retention-preview"];

fn e_daqui(op: &str) -> bool {
    DE_LEITURA.contains(&op)
        || matches!(
            op,
            "database-create"
                | "database-suspend"
                | "database-resume"
                | "user-create"
                | "user-block"
                | "user-unblock"
                | "user-remove"
                | "user-token"
                | "retention-set"
                | "retention-remove"
                | "retention-run"
        )
}

/// O pedido de um utilizador novo.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Novo {
    principal: String,
    roles: Vec<AccessRole>,
    #[serde(default)]
    databases: Option<Vec<String>>,
    #[serde(default)]
    scopes: Option<Vec<AccessScope>>,
    /// Quem já tem um token dá o BLAKE3 dele. Senão o servidor faz um.
    #[serde(default)]
    token_blake3: Option<String>,
}

type R = Result<serde_json::Value, HeraclitusError>;

/// `None` se a operação não é destas.
pub fn executar(
    engine: &Arc<Engine>,
    bancos: Option<Arc<Bancos>>,
    quem: &Principal,
    op: &str,
    arg: &str,
) -> Option<(bool, String)> {
    if !e_daqui(op) {
        return None;
    }
    let r = match op {
        _ if op.starts_with("retention") => retencao(engine, quem, op, arg),
        _ => match &bancos {
            Some(b) if op.starts_with("database") => bancos_op(b, quem, op, arg),
            Some(b) => utilizadores(b, quem, op, arg),
            None => Err(HeraclitusError::Config(
                "este servidor só tem um banco e não os administra".into(),
            )),
        },
    };
    if !DE_LEITURA.contains(&op) {
        engine.audit_admin(op, r.is_ok(), &quem.name);
    }
    Some(match r {
        Ok(v) => (true, v.to_string()),
        Err(e) => (false, e.to_string()),
    })
}

fn json_de(arg: &str) -> Result<serde_json::Value, HeraclitusError> {
    serde_json::from_str(arg).map_err(|e| HeraclitusError::Config(format!("pedido ilegível: {e}")))
}

fn retencao(engine: &Engine, quem: &Principal, op: &str, arg: &str) -> R {
    let em_json = |v: &[_]| serde_json::to_value(v).unwrap_or_default();
    Ok(match op {
        "retention" => json!({
            "rules": engine.regras_de_retencao()?,
            "discarded": engine.descartados(),
        }),
        "retention-set" => {
            let regra: Regra = serde_json::from_value(json_de(arg)?)
                .map_err(|e| HeraclitusError::Config(format!("regra de retenção: {e}")))?;
            json!({ "lsn": engine.definir_retencao(&quem.name, &regra)? })
        }
        "retention-remove" => json!({ "lsn": engine.tirar_retencao(&quem.name, arg.trim())? }),
        "retention-preview" => json!({ "rules": em_json(&engine.passar_retencao(true)?) }),
        _ => {
            let regras = engine.passar_retencao(false)?;
            let apagado = engine.apagar_descartados()?.unwrap_or_default();
            json!({
                "rules": em_json(&regras),
                "erased": {
                    "records": apagado.registos,
                    "segments": apagado.segmentos,
                    "bytes": apagado.bytes,
                    "on_hold": apagado.suspensos.len(),
                    "cold": apagado.fora_do_disco.len(),
                    "pending_files": apagado.por_apagar,
                },
            })
        }
    })
}

fn so_o_administrador(quem: &Principal) -> Result<(), HeraclitusError> {
    if quem.administra_o_servidor() {
        return Ok(());
    }
    Err(HeraclitusError::Forbidden(format!(
        "'{}' não administra o servidor: é preciso o papel admin em todos os bancos \
         (databases [\"*\"])",
        quem.name
    )))
}

/// Põe em vigor aqui, já, o que se acabou de registar.
fn aplicar(bancos: &Arc<Bancos>) -> Result<(), HeraclitusError> {
    tokio::runtime::Handle::current().block_on(bancos.reconciliar())
}

fn bancos_op(bancos: &Arc<Bancos>, quem: &Principal, op: &str, arg: &str) -> R {
    let nome = arg.trim();
    if op == "databases" {
        let registo = bancos.principal().registo()?;
        let principal = [(BANCO_PRINCIPAL, false)];
        let outros = registo.bancos.values().map(|b| (&b.name[..], b.suspended));
        // Quem não administra o servidor só vê os bancos em que entra.
        let v: Vec<_> = principal
            .into_iter()
            .chain(outros)
            .filter(|(n, _)| quem.entra_em(n))
            .map(|(n, suspenso)| {
                let aberto = bancos.aberto(n);
                json!({
                    "name": n,
                    "suspended": suspenso,
                    "open": aberto.is_some(),
                    "records": aberto.map(|b| b.engine.head()),
                    "error": bancos.falha(n),
                })
            })
            .collect();
        return Ok(json!(v));
    }
    so_o_administrador(quem)?;
    let p = bancos.principal();
    let lsn = match op {
        "database-create" => p.criar_banco(&quem.name, nome)?,
        _ => p.suspender_banco(&quem.name, nome, op == "database-suspend")?,
    };
    aplicar(bancos)?;
    if op != "database-suspend" && bancos.aberto(nome).is_none() {
        let motivo = bancos.falha(nome).unwrap_or_default();
        return Err(HeraclitusError::Config(format!(
            "o banco '{nome}' ficou registado mas ainda não abriu: {motivo}"
        )));
    }
    Ok(json!({ "name": nome, "lsn": lsn }))
}

/// Quem administra o servidor gere todos os utilizadores; quem administra um banco,
/// os que só entram nesse banco.
fn pode_gerir(quem: &Principal, c: &AccessCredential) -> bool {
    let so_o_principal = [BANCO_PRINCIPAL.to_string()];
    let bancos = c.databases.as_deref().unwrap_or(&so_o_principal);
    quem.administra_o_servidor()
        || quem.allows(AccessRole::Admin)
            && bancos
                .iter()
                .all(|b| b != TODOS_OS_BANCOS && quem.entra_em(b))
}

fn utilizadores(bancos: &Arc<Bancos>, quem: &Principal, op: &str, arg: &str) -> R {
    let p = bancos.principal();
    let auth = bancos.autenticador();
    if op == "users" {
        let v: Vec<_> = p
            .registo()?
            .utilizadores
            .into_values()
            .filter(|u| pode_gerir(quem, &u.credential) || quem.administra_o_servidor())
            .map(|u| {
                json!({
                    "principal": u.credential.principal,
                    "roles": u.credential.roles,
                    "databases": u.credential.databases,
                    "scopes": u.credential.scopes,
                    "blocked": u.blocked,
                })
            })
            .collect();
        return Ok(json!(v));
    }
    if !auth.is_required() {
        return Err(HeraclitusError::Config(
            "este servidor não pede credenciais a ninguém; configure primeiro uma de \
             administrador e reinicie"
                .into(),
        ));
    }
    let da_configuracao = auth.da_configuracao();
    let proibido = || {
        HeraclitusError::Forbidden(format!(
            "'{}' não administra todos os bancos desse utilizador",
            quem.name
        ))
    };
    let novo_token = || {
        let token = heraclitus_crypto::segredo_novo();
        let hash = blake3::hash(token.as_bytes()).to_hex().to_string();
        (token, hash)
    };
    if op == "user-create" {
        let n: Novo = serde_json::from_value(json_de(arg)?)
            .map_err(|e| HeraclitusError::Config(format!("utilizador: {e}")))?;
        let (token, token_blake3) = match n.token_blake3 {
            Some(h) => (None, h),
            None => {
                let (t, h) = novo_token();
                (Some(t), h)
            }
        };
        let u = UtilizadorRegistado {
            credential: AccessCredential {
                principal: n.principal,
                token_blake3,
                roles: n.roles,
                scopes: n.scopes,
                databases: n.databases,
            },
            blocked: false,
            removed: false,
        };
        if !pode_gerir(quem, &u.credential) {
            return Err(proibido());
        }
        let nome = u.credential.principal.clone();
        if p.registo()?.utilizadores.contains_key(&nome) {
            return Err(HeraclitusError::Config(format!(
                "o utilizador '{nome}' já existe"
            )));
        }
        let lsn = p.definir_utilizador(&quem.name, &u, &da_configuracao)?;
        aplicar(bancos)?;
        // O token só se vê aqui: o registo guarda o hash.
        return Ok(json!({ "principal": nome, "token": token, "lsn": lsn }));
    }
    let nome = arg.trim();
    let registo = p.registo()?;
    if let Some(u) = registo.utilizadores.get(nome) {
        if !pode_gerir(quem, &u.credential) {
            return Err(proibido());
        }
        let ficam = |x: &&UtilizadorRegistado| !x.blocked && x.credential.principal != nome;
        let restantes: Vec<_> = registo
            .utilizadores
            .values()
            .filter(ficam)
            .map(|u| u.credential.clone())
            .collect();
        if matches!(op, "user-block" | "user-remove") && !auth.ha_quem_administre(&restantes) {
            return Err(HeraclitusError::Config(format!(
                "'{nome}' é a última credencial que administra o servidor"
            )));
        }
    }
    let mut token = None;
    let hash = match op {
        "user-token" => {
            let (t, h) = novo_token();
            token = Some(t);
            Some(h)
        }
        _ => None,
    };
    let lsn = p.mudar_utilizador(
        &quem.name,
        nome,
        |u| match op {
            "user-block" => u.blocked = true,
            "user-unblock" => u.blocked = false,
            "user-remove" => u.removed = true,
            _ => u.credential.token_blake3 = hash.unwrap_or_default(),
        },
        &da_configuracao,
    )?;
    aplicar(bancos)?;
    Ok(json!({ "principal": nome, "token": token, "lsn": lsn }))
}
