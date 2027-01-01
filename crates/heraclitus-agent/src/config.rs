//! SPEC-0074 §22 e SPEC-0075 §29 — a configuração.
//!
//! # O que os defaults dizem
//!
//! Cada default aqui é uma decisão de produto, não uma conveniência:
//!
//! | campo | default | porquê |
//! |---|---|---|
//! | `capture_mode` | `metadata_only` | observabilidade não pode virar fuga (§11) |
//! | `mcp.enabled` | `false` | um proxy não se liga sozinho no caminho de ninguém |
//! | `gateway.mode` | `shadow` | `observe -> shadow -> enforce` (§24) |
//! | `gateway.policy.default_decision` | `deny` | fail closed (§2.2) |
//! | `rfc3161` | `false` | ancoragem externa é uma decisão do operador |
//!
//! Os listeners nascem em loopback (auditoria 2027-01-01 #5): publicar em
//! `0.0.0.0` é uma decisão do operador, e [`AgentBlackBoxConfig::validate`]
//! exige autenticação fora de loopback em qualquer perfil — em produção,
//! também TLS (§23). Num contentor, publica-se o porto no loopback do
//! anfitrião ou declara-se o bind e a credencial explicitamente.

use crate::evidence::CaptureModeV1;
use crate::otlp::IngestLimits;
use serde::{Deserialize, Serialize};

/// `[agent_black_box]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentBlackBoxConfig {
    pub enabled: bool,
    /// `metadata_only` | `hash_only` | `redacted` | `full_explicit`.
    pub capture_mode: String,
    pub tenant_id: String,
    pub max_body_bytes: usize,
    pub otlp: OtlpConfig,
    pub mcp: McpCaptureConfig,
    pub redaction: RedactionConfig,
    pub evidence: EvidenceConfig,
    pub console: ConsoleConfig,
    pub limits: IngestLimits,
}

impl Default for AgentBlackBoxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            capture_mode: "metadata_only".to_string(),
            tenant_id: "default".to_string(),
            max_body_bytes: 4 * 1024 * 1024,
            otlp: OtlpConfig::default(),
            mcp: McpCaptureConfig::default(),
            redaction: RedactionConfig::default(),
            evidence: EvidenceConfig::default(),
            console: ConsoleConfig::default(),
            limits: IngestLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OtlpConfig {
    pub http_addr: String,
    /// OTLP/gRPC (`opentelemetry.proto.collector.trace.v1.TraceService`).
    ///
    /// Vazio por omissão, e isso não é uma lacuna: o exporter OpenTelemetry
    /// apontado a `http://host:4318` usa `http/protobuf`, que o `http_addr`
    /// já serve. Este endereço existe para quem tem o exporter fixado em gRPC
    /// — e os dois transportes descem à MESMA normalização.
    pub grpc_addr: String,
    /// Exigir a credencial da Consola também na ingestão OTLP.
    ///
    /// Desligado por omissão porque ligá-lo obriga o exporter OpenTelemetry a
    /// mandar `Authorization: Basic ...` (`OTEL_EXPORTER_OTLP_HEADERS`), e um
    /// default que parte a instrumentação de quem actualiza seria um default
    /// errado.
    ///
    /// Mas a lacuna é real e vale dizê-la: com a Consola fechada e a ingestão
    /// aberta, quem chegar à porta não **lê** a evidência mas **escreve-a**. O
    /// log é append-only e verificável — um registo injectado fica lá e o
    /// bundle até fecha, porque a prova diz que o registo não foi alterado, não
    /// que era verdade. O `heraclitus agent doctor` avisa quando esta
    /// combinação aparece fora de loopback.
    pub require_auth: bool,
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            http_addr: "127.0.0.1:4318".to_string(),
            grpc_addr: String::new(),
            require_auth: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpCaptureConfig {
    pub enabled: bool,
    pub listen_addr: String,
    /// `observe` (só metadados do host) ou `proxy` (o tráfego passa por aqui).
    pub mode: String,
}

impl Default for McpCaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: "127.0.0.1:8787".to_string(),
            mode: "observe".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RedactionConfig {
    pub profile: String,
    pub deny_headers: Vec<String>,
    pub deny_fields: Vec<String>,
    pub max_field_bytes: usize,
    pub max_fields: usize,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            profile: "default".to_string(),
            deny_headers: crate::privacy::DENY_HEADERS_DEFAULT
                .iter()
                .map(|s| s.to_string())
                .collect(),
            deny_fields: crate::privacy::DENY_FIELDS_DEFAULT
                .iter()
                .map(|s| s.to_string())
                .collect(),
            max_field_bytes: 1024,
            max_fields: 64,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceConfig {
    pub rfc3161: bool,
    /// Tecto de registos por Evidence Bundle.
    pub max_bundle_records: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleConfig {
    pub enabled: bool,
    pub addr: String,
    /// Credencial partilhada da Consola, na forma `utilizador:senha`. Vazio =
    /// sem autenticação (perfil de desenvolvimento).
    ///
    /// # O que uma credencial partilhada é, e o que não é
    ///
    /// **É** um portão de acesso: separa "alguém que provou conhecer a
    /// credencial" de "ninguém provou nada". Para um portátil ou uma rede
    /// interna, é a diferença entre a consola estar aberta e não estar.
    ///
    /// **Não é** identidade. Uma senha partilhada não distingue pessoas, e isso
    /// tem uma consequência que a SPEC-0076 §28 leva a sério: com ela, o
    /// `approver` e o `policy_admin` colapsam num só principal, e uma aprovação
    /// humana fica registada como tendo sido dada por `admin`, não por quem
    /// carregou no botão.
    ///
    /// O produto diz isto em voz alta — no banner da Consola, em
    /// `/api/v1/agent/status` e no `approver_issuer` de cada evidência de
    /// aprovação — em vez de deixar alguém supor que tem RBAC a sério. Para
    /// identidade por pessoa, é `[agent_gateway.identity] mode = "oidc"`.
    pub basic_auth: String,
    /// Aceita a Consola fora do loopback sem credencial nenhuma. Existe para um
    /// contentor cujo porto só é publicado no loopback do anfitrião; fora disso
    /// é dar todos os papéis a quem alcançar o porto.
    pub allow_anonymous: bool,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            addr: "127.0.0.1:8080".to_string(),
            basic_auth: String::new(),
            allow_anonymous: false,
        }
    }
}

impl ConsoleConfig {
    /// A credencial, partida em utilizador e senha, se estiver configurada.
    ///
    /// Recusa formas ambíguas em vez de as aceitar a meio: sem `:`, utilizador
    /// vazio ou senha vazia dariam uma credencial que parece configurada e não
    /// protege nada.
    pub fn basic_parts(&self) -> Option<(&str, &str)> {
        let (utilizador, senha) = self.basic_auth.split_once(':')?;
        if utilizador.is_empty() || senha.is_empty() {
            return None;
        }
        Some((utilizador, senha))
    }

    pub fn has_basic_auth(&self) -> bool {
        self.basic_parts().is_some()
    }
}

/// Modo do gateway (§24). A ordem é a ordem de adopção.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayMode {
    /// Só regista. Não avalia policy, não bloqueia.
    Observe,
    /// Avalia e regista `would deny` / `would require approval`. Não bloqueia.
    #[default]
    Shadow,
    /// Bloqueia.
    Enforce,
}

impl GatewayMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "observe" => Self::Observe,
            "shadow" => Self::Shadow,
            "enforce" => Self::Enforce,
            _ => return None,
        })
    }
    pub fn enforces(self) -> bool {
        self == Self::Enforce
    }
}

/// `[agent_gateway]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentGatewayConfig {
    pub enabled: bool,
    pub mode: GatewayMode,
    pub listen_addr: String,
    /// Ambiente que a policy vê (`production`, `staging`, ...), declarado
    /// pelo OPERADOR. Auditoria 2027-01-01 #9: vinha do header
    /// `x-heraclitus-environment`, controlado pelo agente — bastava declarar
    /// `staging` para fugir às regras de produção. Vazio = nenhum ambiente
    /// (regras com matcher de ambiente não casam).
    pub environment: String,
    /// Para onde o proxy encaminha em `enforce`/`shadow`.
    pub upstream_url: String,
    pub identity: IdentityConfig,
    pub policy: PolicyConfig,
    pub approval: ApprovalConfig,
    /// SPEC-0075 §20 — o operador declara que a topologia impede o agente de
    /// falar directamente com o upstream. A UI mostra
    /// `BYPASS PROTECTION: CONFIGURED / UNKNOWN` a partir daqui, e nunca
    /// afirma enforcement por conta própria.
    pub bypass_protection_configured: bool,
}

impl Default for AgentGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: GatewayMode::Shadow,
            listen_addr: "127.0.0.1:8787".to_string(),
            environment: String::new(),
            upstream_url: String::new(),
            identity: IdentityConfig::default(),
            policy: PolicyConfig::default(),
            approval: ApprovalConfig::default(),
            bypass_protection_configured: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IdentityConfig {
    /// `dev_local` ou `oidc`.
    pub mode: String,
    pub issuer: String,
    pub audience: String,
    /// Ficheiro JWKS local. Sem rede no caminho de validação: quem quiser
    /// rotação automática busca o JWKS fora e escreve o ficheiro.
    pub jwks_path: String,
    pub roles_claim: String,
    pub clock_skew_seconds: u64,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            mode: "dev_local".to_string(),
            issuer: String::new(),
            audience: String::new(),
            jwks_path: String::new(),
            roles_claim: "roles".to_string(),
            clock_skew_seconds: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub active: String,
    pub default_decision: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            active: String::new(),
            default_decision: "deny".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApprovalConfig {
    pub default_ttl_seconds: u64,
    /// SPEC-0085: hard ceiling for live pending approval requests.
    pub max_pending_global: usize,
    /// SPEC-0085: one compromised agent cannot consume the shared queue.
    pub max_pending_per_agent: usize,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            default_ttl_seconds: 300,
            max_pending_global: 4096,
            max_pending_per_agent: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("configuração inválida: {0}")]
    Invalid(String),
}

impl AgentBlackBoxConfig {
    pub fn capture_mode(&self) -> CaptureModeV1 {
        CaptureModeV1::parse(&self.capture_mode).unwrap_or_default()
    }

    pub fn redaction_profile(&self) -> crate::privacy::RedactionProfile {
        crate::privacy::RedactionProfile {
            profile_id: self.redaction.profile.clone(),
            capture_mode: self.capture_mode(),
            max_body_bytes: self.max_body_bytes.min(1 << 20),
            max_field_bytes: self.redaction.max_field_bytes,
            max_fields: self.redaction.max_fields,
            deny_headers: self.redaction.deny_headers.clone(),
            deny_fields: self.redaction.deny_fields.clone(),
        }
    }

    /// Gates de §23. `production` vem do host (`HeraclitusConfig::production_mode`).
    /// `tls_configured` significa TLS a terminar NESTES listeners HTTP — nao
    /// noutra superficie do host (auditoria 2027-01-01 #5).
    pub fn validate(
        &self,
        production: bool,
        tls_configured: bool,
        auth_configured: bool,
    ) -> Result<(), ConfigError> {
        // A Consola sobe INDEPENDENTEMENTE do módulo (SPEC-0077 §21/§48: o
        // servidor chama `spawn` mesmo com `enabled = false`), por isso o gate
        // de produção do `console.addr` tem de correr ANTES do retorno
        // antecipado. Auditoria recursiva 2026-10-03, iteração 2: com o gate
        // depois do `if !self.enabled`, um servidor em `production_mode` sem
        // secção `[agent_black_box]` arrancava a Consola em `0.0.0.0:8080`, sem
        // autenticação e com todos os papéis para qualquer chamador.
        if production
            && self.console.enabled
            && !self.console.addr.is_empty()
            && !is_loopback(&self.console.addr)
            && (!tls_configured || !auth_configured)
        {
            return Err(ConfigError::Invalid(format!(
                "console.addr = `{}` não é loopback e o perfil é de produção: \
                 exige TLS e autenticação (SPEC-0074 §23). A Consola arranca mesmo \
                 com o módulo de agentes desligado: use um endereço loopback, \
                 configure agent_black_box.console.basic_auth (ou identity OIDC) \
                 ou desligue-a com agent_black_box.console.enabled = false",
                self.console.addr
            )));
        }
        if self.console.enabled
            && !self.console.addr.is_empty()
            && !is_loopback(&self.console.addr)
            && !auth_configured
            && !self.console.allow_anonymous
        {
            return Err(ConfigError::Invalid(format!(
                "console.addr = `{}` não é loopback e não há credencial: qualquer pessoa na \
                 rede teria todos os papéis. Configure agent_black_box.console.basic_auth \
                 (HERACLITUS_AGENT_CONSOLE_BASIC_AUTH) ou identity OIDC, ou use 127.0.0.1",
                self.console.addr
            )));
        }
        if !self.enabled {
            return Ok(());
        }
        if CaptureModeV1::parse(&self.capture_mode).is_none() {
            return Err(ConfigError::Invalid(format!(
                "capture_mode `{}` não existe (metadata_only|hash_only|redacted|full_explicit)",
                self.capture_mode
            )));
        }
        if self.max_body_bytes == 0 {
            return Err(ConfigError::Invalid(
                "max_body_bytes = 0 recusaria todos os lotes".into(),
            ));
        }
        // `require_auth=true` sem credencial era pior que `false`: parecia um
        // controlo ligado, mas `otlp_credential()` devolvia None e o ingest
        // deixava passar tudo. Tornar a configuração impossível fecha essa
        // diferença entre intenção e execução.
        if self.otlp.require_auth
            && (!self.otlp.http_addr.is_empty() || !self.otlp.grpc_addr.is_empty())
            && !self.console.has_basic_auth()
        {
            return Err(ConfigError::Invalid(
                "agent_black_box.otlp.require_auth=true exige                  agent_black_box.console.basic_auth=user:senha; sem a credencial a ingestão                  não estaria autenticada (SPEC-0084)"
                    .into(),
            ));
        }
        // Fora de loopback, ingestao sem auth e injecao de evidencia
        // append-only — em dev tambem (auditoria 2027-01-01 #5). O default
        // passou a loopback; quem publica o porto declara a credencial.
        for (nome, addr) in [
            ("otlp.http_addr", &self.otlp.http_addr),
            ("otlp.grpc_addr", &self.otlp.grpc_addr),
        ] {
            if !addr.is_empty() && !is_loopback(addr) && !self.otlp.require_auth {
                return Err(ConfigError::Invalid(format!(
                    "{nome} = `{addr}` não é loopback e                      agent_black_box.otlp.require_auth=false; a porta de ingestão ficaria                      aberta a injecção de evidência. Use 127.0.0.1 ou ligue require_auth                      com console.basic_auth"
                )));
            }
        }
        if production {
            for (nome, addr) in [
                ("otlp.http_addr", &self.otlp.http_addr),
                ("otlp.grpc_addr", &self.otlp.grpc_addr),
            ] {
                if !addr.is_empty() && !is_loopback(addr) && !self.otlp.require_auth {
                    return Err(ConfigError::Invalid(format!(
                        "{nome} = `{addr}` não é loopback em produção e                          agent_black_box.otlp.require_auth=false; a porta de ingestão ficaria                          aberta a injecção de evidência (SPEC-0084)"
                    )));
                }
            }
            if self.capture_mode() == CaptureModeV1::FullExplicit {
                // Não é proibido — §11 di-lo explicitamente possível — mas tem
                // de ser uma decisão administrativa, não um default herdado.
                // O gate é o `production_mode` obrigar a declarar TLS e auth.
                if !tls_configured || !auth_configured {
                    return Err(ConfigError::Invalid(
                        "capture_mode = full_explicit em produção exige TLS e autenticação \
                         configurados: os corpos capturados passam a ser dados sensíveis em repouso"
                            .into(),
                    ));
                }
            }
            for (nome, addr) in [
                ("otlp.http_addr", &self.otlp.http_addr),
                ("otlp.grpc_addr", &self.otlp.grpc_addr),
            ] {
                if !addr.is_empty() && !is_loopback(addr) && (!tls_configured || !auth_configured) {
                    return Err(ConfigError::Invalid(format!(
                        "{nome} = `{addr}` não é loopback e o perfil é de produção: \
                         exige TLS e autenticação (SPEC-0074 §23)"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl AgentGatewayConfig {
    pub fn validate(&self, production: bool, tls_configured: bool) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        // Também em `observe`. A excepção que aqui existia era uma falha
        // silenciosa no MODO que se recomenda usar primeiro: o gateway
        // arrancava, o `listen_addr` aceitava ligações, o healthcheck passava —
        // e todos os pedidos davam 502. Um proxy sem para onde encaminhar não é
        // um proxy em modo de observação; é um proxy partido.
        if self.upstream_url.is_empty() {
            return Err(ConfigError::Invalid(
                "o gateway precisa de `upstream_url` em qualquer modo: sem ele o \
                 proxy aceita ligações e responde 502 a tudo"
                    .into(),
            ));
        }
        // Auditoria 2027-01-01 #9: um modo desconhecido (typo) degradava
        // para dev_local com todos os papeis, e `oidc` incompleto idem.
        // Fail closed na configuracao, em qualquer perfil.
        match self.identity.mode.as_str() {
            "dev_local" => {}
            "oidc" => {
                if self.identity.issuer.is_empty()
                    || self.identity.audience.is_empty()
                    || self.identity.jwks_path.is_empty()
                {
                    return Err(ConfigError::Invalid(
                        "identity.mode = \"oidc\" exige issuer, audience e jwks_path;                          incompleto degradaria para dev_local sem autenticacao"
                            .into(),
                    ));
                }
            }
            outro => {
                return Err(ConfigError::Invalid(format!(
                    "identity.mode = `{outro}` não existe (dev_local|oidc)"
                )));
            }
        }
        // Proxy MCP fora de loopback sem identidade OIDC = proxy aberto
        // para as tools do upstream, tambem em shadow/dev (#5).
        if !self.listen_addr.is_empty()
            && !is_loopback(&self.listen_addr)
            && self.identity.mode != "oidc"
        {
            return Err(ConfigError::Invalid(format!(
                "agent_gateway.listen_addr = `{}` não é loopback e identity.mode                  não é oidc: qualquer pessoa na rede chamaria as tools através do                  proxy. Use 127.0.0.1 ou configure identity OIDC",
                self.listen_addr
            )));
        }
        if self.approval.max_pending_global == 0 {
            return Err(ConfigError::Invalid(
                "agent_gateway.approval.max_pending_global deve ser > 0 (SPEC-0085)".into(),
            ));
        }
        if self.approval.max_pending_per_agent == 0 {
            return Err(ConfigError::Invalid(
                "agent_gateway.approval.max_pending_per_agent deve ser > 0 (SPEC-0085)".into(),
            ));
        }
        if self.approval.max_pending_per_agent > self.approval.max_pending_global {
            return Err(ConfigError::Invalid(
                "agent_gateway.approval.max_pending_per_agent não pode exceder max_pending_global (SPEC-0085)".into(),
            ));
        }
        if production {
            if self.identity.mode != "oidc" {
                return Err(ConfigError::Invalid(
                    "o perfil de produção exige identity.mode = \"oidc\": \
                     dev_local aceita qualquer chamador em loopback"
                        .into(),
                ));
            }
            if self.identity.issuer.is_empty() || self.identity.audience.is_empty() {
                return Err(ConfigError::Invalid(
                    "identity.issuer e identity.audience são obrigatórios em produção".into(),
                ));
            }
            if self.identity.jwks_path.is_empty() {
                return Err(ConfigError::Invalid(
                    "identity.jwks_path é obrigatório em produção: sem chaves não há validação"
                        .into(),
                ));
            }
            if !is_loopback(&self.listen_addr) && !tls_configured {
                return Err(ConfigError::Invalid(format!(
                    "agent_gateway.listen_addr = `{}` não é loopback e não há TLS configurado",
                    self.listen_addr
                )));
            }
            if self.mode == GatewayMode::Enforce && !self.bypass_protection_configured {
                // Não recusar seria pior do que recusar: o gateway em enforce
                // sem topologia que o garanta mostra "bloqueado" a quem pode
                // simplesmente chamar o upstream directamente (§20).
                return Err(ConfigError::Invalid(
                    "mode = \"enforce\" em produção exige bypass_protection_configured = true. \
                     Enquanto o agente puder falar directamente com o upstream, o gateway \
                     não impõe nada e dizer que impõe seria falso (SPEC-0075 §20)."
                        .into(),
                ));
            }
        }
        if self.approval.default_ttl_seconds == 0 {
            return Err(ConfigError::Invalid(
                "approval.default_ttl_seconds = 0 criaria aprovações já expiradas".into(),
            ));
        }
        Ok(())
    }
}

fn is_loopback(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    let host = host.trim_matches(|c| c == '[' || c == ']');
    host == "127.0.0.1" || host == "localhost" || host == "::1" || host.starts_with("127.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_defaults_sao_os_seguros() {
        let c = AgentBlackBoxConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.capture_mode(), CaptureModeV1::MetadataOnly);
        assert!(!c.mcp.enabled);
        assert!(!c.evidence.rfc3161);
        let g = AgentGatewayConfig::default();
        assert!(!g.enabled);
        assert_eq!(g.mode, GatewayMode::Shadow);
        assert_eq!(g.policy.default_decision, "deny");
    }

    #[test]
    fn otlp_require_auth_sem_credencial_e_configuracao_invalida() {
        let mut c = AgentBlackBoxConfig {
            enabled: true,
            ..Default::default()
        };
        c.otlp.http_addr = "127.0.0.1:4318".into();
        c.otlp.grpc_addr = String::new();
        c.otlp.require_auth = true;
        c.console.basic_auth.clear();
        assert!(c.validate(false, false, false).is_err());
        c.console.basic_auth = "collector:a-strong-local-password".into();
        assert!(c.validate(false, false, true).is_ok());
    }

    #[test]
    fn producao_otlp_publico_exige_auth_na_propria_ingestao() {
        let mut c = AgentBlackBoxConfig {
            enabled: true,
            ..Default::default()
        };
        c.otlp.http_addr = "0.0.0.0:4318".into();
        c.otlp.grpc_addr = String::new();
        c.console.basic_auth = "collector:a-strong-local-password".into();
        c.otlp.require_auth = false;
        assert!(c.validate(true, true, true).is_err());
        c.otlp.require_auth = true;
        assert!(c.validate(true, true, true).is_ok());
    }

    #[test]
    fn producao_sem_tls_recusa_bind_publico() {
        let mut c = AgentBlackBoxConfig {
            enabled: true,
            ..Default::default()
        };
        c.otlp.http_addr = "0.0.0.0:4318".into();
        assert!(c.validate(true, false, false).is_err());
        c.console.basic_auth = "collector:a-strong-local-password".into();
        c.otlp.require_auth = true;
        assert!(c.validate(true, true, true).is_ok());
        c.console.basic_auth.clear();
        c.otlp.require_auth = false;
        assert!(
            c.validate(false, false, false).is_err(),
            "dev tambem e gateado fora de loopback (auditoria 2027-01-01 #5)"
        );
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: a Consola arranca mesmo com
    /// o módulo desligado, por isso o gate de produção do `console.addr` não
    /// pode depender de `enabled`. Antes, o default (`0.0.0.0:8080`, sem
    /// credencial) passava em produção só porque o módulo estava desligado.
    /// Desde então o default passou a loopback e o gate da credencial vale
    /// também fora de produção.
    #[test]
    fn a_consola_na_rede_exige_credencial_mesmo_com_o_modulo_desligado() {
        let mut c = AgentBlackBoxConfig::default();
        assert_eq!(c.console.addr, "127.0.0.1:8080");
        assert!(c.validate(false, false, false).is_ok());
        c.console.addr = "0.0.0.0:8080".into();
        assert!(!c.enabled, "o pressuposto do teste é o default desligado");
        let err = c.validate(true, false, false).unwrap_err().to_string();
        assert!(err.contains("console.addr"), "{err}");
        assert!(c.validate(true, true, false).is_err(), "TLS sem auth");
        assert!(c.validate(true, false, true).is_err(), "auth sem TLS");
        assert!(c.validate(true, true, true).is_ok());
        assert!(c.validate(false, false, false).is_err(), "dev sem auth");
        assert!(c.validate(false, false, true).is_ok(), "dev com auth");
        c.console.allow_anonymous = true;
        assert!(c.validate(false, false, false).is_ok(), "opt-in explícito");
        assert!(
            c.validate(true, false, false).is_err(),
            "o opt-in não vale em produção"
        );
        c.console.allow_anonymous = false;

        c.console.addr = "127.0.0.1:8080".into();
        assert!(c.validate(true, false, false).is_ok(), "loopback é aceite");

        c.console.addr = "0.0.0.0:8080".into();
        c.console.enabled = false;
        assert!(
            c.validate(true, false, false).is_ok(),
            "sem Consola não há listener a gatear"
        );
    }

    #[test]
    fn loopback_em_producao_e_aceite_sem_tls() {
        let mut c = AgentBlackBoxConfig {
            enabled: true,
            ..Default::default()
        };
        c.otlp.http_addr = "127.0.0.1:4318".into();
        c.otlp.grpc_addr = String::new();
        c.console.addr = "127.0.0.1:8080".into();
        assert!(c.validate(true, false, false).is_ok());
    }

    #[test]
    fn full_explicit_em_producao_exige_tls_e_auth() {
        let mut c = AgentBlackBoxConfig {
            enabled: true,
            capture_mode: "full_explicit".into(),
            ..Default::default()
        };
        c.otlp.http_addr = "127.0.0.1:4318".into();
        c.console.addr = "127.0.0.1:8080".into();
        assert!(c.validate(true, false, false).is_err());
        assert!(c.validate(true, true, true).is_ok());
    }

    #[test]
    fn enforce_em_producao_exige_bypass_protection() {
        let g = AgentGatewayConfig {
            enabled: true,
            mode: GatewayMode::Enforce,
            listen_addr: "127.0.0.1:8787".into(),
            upstream_url: "http://mcp.interno:9000".into(),
            identity: IdentityConfig {
                mode: "oidc".into(),
                issuer: "https://id.example".into(),
                audience: "hg".into(),
                jwks_path: "/etc/heraclitus/jwks.json".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(g.validate(true, true).is_err());
        let ok = AgentGatewayConfig {
            bypass_protection_configured: true,
            ..g
        };
        assert!(ok.validate(true, true).is_ok());
    }

    #[test]
    fn producao_exige_oidc() {
        let g = AgentGatewayConfig {
            enabled: true,
            mode: GatewayMode::Shadow,
            listen_addr: "127.0.0.1:8787".into(),
            upstream_url: "http://x".into(),
            ..Default::default()
        };
        assert!(g.validate(true, true).is_err());
    }

    #[test]
    fn shadow_sem_upstream_e_recusado() {
        let g = AgentGatewayConfig {
            enabled: true,
            mode: GatewayMode::Shadow,
            ..Default::default()
        };
        assert!(g.validate(false, false).is_err());
    }

    #[test]
    fn toml_ida_e_volta() {
        let c = AgentBlackBoxConfig::default();
        let text = toml::to_string(&c).unwrap();
        let back: AgentBlackBoxConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.capture_mode, c.capture_mode);
        let g = AgentGatewayConfig::default();
        let text = toml::to_string(&g).unwrap();
        let back: AgentGatewayConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.mode, g.mode);
    }

    #[test]
    fn o_exemplo_da_spec_e_lido() {
        let text = r#"
enabled = true
capture_mode = "metadata_only"
max_body_bytes = 4194304

[otlp]
http_addr = "0.0.0.0:4318"
grpc_addr = "0.0.0.0:4317"

[mcp]
enabled = false
listen_addr = "127.0.0.1:8787"

[redaction]
profile = "default"
deny_headers = ["authorization", "cookie", "set-cookie", "x-api-key"]

[evidence]
rfc3161 = false
"#;
        let c: AgentBlackBoxConfig = toml::from_str(text).unwrap();
        assert!(c.enabled);
        assert_eq!(c.otlp.http_addr, "0.0.0.0:4318");
        assert_eq!(c.redaction.deny_headers.len(), 4);
    }

    #[test]
    fn loopback_reconhece_as_formas_usuais() {
        assert!(is_loopback("127.0.0.1:4318"));
        assert!(is_loopback("localhost:8080"));
        assert!(is_loopback("[::1]:8080"));
        assert!(!is_loopback("0.0.0.0:4318"));
        assert!(!is_loopback("10.0.0.5:4318"));
    }

    /// Auditoria 2027-01-01 #5: defaults de rede do plano de agentes.
    #[test]
    fn defaults_de_rede_sao_loopback() {
        assert_eq!(
            AgentBlackBoxConfig::default().otlp.http_addr,
            "127.0.0.1:4318"
        );
        assert_eq!(AgentGatewayConfig::default().listen_addr, "127.0.0.1:8787");
    }

    #[test]
    fn fora_de_loopback_exige_auth_tambem_fora_de_producao() {
        // OTLP publico sem require_auth = injecao de evidencia append-only.
        let mut c = AgentBlackBoxConfig {
            enabled: true,
            ..Default::default()
        };
        c.otlp.http_addr = "0.0.0.0:4318".into();
        c.otlp.require_auth = false;
        assert!(
            c.validate(false, false, false).is_err(),
            "OTLP 0.0.0.0 sem auth em dev"
        );
        // Gateway MCP publico com dev_local = proxy aberto para tools.
        let g = AgentGatewayConfig {
            enabled: true,
            listen_addr: "0.0.0.0:8787".into(),
            upstream_url: "http://mcp.interno:9000".into(),
            ..Default::default()
        };
        assert!(
            g.validate(false, false).is_err(),
            "gateway 0.0.0.0 dev_local em dev"
        );
    }

    #[test]
    fn identity_mode_desconhecido_e_recusado() {
        // Um typo ("oidcc") nao pode degradar para dev_local com todos os papeis.
        let mut g = AgentGatewayConfig {
            enabled: true,
            listen_addr: "127.0.0.1:8787".into(),
            upstream_url: "http://mcp.interno:9000".into(),
            ..Default::default()
        };
        g.identity.mode = "oidcc".into();
        assert!(g.validate(false, false).is_err());
        g.identity.mode = "oidc".into();
        assert!(
            g.validate(false, false).is_err(),
            "oidc sem issuer/audience/jwks"
        );
    }
}
