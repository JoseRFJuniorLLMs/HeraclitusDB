use thiserror::Error;

/// Error taxonomy. `Corruption` is never silently swallowed: every recovery
/// from corruption must emit a metric and a tracing event.
#[derive(Debug, Error)]
pub enum HeraclitusError {
    #[error("storage error: {0}")]
    Storage(#[from] std::io::Error),

    #[error("storage engine error: {0}")]
    StorageEngine(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("corruption detected in {context}: {detail}")]
    Corruption { context: String, detail: String },

    #[error("geometry error: {0}")]
    Geometry(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("query error: {0}")]
    Query(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("compare-and-append failed: expected lsn {expected}, head is {head}")]
    CasConflict { expected: u64, head: u64 },

    /// The same external idempotency key was reused for a different payload.
    /// Silently accepting this would turn a source-side identity collision into
    /// evidence loss, so it is a first-class conflict rather than a generic
    /// query/storage failure.
    #[error("idempotency conflict for key {key}")]
    IdempotencyConflict { key: String },

    /// A credencial não chega para isto. O texto pode ir para quem pediu.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// A operação é de um módulo opcional que não está ligado neste servidor.
    #[error(
        "the `{module}` module is not enabled on this server: {}",
        if *installed {
            "add it to `modules` in the configuration and restart"
        } else {
            "this edition does not include it; use the full edition and add it to `modules`"
        }
    )]
    ModuleDisabled { module: String, installed: bool },

    /// Este nó ainda não pode responder a isto, e outro pedido mais tarde (ou a
    /// outro nó) pode. O texto diz o que falta.
    #[error("not ready: {0}")]
    NotReady(String),

    /// A condição de uma gravação não se verificou: há uma versão mais nova (ou
    /// já há uma, quando se pediu que não houvesse).
    #[error(
        "condition failed: the latest record with {atributo} = {valor} is {}",
        ultimo.map_or("none".to_string(), |l| format!("LSN {l}"))
    )]
    ConditionFailed {
        atributo: String,
        valor: String,
        ultimo: Option<u64>,
    },

    /// A memória dos índices passou do `index_memory_budget_bytes` com a
    /// política `reject_writes`. Repetível: o append pode ser tentado de novo
    /// quando a memória voltar abaixo do teto.
    #[error("resource exhausted: {0}")]
    ResourceExhausted(String),
}

pub type Result<T> = std::result::Result<T, HeraclitusError>;
