use crate::config::AccessScope;
use crate::{Episode, Lsn};
use serde::{Deserialize, Serialize};

/// O atributo que diz de que documento um registo é uma versão.
pub const DOC_ATTR: &str = "doc_id";

/// "Grava só se a última versão ainda for esta."
///
/// A última versão é o registo mais recente em que `atributo` vale `valor`.
/// Confere-se junto com a gravação: nada se mete no meio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condicao {
    pub atributo: String,
    pub valor: String,
    /// `None`: ainda não pode existir nenhuma.
    pub ultimo: Option<Lsn>,
    /// O alcance de quem pediu. Só contam os registos que essa credencial vê; se
    /// contassem os outros, a recusa dizia-lhe que existem.
    #[serde(default)]
    pub alcance: Vec<AccessScope>,
}

impl Condicao {
    pub fn conta(&self, e: &Episode) -> bool {
        self.alcance.is_empty() || self.alcance.iter().any(|a| a.contains(&e.attrs))
    }
}
