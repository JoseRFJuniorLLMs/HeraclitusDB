//! Que módulos opcionais existem nesta edição e quais a configuração ligou.
//!
//! Há duas edições do servidor: a de núcleo, que é o default e não leva o código
//! dos módulos, e a completa (`--features full`), que o leva mas arranca com
//! tudo desligado. Em ambas quem decide é a lista `modules` da configuração. Um
//! pedido a um módulo desligado é um erro que diz como o ligar, nunca uma
//! resposta vazia.

pub use heraclitus_core::Module;
use heraclitus_core::{HeraclitusConfig, HeraclitusError};

pub type Modulo = Module;

#[cfg(feature = "soc")]
pub use heraclitus_sentinel::SentinelRuntime;
/// Sem a feature `soc` não há Sentinel: o tipo existe só para as assinaturas.
#[cfg(not(feature = "soc"))]
pub enum SentinelRuntime {}

#[cfg(not(feature = "soc"))]
impl SentinelRuntime {
    pub fn checkpoint(&self) -> Result<u64, HeraclitusError> {
        match *self {}
    }
    pub fn shutdown(&self) {
        match *self {}
    }
}

/// O que a edição e a configuração dizem de um módulo.
pub trait Presenca {
    fn compilado(self) -> bool;
    fn ausente(self) -> HeraclitusError;
}

impl Presenca for Module {
    /// Esta edição traz o código do módulo?
    fn compilado(self) -> bool {
        match self {
            Module::Search => cfg!(feature = "search"),
            Module::Graph => cfg!(feature = "graph"),
            Module::Soc => cfg!(feature = "soc"),
            Module::Agent => cfg!(feature = "agent"),
        }
    }

    /// O erro de quem pede uma operação de um módulo desligado.
    fn ausente(self) -> HeraclitusError {
        HeraclitusError::ModuleDisabled {
            module: self.as_str().into(),
            installed: self.compilado(),
        }
    }
}

/// A configuração por omissão com todos os módulos que esta edição traz.
pub fn configuracao_com_tudo() -> HeraclitusConfig {
    HeraclitusConfig {
        modules: Module::ALL.into_iter().filter(|m| m.compilado()).collect(),
        ..HeraclitusConfig::default()
    }
}

/// Os módulos ligados neste arranque.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Modulos(std::collections::BTreeSet<Module>);

impl Modulos {
    /// Recusa a configuração que liga um módulo que esta edição não traz.
    pub fn da_configuracao(config: &HeraclitusConfig) -> Result<Self, HeraclitusError> {
        if let Some(falta) = config.modules.iter().find(|m| !m.compilado()) {
            return Err(HeraclitusError::Config(format!(
                "a configuração liga o módulo `{falta}`, que esta edição do servidor não traz; \
                 use a edição completa (cargo build --features full, ou a imagem -full) ou \
                 tire-o de `modules`"
            )));
        }
        Ok(Self(config.modules.iter().copied().collect()))
    }

    pub fn tem(&self, m: Module) -> bool {
        self.0.contains(&m)
    }

    pub fn exigir(&self, m: Module) -> Result<(), HeraclitusError> {
        if self.tem(m) {
            Ok(())
        } else {
            Err(m.ausente())
        }
    }

    pub fn nomes(&self) -> Vec<&'static str> {
        self.0.iter().map(|m| m.as_str()).collect()
    }
}
