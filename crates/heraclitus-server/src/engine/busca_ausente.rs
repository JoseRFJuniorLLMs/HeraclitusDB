//! O lugar do módulo `search` numa edição sem ele. O tipo não tem valores: a
//! configuração recusa ligar o módulo, e nenhum destes métodos chega a correr.

use super::*;

pub enum Busca {}

impl Busca {
    pub fn abrir(_: &heraclitus_core::HeraclitusConfig, _: &Boot) -> Option<Self> {
        None
    }
    pub fn views(&self) -> [Box<dyn View>; 0] {
        match *self {}
    }
    pub fn preencher_memoria(&self, _: &mut MemoriaDosIndices) {
        match *self {}
    }
    pub fn estatisticas(&self, _: &mut serde_json::Map<String, serde_json::Value>) {
        match *self {}
    }
    pub fn embedding_layout(&self) -> Option<(usize, usize, usize)> {
        match *self {}
    }
    pub fn guardar_recente(&self, _: Lsn, _: Arc<Episode>) {
        match *self {}
    }
    pub fn esquecer_recentes(&self) {
        match *self {}
    }
    pub fn chaves_dos_vetores(
        &self,
        _: Lsn,
        _: Lsn,
        _: &dyn Fn(&ProductPoint, f64) -> Option<f64>,
    ) -> heraclitus_query::backend::ResidentVectorKeys {
        match *self {}
    }
    #[allow(clippy::type_complexity)]
    pub fn recall_hidratado(
        &self,
        _: &AnyLog,
        _: &RwLock<GraphIndex>,
        _: &str,
        _: usize,
    ) -> Result<Vec<(heraclitus_core::EventId, Lsn, Option<Episode>, f32)>, HeraclitusError> {
        match *self {}
    }
    pub fn nearest(
        &self,
        _: &AnyLog,
        _: &[f32],
        _: usize,
        _: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
        match *self {}
    }
}
