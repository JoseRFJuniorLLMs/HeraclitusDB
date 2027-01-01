//! Consultas com alcance: um [`QueryBackend`] que só mostra os registos que quem
//! pergunta pode ver.
//!
//! O filtro está na origem das linhas e não na resposta, para que o LIMIT, a
//! ordenação e a cadeia de causas se calculem já sem o que ficou de fora. Um
//! caminho que não saiba dizer de que registo veio um resultado (o grafo
//! temporal, por exemplo, que agrega) recusa-se a responder a uma credencial
//! limitada, em vez de responder a mais.

use crate::ast::Value;
use crate::backend::*;
use heraclitus_core::{Episode, HeraclitusError, Lsn, ProductPoint};
use heraclitus_index_graph::decision::DecisionPolicy;
use heraclitus_index_graph::temporal::TemporalGraph;

/// O que uma credencial pode ver e escrever.
pub trait Alcance {
    fn ve(&self, e: &Episode) -> bool;
    /// `true` se só vê parte dos dados: os caminhos agregados ficam fechados.
    fn limitado(&self) -> bool;
    /// Recusa uma escrita fora do alcance e devolve os atributos a gravar.
    fn escrita(
        &self,
        label: Option<&str>,
        props: &[(String, Value)],
    ) -> Result<Vec<(String, Value)>, HeraclitusError>;
}

pub struct ComAlcance<'a> {
    pub be: &'a dyn QueryBackend,
    pub alcance: &'a dyn Alcance,
}

type Linhas = Vec<(Lsn, Episode)>;

impl ComAlcance<'_> {
    fn filtrar(&self, mut linhas: Linhas) -> Linhas {
        linhas.retain(|(_, e)| self.alcance.ve(e));
        linhas
    }

    fn agregado(&self, o_que: &str) -> Result<(), HeraclitusError> {
        if self.alcance.limitado() {
            return Err(HeraclitusError::Forbidden(format!(
                "{o_que} não respeita o alcance desta credencial e por isso não está disponível \
                 para ela; use MATCH, WHY, PROVENANCE ou HISTORY"
            )));
        }
        Ok(())
    }
}

impl QueryBackend for ComAlcance<'_> {
    fn fuso(&self) -> heraclitus_core::data::Fuso {
        self.be.fuso()
    }
    fn evidence(&self, lsns: &[Lsn]) -> Result<serde_json::Value, HeraclitusError> {
        for lsn in lsns {
            if self.read_lsn(*lsn)?.is_none() {
                return Err(HeraclitusError::Query(format!("o LSN {lsn} não existe")));
            }
        }
        self.be.evidence(lsns)
    }
    fn scan(&self, as_of: Option<Lsn>) -> Result<Linhas, HeraclitusError> {
        self.be.scan(as_of).map(|l| self.filtrar(l))
    }
    fn scan_range(&self, from: Lsn, to: Lsn) -> Result<Linhas, HeraclitusError> {
        self.be.scan_range(from, to).map(|l| self.filtrar(l))
    }
    fn head(&self) -> Result<Lsn, HeraclitusError> {
        self.be.head()
    }
    fn graph(&self) -> Result<TemporalGraph, HeraclitusError> {
        self.agregado("o grafo")?;
        self.be.graph()
    }
    fn append(
        &self,
        label: Option<&str>,
        props: &[(String, Value)],
    ) -> Result<Lsn, HeraclitusError> {
        self.be.append(label, &self.alcance.escrita(label, props)?)
    }
    fn attr_lookup(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Linhas>, HeraclitusError> {
        Ok(self
            .be
            .attr_lookup(field, value, as_of)?
            .map(|l| self.filtrar(l)))
    }
    // As listas de LSN passam como estão: são candidatos, e o planner só os
    // devolve depois de os ler por `read_lsn`, que filtra.
    fn attr_lookup_lsns(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        self.be.attr_lookup_lsns(field, value, as_of)
    }
    fn attr_lookup_lsns_pagina(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
        depois_de: Option<Lsn>,
        limit: usize,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        self.be
            .attr_lookup_lsns_pagina(field, value, as_of, depois_de, limit)
    }
    fn kind_lookup_lsns(
        &self,
        label: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        self.be.kind_lookup_lsns(label, as_of)
    }
    fn attr_range_lookup_lsns(
        &self,
        field: &str,
        min: Option<(f64, bool)>,
        max: Option<(f64, bool)>,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        self.be.attr_range_lookup_lsns(field, min, max, as_of)
    }
    fn builtin_eq_lsns(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
        self.be.builtin_eq_lsns(field, value, as_of)
    }
    fn read_lsn(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, HeraclitusError> {
        Ok(self.be.read_lsn(lsn)?.filter(|(_, e)| self.alcance.ve(e)))
    }
    fn attr_range_lookup(
        &self,
        field: &str,
        min: Option<(f64, bool)>,
        max: Option<(f64, bool)>,
        as_of: Option<Lsn>,
    ) -> Result<Option<Linhas>, HeraclitusError> {
        Ok(self
            .be
            .attr_range_lookup(field, min, max, as_of)?
            .map(|l| self.filtrar(l)))
    }
    fn scan_builtin_eq(
        &self,
        field: &str,
        value: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<PrunedScanResult>, HeraclitusError> {
        Ok(self.be.scan_builtin_eq(field, value, as_of)?.map(|mut r| {
            r.rows = self.filtrar(r.rows);
            r
        }))
    }
    fn resident_vectors(
        &self,
        from: Lsn,
        to: Lsn,
        visitar: &mut dyn FnMut(Lsn, &ProductPoint, f64),
    ) -> Result<bool, HeraclitusError> {
        // O top-k escolhe pelas chaves antes de ler: sem saber quais são
        // visíveis, escolheria registos que depois desaparecem.
        if self.alcance.limitado() {
            return Ok(false);
        }
        self.be.resident_vectors(from, to, visitar)
    }
    fn recall(
        &self,
        text: &str,
        k: usize,
        as_of: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
        self.agregado("RECALL")?;
        let mut v = self.be.recall(text, k, as_of)?;
        v.retain(|(_, e, _)| self.alcance.ve(e));
        Ok(v)
    }
    fn nearest(
        &self,
        vector: &[f32],
        k: usize,
        as_of: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
        self.agregado("NEAREST")?;
        let mut v = self.be.nearest(vector, k, as_of)?;
        v.retain(|(_, e, _)| self.alcance.ve(e));
        Ok(v)
    }
    fn read_event(&self, id: &str) -> Result<EventLookup, HeraclitusError> {
        Ok(match self.be.read_event(id)? {
            EventLookup::Found(lsn, e) if self.alcance.ve(&e) => EventLookup::Found(lsn, e),
            EventLookup::Found(..) => EventLookup::Absent,
            outro => outro,
        })
    }
    fn provenance(&self, id: &str) -> Result<Vec<String>, HeraclitusError> {
        if !self.alcance.limitado() {
            return self.be.provenance(id);
        }
        let ids = self.be.provenance(id)?;
        let causas = self.causal_parents(id, 1, None, &|_| true)?;
        let visiveis = causas.get(id).cloned().unwrap_or_default();
        Ok(ids.into_iter().filter(|p| visiveis.contains(p)).collect())
    }
    fn neighbors(
        &self,
        node: &str,
        etype: Option<&str>,
        as_of: Option<Lsn>,
        min_confidence: f32,
    ) -> Result<Vec<NeighborRow>, HeraclitusError> {
        self.agregado("NEIGHBORS")?;
        self.be.neighbors(node, etype, as_of, min_confidence)
    }
    fn traverse(
        &self,
        start: &str,
        max_depth: usize,
        as_of: Option<Lsn>,
        min_confidence: f32,
    ) -> Result<Vec<(String, usize)>, HeraclitusError> {
        self.agregado("TRAVERSE")?;
        self.be.traverse(start, max_depth, as_of, min_confidence)
    }
    fn match_edges(
        &self,
        src: Option<&str>,
        etype: Option<&str>,
        dst: Option<&str>,
        as_of: Option<Lsn>,
    ) -> Result<Vec<EdgeRow>, HeraclitusError> {
        self.agregado("MATCH de relações")?;
        self.be.match_edges(src, etype, dst, as_of)
    }
    fn community(
        &self,
        node: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<CommunityResult>, HeraclitusError> {
        self.agregado("COMMUNITY")?;
        self.be.community(node, as_of)
    }
    fn community_leiden(
        &self,
        node: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<CommunityResult>, HeraclitusError> {
        self.agregado("COMMUNITY")?;
        self.be.community_leiden(node, as_of)
    }
    fn node_metrics(
        &self,
        node: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<MetricsResult>, HeraclitusError> {
        self.agregado("METRICS")?;
        self.be.node_metrics(node, as_of)
    }
    fn edge_hypotheses(
        &self,
        from: &str,
        to: &str,
        etype: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<EdgeHypotheses>, HeraclitusError> {
        self.agregado("HYPOTHESES")?;
        self.be.edge_hypotheses(from, to, etype, as_of)
    }
    fn lsn_for_timestamp(&self, ts_ms: u64) -> Result<Lsn, HeraclitusError> {
        self.be.lsn_for_timestamp(ts_ms)
    }
    fn resolve_entity(
        &self,
        key: &str,
        as_of: Option<Lsn>,
    ) -> Result<Option<String>, HeraclitusError> {
        self.agregado("RESOLVE")?;
        self.be.resolve_entity(key, as_of)
    }
    fn entity_cluster(
        &self,
        entity_id: &str,
        as_of: Option<Lsn>,
    ) -> Result<Vec<String>, HeraclitusError> {
        self.agregado("CLUSTER")?;
        self.be.entity_cluster(entity_id, as_of)
    }
    fn decide(
        &self,
        policy: DecisionPolicy,
        as_of: Option<Lsn>,
    ) -> Result<DecisionReport, HeraclitusError> {
        self.agregado("DECIDE")?;
        self.be.decide(policy, as_of)
    }
    fn adapt(&self, as_of: Option<Lsn>) -> Result<AdaptReport, HeraclitusError> {
        self.agregado("ADAPT")?;
        self.be.adapt(as_of)
    }
}
