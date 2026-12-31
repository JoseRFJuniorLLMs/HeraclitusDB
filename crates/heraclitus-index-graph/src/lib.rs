//! heraclitus-index-graph — derived adjacency / property indexes (§3.6).
//!
//! Adjacency comes from `Episode.parents` (causal provenance edges).
//! Property index maps `(attr_key, attr_value) -> bitmap of internal ids`
//! for ANN filter push-down.

use dashmap::DashMap;
use heraclitus_core::retencao::Intervalos;
use heraclitus_core::{Episode, EventId, Lsn};
use heraclitus_views::View;
use roaring::RoaringBitmap;
use std::collections::HashMap;

pub mod adaptive; // M17: regras aprendidas de feedback (threshold tuning)
pub mod decision; // M15: regras que agem (Action events no log)
pub mod dense_map; // SPEC-009: EventId → u32 denso (ordem de LSN)
pub mod entity; // M11: entity resolution determinística e temporal
pub mod provenance; // SPEC-014: provenance engine (WHY / minimal causal chain)
pub mod temporal; // M8: grafo temporal + probabilístico (RFC-004/005/006/007)

/// Atributos do envelope que o motor grava no próprio episódio
/// (`__heraclitus_idempotency_key`, `__heraclitus_idempotency_hash`,
/// `__heraclitus_shredded`, ...). São únicos por evento ou internos, e ninguém
/// filtra por eles no grafo: indexá-los custava ~0,5 KiB por evento ao
/// `attr_idx` (medido em `tests/memoria_por_indice.rs` do servidor) só para
/// entrar no checkpoint e no `state_hash`.
fn atributo_interno(campo: &str) -> bool {
    campo.starts_with("__heraclitus_")
}

#[derive(Default)]
pub struct GraphIndex {
    /// parent -> children
    out: DashMap<EventId, Vec<EventId>>,
    /// child -> parents
    inn: DashMap<EventId, Vec<EventId>>,
    /// (key=value) -> internal id bitmap
    attr_idx: DashMap<String, RoaringBitmap>,
    /// SPEC-009 wired: event ↔ dense internal id (assigned in LSN order,
    /// deterministic) via the DenseEntityMap instead of an ad-hoc map pair.
    dense: dense_map::DenseEntityMap,
    /// event -> lsn (snapshot reads)
    lsn_of: HashMap<EventId, Lsn>,
    watermark: Lsn,
}

impl GraphIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn children(&self, id: &EventId) -> Vec<EventId> {
        self.out.get(id).map(|v| v.clone()).unwrap_or_default()
    }

    pub fn parents(&self, id: &EventId) -> Vec<EventId> {
        self.inn.get(id).map(|v| v.clone()).unwrap_or_default()
    }

    /// Walk provenance ancestors up to `depth` hops (PROVENANCE(fact), §3.12).
    pub fn ancestors(&self, id: &EventId, depth: usize) -> Vec<EventId> {
        // Membership em HashSet (o Vec::contains antigo era O(n²) em DAGs
        // profundos); o Vec preserva a ordem de descoberta para o chamador.
        let mut frontier = vec![*id];
        let mut seen: Vec<EventId> = Vec::new();
        let mut member: std::collections::HashSet<EventId> = std::collections::HashSet::new();
        for _ in 0..depth {
            let mut next = Vec::new();
            for f in &frontier {
                for p in self.parents(f) {
                    if member.insert(p) {
                        seen.push(p);
                        next.push(p);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        seen
    }

    /// Bitmap of internal ids where `attrs[key] == value` (Eq filter).
    pub fn filter_eq(&self, key: &str, value: &str) -> RoaringBitmap {
        self.attr_idx
            .get(&format!("{key}={value}"))
            .map(|b| b.clone())
            .unwrap_or_default()
    }

    /// Bytes residentes, estimados pelas capacidades (ver
    /// `heraclitus_core::memoria`). O(entradas): para amostragem periódica.
    pub fn resident_bytes(&self) -> u64 {
        use heraclitus_core::memoria::{de_hashmap, de_vec};
        let adjacencia = |mapa: &DashMap<EventId, Vec<EventId>>| {
            de_hashmap::<EventId, Vec<EventId>>(mapa.capacity())
                + mapa
                    .iter()
                    .map(|e| de_vec::<EventId>(e.value().capacity()))
                    .sum::<u64>()
        };
        adjacencia(&self.out)
            + adjacencia(&self.inn)
            + de_hashmap::<String, RoaringBitmap>(self.attr_idx.capacity())
            + self
                .attr_idx
                .iter()
                .map(|e| e.key().capacity() as u64 + e.value().serialized_size() as u64)
                .sum::<u64>()
            + self.dense.resident_bytes()
            + de_hashmap::<EventId, Lsn>(self.lsn_of.capacity())
    }

    pub fn internal_id(&self, id: &EventId) -> Option<u32> {
        self.dense.lookup_id(id)
    }

    pub fn event_of_internal(&self, internal: u32) -> Option<EventId> {
        self.dense.lookup_event(internal)
    }

    pub fn lsn_of(&self, id: &EventId) -> Option<Lsn> {
        self.lsn_of.get(id).copied()
    }

    pub fn len(&self) -> usize {
        self.dense.len()
    }

    pub fn is_empty(&self) -> bool {
        self.dense.is_empty()
    }

    /// Canonical, deterministic BLAKE3 signature of the derived graph state
    /// (Fase 1.3 / M8–M18 acceptance gate — see docs/md/SPEC-new/PLANO-SPECS.md).
    ///
    /// Determinism by construction:
    /// - nodes are hashed in `by_internal` order — assigned in strict LSN order
    ///   during replay, so the digest survives a wipe + `rebuild(0)` unchanged;
    /// - out-edges are mapped to dense internal ids and **sorted**, so DashMap
    ///   iteration order can never leak into the hash;
    /// - all integers are big-endian, so the digest is identical on `x86_64`
    ///   and `AArch64` (no host-endianness dependence).
    pub fn state_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"HGRAPH-STATE-v2");
        h.update(&(self.dense.len() as u64).to_be_bytes());
        for (i, ev) in self.dense.events().iter().enumerate() {
            h.update(&(i as u32).to_be_bytes());
            h.update(&ev.0.to_bytes()); // 16-byte ULID identity
                                        // Children (out-edges) resolved to dense internal ids, then sorted.
            let mut outs: Vec<u32> = self
                .out
                .get(ev)
                .map(|v| v.iter().filter_map(|t| self.dense.lookup_id(t)).collect())
                .unwrap_or_default();
            outs.sort_unstable();
            h.update(&(outs.len() as u32).to_be_bytes());
            for t in outs {
                h.update(&t.to_be_bytes());
            }
        }
        let mut properties: Vec<_> = self.attr_idx.iter().collect();
        properties.sort_unstable_by(|a, b| a.key().cmp(b.key()));
        h.update(&(properties.len() as u64).to_be_bytes());
        for property in properties {
            h.update(&(property.key().len() as u64).to_be_bytes());
            h.update(property.key().as_bytes());
            h.update(&property.value().len().to_be_bytes());
            for id in property.value().iter() {
                h.update(&id.to_be_bytes());
            }
        }
        *h.finalize().as_bytes()
    }
}

/// Snapshot serializável (fast boot). DashMaps viram Vec de pares; bitmaps
/// roaring vão no formato nativo (portável); `internal` reconstrói-se de
/// `by_internal` no restore.
#[derive(serde::Serialize, serde::Deserialize)]
struct GraphSnapshot {
    out: Vec<(EventId, Vec<EventId>)>,
    inn: Vec<(EventId, Vec<EventId>)>,
    attr: Vec<(String, Vec<u8>)>,
    by_internal: Vec<EventId>,
    lsn_of: Vec<(EventId, Lsn)>,
    watermark: Lsn,
}

struct DashPairs<'a, K, V>(&'a DashMap<K, V>);
impl<K: serde::Serialize + Eq + std::hash::Hash, V: serde::Serialize> serde::Serialize
    for DashPairs<'_, K, V>
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for entry in self.0.iter() {
            seq.serialize_element(&(entry.key(), entry.value()))?;
        }
        seq.end()
    }
}
struct HashPairs<'a>(&'a HashMap<EventId, Lsn>);
impl serde::Serialize for HashPairs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for entry in self.0 {
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }
}
struct BitmapPairs<'a>(&'a DashMap<String, RoaringBitmap>);
impl serde::Serialize for BitmapPairs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for entry in self.0.iter() {
            let mut bytes = Vec::with_capacity(entry.value().serialized_size());
            entry
                .value()
                .serialize_into(&mut bytes)
                .map_err(serde::ser::Error::custom)?;
            seq.serialize_element(&(entry.key(), bytes))?;
        }
        seq.end()
    }
}
#[derive(serde::Serialize)]
struct GraphSnapshotRef<'a> {
    out: DashPairs<'a, EventId, Vec<EventId>>,
    inn: DashPairs<'a, EventId, Vec<EventId>>,
    attr: BitmapPairs<'a>,
    by_internal: &'a [EventId],
    lsn_of: HashPairs<'a>,
    watermark: Lsn,
}

impl View for GraphIndex {
    fn name(&self) -> &str {
        "graph"
    }

    fn checkpoint(&self, dir: &std::path::Path) -> Result<(), heraclitus_core::HeraclitusError> {
        heraclitus_views::ckpt::save(
            dir,
            "graph",
            &GraphSnapshotRef {
                out: DashPairs(&self.out),
                inn: DashPairs(&self.inn),
                attr: BitmapPairs(&self.attr_idx),
                by_internal: self.dense.events(),
                lsn_of: HashPairs(&self.lsn_of),
                watermark: self.watermark,
            },
        )
    }

    fn restore(&mut self, dir: &std::path::Path) -> Result<bool, heraclitus_core::HeraclitusError> {
        let Some(snap) = heraclitus_views::ckpt::load::<GraphSnapshot>(dir, "graph")? else {
            return Ok(false);
        };
        // Um bitmap roaring que não desserializa é um checkpoint INUTILIZÁVEL,
        // não um erro fatal. O contrato do `ckpt::load` — e o que TODAS as
        // outras views fazem — é degradar para rebuild a partir do LSN 0, porque
        // o log é a verdade. Propagar o `Err` matava o arranque do servidor com
        // base num checkpoint corrompido, quando reconstruir era possível e
        // correcto.
        //
        // Tudo é montado em locais PRIMEIRO: se um bitmap falha, `self` fica
        // intacto e devolve-se `Ok(false)` (rebuild), sem estado meio-restaurado.
        let mut attr_idx = std::collections::HashMap::new();
        for (k, bytes) in snap.attr {
            // Checkpoints anteriores indexavam os atributos internos; o
            // `apply` deixou de o fazer. Descartá-los aqui deixa o estado
            // restaurado (e o `state_hash`) igual ao de um rebuild do log.
            if k.split_once('=')
                .is_some_and(|(campo, _)| atributo_interno(campo))
            {
                continue;
            }
            match RoaringBitmap::deserialize_from(&bytes[..]) {
                Ok(b) => {
                    attr_idx.insert(k, b);
                }
                Err(_) => return Ok(false),
            }
        }
        self.out = snap.out.into_iter().collect();
        self.inn = snap.inn.into_iter().collect();
        self.attr_idx = attr_idx.into_iter().collect();
        self.dense = dense_map::DenseEntityMap::from_events(snap.by_internal);
        self.lsn_of = snap.lsn_of.into_iter().collect();
        self.watermark = snap.watermark;
        Ok(true)
    }

    fn apply(&mut self, lsn: Lsn, event: &Episode) {
        // Audit #9: idempotent replay must bail out entirely — continuing
        // would duplicate adjacency rows and index a wrong internal id.
        if self.dense.lookup_id(&event.id).is_some() {
            self.watermark = self.watermark.max(lsn); // avanço-só (entrega fora de ordem)
            return;
        }
        let internal = self.dense.get_or_alloc(event.id);
        self.lsn_of.insert(event.id, lsn);
        for parent in &event.parents {
            self.out.entry(*parent).or_default().push(event.id);
            self.inn.entry(event.id).or_default().push(*parent);
        }
        // otimizacao-20m §3.4/§3.7 (conferido em 2026-10-02): um `format!`
        // por atributo por evento, mesmo quando a chave já existia. A chave é
        // montada num buffer reutilizado e só é alocada como `String` própria
        // na primeira vez que o par campo=valor aparece.
        let mut chave = String::new();
        for (k, v) in &event.attrs {
            if atributo_interno(k) {
                continue;
            }
            chave.clear();
            chave.push_str(k);
            chave.push('=');
            chave.push_str(v);
            if let Some(mut bitmap) = self.attr_idx.get_mut(chave.as_str()) {
                bitmap.insert(internal);
            } else {
                self.attr_idx
                    .entry(chave.clone())
                    .or_default()
                    .insert(internal);
            }
        }
        self.watermark = self.watermark.max(lsn); // avanço-só (entrega fora de ordem)
    }

    fn watermark(&self) -> Lsn {
        self.watermark
    }

    fn reset(&mut self) {
        *self = GraphIndex::default();
    }

    /// Os filhos de um registo que saiu continuam a apontar para ele: é a mesma
    /// resposta que dá um pai que nunca se gravou.
    fn esquecer(&mut self, saem: &Intervalos) -> bool {
        let mut fora = std::collections::HashSet::new();
        self.lsn_of.retain(|id, lsn| {
            let sai = saem.contem(*lsn);
            if sai {
                fora.insert(*id);
            }
            !sai
        });
        if fora.is_empty() {
            return true;
        }
        for id in &fora {
            let Some((_, pais)) = self.inn.remove(id) else {
                continue;
            };
            for pai in pais {
                if let Some(mut filhos) = self.out.get_mut(&pai) {
                    filhos.retain(|f| f != id);
                }
                self.out.remove_if(&pai, |_, filhos| filhos.is_empty());
            }
        }
        // Os números internos são a ordem de chegada, sem buracos.
        let mut novos = Vec::with_capacity(self.dense.len());
        let ficam: Vec<EventId> = self
            .dense
            .events()
            .iter()
            .filter(|id| {
                let fica = !fora.contains(*id);
                novos.push(fica.then_some(()));
                fica
            })
            .copied()
            .collect();
        let mut n = 0u32;
        let novos: Vec<Option<u32>> = novos
            .into_iter()
            .map(|fica| {
                fica.map(|()| {
                    n += 1;
                    n - 1
                })
            })
            .collect();
        self.attr_idx.retain(|_, b| {
            *b = b
                .iter()
                .filter_map(|i| novos.get(i as usize).copied().flatten())
                .collect();
            !b.is_empty()
        });
        self.dense = dense_map::DenseEntityMap::from_events(ficam);
        true
    }

    fn state_hash(&self) -> Option<[u8; 32]> {
        Some(GraphIndex::state_hash(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::EventKind;

    /// Esquecer dá o mesmo que nunca ter visto.
    #[test]
    fn esquecer_e_como_nunca_ter_aplicado() {
        let mut eps: Vec<Episode> = Vec::new();
        for n in 0..40u64 {
            let mut e = Episode::new("a", EventKind::Observation, vec![n as u8]);
            e.attrs.insert("n".into(), (n % 7).to_string());
            e.attrs.insert("so".into(), n.to_string());
            for p in [n / 2, n / 3] {
                if p < n {
                    e.parents.push(eps[p as usize].id);
                }
            }
            eps.push(e);
        }
        let saem = Intervalos::try_from(vec![(2, 9), (20, 21), (38, 40)]).unwrap();
        let (mut a, mut b) = (GraphIndex::new(), GraphIndex::new());
        for (lsn, e) in eps.iter().enumerate() {
            a.apply(lsn as u64, e);
            if !saem.contem(lsn as u64) {
                b.apply(lsn as u64, e);
            }
        }
        assert_ne!(a.state_hash(), b.state_hash());
        assert!(a.esquecer(&saem));
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.lsn_of(&eps[5].id), None);
        for e in &eps {
            let (mut x, mut y) = (a.children(&e.id), b.children(&e.id));
            x.sort();
            y.sort();
            assert_eq!((x, a.parents(&e.id)), (y, b.parents(&e.id)));
        }
    }

    #[test]
    fn state_hash_detects_property_index_changes() {
        let mut event = Episode::new("x", EventKind::Observation, vec![]);
        let mut a = GraphIndex::new();
        a.apply(0, &event);
        event.attrs.insert("role".into(), "admin".into());
        let mut b = GraphIndex::new();
        b.apply(0, &event);
        assert_ne!(a.state_hash(), b.state_hash());
    }

    /// Atributos internos do envelope ficam fora do `attr_idx`; um checkpoint
    /// antigo que os tenha volta com o mesmo estado (e `state_hash`) que um
    /// rebuild a partir do log faria hoje.
    #[test]
    fn atributos_internos_ficam_fora_do_indice_de_propriedades() {
        let mut event = Episode::new("x", EventKind::Observation, vec![]);
        event.attrs.insert("role".into(), "admin".into());
        event
            .attrs
            .insert("__heraclitus_idempotency_key".into(), "pedido-1".into());
        event
            .attrs
            .insert("__heraclitus_idempotency_hash".into(), "ab".repeat(32));
        let mut g = GraphIndex::new();
        g.apply(0, &event);
        assert_eq!(g.attr_idx.len(), 1);
        assert_eq!(g.filter_eq("role", "admin").len(), 1);
        assert!(g
            .filter_eq("__heraclitus_idempotency_key", "pedido-1")
            .is_empty());

        // Checkpoint "antigo": o mesmo grafo com os pares internos indexados.
        let dir = tempfile::tempdir().unwrap();
        let mut antigo = GraphIndex::new();
        antigo.apply(0, &event);
        antigo
            .attr_idx
            .entry("__heraclitus_idempotency_key=pedido-1".into())
            .or_default()
            .insert(0);
        antigo.checkpoint(dir.path()).unwrap();
        let mut restaurado = GraphIndex::new();
        assert!(restaurado.restore(dir.path()).unwrap());
        assert_eq!(restaurado.state_hash(), g.state_hash());
    }

    #[test]
    fn adjacency_and_attrs() {
        let mut g = GraphIndex::new();
        let mut a = Episode::new("x", EventKind::Observation, b"a".to_vec());
        a.attrs.insert("topic".into(), "rivers".into());
        let mut b = Episode::new("x", EventKind::Observation, b"b".to_vec());
        b.parents.push(a.id);
        g.apply(0, &a);
        g.apply(1, &b);

        assert_eq!(g.children(&a.id), vec![b.id]);
        assert_eq!(g.parents(&b.id), vec![a.id]);
        assert_eq!(g.ancestors(&b.id, 3), vec![a.id]);
        assert!(g
            .filter_eq("topic", "rivers")
            .contains(g.internal_id(&a.id).unwrap()));
    }

    /// Build a small causal DAG once (stable ids reused across replays).
    fn dag() -> Vec<Episode> {
        let e0 = Episode::new("x", EventKind::Observation, b"e0".to_vec());
        let mut e1 = Episode::new("x", EventKind::Observation, b"e1".to_vec());
        e1.parents.push(e0.id);
        let mut e2 = Episode::new("x", EventKind::Observation, b"e2".to_vec());
        e2.parents.push(e0.id);
        e2.parents.push(e1.id);
        let mut e3 = Episode::new("x", EventKind::Observation, b"e3".to_vec());
        e3.parents.push(e2.id);
        vec![e0, e1, e2, e3]
    }

    fn hydrate(eps: &[Episode]) -> GraphIndex {
        let mut g = GraphIndex::new();
        for (i, e) in eps.iter().enumerate() {
            g.apply(i as u64, e);
        }
        g
    }

    #[test]
    fn state_hash_is_deterministic_across_wipe_and_replay() {
        // M8–M18 acceptance gate: a wipe + rebuild-from-0 yields a bit-identical
        // state_hash (zero-bit tolerance). `reset()` + re-apply is exactly what
        // `ViewRegistry::rebuild` does internally.
        let eps = dag();

        let mut g = hydrate(&eps);
        let h1 = g.state_hash();

        g.reset();
        assert!(g.is_empty(), "reset must clear all derived state");
        for (i, e) in eps.iter().enumerate() {
            g.apply(i as u64, e);
        }
        let h2 = g.state_hash();
        assert_eq!(h1, h2, "rebuild-from-0 must be bit-identical");

        // A fresh, independent index gives the same digest (no hidden global state).
        let g3 = hydrate(&eps);
        assert_eq!(h1, g3.state_hash());

        // Exposed identically through the View trait.
        assert_eq!(<GraphIndex as View>::state_hash(&g3), Some(h1));

        // Sanity: different content ⇒ different digest.
        let mut g4 = GraphIndex::new();
        g4.apply(0, &eps[0]);
        assert_ne!(h1, g4.state_hash(), "distinct states must not collide");
    }

    #[test]
    fn state_hash_ignores_dashmap_iteration_order() {
        // Two logically identical graphs built via the same LSN-ordered replay
        // must hash equal regardless of internal DashMap bucket layout.
        let eps = dag();
        assert_eq!(hydrate(&eps).state_hash(), hydrate(&eps).state_hash());
    }
}
