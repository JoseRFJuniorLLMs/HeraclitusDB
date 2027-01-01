//! heraclitus-index-graph — derived adjacency index (§3.6).
//!
//! Adjacency comes from `Episode.parents` (causal provenance edges). É só
//! isso: este índice responde "quem são os pais/filhos/ancestrais deste
//! evento" e "em que LSN ele entrou".
//!
//! # O que saiu daqui (issue #49)
//!
//! Havia um índice de propriedades `(campo, valor) -> bitmap de ids densos`
//! (`attr_idx`, com chave `String` `"campo=valor"` por valor distinto). Ele
//! duplicava o `AttrIndex` de `heraclitus-index-attr`, que já responde
//! `(campo, valor) -> LSNs`, e ninguém chamava o `filter_eq` daqui fora
//! deste crate. Na carga de 20M registos (VM de 7,8 GB) os índices em RAM
//! custavam ~880 B/registo — ~623 do `AttrIndex` e ~255 deste grafo — e a
//! carga parou nos 7,34M por OOM: com valores únicos por evento (chaves de
//! idempotência, hashes, ids de sensor), cada registo criava chaves novas no
//! `attr_idx`, com `String` e bitmap próprios. Consulta por atributo é do
//! `AttrIndex`; aqui os atributos nem são olhados no `apply`.
//!
//! As outras duas estruturas por registo também encolheram:
//! - `lsn_of: HashMap<EventId, Lsn>` (~29 B/registo em buckets, com a chave
//!   de 16 B repetida) virou `lsn_por_denso: Vec<Lsn>` indexado pelo id
//!   denso: 8 B/registo, sem chave nenhuma.
//! - O forward do [`dense_map::DenseEntityMap`] deixou de ser
//!   `HashMap<EventId, u32>` e passou a slots `u32` de endereçamento aberto
//!   (ver o módulo): ~5,7 B/registo em vez de ~29.
//!
//! Contas por registo, sem pais (o caso da carga medida): `backward` 16 B +
//! slots ~5,7–11 B + LSN 8 B, mais a folga de capacidade dos vetores
//! (crescimento a 1,5×) — ~35 B/registo, contra os ~255 medidos antes.
//! A adjacência ficou como estava; a razão está no comentário dos campos
//! `out`/`inn`.

use dashmap::DashMap;
use heraclitus_core::memoria::de_vec;
use heraclitus_core::retencao::Intervalos;
use heraclitus_core::{Episode, EventId, HeraclitusError, Lsn};
use heraclitus_views::{ckpt, Fotografia, View};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, RwLock};

pub mod adaptive; // M17: regras aprendidas de feedback (threshold tuning)
pub mod decision; // M15: regras que agem (Action events no log)
pub mod dense_map; // SPEC-009: EventId → u32 denso (ordem de LSN)
pub mod entity; // M11: entity resolution determinística e temporal
pub mod provenance; // SPEC-014: provenance engine (WHY / minimal causal chain)
pub mod temporal; // M8: grafo temporal + probabilístico (RFC-004/005/006/007)

/// LSN desconhecido em `lsn_por_denso`: posição densa sem par
/// `(EventId, LSN)` no checkpoint restaurado. Um LSN real nunca chega a
/// `u64::MAX` (são contadores do log), e o sentinela mantém o vetor em
/// 8 B/registo — um `Vec<Option<Lsn>>` custaria 16.
const LSN_DESCONHECIDO: Lsn = u64::MAX;

#[derive(Default)]
pub struct GraphIndex {
    // Adjacência: pai -> filhos e filho -> pais, por `EventId`.
    //
    // Fica assim de propósito (issue #49, item da adjacência). Trocar para
    // `HashMap<u32, Vec<u32>>` de ids densos exigia um id denso para o pai,
    // mas o pai pode ser DESCONHECIDO quando o filho é aplicado (ainda não
    // chegou, ou nunca chega: episódio órfão). Alocar id denso para esse pai
    // fantasma partia três coisas ao mesmo tempo:
    // - a idempotência do `apply`, que decide "já vi este evento" pela
    //   presença no mapa denso — quando o pai a sério chegasse, era
    //   descartado como repetido e nunca ganhava LSN nem os pais dele;
    // - `len()` e os ids internos, que passavam a contar fantasmas e a
    //   depender da ordem das menções, não da ordem de aplicação;
    // - o `state_hash`, que passava a incluir nós que o log não tem.
    // Corrigir isso pede um bitmap de "aplicado" separado do mapa denso e
    // uma decisão sobre o que `len()`/`internal_id()` significam para um
    // fantasma — mudança de semântica, não de representação. E o ganho era
    // nulo na carga que estourou: sem pais, estes mapas estão vazios e o
    // custo estava no `attr_idx`/`lsn_of`/forward, já tratados. Onde há
    // pais, o custo dominante é o `Vec` por nó (cabeçalho + alocação), que
    // só um CSR resolve. Fica para um passo próprio, com testes de
    // semântica; aqui, menor risco.
    /// parent -> children
    out: DashMap<EventId, Vec<EventId>>,
    /// child -> parents
    inn: DashMap<EventId, Vec<EventId>>,
    /// SPEC-009 wired: event ↔ dense internal id (assigned in LSN order,
    /// deterministic) via the DenseEntityMap instead of an ad-hoc map pair.
    dense: dense_map::DenseEntityMap,
    /// LSN por id denso: `lsn_por_denso[id_denso]`, sempre com o mesmo
    /// comprimento que o mapa denso (crescem juntos no `apply` e no
    /// restore). Posições sem LSN conhecido guardam [`LSN_DESCONHECIDO`].
    lsn_por_denso: Vec<Lsn>,
    watermark: Lsn,
    /// Bytes alocados pelas listas de `out` e `inn`, contados quando crescem:
    /// somá-los percorrendo os mapas segurava as escritas.
    bytes_arestas: u64,
    /// Sobe quando os ids densos mudam: o que se estava a gravar já não serve.
    geracao: u64,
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

    // Não há `filter_eq` aqui: consulta por atributo é do `AttrIndex`
    // (`heraclitus-index-attr`), que já mapeia (campo, valor) -> LSNs.
    // O método existia sobre um `attr_idx` duplicado, sem chamadores fora
    // deste crate, e foi removido com ele (issue #49) em vez de ficar a
    // devolver bitmaps vazios em silêncio.

    /// Bytes residentes, estimados pelas capacidades (ver
    /// `heraclitus_core::memoria`).
    /// Sem pais, resume-se a `dense` (slots + backward) e ao vetor de LSNs;
    /// é essa a conta que o teste `memoria_por_indice` do servidor confere
    /// contra o alocador com desvio ≤ 20% em 5.000 episódios.
    pub fn resident_bytes(&self) -> u64 {
        use heraclitus_core::memoria::de_hashmap;
        de_hashmap::<EventId, Vec<EventId>>(self.out.capacity())
            + de_hashmap::<EventId, Vec<EventId>>(self.inn.capacity())
            + self.bytes_arestas
            + self.dense.resident_bytes()
            + de_vec::<Lsn>(self.lsn_por_denso.capacity())
    }

    pub fn internal_id(&self, id: &EventId) -> Option<u32> {
        self.dense.lookup_id(id)
    }

    pub fn event_of_internal(&self, internal: u32) -> Option<EventId> {
        self.dense.lookup_event(internal)
    }

    /// LSN em que o evento foi aplicado, se este índice o conhece. Evento
    /// nunca aplicado — ou restaurado de um checkpoint sem o par dele —
    /// devolve `None`, como o `HashMap` anterior devolvia.
    pub fn lsn_of(&self, id: &EventId) -> Option<Lsn> {
        let denso = self.dense.lookup_id(id)?;
        self.lsn_por_denso
            .get(denso as usize)
            .copied()
            .filter(|&lsn| lsn != LSN_DESCONHECIDO)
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
    ///
    /// A v3 tirou as propriedades do digest (issue #49): atributos são
    /// estado do `AttrIndex`, não do grafo, e dois grafos que só diferem em
    /// atributos têm agora o mesmo hash — é essa a semântica pretendida. Um
    /// checkpoint antigo, com o `attr` populado, restaura descartando-o e
    /// produz o mesmo hash que um rebuild do log.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"HGRAPH-STATE-v3");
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
        *h.finalize().as_bytes()
    }
}

// ---------------------------------------------------------------------------
// Checkpoint: o formato de fio NÃO muda.
//
// O corpo é bincode posicional (sem nomes de campos), nesta ordem:
//   out: Vec<(EventId, Vec<EventId>)>
//   inn: Vec<(EventId, Vec<EventId>)>
//   attr: Vec<(String, Vec<u8>)>          <- escrito vazio; lido e descartado
//   by_internal: Vec<EventId>
//   lsn_of: Vec<(EventId, Lsn)>           <- gerado do vetor denso à escrita,
//                                            espalhado para ele à leitura
//   watermark: Lsn
//
// Manter a forma antiga custa zero em RAM residente e compra compatibilidade
// nos dois sentidos: um checkpoint escrito antes desta correcção (com o
// `attr` populado, possivelmente enorme) restaura sem erro, descartando o
// `attr` entrada a entrada sem o materializar; e um checkpoint novo continua
// legível pelo código antigo (vê o `attr` vazio e os mesmos pares de LSN).
// Mudar a forma — por exemplo `Vec<Lsn>` denso no lugar dos pares — poupava
// bytes no ficheiro, mas exigia um discriminador de formato e punha em risco
// o arranque sobre checkpoints existentes; o problema da issue #49 é RAM,
// não disco.
// ---------------------------------------------------------------------------

/// Snapshot já convertido para as estruturas residentes, montado pelo
/// `Deserialize` manual abaixo.
struct GraphSnapshot {
    out: Vec<(EventId, Vec<EventId>)>,
    inn: Vec<(EventId, Vec<EventId>)>,
    dense: dense_map::DenseEntityMap,
    lsn_por_denso: Vec<Lsn>,
    watermark: Lsn,
}

impl<'de> serde::Deserialize<'de> for GraphSnapshot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitante;

        impl<'de> serde::de::Visitor<'de> for Visitante {
            type Value = GraphSnapshot;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("snapshot do GraphIndex (6 campos posicionais)")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<GraphSnapshot, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                use serde::de::Error as _;
                let out: Vec<(EventId, Vec<EventId>)> = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(0, &"out"))?;
                let inn: Vec<(EventId, Vec<EventId>)> = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(1, &"inn"))?;
                // O `attr` antigo lê-se só para o consumir do fluxo: cada
                // entrada é descartada mal é descodificada, sem validar os
                // bytes do bitmap roaring (já ninguém os usa) e sem guardar
                // o vetor inteiro — num checkpoint da carga que estourou,
                // esse vetor era ele próprio um problema de RAM no arranque.
                let _attr: AttrDescartado = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(2, &"attr"))?;
                let by_internal: Vec<EventId> = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(3, &"by_internal"))?;
                // O mapa denso constrói-se antes de ler os pares de LSN
                // (vem antes deles no fio), para os espalhar directamente
                // para o vetor denso sem materializar `Vec<(EventId, Lsn)>`.
                let dense = dense_map::DenseEntityMap::from_events(by_internal);
                let mut lsn_por_denso = vec![LSN_DESCONHECIDO; dense.len()];
                seq.next_element_seed(EspalharLsn {
                    dense: &dense,
                    lsn_por_denso: &mut lsn_por_denso,
                })?
                .ok_or_else(|| A::Error::invalid_length(4, &"lsn_of"))?;
                let watermark: Lsn = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(5, &"watermark"))?;
                Ok(GraphSnapshot {
                    out,
                    inn,
                    dense,
                    lsn_por_denso,
                    watermark,
                })
            }
        }

        deserializer.deserialize_struct(
            "GraphSnapshot",
            &["out", "inn", "attr", "by_internal", "lsn_of", "watermark"],
            Visitante,
        )
    }
}

/// O campo `attr` do formato antigo, descodificado para o lixo: consome a
/// sequência de pares `(String, Vec<u8>)` um a um. O pico de memória é o da
/// maior entrada isolada, não o do índice inteiro.
struct AttrDescartado;

impl<'de> serde::Deserialize<'de> for AttrDescartado {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitante;

        impl<'de> serde::de::Visitor<'de> for Visitante {
            type Value = AttrDescartado;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("attr antigo do GraphIndex (descartado)")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<AttrDescartado, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<(String, Vec<u8>)>()?.is_some() {}
                Ok(AttrDescartado)
            }
        }

        deserializer.deserialize_seq(Visitante)
    }
}

/// Os pares `(EventId, LSN)` do formato antigo, espalhados para o vetor
/// denso à medida que são descodificados. Pares de eventos que não estão no
/// `by_internal` são ignorados (o `HashMap` anterior guardava-os e o
/// `lsn_of` respondia por eventos que o grafo não tinha; só um checkpoint
/// inconsistente produzia isso). Eventos sem par ficam com
/// [`LSN_DESCONHECIDO`] e o `lsn_of` devolve `None` por eles.
struct EspalharLsn<'a> {
    dense: &'a dense_map::DenseEntityMap,
    lsn_por_denso: &'a mut Vec<Lsn>,
}

impl<'a, 'de> serde::de::DeserializeSeed<'de> for EspalharLsn<'a> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitante<'a> {
            dense: &'a dense_map::DenseEntityMap,
            lsn_por_denso: &'a mut Vec<Lsn>,
        }

        impl<'a, 'de> serde::de::Visitor<'de> for Visitante<'a> {
            type Value = ();

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("pares (EventId, LSN) do checkpoint do GraphIndex")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some((id, lsn)) = seq.next_element::<(EventId, Lsn)>()? {
                    if let Some(denso) = self.dense.lookup_id(&id) {
                        self.lsn_por_denso[denso as usize] = lsn;
                    }
                }
                Ok(())
            }
        }

        deserializer.deserialize_seq(Visitante {
            dense: self.dense,
            lsn_por_denso: self.lsn_por_denso,
        })
    }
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

/// O campo `attr` à escrita: sequência vazia, sempre. É o que mantém o
/// formato de fio idêntico ao antigo sem guardar atributo nenhum.
struct AttrVazio;
impl serde::Serialize for AttrVazio {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let seq = serializer.serialize_seq(Some(0))?;
        seq.end()
    }
}

/// Os pares `(EventId, LSN)` à escrita, gerados por zip do `backward` com o
/// vetor denso — sem materializar mapa nem vetor de pares. Posições com
/// [`LSN_DESCONHECIDO`] não geram par, para o ficheiro nunca afirmar um LSN
/// que não conhecemos (e para o código antigo, que lê estes pares para um
/// `HashMap`, também responder `None` por elas).
struct LsnPairs<'a> {
    events: &'a [EventId],
    lsn_por_denso: &'a [Lsn],
}
impl<'a> serde::Serialize for LsnPairs<'a> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let conhecidos = self
            .events
            .iter()
            .zip(self.lsn_por_denso)
            .filter(|(_, lsn)| **lsn != LSN_DESCONHECIDO)
            .count();
        let mut seq = serializer.serialize_seq(Some(conhecidos))?;
        for (id, lsn) in self.events.iter().zip(self.lsn_por_denso) {
            if *lsn != LSN_DESCONHECIDO {
                seq.serialize_element(&(id, *lsn))?;
            }
        }
        seq.end()
    }
}

#[derive(serde::Serialize)]
struct GraphSnapshotRef<'a> {
    out: DashPairs<'a, EventId, Vec<EventId>>,
    inn: DashPairs<'a, EventId, Vec<EventId>>,
    attr: AttrVazio,
    by_internal: &'a [EventId],
    lsn_of: LsnPairs<'a>,
    watermark: Lsn,
}

/// O grafo num instante, por gravar. Os ids densos são dados por ordem e só
/// mudam quando a retenção leva registos, por isso o instante é um número: os nós
/// `0..nos`. O que entrou depois tem id maior e fica de fora, nos nós e nas
/// arestas. Se os números mudarem a meio, a gravação desiste e fica o ficheiro
/// anterior.
struct FotografiaDoGrafo {
    grafo: Arc<RwLock<GraphIndex>>,
    geracao: u64,
    nos: usize,
    watermark: Lsn,
    com_arestas: bool,
}

/// Quantos nós se copiam de cada vez com o lock na mão: 1,5 MB, menos de 1 ms.
const NOS_POR_PEDACO: usize = 1 << 16;
/// Com arestas há consultas aos mapas a cada nó.
const NOS_COM_ARESTAS_POR_PEDACO: usize = 1 << 12;

/// As arestas que um pedaço de nós põe no ficheiro.
#[derive(Default)]
struct Arestas {
    /// Filho e os pais dele.
    inn: Vec<(EventId, Vec<EventId>)>,
    /// Pai e quantos filhos tem na fotografia, no nó do primeiro filho.
    out: Vec<(EventId, usize)>,
}

impl FotografiaDoGrafo {
    fn ler<T>(&self, f: impl FnOnce(&GraphIndex) -> T) -> Result<T, HeraclitusError> {
        let g = self.grafo.read().unwrap_or_else(|e| e.into_inner());
        if g.geracao != self.geracao {
            return Err(HeraclitusError::NotReady(
                "a retenção mudou o grafo enquanto ele se gravava; grava-se da próxima vez".into(),
            ));
        }
        Ok(f(&g))
    }

    fn pedacos(&self, passo: usize) -> impl Iterator<Item = std::ops::Range<usize>> {
        let nos = self.nos;
        (0..nos)
            .step_by(passo)
            .map(move |de| de..(de + passo).min(nos))
    }

    /// Quantos dos `filhos` já existiam: estão pela ordem em que entraram.
    fn na_fotografia(&self, g: &GraphIndex, filhos: &[EventId]) -> usize {
        filhos.partition_point(|f| {
            g.dense
                .lookup_id(f)
                .is_some_and(|i| (i as usize) < self.nos)
        })
    }

    fn arestas(&self, nos: std::ops::Range<usize>) -> Result<Arestas, HeraclitusError> {
        self.ler(|g| {
            let mut a = Arestas::default();
            for id in &g.dense.events()[nos] {
                let Some(pais) = g.inn.get(id) else { continue };
                let mut vistos = HashSet::new();
                for pai in pais.iter().filter(|p| vistos.insert(**p)) {
                    // Cada pai sai uma vez: no nó do primeiro filho dele.
                    if let Some(filhos) = g.out.get(pai).filter(|f| f.first() == Some(id)) {
                        a.out.push((*pai, self.na_fotografia(g, &filhos)));
                    }
                }
                a.inn.push((*id, pais.clone()));
            }
            a
        })
    }

    fn escrever_arestas(&self, w: &mut dyn std::io::Write) -> Result<(), HeraclitusError> {
        let passo = NOS_COM_ARESTAS_POR_PEDACO;
        let (mut n_out, mut n_inn) = (0u64, 0u64);
        if self.com_arestas {
            for nos in self.pedacos(passo) {
                let a = self.arestas(nos)?;
                n_out += a.out.len() as u64;
                n_inn += a.inn.len() as u64;
            }
        }
        ckpt::escrever(w, &n_out)?;
        if n_out > 0 {
            for nos in self.pedacos(passo) {
                for (pai, n) in self.arestas(nos)?.out {
                    ckpt::escrever(w, &pai)?;
                    ckpt::escrever(w, &(n as u64))?;
                    // Um pai com milhões de filhos também sai aos pedaços.
                    for de in (0..n).step_by(NOS_POR_PEDACO) {
                        let ate = (de + NOS_POR_PEDACO).min(n);
                        let filhos = self.ler(|g| g.out.get(&pai).map(|f| f[de..ate].to_vec()))?;
                        for f in filhos.unwrap_or_default() {
                            ckpt::escrever(w, &f)?;
                        }
                    }
                }
            }
        }
        ckpt::escrever(w, &n_inn)?;
        if n_inn > 0 {
            for nos in self.pedacos(passo) {
                for par in self.arestas(nos)?.inn {
                    ckpt::escrever(w, &par)?;
                }
            }
        }
        Ok(())
    }
}

impl Fotografia for FotografiaDoGrafo {
    fn watermark(&self) -> Lsn {
        self.watermark
    }

    /// O mesmo formato que [`GraphSnapshotRef`], campo a campo.
    fn gravar(self: Box<Self>, dir: &Path) -> Result<(), HeraclitusError> {
        ckpt::save_com(dir, "graph", |w| {
            self.escrever_arestas(w)?;
            ckpt::escrever(w, &AttrVazio)?;
            ckpt::escrever(w, &(self.nos as u64))?;
            for nos in self.pedacos(NOS_POR_PEDACO) {
                for id in self.ler(|g| g.dense.events()[nos].to_vec())? {
                    ckpt::escrever(w, &id)?;
                }
            }
            let mut conhecidos = 0u64;
            for nos in self.pedacos(NOS_POR_PEDACO) {
                conhecidos += self.ler(|g| {
                    let lsns = &g.lsn_por_denso[nos];
                    lsns.iter().filter(|l| **l != LSN_DESCONHECIDO).count() as u64
                })?;
            }
            ckpt::escrever(w, &conhecidos)?;
            for nos in self.pedacos(NOS_POR_PEDACO) {
                let (ids, lsns) = self.ler(|g| {
                    (
                        g.dense.events()[nos.clone()].to_vec(),
                        g.lsn_por_denso[nos].to_vec(),
                    )
                })?;
                for par in ids.iter().zip(&lsns).filter(|p| *p.1 != LSN_DESCONHECIDO) {
                    ckpt::escrever(w, &par)?;
                }
            }
            ckpt::escrever(w, &self.watermark)
        })
    }
}

impl View for GraphIndex {
    fn name(&self) -> &str {
        "graph"
    }

    fn fotografar_partilhada(view: &Arc<RwLock<Self>>) -> Option<Box<dyn Fotografia>> {
        let g = view.read().unwrap_or_else(|e| e.into_inner());
        Some(Box::new(FotografiaDoGrafo {
            grafo: view.clone(),
            geracao: g.geracao,
            nos: g.dense.len(),
            watermark: g.watermark,
            com_arestas: !g.inn.is_empty(),
        }))
    }

    fn checkpoint(&self, dir: &std::path::Path) -> Result<(), heraclitus_core::HeraclitusError> {
        heraclitus_views::ckpt::save(
            dir,
            "graph",
            &GraphSnapshotRef {
                out: DashPairs(&self.out),
                inn: DashPairs(&self.inn),
                attr: AttrVazio,
                by_internal: self.dense.events(),
                lsn_of: LsnPairs {
                    events: self.dense.events(),
                    lsn_por_denso: &self.lsn_por_denso,
                },
                watermark: self.watermark,
            },
        )
    }

    fn restore(&mut self, dir: &std::path::Path) -> Result<bool, heraclitus_core::HeraclitusError> {
        let Some(snap) = heraclitus_views::ckpt::load::<GraphSnapshot>(dir, "graph")? else {
            return Ok(false);
        };
        // Tudo vem já convertido do `Deserialize` (attr descartado, LSNs no
        // vetor denso); um corpo que não descodifica nem chega aqui — o
        // `ckpt::load` devolve `None` e o registry reconstrói do LSN 0,
        // porque o log é a verdade e um checkpoint ilegível nunca pode
        // impedir o arranque.
        self.bytes_arestas = (snap.out.iter().chain(&snap.inn))
            .map(|(_, lista)| de_vec::<EventId>(lista.capacity()))
            .sum();
        self.out = snap.out.into_iter().collect();
        self.inn = snap.inn.into_iter().collect();
        self.dense = snap.dense;
        self.lsn_por_denso = snap.lsn_por_denso;
        self.watermark = snap.watermark;
        Ok(true)
    }

    fn apply(&mut self, lsn: Lsn, event: &Episode) {
        // Audit #9: idempotent replay must bail out entirely — continuing
        // would duplicate adjacency rows and index a wrong internal id.
        // O primeiro LSN ganha: reaplicar não sobrescreve `lsn_por_denso`
        // nem duplica arestas, mesmo que a entrega venha fora de ordem.
        if self.dense.lookup_id(&event.id).is_some() {
            self.watermark = self.watermark.max(lsn); // avanço-só (entrega fora de ordem)
            return;
        }
        let internal = self.dense.get_or_alloc(event.id);
        debug_assert_eq!(internal as usize, self.lsn_por_denso.len());
        dense_map::crescer_vec(&mut self.lsn_por_denso);
        self.lsn_por_denso.push(lsn);
        for parent in &event.parents {
            for (mapa, de, para) in [
                (&self.out, *parent, event.id),
                (&self.inn, event.id, *parent),
            ] {
                let mut lista = mapa.entry(de).or_default();
                let antes = lista.capacity();
                lista.push(para);
                self.bytes_arestas += de_vec::<EventId>(lista.capacity() - antes);
            }
        }
        // Os atributos do episódio NÃO são indexados aqui (issue #49): quem
        // responde (campo, valor) é o AttrIndex. Indexá-los outra vez, com
        // chave String por valor distinto, era a maior fatia dos ~255
        // B/registo que este grafo custava na carga de 20M.
        self.watermark = self.watermark.max(lsn); // avanço-só (entrega fora de ordem)
    }

    fn watermark(&self) -> Lsn {
        self.watermark
    }

    fn reset(&mut self) {
        *self = GraphIndex {
            geracao: self.geracao + 1,
            ..GraphIndex::default()
        };
    }

    fn so_o_que_fica(&self) -> bool {
        true
    }

    /// Os filhos de um registo que saiu continuam a apontar para ele: é a mesma
    /// resposta que dá um pai que nunca se gravou.
    fn esquecer(&mut self, saem: &Intervalos) -> bool {
        // Os números internos são a ordem de chegada, sem buracos.
        let (mut ficam, mut lsns) = (Vec::new(), Vec::new());
        let mut fora = std::collections::HashSet::new();
        for (id, lsn) in self.dense.events().iter().zip(&self.lsn_por_denso) {
            if *lsn != LSN_DESCONHECIDO && saem.contem(*lsn) {
                fora.insert(*id);
            } else {
                ficam.push(*id);
                lsns.push(*lsn);
            }
        }
        if fora.is_empty() {
            return true;
        }
        for id in &fora {
            let Some((_, pais)) = self.inn.remove(id) else {
                continue;
            };
            let mut largados = de_vec::<EventId>(pais.capacity());
            for pai in pais {
                if let Some(mut filhos) = self.out.get_mut(&pai) {
                    filhos.retain(|f| f != id);
                }
                if let Some((_, v)) = self.out.remove_if(&pai, |_, filhos| filhos.is_empty()) {
                    largados += de_vec::<EventId>(v.capacity());
                }
            }
            self.bytes_arestas = self.bytes_arestas.saturating_sub(largados);
        }
        self.geracao += 1;
        self.dense = dense_map::DenseEntityMap::from_events(ficam);
        self.lsn_por_denso = lsns;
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

    /// Atributos já não são estado do grafo (issue #49): diferir só em
    /// atributos — incluindo os internos do envelope — dá o mesmo
    /// `state_hash`; diferir em arestas continua a dar hash diferente.
    #[test]
    fn state_hash_ignora_atributos_e_detecta_arestas() {
        let mut event = Episode::new("x", EventKind::Observation, vec![]);
        let mut a = GraphIndex::new();
        a.apply(0, &event);
        event.attrs.insert("role".into(), "admin".into());
        event
            .attrs
            .insert("__heraclitus_idempotency_key".into(), "pedido-1".into());
        let mut b = GraphIndex::new();
        b.apply(0, &event);
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.len(), b.len());

        let mut filho = Episode::new("x", EventKind::Observation, b"f".to_vec());
        filho.parents.push(event.id);
        b.apply(1, &filho);
        assert_ne!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn adjacency_e_lsn() {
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
        assert_eq!(g.internal_id(&a.id), Some(0));
        assert_eq!(g.internal_id(&b.id), Some(1));
        assert_eq!(g.event_of_internal(1), Some(b.id));
        assert_eq!(g.lsn_of(&a.id), Some(0));
        assert_eq!(g.lsn_of(&b.id), Some(1));
        assert_eq!(g.lsn_of(&EventId::new()), None);
    }

    /// Entrega fora de ordem e reaplicação: o id denso segue a ordem de
    /// chegada, o primeiro LSN ganha, arestas não duplicam e o watermark só
    /// avança.
    #[test]
    fn apply_fora_de_ordem_e_idempotente() {
        let a = Episode::new("x", EventKind::Observation, b"a".to_vec());
        let mut b = Episode::new("x", EventKind::Observation, b"b".to_vec());
        b.parents.push(a.id);

        let mut g = GraphIndex::new();
        g.apply(10, &a);
        g.apply(5, &b);
        assert_eq!(g.internal_id(&a.id), Some(0));
        assert_eq!(g.internal_id(&b.id), Some(1));
        assert_eq!(g.lsn_of(&a.id), Some(10));
        assert_eq!(g.lsn_of(&b.id), Some(5));
        assert_eq!(g.watermark(), 10);

        g.apply(11, &b);
        g.apply(12, &a);
        assert_eq!(g.len(), 2);
        assert_eq!(g.children(&a.id), vec![b.id], "aresta não duplica");
        assert_eq!(g.parents(&b.id), vec![a.id]);
        assert_eq!(g.lsn_of(&a.id), Some(10), "primeiro LSN ganha");
        assert_eq!(g.lsn_of(&b.id), Some(5));
        assert_eq!(g.watermark(), 12);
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

    /// Round-trip do checkpoint novo: restore reproduz hash, adjacência,
    /// ids densos, LSNs e watermark do original — e o mesmo hash que um
    /// rebuild do log.
    #[test]
    fn checkpoint_roundtrip_reproduz_estado() {
        let eps = dag();
        let g = hydrate(&eps);
        let dir = tempfile::tempdir().unwrap();
        g.checkpoint(dir.path()).unwrap();

        let mut restaurado = GraphIndex::new();
        assert!(restaurado.restore(dir.path()).unwrap());
        assert_eq!(restaurado.state_hash(), g.state_hash());
        assert_eq!(restaurado.len(), g.len());
        assert_eq!(restaurado.watermark(), g.watermark());
        for (i, e) in eps.iter().enumerate() {
            assert_eq!(restaurado.internal_id(&e.id), Some(i as u32));
            assert_eq!(restaurado.lsn_of(&e.id), Some(i as u64));
            assert_eq!(restaurado.parents(&e.id), g.parents(&e.id));
            assert_eq!(restaurado.children(&e.id), g.children(&e.id));
        }
    }

    /// O formato antigo, tal como o código anterior o escrevia: `attr`
    /// populado (aqui com bytes que nem bitmap roaring válido são — já
    /// ninguém os lê) e `lsn_of` como pares. Restaurar descarta o `attr`,
    /// espalha os pares para o vetor denso e chega ao mesmo estado (e
    /// `state_hash`) que um rebuild. Pares fora de ordem, um evento sem
    /// par e um par de evento desconhecido incluídos de propósito.
    #[test]
    fn checkpoint_antigo_com_attr_populado_restaura_descartando() {
        #[derive(serde::Serialize)]
        struct SnapshotAntigo {
            out: Vec<(EventId, Vec<EventId>)>,
            inn: Vec<(EventId, Vec<EventId>)>,
            attr: Vec<(String, Vec<u8>)>,
            by_internal: Vec<EventId>,
            lsn_of: Vec<(EventId, Lsn)>,
            watermark: Lsn,
        }

        let mut eps = dag();
        eps[0].attrs.insert("topic".into(), "rivers".into());
        eps[0]
            .attrs
            .insert("__heraclitus_idempotency_key".into(), "pedido-1".into());
        let g = hydrate(&eps);
        let pares = |mapa: &DashMap<EventId, Vec<EventId>>| {
            mapa.iter()
                .map(|e| (*e.key(), e.value().clone()))
                .collect::<Vec<_>>()
        };
        let antigo = SnapshotAntigo {
            out: pares(&g.out),
            inn: pares(&g.inn),
            attr: vec![
                ("topic=rivers".into(), vec![0xff, 0x00, 0x13]),
                (
                    "__heraclitus_idempotency_key=pedido-1".into(),
                    vec![1, 2, 3],
                ),
                ("sensor=sensor-511".into(), Vec::new()),
            ],
            by_internal: g.dense.events().to_vec(),
            // Fora de ordem, sem o par de eps[3], e com um desconhecido.
            lsn_of: vec![
                (eps[2].id, 2),
                (eps[0].id, 0),
                (EventId::new(), 99),
                (eps[1].id, 1),
            ],
            watermark: 3,
        };
        let dir = tempfile::tempdir().unwrap();
        heraclitus_views::ckpt::save(dir.path(), "graph", &antigo).unwrap();

        let mut restaurado = GraphIndex::new();
        assert!(restaurado.restore(dir.path()).unwrap());
        assert_eq!(restaurado.state_hash(), g.state_hash());
        assert_eq!(restaurado.len(), 4);
        assert_eq!(restaurado.watermark(), 3);
        assert_eq!(restaurado.lsn_of(&eps[0].id), Some(0));
        assert_eq!(restaurado.lsn_of(&eps[1].id), Some(1));
        assert_eq!(restaurado.lsn_of(&eps[2].id), Some(2));
        assert_eq!(restaurado.lsn_of(&eps[3].id), None, "sem par, sem LSN");
        assert_eq!(restaurado.children(&eps[0].id), g.children(&eps[0].id));
        assert_eq!(restaurado.parents(&eps[2].id), g.parents(&eps[2].id));

        // E o checkpoint seguinte, já no formato novo (attr vazio, pares
        // gerados do vetor denso), preserva inclusive a ausência do LSN de
        // eps[3]: o sentinela não vira par no ficheiro.
        let dir2 = tempfile::tempdir().unwrap();
        restaurado.checkpoint(dir2.path()).unwrap();
        let mut outra_vez = GraphIndex::new();
        assert!(outra_vez.restore(dir2.path()).unwrap());
        assert_eq!(outra_vez.state_hash(), g.state_hash());
        assert_eq!(outra_vez.lsn_of(&eps[2].id), Some(2));
        assert_eq!(outra_vez.lsn_of(&eps[3].id), None);
    }

    /// Eventos com tudo o que complica as arestas: pais que só chegam depois ou
    /// nunca chegam, o mesmo pai duas vezes, e um pai de quase toda a gente.
    fn emaranhado(n: usize) -> Vec<Episode> {
        let orfao = EventId::new();
        let mut v: Vec<Episode> = (0..n)
            .map(|i| Episode::new("x", EventKind::Observation, i.to_le_bytes().to_vec()))
            .collect();
        for i in 1..n {
            let mut pais = vec![v[0].id];
            match i % 5 {
                0 => pais = vec![v[i - 1].id, v[i - 1].id, orfao],
                1 if i + 7 < n => pais.push(v[i + 7].id),
                2 => pais.clear(),
                _ => {}
            }
            v[i].parents = pais;
        }
        v
    }

    fn mesmo_grafo(a: &GraphIndex, b: &GraphIndex, eps: &[Episode]) {
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!((a.len(), a.watermark()), (b.len(), b.watermark()));
        assert_eq!((a.out.len(), a.inn.len()), (b.out.len(), b.inn.len()));
        for e in eps {
            assert_eq!(a.lsn_of(&e.id), b.lsn_of(&e.id));
            assert_eq!(a.parents(&e.id), b.parents(&e.id));
            assert_eq!(a.children(&e.id), b.children(&e.id));
        }
    }

    /// A fotografia é do instante em que foi tirada, mesmo gravada depois de
    /// entrarem mais eventos: nem um nó nem uma aresta a mais ou a menos.
    #[test]
    fn a_fotografia_nao_ve_o_que_entrou_depois_dela() {
        let eps = emaranhado(9_000);
        for corte in [0, 1, 4_096, 5_003] {
            let g = Arc::new(RwLock::new(hydrate(&eps[..corte])));
            let foto = GraphIndex::fotografar_partilhada(&g).unwrap();
            for (i, e) in eps.iter().enumerate().skip(corte) {
                g.write().unwrap().apply(i as u64, e);
            }
            let dir = tempfile::tempdir().unwrap();
            assert_eq!(foto.watermark(), corte.saturating_sub(1) as u64);
            foto.gravar(dir.path()).unwrap();

            let mut restaurado = GraphIndex::new();
            assert!(restaurado.restore(dir.path()).unwrap());
            mesmo_grafo(&restaurado, &hydrate(&eps[..corte]), &eps);
            // E o replay da cauda leva-o ao estado de agora.
            for (i, e) in eps.iter().enumerate().skip(corte) {
                restaurado.apply(i as u64, e);
            }
            mesmo_grafo(&restaurado, &g.read().unwrap(), &eps);
        }
    }

    /// Uma ordem de retenção a meio da gravação muda os ids densos.
    #[test]
    fn a_fotografia_desiste_se_a_retencao_mudou_o_grafo() {
        let eps = emaranhado(200);
        let dir = tempfile::tempdir().unwrap();
        let g = Arc::new(RwLock::new(hydrate(&eps[..100])));
        let tirar = || GraphIndex::fotografar_partilhada(&g).unwrap();
        tirar().gravar(dir.path()).unwrap();
        let foto = tirar();
        let saem = Intervalos::try_from(vec![(10, 90)]).unwrap();
        assert!(g.write().unwrap().esquecer(&saem));
        assert!(foto.gravar(dir.path()).is_err());
        let mut antes = GraphIndex::new();
        assert!(antes.restore(dir.path()).unwrap());
        mesmo_grafo(&antes, &hydrate(&eps[..100]), &eps);

        tirar().gravar(dir.path()).unwrap();
        let mut depois = GraphIndex::new();
        assert!(depois.restore(dir.path()).unwrap());
        mesmo_grafo(&depois, &g.read().unwrap(), &eps);
        assert_eq!(depois.len(), 20);
    }

    /// Gravado pela fotografia ou de uma vez só, o ficheiro é o mesmo.
    #[test]
    fn a_fotografia_grava_o_mesmo_ficheiro() {
        let sem_pais: Vec<Episode> = (0..70_000u32)
            .map(|i| Episode::new("x", EventKind::Observation, i.to_le_bytes().to_vec()))
            .collect();
        for eps in [&sem_pais[..], &dag()[..2]] {
            let g = Arc::new(RwLock::new(hydrate(eps)));
            let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            g.read().unwrap().checkpoint(a.path()).unwrap();
            let foto = GraphIndex::fotografar_partilhada(&g).unwrap();
            foto.gravar(b.path()).unwrap();
            let ler = |d: &tempfile::TempDir| std::fs::read(d.path().join("graph.ckpt")).unwrap();
            assert!(ler(&a) == ler(&b));
        }
    }
}
