//! SPEC-009 — dense entity map.
//!
//! Projects sparse 128-bit `EventId`s (ULIDs) onto contiguous `u32` dense ids
//! assigned in insertion (LSN-replay) order. Dense ids pack ~16/cache-line vs
//! ~4 for the raw ULID, which is what makes CSR adjacency and SIMD-friendly
//! scans possible downstream (SPEC-009 §5-6).
//!
//! Adapted from the SPEC-009 draft to the *real* `heraclitus_core::EventId`
//! (a `ulid::Ulid` newtype), not the draft's `[u8; 16]`.
//!
//! Lifecycle: a mutable [`DenseEntityMap`] ingests during replay, then
//! [`DenseEntityMap::optimize_and_freeze`] publishes an immutable, lock-free,
//! `Arc`-shareable [`FrozenDenseEntityMap`] for the analytical read path.
//!
//! # Memória (issue #49)
//!
//! A direcção forward já não é um `HashMap<EventId, u32>`: essa tabela guardava
//! a chave de 16 B outra vez (a segunda cópia do ULID, além do `backward`) e,
//! com o byte de controlo do hashbrown e a carga de 7/8, custava ~29 B/registo
//! só em buckets. Na carga de 20M registos isso eram centenas de MB para uma
//! informação que o `backward` já tem.
//!
//! Agora o forward é uma tabela de endereçamento aberto própria: um
//! `Vec<u32>` de slots (id denso, ou `VAZIO`), capacidade potência de 2 e
//! fator de carga ≤ 0,7. A comparação de identidade faz-se contra
//! `backward[slot]`, por isso o slot só precisa dos 4 B do id denso:
//! 4 / 0,7 ≈ 5,7 B/registo no pior caso de carga cheia (até ~11 B logo após
//! um crescimento, que duplica a tabela). Somando o `backward` (16 B/registo,
//! crescimento a 1,5× — ver `crescer_vec`), o mapa inteiro fica em
//! ~24–30 B/registo, contra ~45–67 B/registo da versão com `HashMap`
//! (conforme a folga das capacidades no momento da medição).

use heraclitus_core::EventId;
use std::sync::Arc;

/// Slot vazio da tabela forward. É também a razão de os ids densos terem de
/// ficar abaixo de `u32::MAX`: esse valor nunca é um id válido.
const VAZIO: u32 = u32::MAX;

/// Crescimento a 1,5× em vez dos 2× do `Vec::push`.
///
/// O `push` duplica: logo após um crescimento, metade da alocação está vazia,
/// e em média um terço. Para vetores de 16 B/registo (`backward`) e 8 B/registo
/// (`lsn_por_denso` no `GraphIndex`) com dezenas de milhões de registos, essa
/// folga são centenas de MB residentes que não guardam nada. Reservar
/// `capacidade / 2` de cada vez mantém o custo amortizado O(1) por inserção
/// (série geométrica de razão 1,5) e baixa a folga média para ~1/6 da
/// alocação. O `reserve_exact` pode dar mais do que o pedido; quem estima
/// memória usa `capacity()`, por isso a estimativa continua a bater com o
/// alocador.
pub(crate) fn crescer_vec<T>(v: &mut Vec<T>) {
    if v.len() == v.capacity() {
        v.reserve_exact((v.capacity() / 2).max(4));
    }
}

/// Misturador splitmix64: avalanche completo a partir de qualquer metade do
/// ULID. Os ULIDs são ordenados no tempo — a primeira metade dos bytes traz
/// o carimbo, quase igual entre eventos vizinhos — por isso o hash mistura
/// as duas metades em vez de depender só de uma. Sem isto, eventos do mesmo
/// milissegundo agrupavam-se nos mesmos slots e a sondagem linear degradava
/// para O(n) por lookup.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn hash_evento(id: &EventId) -> u64 {
    let bytes = id.0.to_bytes();
    let baixa = u64::from_le_bytes(bytes[..8].try_into().expect("fatia de 8 bytes"));
    let alta = u64::from_le_bytes(bytes[8..].try_into().expect("fatia de 8 bytes"));
    splitmix64(baixa ^ splitmix64(alta))
}

/// Menor capacidade (potência de 2) cuja carga máxima de 0,7 comporta `n`
/// entradas; 0 para `n == 0` (mapa vazio não aloca tabela).
fn capacidade_slots(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    // ceil(n / 0,7) sem floats: ceil(10n / 7).
    (n * 10).div_ceil(7).max(8).next_power_of_two()
}

/// Sondagem linear a partir do hash. Termina sempre: a carga ≤ 0,7 garante
/// slots vazios. A identidade confirma-se em `backward[slot]` — o slot, só
/// por si, não diz de que evento é.
fn procurar(slots: &[u32], backward: &[EventId], id: &EventId) -> Option<u32> {
    if slots.is_empty() {
        return None;
    }
    let mascara = slots.len() - 1;
    let mut i = (hash_evento(id) as usize) & mascara;
    loop {
        let denso = slots[i];
        if denso == VAZIO {
            return None;
        }
        if backward[denso as usize] == *id {
            return Some(denso);
        }
        i = (i + 1) & mascara;
    }
}

/// Insere (ou sobrescreve, se o evento já lá estiver) o slot de `id`.
/// Pré-condição: a tabela tem capacidade para mais uma entrada à carga ≤ 0,7
/// e `backward[denso] == *id` já é verdade quando isto corre — a sondagem
/// compara contra o `backward`, incluindo o do próprio slot a inserir.
fn inserir_slot(slots: &mut [u32], backward: &[EventId], id: &EventId, denso: u32) {
    debug_assert!(!slots.is_empty());
    let mascara = slots.len() - 1;
    let mut i = (hash_evento(id) as usize) & mascara;
    loop {
        let atual = slots[i];
        if atual == VAZIO || backward[atual as usize] == *id {
            slots[i] = denso;
            return;
        }
        i = (i + 1) & mascara;
    }
}

/// Phase 1 (Replay): mutable, single-writer, throughput-oriented.
#[derive(Default)]
pub struct DenseEntityMap {
    /// Forward: slots de endereçamento aberto com ids densos (ou [`VAZIO`]).
    /// Comprimento sempre potência de 2 (ou 0), carga ≤ 0,7.
    slots: Vec<u32>,
    /// Backward: `backward[id_denso] == EventId`, em ordem de inserção.
    backward: Vec<EventId>,
}

impl DenseEntityMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes residentes, estimados pelas capacidades: slots (4 B cada) mais
    /// o `backward` (16 B por posição reservada).
    pub fn resident_bytes(&self) -> u64 {
        use heraclitus_core::memoria::de_vec;
        de_vec::<u32>(self.slots.capacity()) + de_vec::<EventId>(self.backward.capacity())
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            slots: vec![VAZIO; capacidade_slots(capacity)],
            backward: Vec::with_capacity(capacity),
        }
    }

    /// Garante tabela para `n` entradas à carga ≤ 0,7, reconstruindo os
    /// slots a partir do `backward` quando é preciso crescer (a tabela
    /// duplica; o rehash é O(n) e amortizado pelas inserções seguintes).
    fn garantir_slots(&mut self, n: usize) {
        let precisa = capacidade_slots(n);
        if precisa <= self.slots.len() {
            return;
        }
        let mut slots = vec![VAZIO; precisa];
        for (i, ev) in self.backward.iter().enumerate() {
            inserir_slot(&mut slots, &self.backward, ev, i as u32);
        }
        self.slots = slots;
    }

    /// Allocate (or return the existing) contiguous dense id for `event_id`.
    /// Ids are handed out `0, 1, 2, …` in first-seen order — deterministic
    /// under a fixed replay order.
    pub fn get_or_alloc(&mut self, event_id: EventId) -> u32 {
        if let Some(id) = self.lookup_id(&event_id) {
            return id;
        }
        assert!(
            self.backward.len() < VAZIO as usize,
            "ids densos esgotados: u32::MAX é o slot vazio"
        );
        // Crescer ANTES de empurrar: o rehash reconstrói a partir do
        // `backward` actual, e o evento novo entra depois, uma só vez.
        self.garantir_slots(self.backward.len() + 1);
        let id = self.backward.len() as u32;
        crescer_vec(&mut self.backward);
        self.backward.push(event_id);
        inserir_slot(&mut self.slots, &self.backward, &event_id, id);
        id
    }

    pub fn lookup_id(&self, event_id: &EventId) -> Option<u32> {
        procurar(&self.slots, &self.backward, event_id)
    }

    pub fn lookup_event(&self, id: u32) -> Option<EventId> {
        self.backward.get(id as usize).copied()
    }

    pub fn len(&self) -> usize {
        self.backward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.backward.is_empty()
    }

    /// All mapped events in dense-id order (`events()[i]` has dense id `i`).
    /// This is the LSN-replay order, so iterating it is deterministic.
    pub fn events(&self) -> &[EventId] {
        &self.backward
    }

    /// Rebuild from a dense-ordered event list (checkpoint restore): the ids
    /// are re-assigned `0..n` in slice order, matching the original mapping.
    /// Se a lista trouxer um evento repetido (checkpoint corrompido ou
    /// adulterado), o lookup resolve para a ÚLTIMA posição — o mesmo que o
    /// `collect` para `HashMap` da implementação anterior fazia — e `len()`
    /// continua a contar todas as posições.
    pub fn from_events(events: Vec<EventId>) -> Self {
        assert!(
            events.len() < VAZIO as usize,
            "ids densos esgotados: u32::MAX é o slot vazio"
        );
        let mut slots = vec![VAZIO; capacidade_slots(events.len())];
        for (i, ev) in events.iter().enumerate() {
            inserir_slot(&mut slots, &events, ev, i as u32);
        }
        Self {
            slots,
            backward: events,
        }
    }

    /// Phase 2+3 (Optimize → Freeze): publish an immutable, shareable view.
    /// Phase 2 (physical renumbering for cache affinity) is intentionally a
    /// no-op here; any such permutation MUST keep `slots`/`backward` in sync
    /// before freezing.
    pub fn optimize_and_freeze(self) -> FrozenDenseEntityMap {
        FrozenDenseEntityMap {
            // Os slots vão como estão: encolhê-los quebrava a potência de 2 e
            // a carga ≤ 0,7 de que a sondagem depende.
            slots: Arc::from(self.slots),
            backward: Arc::from(self.backward),
        }
    }
}

/// Phase 3 (Freeze): immutable, lock-free, `Arc`-shareable across analytical
/// threads with zero atomics on the read path.
#[derive(Clone)]
pub struct FrozenDenseEntityMap {
    slots: Arc<[u32]>,
    backward: Arc<[EventId]>,
}

impl FrozenDenseEntityMap {
    #[inline]
    pub fn lookup_id(&self, event_id: &EventId) -> Option<u32> {
        procurar(&self.slots, &self.backward, event_id)
    }

    #[inline]
    pub fn lookup_event(&self, id: u32) -> Option<EventId> {
        self.backward.get(id as usize).copied()
    }

    pub fn len(&self) -> usize {
        self.backward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.backward.is_empty()
    }

    /// Bytes residentes: os `Arc` guardam exactamente `len` elementos (a
    /// conversão a partir do `Vec` encolhe a folga de capacidade do
    /// `backward`; os slots mantêm a potência de 2).
    pub fn resident_bytes(&self) -> u64 {
        use heraclitus_core::memoria::de_vec;
        de_vec::<u32>(self.slots.len()) + de_vec::<EventId>(self.backward.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eid() -> EventId {
        EventId::new()
    }

    #[test]
    fn allocates_contiguous_ids_in_order() {
        let mut m = DenseEntityMap::new();
        let (a, b, c) = (eid(), eid(), eid());
        assert_eq!(m.get_or_alloc(a), 0);
        assert_eq!(m.get_or_alloc(b), 1);
        assert_eq!(m.get_or_alloc(c), 2);
        // Re-allocating a known id is idempotent.
        assert_eq!(m.get_or_alloc(a), 0);
        assert_eq!(m.get_or_alloc(b), 1);
        assert_eq!(m.len(), 3);
        // Um id nunca visto não resolve, mesmo com a tabela já alocada.
        assert_eq!(m.lookup_id(&eid()), None);
    }

    #[test]
    fn bidirectional_lookup_survives_freeze() {
        let mut m = DenseEntityMap::with_capacity(4);
        let ids: Vec<EventId> = (0..4).map(|_| eid()).collect();
        for id in &ids {
            m.get_or_alloc(*id);
        }
        let frozen = m.optimize_and_freeze();
        assert_eq!(frozen.len(), 4);
        for (dense, id) in ids.iter().enumerate() {
            assert_eq!(frozen.lookup_id(id), Some(dense as u32));
            assert_eq!(frozen.lookup_event(dense as u32), Some(*id));
        }
        assert_eq!(frozen.lookup_id(&eid()), None);
        assert!(frozen.resident_bytes() > 0);
        // Cheap to share across threads.
        let clone = frozen.clone();
        assert_eq!(clone.lookup_event(0), frozen.lookup_event(0));
    }

    #[test]
    fn deterministic_under_same_insertion_order() {
        let ids: Vec<EventId> = (0..16).map(|_| eid()).collect();
        let build = || {
            let mut m = DenseEntityMap::new();
            for id in &ids {
                m.get_or_alloc(*id);
            }
            m.optimize_and_freeze()
        };
        let (a, b) = (build(), build());
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(a.lookup_id(id), b.lookup_id(id));
            assert_eq!(a.lookup_event(i as u32), b.lookup_event(i as u32));
        }
    }

    /// Crescer a tabela (rehash) não perde nem troca ids, e a carga fica
    /// sempre ≤ 0,7 com capacidade potência de 2 — é o invariante de que a
    /// sondagem linear e a estimativa de memória dependem.
    #[test]
    fn crescimento_e_rehash_mantem_lookups_e_carga() {
        let ausente = eid();
        let mut m = DenseEntityMap::new();
        let ids: Vec<EventId> = (0..10_000).map(|_| eid()).collect();
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(m.get_or_alloc(*id), i as u32);
            assert!(m.slots.len().is_power_of_two());
            assert!(
                m.len() * 10 <= m.slots.len() * 7,
                "carga acima de 0,7: {} entradas em {} slots",
                m.len(),
                m.slots.len()
            );
        }
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(m.lookup_id(id), Some(i as u32));
            assert_eq!(m.lookup_event(i as u32), Some(*id));
            // Idempotente também depois de vários rehashes.
            assert_eq!(m.get_or_alloc(*id), i as u32);
        }
        assert_eq!(m.len(), ids.len());
        assert_eq!(m.lookup_id(&ausente), None);
        // A estimativa acompanha as capacidades reais das duas alocações.
        assert_eq!(
            m.resident_bytes(),
            (m.slots.capacity() * 4 + m.backward.capacity() * 16) as u64
        );
    }

    /// `from_events` (restore) reproduz o mapa original e, com um evento
    /// repetido na lista, resolve para a última posição, como o `HashMap`
    /// anterior fazia.
    #[test]
    fn from_events_reproduz_e_duplicado_resolve_para_o_ultimo() {
        let ids: Vec<EventId> = (0..1_000).map(|_| eid()).collect();
        let mut original = DenseEntityMap::new();
        for id in &ids {
            original.get_or_alloc(*id);
        }
        let restaurado = DenseEntityMap::from_events(original.events().to_vec());
        assert_eq!(restaurado.len(), original.len());
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(restaurado.lookup_id(id), Some(i as u32));
        }

        let (a, b) = (eid(), eid());
        let com_duplicado = DenseEntityMap::from_events(vec![a, b, a]);
        assert_eq!(com_duplicado.len(), 3);
        assert_eq!(com_duplicado.lookup_id(&a), Some(2));
        assert_eq!(com_duplicado.lookup_id(&b), Some(1));
        assert_eq!(com_duplicado.events(), [a, b, a].as_slice());

        let vazio = DenseEntityMap::from_events(Vec::new());
        assert!(vazio.is_empty());
        assert_eq!(vazio.lookup_id(&a), None);
        assert_eq!(vazio.resident_bytes(), 0);
    }

    #[test]
    fn with_capacity_nao_aloca_a_mais_nem_a_menos() {
        let vazio = DenseEntityMap::with_capacity(0);
        assert!(vazio.is_empty());
        assert_eq!(vazio.resident_bytes(), 0);

        let mut m = DenseEntityMap::with_capacity(100);
        // 100 entradas à carga 0,7 pedem 256 slots (128 só comportam 89).
        assert_eq!(m.slots.len(), 256);
        let ids: Vec<EventId> = (0..100).map(|_| eid()).collect();
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(m.get_or_alloc(*id), i as u32);
        }
        assert_eq!(m.slots.len(), 256, "sem rehash dentro da capacidade pedida");
    }
}
