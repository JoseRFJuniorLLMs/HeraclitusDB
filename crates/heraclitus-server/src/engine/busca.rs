//! Módulo `search` do motor: vetores (NEAREST), texto (RECALL) e ativação.
//! Sem a feature `search` compila-se `busca_ausente.rs` no lugar deste.

use super::*;
use crate::boot::sup;
use heraclitus_activation::ActivationStore;
use heraclitus_index_text::TextIndex;
use heraclitus_index_vector::VectorIndex;
use heraclitus_manifold::ProductMetric;
use heraclitus_memtable::Memtable;
use heraclitus_retrieval::{retrieve, LinearReranker, RecallInputs};

pub struct Busca {
    pub vector: Arc<RwLock<VectorIndex>>,
    pub text: Arc<RwLock<TextIndex>>,
    pub activation: Arc<RwLock<ActivationStore>>,
    pub memtable: Arc<Memtable>,
    metric: ProductMetric,
}

/// Os `quantos` melhores de um índice que não saíram. `pedir(n)` dá os `n` melhores com
/// o LSN de cada um, ou nenhum se a base já não o conhece; pede-se mais enquanto os que
/// saíram ocuparem o lugar dos outros.
fn os_que_ficam<T>(
    quantos: usize,
    saiu: &dyn Fn(Lsn) -> bool,
    pedir: impl Fn(usize) -> Vec<(Option<Lsn>, T)>,
) -> Vec<T> {
    let mut n = quantos;
    loop {
        let hits = pedir(n);
        let esgotado = hits.len() < n;
        let ficam = hits
            .into_iter()
            .filter(|(lsn, _)| lsn.is_some_and(|lsn| !saiu(lsn)));
        let ficam: Vec<T> = ficam.map(|(_, h)| h).take(quantos).collect();
        if ficam.len() >= quantos || esgotado {
            return ficam;
        }
        n = n.saturating_mul(4);
    }
}

impl Busca {
    pub fn abrir(config: &heraclitus_core::HeraclitusConfig, boot: &Boot) -> Option<Self> {
        // The geometry announces itself: the learned product manifold signature.
        let metric = {
            let p = boot.phase("Geometria de produto (variedade aprendida)");
            let m = ProductMetric::default();
            let s = &m.sig;
            p.ok(format!(
                "H{}⊗S{}⊗E{} · Poincaré κ={} · esfera κ=+{} · {} dims",
                sup(s.a),
                sup(s.b),
                sup(s.c),
                s.k1,
                s.k2,
                s.a + s.b + s.c
            ));
            m
        };
        let vector = {
            let p = boot.phase("Índice vetorial (HNSW hiperbólico)");
            let v = Arc::new(RwLock::new(VectorIndex::new(metric.clone())));
            p.ok("k-NN no espaço de produto");
            v
        };
        let text = {
            let p = boot.phase("Índice de texto (invertido)");
            let t = Arc::new(RwLock::new(TextIndex::new()));
            p.ok("recall em duas fases");
            t
        };
        let activation = {
            let p = boot.phase("Ativação ACT-R (memória cognitiva)");
            let a = Arc::new(RwLock::new(ActivationStore::new(config.activation_decay)));
            p.ok(format!("decaimento d={}", config.activation_decay));
            a
        };
        Some(Self {
            vector,
            text,
            activation,
            memtable: Arc::new(Memtable::new(config.memtable_cap)),
            metric,
        })
    }

    /// As views do módulo, pela ordem em que sempre foram registadas.
    pub fn views(&self) -> [Box<dyn View>; 3] {
        [
            Box::new(Shared(self.vector.clone())),
            Box::new(Shared(self.text.clone())),
            Box::new(Shared(self.activation.clone())),
        ]
    }

    pub fn preencher_memoria(&self, m: &mut MemoriaDosIndices) {
        m.vector = self.vector.read().unwrap().resident_bytes();
        m.text = self.text.read().unwrap().resident_bytes();
        m.activation = self.activation.read().unwrap().resident_bytes();
        m.memtable = self.memtable.resident_bytes() as u64;
    }

    pub fn estatisticas(&self, s: &mut serde_json::Map<String, serde_json::Value>) {
        // Contagens: leitura pura. Com `.write()` cada uma esperava pelo
        // checkpoint em curso, e era isso que punha o `/stats` a 44 s.
        s.insert("memtable".into(), self.memtable.len().into());
        s.insert(
            "memtable_bytes_estimated".into(),
            self.memtable.resident_bytes().into(),
        );
        s.insert(
            "vector_indexed".into(),
            self.vector.read().unwrap().len().into(),
        );
        s.insert(
            "text_indexed".into(),
            self.text.read().unwrap().len().into(),
        );
        s.insert(
            "activation_tracked".into(),
            self.activation.read().unwrap().len().into(),
        );
    }

    pub fn embedding_layout(&self) -> Option<(usize, usize, usize)> {
        self.vector.read().unwrap().layout()
    }

    pub fn guardar_recente(&self, lsn: Lsn, episode: Arc<Episode>) {
        self.memtable.apply_shared(lsn, episode);
    }

    pub fn esquecer_recentes(&self) {
        self.memtable.clear();
    }

    pub fn ver_vetores(
        &self,
        from: Lsn,
        to: Lsn,
        visitar: &mut dyn FnMut(Lsn, &ProductPoint, f64),
    ) {
        // Aos blocos, para uma gravação não esperar pela base inteira. Se o índice
        // mudar entretanto, falta ou repete-se um LSN, e quem pede dá por isso.
        const BLOCO: usize = 16_384;
        let mut de = 0;
        while self
            .vector
            .read()
            .unwrap()
            .for_each_point_in(de, BLOCO, from, to, &mut *visitar)
        {
            de += BLOCO;
        }
    }

    /// Two-stage recall (§3.8) over the real indexes + memtable merge.
    ///
    /// Devolve, por candidato e pela ordem final: `(id, lsn a publicar,
    /// episódio hidratado, score)`. O `Episode` é `None` quando a leitura
    /// falhou o filtro `e.id == cand.id` — o ramo de fallback, onde o `lsn`
    /// devolvido é o `cand.lsn` cru.
    ///
    /// Existe para os dois consumidores partilharem UMA leitura por candidato:
    /// o JSON de `/recall` e o `QueryBackend::recall` do GQL. Antes o segundo
    /// chamava o primeiro, deitava fora o JSON (incluindo uma cópia do
    /// `content` inteiro) e relia cada LSN do log — dois preads + CRC + decifra
    /// a mais por linha, num caminho de latência interactiva (auditoria
    /// 2026-09-05, A56).
    ///
    /// `saiu` diz o que a retenção já mandou sair: estes índices só o esquecem quando
    /// o disco é reescrito, e até lá ainda o apontam.
    #[allow(clippy::type_complexity)]
    pub fn recall_hidratado(
        &self,
        log: &AnyLog,
        graph: &RwLock<GraphIndex>,
        saiu: &dyn Fn(Lsn) -> bool,
        text: &str,
        k: usize,
    ) -> Result<Vec<(heraclitus_core::EventId, Lsn, Option<Episode>, f32)>, HeraclitusError> {
        // Recência ACT-R: `now` TEM de estar na mesma unidade que os tempos de
        // acesso gravados pelo `ActivationStore` (`ts_hlc >> 16`, ms físicos) —
        // NÃO o LSN, senão todas as idades colapsavam a 1 e o decay de recência
        // morria (activation degenerava em frequência pura). Usa-se o ts do
        // evento mais recente como relógio (mesma codificação, determinístico).
        let now = log
            .read(log.head().saturating_sub(1))
            .ok()
            .flatten()
            .map(|(_, e)| e.ts_hlc >> 16)
            .unwrap_or(0);
        // Auditoria recursiva 2027-01-01 (#7): os canais pediam sempre
        // RECALL_N, fosse qual fosse o k — RECALL(k=10000) devolvia ≤200
        // em silêncio, e o over-fetch do AS OF (que cresce o k para
        // compensar os filtrados) marcava "esgotado" à primeira volta,
        // devolvendo vazio havendo matches antigos. O fetch de cada canal
        // acompanha o k pedido (quem chama já o capa: MAX_TOP_K, ou
        // 4×MAX_TOP_K no over-fetch).
        let fetch = heraclitus_retrieval::RECALL_N.max(k);
        let txt_hits = os_que_ficam(fetch, saiu, |n| {
            let hits = self.text.read().unwrap().search(text, n);
            hits.into_iter().map(|h| (Some(h.lsn), h)).collect()
        });
        let act_hits = os_que_ficam(fetch, saiu, |n| {
            let hits = self.activation.read().unwrap().top_k(now, n);
            let grafo = graph.read().unwrap();
            // Este índice não guarda o LSN, e o grafo esquece logo o que saiu.
            hits.into_iter().map(|h| (grafo.lsn_of(&h.id), h)).collect()
        });
        let mem_hits = os_que_ficam(fetch, saiu, |n| {
            let hits = self.memtable.text_search(text, n);
            hits.into_iter().map(|h| (Some(h.lsn), h)).collect()
        });

        let reranker = LinearReranker {
            head_lsn: log.head(),
            ..Default::default()
        };
        // Auditoria 2026-09-05, A10: a memtable entra como CANAL PRÓPRIO, não
        // como cauda do canal BM25.
        //
        // Antes concatenavam-se as duas listas (`mem_hits` seguido de
        // `txt_hits`) e entregava-se o resultado ao RRF como se fosse UM
        // ranking. Mas o RRF lê a POSIÇÃO como relevância dentro da lista: os
        // 200 hits da memtable ocupavam os ranks 0..199 e o TOPO do BM25
        // começava no rank 200 — pior do que o último hit da memtable. Com mais
        // de `RECALL_N` correspondências, o melhor documento do corpus por BM25
        // ficava em 201.º e era eliminado pelo `.take(RECALL_N)` ANTES de o
        // reranker o ver; quem decidia o corte era a contagem crua de
        // substrings da memtable (que nem fronteiras de token respeita).
        //
        // Como canais separados, o topo de cada um fica no topo, e um id
        // presente nos dois soma duas contribuições legítimas — o acordo entre
        // canais que o RRF existe para premiar. Os sinais do reranker não
        // mudam: o `retrieve` reconstrói `txt_by` na mesma ordem de precedência
        // (memtable primeiro, BM25 a sobrepor-se).
        let ranked = retrieve(
            text,
            RecallInputs {
                vector: Vec::new(), // no query embedding for raw text (no LLM in the engine)
                text: txt_hits
                    .into_iter()
                    .map(|h| (h.id, h.lsn, h.score))
                    .collect(),
                memtable_text: mem_hits
                    .into_iter()
                    .map(|h| (h.id, h.lsn, h.score))
                    .collect(),
                activation: act_hits.into_iter().map(|h| (h.id, h.score)).collect(),
            },
            &reranker,
            k,
        );

        // Hydrate rows from the log.
        let mut hidratados = Vec::with_capacity(ranked.len());
        for (cand, score) in ranked {
            // Candidato vindo SÓ do canal de ativação chega com lsn=0 (o canal
            // não transporta LSN) — a leitura em 0 falhava o filtro de id e a
            // linha saía sem conteúdo. Resolve-se o LSN real pelo índice de
            // grafo (id → lsn) antes de hidratar.
            let lsn = if cand.lsn == 0 {
                graph.write().unwrap().lsn_of(&cand.id).unwrap_or(cand.lsn)
            } else {
                cand.lsn
            };
            // Uma ordem da retenção pode ter chegado entretanto.
            match log.read(lsn)?.filter(|(l, e)| e.id == cand.id && !saiu(*l)) {
                Some((lsn, ep)) => hidratados.push((cand.id, lsn, Some(ep), score)),
                // Ramo de fallback: publica-se `cand.lsn` (NÃO o resolvido) —
                // é o que a resposta pública sempre disse, e mudá-lo alteraria
                // o JSON de /recall e do gRPC.
                None => hidratados.push((cand.id, cand.lsn, None, score)),
            }
        }
        Ok(hidratados)
    }

    /// NEAREST: vizinhos mais próximos no espaço de produto.
    pub fn nearest(
        &self,
        log: &AnyLog,
        saiu: &dyn Fn(Lsn) -> bool,
        vector: &[f32],
        k: usize,
        as_of: Option<Lsn>,
    ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
        let dims = {
            // Interpret the raw vector as the hyperbolic component (v0).
            let mut hyp = vector.to_vec();
            heraclitus_manifold::project_to_ball(&mut hyp);
            ProductPoint {
                hyp,
                sph: vec![],
                euc: vec![],
            }
        };
        // Audit #10: honor AS OF via LSN post-filter (over-fetch first).
        //
        // Conferência de 2026-10-02:
        // - `k` vinha do GQL sem tecto (u32): `NEAREST k=4000000000` pedia ao
        //   HNSW um `ef` desse tamanho e hidratava o índice inteiro do log;
        // - o over-fetch fixo (k*4) devolvia menos de `k` linhas em silêncio
        //   quando o AS OF filtrava mais de 3/4 dos candidatos — agora cresce
        //   até haver `k` sobreviventes ou o índice se esgotar;
        // - cada sobrevivente era lido do log ANTES do corte em `k`: com o
        //   fetch alargado isso seriam até 4k leituras para devolver k. Agora
        //   ordena-se e corta-se pelos LSN/distâncias e só os `k` finais são
        //   hidratados. A deduplicação com a memtable passa a ser por LSN (o
        //   mesmo evento tem o mesmo LSN nas duas fontes), sem ler nada.
        let k = k.min(MAX_TOP_K);
        if k == 0 {
            return Ok(Vec::new());
        }
        let in_snapshot = |lsn: Lsn| as_of.is_none_or(|b| lsn < b) && !saiu(lsn);
        let indexados = self.vector.read().unwrap().len();
        let mut fetch = if as_of.is_some() {
            k.saturating_mul(4)
        } else {
            k
        };
        let mut candidatos: Vec<(Lsn, f32)>;
        loop {
            let hits = self
                .vector
                .read()
                .unwrap()
                .search_as_of(&dims, fetch, 128, None, as_of);
            let devolvidos = hits.len();
            candidatos = hits
                .into_iter()
                .filter(|h| in_snapshot(h.lsn))
                .map(|h| (h.lsn, h.dist))
                .collect();
            let esgotado = devolvidos < fetch || fetch >= indexados;
            if candidatos.len() >= k || esgotado {
                break;
            }
            fetch = fetch.saturating_mul(4).min(indexados.max(k));
        }
        // Merge the memtable tail (exact) for read-your-own-writes.
        // Dedup por conjunto: a varredura linear por candidato era
        // O(fetch × memtable) — quadrática no over-fetch do AS OF
        // (auditoria recursiva 2027-01-01, extra NEAREST).
        let mem = os_que_ficam(fetch, saiu, |n| {
            let hits = self.memtable.knn(&self.metric, &dims, n);
            hits.into_iter().map(|m| (Some(m.lsn), m)).collect()
        });
        let visibility = self.vector.read().unwrap();
        let mut vistos: std::collections::HashSet<Lsn> =
            candidatos.iter().map(|(lsn, _)| *lsn).collect();
        let antes = |lsn: Lsn| as_of.is_none_or(|b| lsn < b);
        for m in mem
            .into_iter()
            .filter(|m| antes(m.lsn) && visibility.event_visible_at(&m.id, as_of))
        {
            if vistos.insert(m.lsn) {
                candidatos.push((m.lsn, m.score));
            }
        }
        drop(visibility);
        candidatos.sort_by(|a, b| a.1.total_cmp(&b.1));
        let mut out = Vec::with_capacity(k.min(candidatos.len()));
        for (lsn, dist) in candidatos {
            if out.len() == k {
                break;
            }
            if let Some((l, e)) = log.read(lsn)?.filter(|(l, _)| !saiu(*l)) {
                out.push((l, e, dist));
            }
        }
        Ok(out)
    }
}
