//! `heraclitus bench` — QPS e recall do índice vetorial contra força bruta.

use heraclitus_core::{EventId, ProductPoint};
use heraclitus_index_vector::VectorIndex;
use heraclitus_manifold::{dist_hyp, project_to_ball, ProductMetric};
use std::time::Instant;

/// Synthetic hierarchical dataset (WordNet-shaped): a b-ary tree embedded by
/// Sarkar-style construction — depth becomes radius, children fan out in
/// angle. Ground truth for recall is exact brute force.
pub fn synth_tree(n: usize, dim: usize, seed: u64) -> Vec<Vec<f32>> {
    let mut pts = Vec::with_capacity(n);
    let mut state = seed.wrapping_add(0x9E3779B97F4A7C15);
    let mut rnd = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) as f32 / (1u64 << 53) as f32
    };
    for i in 0..n {
        // depth in [0,6): log-distributed like a tree's node count per level
        let depth = ((i as f32).log2().max(0.0) / (n as f32).log2() * 6.0).min(5.9);
        let radius = 0.15 + 0.13 * depth; // deeper -> nearer the boundary
        let mut v: Vec<f32> = (0..dim).map(|_| rnd() * 2.0 - 1.0).collect();
        let norm: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
        for x in v.iter_mut() {
            *x = *x / norm * radius;
        }
        project_to_ball(&mut v);
        pts.push(v);
    }
    pts
}

pub struct BenchReport {
    pub n: usize,
    pub dim: usize,
    pub build_secs: f64,
    /// (ef, qps, recall@10)
    pub curves: Vec<(usize, f64, f64)>,
}

impl BenchReport {
    pub fn to_markdown(&self) -> String {
        let mut s =
            String::from("| N | dim | build | ef | QPS | recall@10 |\n|---|---|---|---|---|---|\n");
        for (ef, qps, recall) in &self.curves {
            s += &format!(
                "| {} | {} | {:.2}s | {} | {:.0} | {:.3} |\n",
                self.n, self.dim, self.build_secs, ef, qps, recall
            );
        }
        s
    }
}

/// The M7 harness core: build the index over a hierarchical dataset, then
/// measure QPS × recall@10 against exact brute-force ground truth.
pub fn bench_recall(n: usize, dim: usize, queries: usize) -> BenchReport {
    // `--n 0` dava resto-por-zero em `(q * 37) % n`; dim=0 daria distâncias
    // triviais. Clamp com o mínimo útil em vez de panicar.
    let n = n.max(1);
    let dim = dim.max(1);
    let pts = synth_tree(n, dim, 42);
    let metric = ProductMetric::default();

    let t0 = Instant::now();
    let mut idx = VectorIndex::new(metric);
    let mut ids = Vec::with_capacity(n);
    for (i, p) in pts.iter().enumerate() {
        let id = EventId(ulid::Ulid::from_parts(i as u64, i as u128));
        ids.push(id);
        idx.insert(
            id,
            i as u64,
            ProductPoint {
                hyp: p.clone(),
                sph: vec![],
                euc: vec![],
            },
        );
    }
    let build_secs = t0.elapsed().as_secs_f64();

    // Query points: perturbed dataset points (realistic near-duplicates).
    let qpts: Vec<Vec<f32>> = (0..queries)
        .map(|q| {
            let mut v = pts[(q * 37) % n].clone();
            for x in v.iter_mut() {
                *x *= 0.98;
            }
            v
        })
        .collect();

    // Exact ground truth (brute force, hyperbolic distance).
    let truth: Vec<Vec<EventId>> = qpts
        .iter()
        .map(|q| {
            let mut d: Vec<(f64, EventId)> = pts
                .iter()
                .zip(&ids)
                .map(|(p, id)| (dist_hyp(q, p, 1.0), *id))
                .collect();
            d.sort_by(|a, b| a.0.total_cmp(&b.0));
            d.iter().take(10).map(|(_, id)| *id).collect()
        })
        .collect();

    let mut curves = Vec::new();
    for ef in [16usize, 32, 64, 128, 256] {
        let t = Instant::now();
        let mut hits_total = 0usize;
        for (q, qv) in qpts.iter().enumerate() {
            let res = idx.search(
                &ProductPoint {
                    hyp: qv.clone(),
                    sph: vec![],
                    euc: vec![],
                },
                10,
                ef,
                None,
            );
            hits_total += res.iter().filter(|h| truth[q].contains(&h.id)).count();
        }
        let secs = t.elapsed().as_secs_f64();
        curves.push((
            ef,
            queries as f64 / secs,
            hits_total as f64 / (queries * 10) as f64,
        ));
    }

    BenchReport {
        n,
        dim,
        build_secs,
        curves,
    }
}
