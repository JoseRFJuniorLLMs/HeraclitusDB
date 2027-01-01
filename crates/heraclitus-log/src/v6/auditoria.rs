//! Conferência de uma raiz HRKL v6 inteira, estritamente de leitura.
//!
//! [`super::V6Log::open`] não serve para isto: o arranque cria directórios,
//! repara a cauda e reconcilia órfãos, ou seja, altera o objecto da perícia.
//! E o [`super::doctor_storage`] confronta o catálogo com os ficheiros mas não
//! recalcula as raízes lógicas a partir dos registos. Aqui não se abre nada
//! para escrita, não se adquire a trava do directório e nada é criado; por
//! isso a conferência corre também ao lado de um servidor vivo.

use heraclitus_core::mundo::fs::Caminho as _;
use std::path::Path;

use heraclitus_core::runtime::DatabaseManifest;
use heraclitus_core::HeraclitusError;

use super::engine::{check_header_identity, discover, next_lsn_from_manifest, resolve_location};
use super::error::{corrupt, V6Result, HARD_MAX_BLOCK_BYTES};
use super::manifest::ManifestStore;
use super::raw::{is_crash_stub, rasgo_corrompido, scan_raw_segment};
use super::receipts::physical_digest_of_file;
use super::verify::{verify_segment, IntegrityLevel};
use super::PhysicalLayout;

const CTX: &str = "conferência HRKL v6";

/// O que a conferência leu e confirmou.
#[derive(Debug, Clone)]
pub struct AuditoriaDaRaiz {
    /// Catálogo conferido. `None` quando ainda nada foi selado.
    pub manifesto: Option<DatabaseManifest>,
    pub segmentos_selados: usize,
    /// Ficheiros físicos (RAW e PACKED) cujos registos foram relidos.
    pub geracoes: usize,
    pub registos_selados: u64,
    /// Registos do segmento ainda aberto: têm CRC mas não têm raiz Merkle, e
    /// portanto nenhuma prova nem selo os cobre.
    pub registos_por_selar: u64,
    /// O `CURRENT` faltava ou não servia, e a conferência usou o catálogo válido mais
    /// recente. Uma queda não deixa isto: alguém mexeu na pasta, ou o disco falhou.
    pub sem_current: bool,
    pub notas: Vec<String>,
}

impl AuditoriaDaRaiz {
    pub fn registos(&self) -> u64 {
        self.registos_selados + self.registos_por_selar
    }
}

/// Relê todos os registos de `raiz` e recalcula cada raiz lógica.
///
/// Devolve erro na primeira divergência. Um servidor vivo pode selar entre a
/// leitura do catálogo e a do directório; quando o catálogo mudou durante a
/// conferência, ela é repetida em vez de acusar o que é só uma corrida.
pub fn auditar_raiz(raiz: &Path) -> V6Result<AuditoriaDaRaiz> {
    let store = ManifestStore::open_read_only(raiz.join("manifests"))?;
    let geracao = || -> V6Result<Option<u64>> { Ok(store.load()?.map(|m| m.generation)) };
    let mut tentativas = 0;
    loop {
        let antes = geracao()?;
        let resultado = auditar_uma_vez(raiz, &store);
        tentativas += 1;
        if resultado.is_ok() || tentativas >= 3 || geracao()? == antes {
            return resultado;
        }
    }
}

/// `true` se `raiz` é uma base que ainda não selou segmento nenhum: há
/// `segments/`, sem ficheiros selados, e nunca se escreveu um catálogo. É o
/// estado normal de uma base nova, e não um catálogo perdido.
pub fn sem_segmentos_selados(raiz: &Path) -> V6Result<bool> {
    let segmentos = raiz.join("segments");
    if !segmentos.e_pasta() {
        return Ok(false);
    }
    let inventario = discover(&segmentos)?;
    let store = ManifestStore::open_read_only(raiz.join("manifests"))?;
    Ok(inventario.raw.is_empty()
        && inventario.packed.is_empty()
        && store.generations()?.is_empty()
        && !store.current_path().existe())
}

fn auditar_uma_vez(raiz: &Path, store: &ManifestStore) -> V6Result<AuditoriaDaRaiz> {
    let segmentos = raiz.join("segments");
    if !segmentos.e_pasta() {
        return Err(corrupt(
            CTX,
            format!("{} não contém `segments/`", raiz.display()),
        ));
    }
    let carregado = store.load()?;
    let mut notas = Vec::new();
    let sem_current = carregado.as_ref().is_some_and(|m| m.recovered_by_scan);
    if sem_current {
        notas.push(
            "CURRENT ausente ou inválido; usado o catálogo válido mais recente encontrado".into(),
        );
    }
    let manifesto = carregado.map(|m| m.manifest);
    let inventario = discover(&segmentos)?;
    let catalogados: Vec<_> = manifesto
        .iter()
        .flat_map(|m| m.segments_v2.iter().map(|s| s.segment_id))
        .collect();
    let por_catalogar = inventario
        .raw
        .iter()
        .map(|(id, _)| id)
        .chain(inventario.packed.iter().map(|(id, _, _)| id))
        .find(|id| !catalogados.contains(id));
    if let Some(id) = por_catalogar {
        return Err(corrupt(
            CTX,
            format!(
                "o segmento selado {id} não consta do catálogo: ou o catálogo foi perdido, ou o \
                 servidor caiu entre selar e publicar. Abrir a base com o servidor reconcilia o \
                 segundo caso"
            ),
        ));
    }

    let mut geracoes = 0usize;
    let mut registos_selados = 0u64;
    let mut proximo = 0;
    if let Some(m) = &manifesto {
        // Também exige intervalos de LSN contíguos desde zero: um segmento
        // removido do meio (ou do início) da história aparece aqui.
        proximo = next_lsn_from_manifest(m)?;
        for desc in &m.segments_v2 {
            let falha = |g: u32, detail: String| HeraclitusError::Corruption {
                context: format!("{CTX}: segmento {} geração {g}", desc.segment_id),
                detail,
            };
            let mut autoridades = 0usize;
            for g in desc.canonical_authorities() {
                autoridades += 1;
                let caminho = resolve_location(raiz, &g.location)?;
                if physical_digest_of_file(&caminho)? != g.physical_digest {
                    return Err(falha(
                        g.generation,
                        format!(
                            "{} não tem os bytes que o catálogo registrou",
                            caminho.display()
                        ),
                    ));
                }
                let r = verify_segment(
                    &caminho,
                    IntegrityLevel::Logical,
                    HARD_MAX_BLOCK_BYTES,
                    Some(&crate::canonical_hash_storage_payload_v6),
                )?;
                // `recomputed_root` contra o CATÁLOGO e não só contra o rodapé
                // do próprio ficheiro: é o catálogo que os selos cobrem.
                if !r.is_ok()
                    || r.recomputed_root != Some(desc.logical_root)
                    || r.segment_id != desc.segment_id
                    || r.record_count != desc.record_count
                    || (r.min_lsn, r.max_lsn) != (desc.first_lsn, desc.last_lsn)
                {
                    return Err(falha(
                        g.generation,
                        format!(
                            "os registros de {} não reproduzem a raiz do catálogo{}{}",
                            caminho.display(),
                            if r.notes.is_empty() { "" } else { ": " },
                            r.notes.join("; ")
                        ),
                    ));
                }
                geracoes += 1;
            }
            if autoridades == 0 {
                return Err(corrupt(
                    CTX,
                    format!("o segmento {} não tem cópia canónica", desc.segment_id),
                ));
            }
            registos_selados += desc.record_count;
        }
    }

    if inventario.active.len() > 1 {
        return Err(corrupt(CTX, "há mais de um segmento aberto"));
    }
    let mut registos_por_selar = 0u64;
    if let Some((id, caminho)) = inventario.active.first() {
        if is_crash_stub(caminho)? {
            notas.push("o segmento aberto não tem cabeçalho completo e não tem registros".into());
        } else {
            let scan = scan_raw_segment(caminho)?;
            if let Some(motivo) = rasgo_corrompido(caminho, &scan)? {
                return Err(corrupt(CTX, format!("segmento aberto {id}: {motivo}")));
            }
            let namespace = manifesto
                .as_ref()
                .map(|m| m.storage_namespace_id)
                .unwrap_or(scan.header.storage_namespace_id);
            check_header_identity(&scan.header, *id, namespace, PhysicalLayout::Raw)?;
            // Não é `validate_active_records`: essa recusa uma cauda rasgada, que
            // aqui é um facto a relatar e não a reparar.
            if scan.header.first_lsn != proximo {
                return Err(corrupt(
                    CTX,
                    format!(
                        "o segmento aberto começa no LSN {} e a história selada termina em {proximo}",
                        scan.header.first_lsn
                    ),
                ));
            }
            for (r, esperado) in scan.records.iter().zip(proximo..) {
                if r.lsn != esperado {
                    return Err(corrupt(
                        CTX,
                        format!("segmento aberto: LSN {} onde devia estar {esperado}", r.lsn),
                    ));
                }
                crate::canonical_hash_storage_payload_v6(r.lsn, r.hlc, &r.payload)?;
            }
            registos_por_selar = scan.records.len() as u64;
            if scan.footer.is_some() {
                notas.push("o segmento aberto já tem rodapé mas ainda não foi publicado".into());
            }
            if let Some(offset) = scan.torn_at {
                notas.push(format!(
                    "a última escrita do segmento aberto está incompleta (offset {offset}): queda \
                     durante a gravação, ou servidor a gravar neste momento"
                ));
            }
        }
    }

    Ok(AuditoriaDaRaiz {
        segmentos_selados: manifesto.as_ref().map_or(0, |m| m.segments_v2.len()),
        manifesto,
        geracoes,
        registos_selados,
        registos_por_selar,
        sem_current,
        notas,
    })
}
