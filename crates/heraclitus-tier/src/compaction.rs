//! SPEC-0050 §96/§97, §189/§190 — compactação de gerações no tier frio.
//!
//! # Porque é que isto não é o `compact_cold` do v1
//!
//! O tier v1 tem [`crate::ColdTier::compact_cold`]: recebe um predicado
//! `is_deleted`, reescreve o segmento **sem** os registos marcados e recomputa
//! a raiz Merkle. Em v1 isso era coerente — a raiz era a identidade daqueles
//! bytes e mais nada.
//!
//! Em v6 deixa de ser. A `logical_root` é a identidade do **histórico**, e §97
//! é explícito:
//!
//! > Se `input CanonicalRecords != output CanonicalRecords`, então
//! > `input.logical_root != output.logical_root` e o output **não** substitui o
//! > segmento canónico original.
//!
//! §96 vai mais longe e nomeia a operação: um `.hrkl` que omite registos é uma
//! *projection compaction*, não uma representação canónica. Portar o
//! `compact_cold` do v1 para recibos v2 seria implementar exactamente o que a
//! spec que se diz cumprir proíbe — e o pior é que **pareceria** funcionar: o
//! recibo v2 novo seria internamente consistente, verificaria, e só se
//! descobriria o problema quando alguém tentasse provar um LSN que já lá não
//! estava.
//!
//! O que sobra, e é o que este módulo faz, é o repack de §189/§190: mudar os
//! bytes físicos (outro codec, outro block size) preservando registo a registo
//! o histórico. Ganha-se espaço e latência de leitura sem tocar na identidade.
//!
//! | quero | v1 | v6 |
//! |---|---|---|
//! | recuperar espaço de tombstones | `compact_cold(is_deleted)` | **não existe**; §95 diz que o tombstone é um evento e o registo antigo fica |
//! | recomprimir/reorganizar | — | [`ColdTierV6::repack_generation`] |
//! | tornar dado pessoal irrecuperável | — | crypto-shredding (§98), no `heraclitus-compliance` |
//! | reduzir ficheiros da projecção | espelho Parquet reescrito | compactação lakehouse (§175), ainda por fazer |
//!
//! # A geração antiga não desaparece
//!
//! Um repack publica a geração N+1 e **não** apaga a N: §83 (as chaves são
//! imutáveis) e §91 (o GC nunca remove a última autoridade canónica). Quem
//! decide coletar é o `plan_gc` do log, com pins, grace period e legal hold; a
//! remoção física dos bytes no bucket é
//! [`ColdTierV6::collect_cold_locations`], que executa uma decisão já tomada
//! noutro sítio e não a toma sozinha.

use std::path::{Path, PathBuf};

use heraclitus_core::runtime::{is_object_store_location, DatabaseManifest};
use heraclitus_core::HeraclitusError;
use heraclitus_log::v6::gc::{classify_compaction, CompactionClass, PinRegistry};
use heraclitus_log::v6::packed::PackOptions;
use heraclitus_log::v6::packer::repack_segment;
use heraclitus_log::v6::{persisted_record_hash, physical_digest, PackReceipt};
use object_store::path::Path as ObjPath;
use object_store::ObjectStoreExt;

use crate::demotion::ColdTierV6;
use crate::generation::GenerationKey;
use crate::object_source::store_err;
use crate::receipts_v2::DemotionReceiptV2;

const CTX: &str = "compactação de geração fria";

/// O que um repack de geração fria produziu.
#[derive(Debug, Clone)]
pub struct ColdRepackOutcome {
    /// O recibo da geração publicada (N+1).
    pub receipt: DemotionReceiptV2,
    /// O recibo de packing de §88, com as duas identidades físicas lado a lado.
    pub pack: PackReceipt,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

impl ColdRepackOutcome {
    /// Bytes poupados. **Pode ser negativo**: repackar para `Fast` (LZ4) a
    /// partir de `Archive` (Zstd de nível alto) cresce, e é uma troca legítima
    /// quando o que se quer é latência de leitura. Devolver `u64` aqui
    /// obrigaria a um `saturating_sub` que reportaria «0 poupados» para um
    /// objecto que engordou 30%.
    pub fn saved_bytes(&self) -> i64 {
        self.bytes_before as i64 - self.bytes_after as i64
    }

    /// `depois/antes`. `1.0` = mesmo tamanho; `< 1.0` = encolheu.
    pub fn ratio(&self) -> f64 {
        if self.bytes_before == 0 {
            return 1.0;
        }
        self.bytes_after as f64 / self.bytes_before as f64
    }
}

/// O que uma passagem de recolha física apurou.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdCollectReport {
    /// Objectos efectivamente removidos do bucket.
    pub removed: Vec<String>,
    /// Já não existiam. Não é erro: o estado final desejado é o mesmo, e um GC
    /// que falhasse por causa disto não seria retomável depois de um crash a
    /// meio da remoção.
    pub already_absent: Vec<String>,
    /// Falharam a remoção (permissões, rede). Ficam como dívida visível em vez
    /// de serem contadas como removidas.
    pub failed: Vec<(String, String)>,
}

impl ColdCollectReport {
    pub fn is_clean(&self) -> bool {
        self.failed.is_empty()
    }
}

impl ColdTierV6 {
    /// §189/§190 — repack de uma geração fria para outra, preservando a
    /// `logical_root`.
    ///
    /// O caminho é: descarregar → **autenticar** → repackar em disco local →
    /// publicar a geração seguinte. `scratch` é onde os dois ficheiros
    /// temporários vivem; ambos são removidos no fim, incluindo em erro.
    ///
    /// ## Autenticar antes de repackar não é zelo a mais
    ///
    /// Se os bytes descarregados não conferirem com o `physical_digest` do
    /// recibo, o repack **não acontece**. Sem esta paragem, um objecto
    /// corrompido no bucket seria relido, reempacotado e publicado como uma
    /// geração nova com recibo próprio, internamente consistente — a corrupção
    /// ganharia uma certidão de nascimento limpa, e a geração de origem, ainda
    /// correcta noutra réplica, ficaria marcada como superseded por ela.
    ///
    /// Nota: o `repack_segment` recusa por conta própria uma raiz lógica
    /// diferente. A classificação de §96/§97 é feita **outra vez** aqui, com
    /// [`classify_compaction`], porque as duas verificações são escritas
    /// separadamente de propósito — é o mesmo raciocínio do
    /// `assert_gc_invariant`.
    pub async fn repack_generation(
        &self,
        receipt: &DemotionReceiptV2,
        target_generation: u32,
        opts: PackOptions,
        scratch: &Path,
        created_hlc: u64,
    ) -> Result<ColdRepackOutcome, HeraclitusError> {
        receipt.check_path_consistency()?;
        if target_generation <= receipt.generation {
            return Err(corrupt(format!(
                "§83: a geração alvo ({target_generation}) tem de ser posterior à de origem ({}); \
                 reutilizar um número de geração colide com uma chave imutável",
                receipt.generation
            )));
        }

        let path = ObjPath::from(receipt.object_path.clone());
        let bytes = self
            .store
            .get(&path)
            .await
            .map_err(|e| store_err(&path, e))?
            .bytes()
            .await
            .map_err(|e| store_err(&path, e))?
            .to_vec();

        let esperado = receipt.physical_digest_bytes()?;
        if physical_digest(&bytes) != esperado {
            return Err(corrupt(format!(
                "§84: os bytes de `{}` não conferem com o `physical_digest` do recibo; \
                 um objecto adulterado não é repackado — seria lavá-lo numa geração nova",
                receipt.object_path
            )));
        }

        static REPACK_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let job_id = format!(
            "{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            REPACK_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let job_scratch = scratch.join(format!("repack-{job_id}"));
        std::fs::create_dir_all(&job_scratch)?;
        let origem = job_scratch.join(format!(
            "repack-{:010}-g{}.origem.hrkl",
            receipt.segment_id, receipt.generation
        ));
        let alvo = job_scratch.join(format!(
            "repack-{:010}-g{target_generation}.alvo.hrkl",
            receipt.segment_id
        ));
        let _limpeza = LimpezaDir(job_scratch);
        let _ = std::fs::remove_file(&alvo);
        std::fs::write(&origem, &bytes)?;

        let outcome = repack_segment(
            &origem,
            &alvo,
            opts,
            receipt.generation,
            target_generation,
            &persisted_record_hash,
        )?;

        let raiz_origem = receipt.logical_root_bytes()?;
        if classify_compaction(&raiz_origem, &outcome.footer.logical_root)
            != CompactionClass::Canonical
        {
            return Err(corrupt(
                "§96/§97: o output tem outras CanonicalRecords — é uma projecção analítica \
                 e nunca substitui o segmento canónico"
                    .to_string(),
            ));
        }
        // §190, item a item: nem episódios removidos, nem LSN reordenados.
        if outcome.footer.record_count != receipt.record_count
            || outcome.footer.min_lsn != receipt.first_lsn
            || outcome.footer.max_lsn != receipt.last_lsn
        {
            return Err(corrupt(format!(
                "§190: o repack alterou o histórico ({} registros [{}, {}] → {} registros [{}, {}])",
                receipt.record_count,
                receipt.first_lsn,
                receipt.last_lsn,
                outcome.footer.record_count,
                outcome.footer.min_lsn,
                outcome.footer.max_lsn
            )));
        }

        // O `.hrki` da origem **não** é copiado, e é a coisa mais fácil de
        // errar aqui: o sidecar indexa blocos por offset (§56), e um repack com
        // outro `block_target_bytes` muda todos os offsets. Um sidecar herdado
        // apontaria para dentro de bytes que já não são os mesmos e o pruning
        // devolveria os blocos errados — em silêncio, porque a raiz lógica
        // continuaria a bater. Publicar sem sidecar é correcto: §56 manda
        // reconstruí-lo, e o recall por intervalo de LSN usa o directório de
        // blocos do próprio segmento.
        let novo = self
            .publish_generation(
                &alvo,
                target_generation,
                Some(receipt.generation),
                created_hlc,
            )
            .await?;
        let bytes_after = std::fs::metadata(&alvo)?.len();

        Ok(ColdRepackOutcome {
            receipt: novo,
            pack: outcome.receipt,
            bytes_before: receipt.physical_size,
            bytes_after,
        })
    }

    /// Remove fisicamente objectos de gerações frias que o HRKM já não
    /// referencia — tipicamente o `cold_detached` do `commit_gc` do log.
    ///
    /// **Não decide nada.** Pins, grace period, legal hold e o invariante de
    /// §91 são do `plan_gc`; esta função executa. O que ela garante por conta
    /// própria é que só toca em chaves que são gerações canónicas de §82: uma
    /// entrada que não faça `GenerationKey::parse` é recusada antes de qualquer
    /// `DELETE`, para que um `location` corrompido no manifesto não se
    /// transforme num apagamento arbitrário no bucket.
    ///
    /// Remove também o `.hrki` da mesma geração, quando existe: o sidecar
    /// indexa offsets dentro de bytes que deixaram de existir e não serve mais
    /// ninguém. O Parquet **não** é tocado — §176 dá-o às regras do lakehouse.
    /// Como [`Self::collect_cold_locations`], mas revalida cada localização
    /// contra o manifesto ACTUAL e os pins antes de apagar.
    ///
    /// Auditoria 2027-01-01: a recolha física confiava totalmente na lista
    /// do chamador. Uma lista velha (gerada antes de um legal hold, de uma
    /// geração voltar a ser referenciada, ou com um leitor pinado) apagava
    /// na mesma. Aqui, uma localização que o manifesto ainda referencia,
    /// cujo segmento está sob legal hold, ou com pin activo, recusa a
    /// passagem inteira antes de qualquer DELETE.
    pub async fn collect_cold_locations_checked(
        &self,
        locations: &[String],
        manifest: &DatabaseManifest,
        pins: &PinRegistry,
    ) -> Result<ColdCollectReport, HeraclitusError> {
        for location in locations {
            let key = GenerationKey::parse(location)?;
            if pins.count(key.segment_id, key.generation) > 0 {
                return Err(corrupt(format!(
                    "`{location}` tem leitor pinado; recolha recusada"
                )));
            }
            for segmento in &manifest.segments_v2 {
                if segmento.segment_id == key.segment_id && segmento.retention.legal_hold {
                    return Err(corrupt(format!(
                        "`{location}`: segmento {} sob legal hold; recolha recusada",
                        key.segment_id
                    )));
                }
                if segmento.generations.iter().any(|g| g.location == *location) {
                    return Err(corrupt(format!(
                        "`{location}` ainda é referenciada pelo manifesto; recolha recusada"
                    )));
                }
            }
        }
        self.collect_cold_locations(locations).await
    }

    pub async fn collect_cold_locations(
        &self,
        locations: &[String],
    ) -> Result<ColdCollectReport, HeraclitusError> {
        // Validar tudo antes de apagar o que quer que seja: uma passagem que
        // apagasse metade e depois recusasse a outra metade deixaria o operador
        // sem saber onde parou.
        let mut chaves = Vec::with_capacity(locations.len());
        for location in locations {
            if !is_object_store_location(location) {
                return Err(corrupt(format!(
                    "`{location}` não é uma chave de object storage; \
                     um caminho local não se apaga por aqui"
                )));
            }
            chaves.push((location.clone(), GenerationKey::parse(location)?));
        }

        let mut report = ColdCollectReport::default();
        for (location, key) in chaves {
            let segmento = ObjPath::from(location);
            self.remove_one(&segmento, &mut report).await;
            let sidecar = key.hrki_path();
            // O sidecar entra no relatório só quando existia: listá-lo sempre
            // como `already_absent` encheria o relatório de ruído, já que a
            // maioria das gerações não tem `.hrki` publicado.
            match self.store.head(&sidecar).await {
                Ok(_) => self.remove_one(&sidecar, &mut report).await,
                Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => report.failed.push((sidecar.to_string(), e.to_string())),
            }
        }
        Ok(report)
    }

    async fn remove_one(&self, path: &ObjPath, report: &mut ColdCollectReport) {
        match self.store.delete(path).await {
            Ok(()) => report.removed.push(path.to_string()),
            Err(object_store::Error::NotFound { .. }) => {
                report.already_absent.push(path.to_string())
            }
            Err(e) => report.failed.push((path.to_string(), e.to_string())),
        }
    }
}

/// Remove o directório de scratch dedicado no fim, incluindo no caminho de erro (`?`).
struct LimpezaDir(PathBuf);

impl Drop for LimpezaDir {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            if let Ok(entries) = std::fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
            let _ = std::fs::remove_dir(&self.0);
        }
    }
}

fn corrupt(detail: String) -> HeraclitusError {
    HeraclitusError::Corruption {
        context: CTX.into(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recolha_recusa_o_que_nao_e_chave_de_geracao() {
        let dir = tempfile::tempdir().unwrap();
        let tier = ColdTierV6::open_local(dir.path()).unwrap();

        // Caminho local disfarçado: o GC do log manda `segments/…` para o ramo
        // local, mas se alguma vez chegasse aqui não podia ser apagado.
        assert!(tier
            .collect_cold_locations(&["segments/00000000000000000000.g0001.packed.hrkl".into()])
            .await
            .is_err());
        // Prefixo certo, forma errada.
        assert!(tier
            .collect_cold_locations(&["canonical/nao-e-uma-chave".into()])
            .await
            .is_err());
        // O layout v1 também não: os recibos v1 apontam para `cold/…` e são
        // coletados pelo caminho v1, se e quando isso existir.
        assert!(tier
            .collect_cold_locations(&["cold/00000000000000000007.hrkl".into()])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn recolha_revalidada_recusa_legal_hold_pin_e_referencia() {
        // Auditoria 2027-01-01: GC físico confiava na lista do chamador.
        use heraclitus_core::runtime::CompressionCodec;
        use heraclitus_core::runtime::{
            GenerationState, PhysicalGeneration, PhysicalLayout, RetentionPolicy,
            SegmentDescriptorV2,
        };
        let dir = tempfile::tempdir().unwrap();
        let tier = ColdTierV6::open_local(dir.path()).unwrap();
        let key = GenerationKey::new([0xAB; 16], 3, [0xCD; 32], 2);
        let location = key.segment_path().to_string();
        tier.store
            .put(&key.segment_path(), vec![1, 2, 3].into())
            .await
            .unwrap();
        let segmento = |legal_hold: bool, referenciada: bool| SegmentDescriptorV2 {
            segment_id: 3,
            first_lsn: 0,
            last_lsn: 9,
            record_count: 10,
            canonical_codec: 1,
            logical_root: [0xCD; 32],
            min_hlc: 0,
            max_hlc: 0,
            active_generation: 2,
            generations: if referenciada {
                vec![PhysicalGeneration {
                    generation: 2,
                    layout: PhysicalLayout::Packed,
                    compression: CompressionCodec::Zstd,
                    location: location.clone(),
                    physical_size: 3,
                    physical_digest: [0; 32],
                    state: GenerationState::Active,
                    created_hlc: 0,
                    verified_hlc: 0,
                    superseded_hlc: 0,
                    verified_copies: 1,
                }]
            } else {
                Vec::new()
            },
            hrki: None,
            parquet: None,
            retention: RetentionPolicy {
                legal_hold,
                ..Default::default()
            },
        };
        let pins = PinRegistry::new();
        for manifest in [
            DatabaseManifest {
                segments_v2: vec![segmento(true, false)],
                ..Default::default()
            },
            DatabaseManifest {
                segments_v2: vec![segmento(false, true)],
                ..Default::default()
            },
        ] {
            assert!(tier
                .collect_cold_locations_checked(std::slice::from_ref(&location), &manifest, &pins)
                .await
                .is_err());
        }
        // Pin activo também recusa, mesmo sem manifesto a referenciar.
        let _guard = pins.pin(3, 2);
        assert!(tier
            .collect_cold_locations_checked(
                std::slice::from_ref(&location),
                &DatabaseManifest::default(),
                &pins
            )
            .await
            .is_err());
        drop(_guard);
        // Nada foi apagado nas recusas; sem bloqueios, recolhe.
        assert!(tier.store.head(&key.segment_path()).await.is_ok());
        let r = tier
            .collect_cold_locations_checked(
                std::slice::from_ref(&location),
                &DatabaseManifest::default(),
                &pins,
            )
            .await
            .unwrap();
        assert_eq!(r.removed, vec![location]);
    }

    #[tokio::test]
    async fn recolha_de_chave_ausente_e_idempotente() {
        let dir = tempfile::tempdir().unwrap();
        let tier = ColdTierV6::open_local(dir.path()).unwrap();
        let key = GenerationKey::new([0xAB; 16], 3, [0xCD; 32], 2);

        let r = tier
            .collect_cold_locations(&[key.segment_path().to_string()])
            .await
            .unwrap();
        assert!(r.removed.is_empty());
        assert_eq!(r.already_absent, vec![key.segment_path().to_string()]);
        assert!(r.is_clean());
    }

    #[tokio::test]
    async fn recolha_com_sidecar_presente_remove_ambos() {
        let dir = tempfile::tempdir().unwrap();
        let tier = ColdTierV6::open_local(dir.path()).unwrap();
        let key = GenerationKey::new([0xAB; 16], 3, [0xCD; 32], 2);

        let seg_path = key.segment_path();
        let hrki_path = key.hrki_path();
        tier.store
            .put(&seg_path, vec![1, 2, 3].into())
            .await
            .unwrap();
        tier.store
            .put(&hrki_path, vec![4, 5, 6].into())
            .await
            .unwrap();

        let r = tier
            .collect_cold_locations(&[seg_path.to_string()])
            .await
            .unwrap();
        assert_eq!(r.removed, vec![seg_path.to_string(), hrki_path.to_string()]);
        assert!(r.failed.is_empty());
        assert!(r.is_clean());
    }

    #[test]
    fn poupanca_negativa_e_dita_e_nao_saturada() {
        let o = ColdRepackOutcome {
            receipt: recibo_vazio(),
            pack: pack_vazio(),
            bytes_before: 100,
            bytes_after: 130,
        };
        assert_eq!(o.saved_bytes(), -30);
        assert!((o.ratio() - 1.3).abs() < 1e-9);
    }

    fn recibo_vazio() -> DemotionReceiptV2 {
        let key = GenerationKey::new([0; 16], 0, [0; 32], 1);
        DemotionReceiptV2 {
            receipt_version: crate::receipts_v2::DEMOTION_RECEIPT_V2,
            segment_id: 0,
            generation: 1,
            first_lsn: 0,
            last_lsn: 0,
            record_count: 0,
            canonical_codec_version: 1,
            storage_namespace_id: crate::generation::hex(&[0u8; 16]),
            logical_root: crate::generation::hex(&[0u8; 32]),
            physical_digest: crate::generation::hex(&[0u8; 32]),
            physical_size: 0,
            physical_layout: "PACKED".into(),
            compression_codec: "ZSTD".into(),
            object_path: key.segment_path().to_string(),
            hrki_path: None,
            parquet_path: None,
            source_generation: None,
            created_hlc: 0,
        }
    }

    fn pack_vazio() -> PackReceipt {
        PackReceipt {
            segment_id: 0,
            storage_namespace_id: [0; 16],
            source_generation: 0,
            source_physical_digest: [0; 32],
            target_generation: 1,
            target_physical_digest: [0; 32],
            logical_root: [0; 32],
            canonical_codec: 1,
            codec: heraclitus_core::runtime::CompressionCodec::Zstd,
            block_size: 4096,
            first_lsn: 0,
            last_lsn: 0,
            record_count: 0,
            source_physical_size: 0,
            target_physical_size: 0,
            packer_version: heraclitus_log::v6::PACKER_VERSION,
            created_hlc: 0,
        }
    }
}
