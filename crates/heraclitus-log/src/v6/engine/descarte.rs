//! Deitar fora o conteúdo de registos selados, com as provas a continuarem a valer.
//!
//! O segmento é reescrito com cascas no lugar dos registos que saem (ver
//! [`crate::casca`]) e publicado como mais uma geração, pela mesma transacção do
//! empacotamento: a raiz lógica tem de dar a mesma. Só depois de o manifesto apontar
//! para a geração nova é que a antiga se apaga do disco.

use super::*;
use crate::casca::{Casca, Intervalos};
use crate::v6::gc::{commit_gc_manifest, plan_gc, unlink_gc_targets, GcBlockReason, GcOptions};
use crate::v6::packer::{ler_packed, ler_raw, publicar_geracao};
use heraclitus_core::retencao::ORDEM_AGENTE;
use heraclitus_core::runtime::is_object_store_location;

/// O que uma passagem fez e o que não conseguiu fazer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Descartado {
    /// Registos que passaram a casca nesta passagem.
    pub registos: u64,
    pub segmentos: u64,
    /// Quanto os segmentos encolheram.
    pub bytes: u64,
    /// Segmentos que ainda têm conteúdo a sair, por estarem sob suspensão legal.
    pub suspensos: Vec<SegmentId>,
    /// Segmentos que já não estão neste disco, mas num armazenamento frio.
    pub fora_do_disco: Vec<SegmentId>,
    /// Ficheiros antigos que não puderam sair, quase sempre porque alguém ainda os
    /// lia: saem na passagem seguinte.
    pub por_apagar: usize,
}

impl V6Log {
    /// Troca por cascas os registos de `saem` e apaga do disco o que eles tinham.
    ///
    /// Repetir não faz nada a mais, e retoma o que uma queda deixou a meio. Se
    /// `saem` chega ao segmento aberto, ele é selado primeiro.
    pub fn descartar(&self, saem: &Intervalos) -> Result<Descartado, HeraclitusError> {
        let mut feito = Descartado::default();
        if saem.is_empty() {
            return Ok(feito);
        }
        let aberto = {
            let state = self.lock_state()?;
            if saem.fim() > state.next_lsn {
                return Err(HeraclitusError::Config(format!(
                    "descarte até ao LSN {}, e o log acaba no {}",
                    saem.fim(),
                    state.next_lsn
                )));
            }
            state
                .active
                .as_ref()
                .is_some_and(|a| saem.toca(a.writer.header().first_lsn, Lsn::MAX))
        };
        if aberto {
            self.selar_agora()?;
        }
        let _packing = self
            .packing_lock
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("v6 packing lock poisoned".into()))?;
        self.apagar_geracoes_orfas()?;
        let segmentos = self.lock_state()?.manifest.segments_v2.clone();
        // Um motor degradado tem registos que não estão no manifesto: não se diz
        // que se descartou o que não se viu.
        if segmentos.last().map_or(0, |d| d.first_lsn + d.record_count) < saem.fim() {
            return Err(HeraclitusError::StorageEngine(
                "há registros a descartar num segmento por selar; reinicie o servidor".into(),
            ));
        }
        let tocados: Vec<_> = segmentos
            .into_iter()
            .filter(|d| saem.toca(d.first_lsn, d.first_lsn + d.record_count))
            .collect();
        let mut falhas = FalhasDaFila::new("hrkl v6 descarte");
        for desc in &tocados {
            if let Err(e) = self.descartar_no_segmento(desc, saem, &mut feito) {
                falhas.registar(desc.segment_id, e);
            }
        }
        self.apagar_geracoes_trocadas(&tocados, &mut feito)?;
        falhas.concluir(vec![feito]).map(|mut f| f.remove(0))
    }

    fn descartar_no_segmento(
        &self,
        desc: &SegmentDescriptorV2,
        saem: &Intervalos,
        feito: &mut Descartado,
    ) -> Result<(), HeraclitusError> {
        let id = desc.segment_id;
        let activa = desc
            .active()
            .ok_or_else(|| corrupt("hrkl v6 descarte", "segmento sem geração activa"))?;
        if is_object_store_location(&activa.location) {
            feito.fora_do_disco.push(id);
            return Ok(());
        }
        let origem_path = resolve_location(&self.root, &activa.location)?;
        let options = PackOptions::default();
        let origem = match activa.layout {
            PhysicalLayout::Raw => ler_raw(&origem_path)?,
            PhysicalLayout::Packed => ler_packed(&origem_path, &options)?,
        };
        let mut cascas = std::collections::HashMap::new();
        for (lsn, hlc, payload) in &origem.records {
            if !saem.contem(*lsn) || Casca::ler(payload).is_some() {
                continue;
            }
            let e =
                crate::decode_episode_payload_with_meta(crate::format::FORMAT_VERSION, payload)?
                    .episode;
            // As ordens nunca saem: são elas que explicam as faltas.
            if e.agent_id == ORDEM_AGENTE {
                continue;
            }
            let casca = Casca {
                id: e.id,
                ts_hlc: e.ts_hlc,
                folha: persisted_hasher(*lsn, *hlc, payload)?,
            };
            cascas.insert(*lsn, casca);
        }
        let quantos = cascas.len() as u64;
        if quantos == 0 {
            return Ok(());
        }
        if desc.retention.legal_hold {
            feito.suspensos.push(id);
            return Ok(());
        }
        let geracao = next_physical_generation(&self.root, &self.segments_dir, desc)?;
        let destino = packed_path(&self.segments_dir, id, geracao);
        let trocar = |lsn: Lsn, _: u64, payload: Vec<u8>| {
            Ok(cascas.get(&lsn).map_or(payload, Casca::payload))
        };
        let outcome = publicar_geracao(
            origem,
            &origem_path,
            &destino,
            options,
            activa.generation,
            geracao,
            &persisted_hasher,
            &trocar,
            &mut |_| Ok(()),
        )?;
        persist_pack_receipt(&self.root.join("receipts"), &outcome.receipt)?;

        let mut state = self.lock_state()?;
        let antes = state.manifest.clone();
        let publicar = |state: &mut V6State| -> Result<bool, HeraclitusError> {
            let agora = self.hlc.now();
            let d = state
                .manifest
                .segment_mut(id)
                .ok_or_else(|| corrupt("hrkl v6 descarte", "o segmento desapareceu"))?;
            // Enquanto se reescrevia, alguém pôs o segmento sob suspensão ou
            // levou-o para outro lado: fica como está.
            if d.retention.legal_hold || d.active_generation != activa.generation {
                return Ok(false);
            }
            // O índice do segmento guarda valores do que saiu; refaz-se.
            d.hrki = None;
            d.parquet = None;
            // E a geração antiga não espera o prazo de sempre para sair do disco.
            d.retention.gc_grace_seconds = 0;
            d.retention.preserve_legacy_original = false;
            let local = packed_location(id, geracao);
            record_pack(&mut state.manifest, &outcome.receipt, &local, agora)?;
            self.manifest_store.commit(&mut state.manifest)?;
            Ok(true)
        };
        match publicar(&mut state) {
            Ok(true) => {}
            Ok(false) => {
                state.manifest = antes;
                drop(state);
                let _ = heraclitus_core::mundo::fs::remove_file(&destino);
                feito.suspensos.push(id);
                return Ok(());
            }
            Err(e) => {
                // O manifesto pode ter ficado publicado apesar do erro: a geração
                // nova não se apaga aqui.
                state.manifest = antes;
                return Err(e);
            }
        }
        drop(state);
        let _ = heraclitus_core::mundo::fs::remove_file(caminho_sidecar(&origem_path));
        if let Ok(mut leitores) = self.packed_readers.lock() {
            leitores.remove(&origem_path);
        }
        feito.registos += quantos;
        feito.segmentos += 1;
        feito.bytes += outcome
            .receipt
            .source_physical_size
            .saturating_sub(outcome.receipt.target_physical_size);
        Ok(())
    }

    /// Tira do disco as gerações que o descarte substituiu nestes segmentos.
    fn apagar_geracoes_trocadas(
        &self,
        tocados: &[SegmentDescriptorV2],
        feito: &mut Descartado,
    ) -> Result<(), HeraclitusError> {
        let ids: BTreeSet<SegmentId> = tocados.iter().map(|d| d.segment_id).collect();
        let mut ficam = 0;
        // Uma leitura solta o segmento em milissegundos; um que não o solte não
        // pode prender a passagem.
        for espera in [0u64, 10, 100, 500] {
            if espera > 0 && !heraclitus_core::mundo::simulado() {
                std::thread::sleep(Duration::from_millis(espera));
            }
            let mut state = self.lock_state()?;
            let opts = GcOptions {
                now_hlc: self.hlc.now(),
                // O que está em quarentena também tem o conteúdo.
                collect_quarantined: true,
                ..GcOptions::default()
            };
            let mut plano = plan_gc(&state.manifest, &self.pins, &opts);
            let nossas = |id: SegmentId, m: &DatabaseManifest| {
                ids.contains(&id)
                    && m.segment(id)
                        .is_some_and(|d| d.retention.gc_grace_seconds == 0)
            };
            plano
                .generations
                .retain(|c| nossas(c.segment_id, &state.manifest));
            plano.stale_artifacts.clear();
            ficam = 0;
            for b in &plano.blocked {
                match b.reason {
                    _ if !nossas(b.segment_id, &state.manifest) => {}
                    GcBlockReason::NotSuperseded => {}
                    GcBlockReason::LegalHold => {
                        if !feito.suspensos.contains(&b.segment_id) {
                            feito.suspensos.push(b.segment_id);
                        }
                    }
                    _ => ficam += 1,
                }
            }
            if !plano.generations.is_empty() {
                let pendentes = commit_gc_manifest(
                    &self.manifest_store,
                    &mut state.manifest,
                    &self.root,
                    &plano,
                )?;
                drop(state);
                ficam += unlink_gc_targets(pendentes, &mut |_| Ok(()))?
                    .orphaned
                    .len();
            }
            if ficam == 0 {
                break;
            }
        }
        feito.por_apagar = ficam;
        Ok(())
    }

    /// Ficheiros de segmentos catalogados que o manifesto já não refere: o que uma
    /// queda deixou entre publicar o manifesto e apagar, ou entre escrever uma
    /// geração e publicá-la. Chamar com a tranca do empacotamento.
    fn apagar_geracoes_orfas(&self) -> Result<(), HeraclitusError> {
        let manifesto = self.lock_state()?.manifest.clone();
        let inventario = discover(&self.segments_dir)?;
        let ficheiros = inventario
            .raw
            .into_iter()
            .map(|(id, p)| (id, 0, p))
            .chain(inventario.packed);
        let orfas: Vec<_> = ficheiros
            .filter(|(id, geracao, _)| {
                manifesto
                    .segment(*id)
                    .is_some_and(|d| d.generation(*geracao).is_none())
            })
            .collect();
        if orfas.is_empty() {
            return Ok(());
        }
        // Um manifesto que falhou ao publicar-se pode estar no disco à mesma, e
        // referir uma destas. Antes de apagar, o que está no disco passa a ser este.
        let mut state = self.lock_state()?;
        self.manifest_store.commit(&mut state.manifest)?;
        drop(state);
        for (_, _, caminho) in orfas {
            heraclitus_core::mundo::fs::remove_file(&caminho)?;
            let _ = heraclitus_core::mundo::fs::remove_file(caminho_sidecar(&caminho));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::casca::descartado;
    use heraclitus_core::{EventKind, FsyncPolicy};

    fn segredo(n: u64) -> String {
        blake3::hash(&n.to_le_bytes()).to_hex().to_string()
    }

    /// Quantos segredos de `quais` ainda se lêem em algum ficheiro da base.
    fn no_disco(dir: &Path, quais: std::ops::Range<u64>) -> usize {
        let mut bytes = Vec::new();
        let mut pastas = vec![dir.to_path_buf()];
        while let Some(p) = pastas.pop() {
            for f in std::fs::read_dir(p).unwrap() {
                let f = f.unwrap().path();
                if f.is_dir() {
                    pastas.push(f);
                } else {
                    bytes.push(std::fs::read(f).unwrap());
                }
            }
        }
        quais
            .filter(|n| {
                let s = blake3::hash(&n.to_le_bytes());
                bytes
                    .iter()
                    .any(|b| b.windows(32).any(|w| w == s.as_bytes()))
            })
            .count()
    }

    fn log(dir: &Path) -> V6Log {
        V6Log::open(dir, 1 << 20, FsyncPolicy::Always).unwrap()
    }

    #[test]
    fn o_conteudo_sai_do_disco_e_as_provas_ficam() {
        for empacotar in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let l = log(dir.path());
            for n in 0..30u64 {
                let mut e = Episode::new(
                    segredo(n),
                    EventKind::Custom("Processo".into()),
                    blake3::hash(&n.to_le_bytes()).as_bytes().to_vec(),
                );
                e.attrs.insert("doc".into(), segredo(n));
                l.append(e).unwrap();
                if n % 10 == 9 {
                    l.seal_active().unwrap();
                }
            }
            if empacotar {
                l.pack_pending(PackingProfile::Archive).unwrap();
            }
            l.build_pending_hrki(&IndexPolicySet::default(), None, 0.01)
                .unwrap();
            let antes = l.estado_duravel().unwrap();
            let raizes: Vec<_> = l
                .manifest()
                .segments_v2
                .iter()
                .map(|d| d.logical_root)
                .collect();
            assert_eq!(no_disco(dir.path(), 0..30), 30);

            l.set_legal_hold_range(0, 5, true).unwrap();
            let saem = Intervalos::try_from(vec![(0, 3), (12, 25)]).unwrap();
            let feito = l.descartar(&saem).unwrap();
            assert_eq!(
                (feito.registos, feito.segmentos, feito.por_apagar),
                (13, 2, 0)
            );
            assert_eq!(feito.suspensos.len(), 1);
            assert_eq!(no_disco(dir.path(), 0..12), 12);
            assert_eq!(no_disco(dir.path(), 12..25), 0);

            l.set_legal_hold_range(0, 5, false).unwrap();
            assert_eq!(l.descartar(&saem).unwrap().registos, 3);
            assert_eq!(l.descartar(&saem).unwrap(), Descartado::default());
            drop(l);

            let l = log(dir.path());
            assert_eq!(no_disco(dir.path(), 0..3), 0);
            for (lsn, e) in l.scan(0, u64::MAX).unwrap() {
                assert_eq!(descartado(&e), saem.contem(lsn), "LSN {lsn}");
                assert_eq!(e.agent_id == segredo(lsn), !saem.contem(lsn));
            }
            let raizes_agora: Vec<_> = l
                .manifest()
                .segments_v2
                .iter()
                .map(|d| d.logical_root)
                .collect();
            assert_eq!(raizes, raizes_agora);
            assert_eq!(l.estado_duravel().unwrap().raiz, antes.raiz);
            let provado = l.provar(&[1, 7, 13], &antes).unwrap();
            assert!(provado[0].registo.descartado.is_some());
            assert!(provado[1].registo.descartado.is_none());
            l.verify_sealed(IntegrityLevel::Logical).unwrap();
        }
    }

    #[test]
    fn nao_se_descarta_o_que_ainda_nao_existe() {
        let dir = tempfile::tempdir().unwrap();
        let l = log(dir.path());
        l.append(Episode::new("a", EventKind::Observation, vec![1]))
            .unwrap();
        let demais = Intervalos::try_from(vec![(0, 2)]).unwrap();
        assert!(l.descartar(&demais).is_err());
        let certo = Intervalos::try_from(vec![(0, 1)]).unwrap();
        assert_eq!(l.descartar(&certo).unwrap().registos, 1);
        assert_eq!(
            l.append(Episode::new("a", EventKind::Observation, vec![1]))
                .unwrap(),
            1
        );
    }
}
