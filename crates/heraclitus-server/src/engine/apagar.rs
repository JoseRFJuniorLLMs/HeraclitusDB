//! Apagar um titular (crypto-shred, §3.10) sem parar quem escreve.
//!
//! O log não muda: destrói-se a chave do titular, e o que era dele deixa de se ler. O
//! que demora é o resto: ler a base para saber se se pode apagar, e refazer os índices,
//! que têm os valores em claro. As duas coisas fazem-se com a base a funcionar. As
//! escritas só esperam enquanto se destrói a chave, e enquanto se trocam os índices
//! antigos pelos novos; nos dois casos falta então ler só os últimos registos.

use super::*;
use heraclitus_views::Obras;

/// Quantos registos podem faltar ler quando se param as escritas.
const CAUDA: u64 = 256;
/// Quantas vezes se tenta chegar tão perto. O log lê-se muito mais depressa do que se
/// escreve; isto é só para acabar sempre.
const VOLTAS: usize = 32;

/// O que o log diz de um titular, para saber se se pode apagar.
pub(super) struct Exame<'a> {
    titular: &'a str,
    estado: RegulatoryState,
    registos: Intervalos,
    /// Tem registos que já se leem como apagados: uma chave dele já foi destruída.
    pub(super) ja_apagado: bool,
    /// O registo dele que não se pode apagar, e porquê.
    impede: Option<String>,
}

impl<'a> Exame<'a> {
    pub(super) fn novo(titular: &'a str) -> Self {
        Self {
            titular,
            estado: RegulatoryState::default(),
            registos: Intervalos::default(),
            ja_apagado: false,
            impede: None,
        }
    }

    pub(super) fn ver(&mut self, lsn: Lsn, e: &Episode) -> Result<(), HeraclitusError> {
        self.estado.aplicar(lsn, e).map_err(|erro| {
            HeraclitusError::Config(format!(
                "crypto-shred bloqueado: estado regulatório inválido: {erro}"
            ))
        })?;
        // As decisões sobre outros titulares não contam, e podem ser muitas.
        let decisoes = &mut self.estado.decisions;
        decisoes.pop_if(|d| d.lsn == lsn && d.decision.context.subject_id != self.titular);
        if e.agent_id != self.titular {
            return Ok(());
        }
        self.registos.acrescentar(lsn);
        self.ja_apagado |= e.attrs.contains_key(heraclitus_log::KEY_MISSING_ATTR)
            || e.content == heraclitus_crypto::SHREDDED
                && e.attrs
                    .get("__heraclitus_shredded")
                    .is_some_and(|v| v == "true");
        let classificado = || {
            let rank = e.attrs.get("classification.rank");
            rank.is_some_and(|r| r.parse::<u16>().map_or(true, |r| r > 0))
        };
        if self.impede.is_some() {
        } else if classe_a_guardar(e) {
            self.impede = Some(format!("pela classe de retenção no LSN {lsn}"));
        } else if classificado() {
            self.impede = Some(format!("por informação classificada no LSN {lsn}"));
        }
        Ok(())
    }
}

/// Os índices que se estão a refazer ao lado dos que estão a uso.
struct Refeitos {
    attr: Option<AttrIndex>,
    views: Obras,
    /// O que a retenção já tinha mandado sair quando se começou.
    fora: Intervalos,
}

impl Refeitos {
    fn apply(&mut self, lsn: Lsn, e: &Episode) {
        if let Some(attr) = &mut self.attr {
            if !vm_bridge::is_hvm(e) && !self.fora.contem(lsn) {
                attr.apply(lsn, e);
            }
        }
        self.views.apply(lsn, e);
    }
}

impl Engine {
    /// Lê o log de `de` até `ate`, e deixa em `de` o que se segue.
    pub(super) fn ler_ate(
        &self,
        de: &mut Lsn,
        ate: Lsn,
        ver: &mut dyn FnMut(Lsn, &Episode) -> Result<(), HeraclitusError>,
    ) -> Result<(), HeraclitusError> {
        while *de < ate {
            let lote = self.log.scan_leve(*de, ate, 256)?;
            let Some(&(ultimo, _)) = lote.last() else {
                break;
            };
            for (lsn, e) in &lote {
                ver(*lsn, e)?;
            }
            *de = ultimo + 1;
        }
        Ok(())
    }

    /// Lê o log até faltar tão pouco que se podem parar as escritas para o resto.
    pub(super) fn ler_quase_tudo(
        &self,
        de: &mut Lsn,
        ver: &mut dyn FnMut(Lsn, &Episode) -> Result<(), HeraclitusError>,
    ) -> Result<(), HeraclitusError> {
        for _ in 0..VOLTAS {
            let fim = self.log.head();
            if fim.saturating_sub(*de) <= CAUDA {
                break;
            }
            self.ler_ate(de, fim, ver)?;
        }
        Ok(())
    }

    /// Refaz do LSN 0 as `views`, e o índice de atributos se vier um vazio, com a base a
    /// funcionar, e só depois os põe no lugar. Ficam gravados. Quem chama tem a
    /// `vez_das_views`, e a do índice se ele vier.
    pub(super) fn refazer_ao_lado(
        &self,
        views: Obras,
        attr: Option<AttrIndex>,
    ) -> Result<(), HeraclitusError> {
        let mut novos = Refeitos {
            attr,
            views,
            fora: self.retencao.copia_de_fora(),
        };
        let mut de = 0;
        self.ler_quase_tudo(&mut de, &mut |lsn, e| {
            novos.apply(lsn, e);
            Ok(())
        })?;
        // Gravam-se antes da troca: gravá-los depois era outra vez com as escritas
        // paradas. O que entrar daqui em diante lê-se do log no arranque.
        if de > 0 {
            self.gravador.log_no_disco_ate(de - 1)?;
        }
        novos.views.gravar(&self.attr_dir)?;
        if let Some(attr) = &mut novos.attr {
            attr.save(&self.attr_dir)?;
            attr.selar_por_fora();
        }
        self.ler_quase_tudo(&mut de, &mut |lsn, e| {
            novos.apply(lsn, e);
            Ok(())
        })?;

        let _escritas = self.index_gate.write().unwrap();
        self.ler_ate(&mut de, self.log.head(), &mut |lsn, e| {
            novos.apply(lsn, e);
            Ok(())
        })?;
        let antigas = {
            let mut views = self.views.lock().unwrap();
            views.acabar_obras(novos.views)
        };
        let antigo = novos.attr.map(|mut attr| {
            // Uma ordem da retenção que chegou entretanto.
            let fora = self.retencao.copia_de_fora();
            if fora != novos.fora {
                attr.esquecer(&fora);
            }
            std::mem::replace(&mut *self.attr.write().unwrap(), attr)
        });
        drop(_escritas);
        // Libertar os antigos também demora: só agora.
        drop((antigas, antigo));
        Ok(())
    }

    /// Refaz tudo com as escritas paradas, para quando os índices não têm a base toda.
    /// Quem chama tem o lado exclusivo do `index_gate`.
    pub(super) fn refazer_no_lugar(&self) -> Result<(), HeraclitusError> {
        {
            // A marca das views cai no `rebuild(&log, None)` — tem de cair ANTES do
            // `views.checkpoint()`, senão os snapshots PRÉ-shred (com o plaintext
            // da titular) ficavam em disco e o `remove_file(marker)` no fim
            // apagava a única pista de que era preciso reconstruir (A50).
            let mut views = self.views.lock().unwrap();
            views.rebuild(&self.log, None)?;
            views.checkpoint()?;
        }
        let mut attr = AttrIndex::vazio_em(&self.attr_dir);
        self.ler_ate(&mut 0, self.log.head(), &mut |lsn, e| {
            if !vm_bridge::is_hvm(e) && !self.descartado(lsn) {
                attr.apply(lsn, e);
            }
            Ok(())
        })?;
        attr.save(&self.attr_dir)?;
        attr.selar_por_fora();
        *self.attr.write().unwrap() = attr;
        // Este é o único caminho que reconstrói AMBOS os lados do estado
        // derivado a partir do LSN 0 (views logo acima, índice de atributos
        // aqui): depois dele nada está incompleto e os checkpoints voltam a ser
        // persistíveis (auditoria 2026-09-05, A46/A47).
        self.attr_nao_materializado
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Fail-closed compliance gate for the irreversible key destruction.
    ///
    /// Legal holds are resolved from their append-only events, not only from
    /// sealed-segment HRKM flags, so a hold also protects an active tail that
    /// has not sealed yet. Regulatory `PreventDestruction`, an unexpired
    /// regulatory `RetainForSeconds` window, protected retention classes and
    /// non-public classification independently veto the operation.
    pub(super) fn pode_apagar(&self, exame: &Exame) -> Result<(), HeraclitusError> {
        let guardar = self.titulares_a_guardar(&exame.estado, agora_ms());
        let suspenso = exame.estado.active_holds().find(|r| {
            let alcance = &r.hold.scope;
            (exame.registos).toca(alcance.lsn_start, alcance.lsn_end.saturating_add(1))
        });
        let motivo = (guardar.into_iter().next().map(|(_, motivo)| motivo))
            .or_else(|| suspenso.map(|r| format!("pelo LegalHold {}", r.hold.hold_id)))
            .or_else(|| exame.impede.clone());
        match motivo {
            Some(motivo) => Err(HeraclitusError::Config(format!(
                "crypto-shred bloqueado {motivo}"
            ))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_compliance::{EvidenceSelector, LegalHold, RegulatoryPolicyEngine};

    /// Uma suspensão que chega depois de se ter lido quase tudo ainda conta, e um
    /// registo novo do titular numa suspensão antiga também.
    #[test]
    fn o_exame_continua_de_onde_ia() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::open(&HeraclitusConfig {
            data_dir: dir.path().into(),
            encryption_at_rest: true,
            ..Default::default()
        })
        .unwrap();
        let gravar = |quem: &str| {
            let ep = Episode::new(quem, EventKind::Observation, b"x".to_vec());
            e.append(ep).unwrap()
        };
        let ler = |exame: &mut Exame, de: &mut Lsn| {
            e.ler_ate(de, e.log.head(), &mut |lsn, ep| exame.ver(lsn, ep))
                .unwrap();
            e.pode_apagar(exame).map_err(|erro| erro.to_string())
        };
        let suspender = |id: &str, de: Lsn, ate: Lsn| {
            RegulatoryPolicyEngine::new(e.log.clone())
                .place_legal_hold(LegalHold {
                    hold_id: id.into(),
                    scope: EvidenceSelector {
                        lsn_start: de,
                        lsn_end: ate,
                    },
                    authority: "tribunal".into(),
                    reason: "guardar a prova".into(),
                    created_at_lsn: de,
                })
                .unwrap();
        };
        let (da_ana, do_rui) = (gravar("ana"), gravar("rui"));
        let (mut ana, mut de_ana) = (Exame::novo("ana"), 0);
        let (mut rui, mut de_rui) = (Exame::novo("rui"), 0);
        assert_eq!(ler(&mut ana, &mut de_ana), Ok(()));
        assert_eq!(ler(&mut rui, &mut de_rui), Ok(()));
        assert_eq!((de_ana, ana.registos.quantos()), (e.log.head(), 1));

        suspender("a", da_ana, da_ana);
        let veto = ler(&mut ana, &mut de_ana).unwrap_err();
        assert!(veto.contains("LegalHold a"), "{veto}");
        assert_eq!(ler(&mut rui, &mut de_rui), Ok(()));

        suspender("b", do_rui + 1, do_rui + 1000);
        assert_eq!(ler(&mut rui, &mut de_rui), Ok(()));
        gravar("rui");
        let veto = ler(&mut rui, &mut de_rui).unwrap_err();
        assert!(veto.contains("LegalHold b"), "{veto}");
    }

    /// A busca por texto refaz-se ao lado como o resto, e fica gravada já sem o titular.
    #[cfg(feature = "search")]
    #[test]
    fn a_busca_esquece_o_titular_e_mais_ninguem() {
        let dir = tempfile::tempdir().unwrap();
        let abrir = || {
            Engine::open(&HeraclitusConfig {
                data_dir: dir.path().into(),
                encryption_at_rest: true,
                ..crate::modulos::configuracao_com_tudo()
            })
            .unwrap()
        };
        let na_busca = |e: &Engine, palavra: &str| {
            let idx = e.busca.as_ref().unwrap().text.read().unwrap();
            idx.search(palavra, 100).len()
        };
        let e = abrir();
        for n in 0..30 {
            let (quem, palavra) = [("ana", "limao"), ("rui", "laranja")][n % 2];
            let ep = Episode::new(quem, EventKind::Observation, palavra.into());
            e.append(ep).unwrap();
        }
        e.checkpoint_views().unwrap();
        assert_eq!((na_busca(&e, "limao"), na_busca(&e, "laranja")), (15, 15));
        let grafo = e.graph_state_hash();
        assert!(e.shred("ana").unwrap());
        assert_eq!((na_busca(&e, "limao"), na_busca(&e, "laranja")), (0, 15));
        // O grafo só tem ids, LSN e pais: o apagamento não o muda, nem refazendo-o.
        assert_ne!(
            e.graph_state_hash(),
            grafo,
            "o recibo e o diário também entram"
        );
        let grafo = e.graph_state_hash();
        e.rebuild(Some("graph")).unwrap();
        assert_eq!(e.graph_state_hash(), grafo);
        drop(e);
        let e = abrir();
        assert_eq!((na_busca(&e, "limao"), na_busca(&e, "laranja")), (0, 15));
        assert_eq!(e.graph_state_hash(), grafo);
    }
}
