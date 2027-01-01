//! A retenção: regras, passagens e o conteúdo a sair do disco.
//!
//! Uma passagem tem dois tempos. Primeiro grava-se a [`Ordem`] no log, com os LSN
//! que saem: a partir daí nada os mostra. Depois, e quantas vezes for preciso, cada
//! nó apaga do disco o que as ordens mandam. Uma queda entre os dois não perde nada,
//! porque as ordens estão no log.

use super::*;
use heraclitus_core::retencao::{descartado, reservado, Intervalos, Ordem, ORDEM_AGENTE};
use heraclitus_log::v6::Descartado;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

const REGRA_KIND: &str = "RetentionPolicy";
/// Quantos registos leva uma ordem, no máximo: tem de caber numa mensagem.
const POR_ORDEM: u64 = 500_000;
const DIA_MS: u64 = 86_400_000;

/// O que sai, e ao fim de quanto tempo.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Regra {
    pub name: String,
    /// Só os registos deste tipo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Só os registos com este atributo e este valor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attr: Option<(String, String)>,
    /// Contados desde que o registo foi gravado.
    pub days: u32,
}

/// O que uma regra apanhou numa passagem.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Apanhados {
    pub rule: String,
    pub before_ms: u64,
    pub records: u64,
    /// Ficaram, embora a regra os apanhasse: suspensão legal ou obrigação de guardar.
    pub kept: u64,
    /// Os registos do log que mandaram sair estes. Vazio numa simulação.
    pub orders: Vec<Lsn>,
}

#[derive(Debug, Default)]
pub(super) struct Retencao {
    /// Tudo o que já se mandou sair.
    fora: RwLock<Intervalos>,
    /// Há ordens cujo conteúdo ainda não saiu todo do disco.
    por_apagar: AtomicBool,
    /// Uma passagem de cada vez. Diz quantos registos os índices em disco já largaram.
    vez: Mutex<u64>,
}

impl Regra {
    fn validar(&self) -> Result<(), HeraclitusError> {
        let mau = |m: &str| Err(HeraclitusError::Config(format!("regra de retenção: {m}")));
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return mau("o nome tem de ter 1 a 64 letras sem acento, algarismos, '-', '_' ou '.'");
        }
        if self.days == 0 {
            return mau("o prazo mínimo é um dia");
        }
        if self.kind.is_none() && self.attr.is_none() {
            return mau("diga o tipo de registro, um atributo, ou os dois");
        }
        // O que o índice não guarda obrigava a ler o log inteiro em cada passagem, e
        // uma regra que nunca apanha nada parecia estar a funcionar.
        let valores = self.kind.iter().chain(self.attr.iter().map(|(_, v)| v));
        for v in valores {
            if v != v.trim() || !heraclitus_index_attr::valor_indexavel(v) {
                return mau(&format!(
                    "o valor '{v}' não está no índice, por ser comprido ou comum demais"
                ));
            }
        }
        if let Some(kind) = &self.kind {
            let e = Episode::new("", EventKind::Custom(kind.clone()), Vec::new());
            if nunca_sai(&e) {
                return mau(&format!("os registros do tipo {kind} nunca se descartam"));
            }
        }
        Ok(())
    }

    fn episodio(&self, quem: &str, tirar: bool) -> Result<Episode, HeraclitusError> {
        let corpo =
            serde_json::to_vec(self).map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
        let mut e = Episode::new(ORDEM_AGENTE, EventKind::Custom(REGRA_KIND.into()), corpo);
        e.attrs.insert("retention.rule".into(), self.name.clone());
        e.attrs.insert("retention.set_by".into(), quem.into());
        if tirar {
            e.attrs.insert("retention.removed".into(), "true".into());
        }
        Ok(e)
    }
}

/// O que fica mesmo que uma regra o apanhe: o rasto de quem fez o quê, e o que o
/// próprio banco precisa de reler.
fn nunca_sai(e: &Episode) -> bool {
    e_auditoria(e)
        // Sem elas não se confere a assinatura de nenhum registo do autor.
        || autoria::is_author_reserved(e)
        || is_privacy_reserved(e)
        || is_compliance_reserved(e)
        || is_sentinel_reserved(e)
        || reservado(e)
        || registo::do_registo(e)
        || vm_bridge::is_hvm(e)
        || matches!(
            &e.kind,
            EventKind::Custom(k) if k == "AdminIntent"
                || k == "AdminResult"
                || k == REGRA_KIND
                || kind_fora_do_indice_attr(k)
        )
        || matches!(e.kind, EventKind::DemotionReceipt)
}

/// As ordens que estão no log, por LSN.
pub(super) fn ordens(log: &AnyLog) -> Result<Vec<(Lsn, Intervalos)>, HeraclitusError> {
    Ok(registos_da_retencao(log)?
        .into_iter()
        .filter_map(|(lsn, e)| Ordem::ler(lsn, &e).map(|o| (lsn, o.saem)))
        .collect())
}

/// O que a retenção escreveu no log. Os segmentos que não têm nada dela não se lêem.
fn registos_da_retencao(log: &AnyLog) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
    if log.v6_arc().is_none() {
        return Ok(Vec::new());
    }
    Ok(log
        .scan_builtin_eq_capped("agent_id", ORDEM_AGENTE, 0, u64::MAX, usize::MAX)?
        .map(|(v, _)| v)
        .unwrap_or_default())
}

impl Retencao {
    pub(super) fn nova(ordens: &[(Lsn, Intervalos)]) -> Self {
        Self {
            fora: RwLock::new(heraclitus_core::retencao::posteriores(ordens, 0)),
            // Uma queda pode ter deixado conteúdo por apagar.
            por_apagar: AtomicBool::new(!ordens.is_empty()),
            vez: Mutex::default(),
        }
    }

    /// Uma cópia do que já se mandou sair.
    pub(super) fn copia_de_fora(&self) -> Intervalos {
        self.fora().clone()
    }

    /// A próxima passagem volta a olhar para o disco.
    pub(super) fn ha_por_apagar(&self) {
        self.por_apagar.store(true, Ordering::Release);
    }

    fn fora(&self) -> std::sync::RwLockReadGuard<'_, Intervalos> {
        self.fora.read().unwrap_or_else(|e| e.into_inner())
    }
}

impl Engine {
    /// `true` se a retenção mandou sair o registo `lsn`.
    pub fn descartado(&self, lsn: Lsn) -> bool {
        self.retencao.fora().contem(lsn)
    }

    /// O que uma consulta pode mostrar: nem o que a retenção mandou sair, que ainda
    /// pode estar no disco, nem a casca que fica no lugar dele.
    pub(crate) fn a_vista(&self, lsn: Lsn, e: &Episode) -> bool {
        !self.descartado(lsn) && !descartado(e)
    }

    /// Quantos registos a retenção já mandou sair.
    pub fn descartados(&self) -> u64 {
        self.retencao.fora().quantos()
    }

    /// Tira das linhas de uma consulta as partes de ficheiros, e o que a retenção
    /// mandou sair, mesmo que o conteúdo ainda esteja no disco.
    pub(super) fn esconder(&self, linhas: &mut Vec<(Lsn, Episode)>) {
        let fora = self.retencao.fora();
        linhas.retain(|(lsn, e)| !fora.contem(*lsn) && !descartado(e) && !parte(e));
    }

    /// O mesmo para quem lê o log por ordem: o LSN continua lá, sem o conteúdo, já como
    /// há-de ficar no disco.
    pub(crate) fn sem_o_que_saiu(
        &self,
        linhas: &mut [(Lsn, Episode)],
    ) -> Result<(), HeraclitusError> {
        // Sem ficar com a tranca enquanto se lê o disco.
        let sairam: Vec<&mut (Lsn, Episode)> = {
            let fora = self.retencao.fora();
            let saiu = |l: &&mut (Lsn, Episode)| fora.contem(l.0) && !descartado(&l.1);
            linhas.iter_mut().filter(saiu).collect()
        };
        for (lsn, e) in sairam {
            if let Some(folha) = self.log.so_v6()?.folha(*lsn)? {
                let (id, ts_hlc) = (e.id, e.ts_hlc);
                *e = heraclitus_log::casca::Casca { id, ts_hlc, folha }.episodio();
            }
        }
        Ok(())
    }

    /// Uma ordem chegou ao log: os índices esquecem o que ela manda sair.
    pub(super) fn aplicar_ordem(&self, ordem: &Ordem) {
        self.retencao
            .fora
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .unir(&ordem.saem);
        self.attr.write().unwrap().esquecer(&ordem.saem);
        if let Some(b) = &self.busca {
            b.esquecer_recentes();
        }
        self.retencao.por_apagar.store(true, Ordering::Release);
    }

    /// As regras em vigor, por nome.
    pub fn regras_de_retencao(&self) -> Result<Vec<Regra>, HeraclitusError> {
        let mut regras = BTreeMap::new();
        for (lsn, e) in registos_da_retencao(&self.log)? {
            if !matches!(&e.kind, EventKind::Custom(k) if k == REGRA_KIND) {
                continue;
            }
            let r: Regra = serde_json::from_slice(&e.content).map_err(|erro| {
                HeraclitusError::Serialization(format!("regra de retenção no LSN {lsn}: {erro}"))
            })?;
            if e.attrs.contains_key("retention.removed") {
                regras.remove(&r.name);
            } else {
                regras.insert(r.name.clone(), r);
            }
        }
        Ok(regras.into_values().collect())
    }

    /// Cria a regra, ou muda a que tem o mesmo nome.
    pub fn definir_retencao(&self, quem: &str, regra: &Regra) -> Result<Lsn, HeraclitusError> {
        regra.validar()?;
        if self.log.v6_arc().is_none() {
            return Err(HeraclitusError::Config(
                "a retenção precisa do formato v6; migre a base primeiro".into(),
            ));
        }
        self.append_internal(regra.episodio(quem, false)?)
    }

    pub fn tirar_retencao(&self, quem: &str, nome: &str) -> Result<Lsn, HeraclitusError> {
        let regras = self.regras_de_retencao()?;
        let regra = regras.iter().find(|r| r.name == nome).ok_or_else(|| {
            HeraclitusError::Config(format!("não há nenhuma regra de retenção chamada '{nome}'"))
        })?;
        self.append_internal(regra.episodio(quem, true)?)
    }

    /// Aplica as regras. Com `simular` só diz o que sairia.
    ///
    /// Num cluster só o líder o faz; os outros nós aplicam as ordens dele.
    pub fn passar_retencao(&self, simular: bool) -> Result<Vec<Apanhados>, HeraclitusError> {
        self.passar_retencao_em(agora_ms(), simular)
    }

    pub(super) fn passar_retencao_em(
        &self,
        agora: u64,
        simular: bool,
    ) -> Result<Vec<Apanhados>, HeraclitusError> {
        let regras = self.regras_de_retencao()?;
        if regras.is_empty() {
            return Ok(Vec::new());
        }
        let _vez = self.retencao.vez.lock().unwrap_or_else(|e| e.into_inner());
        if self.attr_incompleto() {
            return Err(HeraclitusError::Config(
                "o índice de atributos está incompleto; a retenção não sabe o que apanha".into(),
            ));
        }
        let guardas = Guardas::ler(self, agora)?;
        let mut fora = self.retencao.fora().clone();
        let mut resultado = Vec::new();
        for r in regras {
            let antes_de = agora.saturating_sub(u64::from(r.days) * DIA_MS);
            let mut feito = Apanhados {
                rule: r.name.clone(),
                before_ms: antes_de,
                ..Default::default()
            };
            let mut ordem = Ordem {
                regra: r.name.clone(),
                antes_de_ms: antes_de,
                saem: Intervalos::default(),
            };
            let fim = self.lsn_em(antes_de);
            for lsn in self.candidatos(&r, fim)? {
                if fora.contem(lsn) {
                    continue;
                }
                // O que não se consegue ler não se sabe o que é.
                let Some((_, e)) = self.log.read(lsn)? else {
                    continue;
                };
                if e.ts_hlc >> 16 >= antes_de || nunca_sai(&e) || descartado(&e) {
                    continue;
                }
                // Um ficheiro sai inteiro ou fica inteiro. As partes são do mesmo
                // titular e anteriores ao registo dele.
                let partes = Ficheiro::ler(&e).map(|f| f.parts).unwrap_or_default();
                let mut todos: Vec<Lsn> = partes.into_iter().map(|(l, _)| l).collect();
                todos.push(lsn);
                if todos.iter().any(|l| guardas.guarda(*l, &e)) {
                    feito.kept += todos.len() as u64;
                    continue;
                }
                feito.records += todos.len() as u64;
                todos.pop();
                if !todos.is_empty() {
                    todos.sort_unstable();
                    let mut partes = Intervalos::default();
                    todos.into_iter().for_each(|l| partes.acrescentar(l));
                    ordem.saem.unir(&partes);
                }
                ordem.saem.acrescentar(lsn);
                if ordem.saem.quantos() >= POR_ORDEM {
                    fora.unir(&ordem.saem);
                    if !simular {
                        feito.orders.push(self.append_internal(ordem.episodio())?);
                    }
                    ordem.saem = Intervalos::default();
                }
            }
            if !ordem.saem.is_empty() {
                fora.unir(&ordem.saem);
                if !simular {
                    feito.orders.push(self.append_internal(ordem.episodio())?);
                }
            }
            if feito.records > 0 && !simular {
                tracing::info!(
                    regra = %feito.rule,
                    registos = feito.records,
                    guardados = feito.kept,
                    "retenção: registros descartados"
                );
            }
            resultado.push(feito);
        }
        Ok(resultado)
    }

    /// Os LSN antes de `fim` que a regra apanha, por ordem. Podem já ter saído.
    fn candidatos(&self, r: &Regra, fim: Lsn) -> Result<Vec<Lsn>, HeraclitusError> {
        // De partes só saem as que não chegaram a ser ficheiro.
        if r.kind.as_deref() == Some(PARTE_KIND) {
            return self.partes_soltas(fim);
        }
        let sem_indice = || {
            HeraclitusError::Config(format!(
                "o índice não sabe responder à regra de retenção '{}'",
                r.name
            ))
        };
        // Sem um único registo do tipo ou do atributo, o campo é desconhecido.
        let do_campo = |campo: &str, valor: &str| {
            if !self.attr.read().unwrap().conhece_campo(campo) {
                return Ok(Some(Vec::new()));
            }
            self.attr_lookup_lsns(campo, valor, Some(fim))
        };
        let por_tipo = r
            .kind
            .as_ref()
            .map(|k| do_campo("_kind", k)?.ok_or_else(sem_indice))
            .transpose()?;
        let por_atributo = r
            .attr
            .as_ref()
            .map(|(c, v)| do_campo(c, v)?.ok_or_else(sem_indice))
            .transpose()?;
        Ok(match (por_tipo, por_atributo) {
            (Some(a), Some(b)) => {
                let b: HashSet<_> = b.into_iter().collect();
                a.into_iter().filter(|l| b.contains(l)).collect()
            }
            (Some(v), None) | (None, Some(v)) => v,
            (None, None) => Vec::new(),
        })
    }

    /// Apaga do disco deste nó o que as ordens já mandaram sair. `None` se não havia
    /// nada para fazer, ou se ainda não se pode.
    pub fn apagar_descartados(&self) -> Result<Option<Descartado>, HeraclitusError> {
        if !self.retencao.por_apagar.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut largados = self.retencao.vez.lock().unwrap_or_else(|e| e.into_inner());
        let log = self.log.so_v6()?;
        self.retencao.por_apagar.store(false, Ordering::Release);
        let r = (|| {
            // As ordens têm de estar no disco antes de faltar o que elas levam.
            let fora = {
                let fora = self.retencao.fora().clone();
                self.log.flush()?;
                fora
            };
            // Os índices vão primeiro: num cluster, o log pode ter de esperar por um nó
            // parado, e cada nova tentativa não os volta a gravar.
            if *largados != fora.quantos() {
                self.tirar_dos_indices()?;
                *largados = fora.quantos();
            }
            if let Some(router) = self.replication.get() {
                if !router.pronto_a_descartar(log.head())? {
                    self.retencao.por_apagar.store(true, Ordering::Release);
                    return Ok(None);
                }
            }
            Ok(Some(log.descartar(&fora)?))
        })();
        // Suspensões levantadas, ficheiros que alguém ainda lia e erros: da próxima.
        let resta = match &r {
            Ok(Some(f)) => !f.suspensos.is_empty() || f.por_apagar > 0,
            Ok(None) => false,
            Err(_) => true,
        };
        if resta {
            self.retencao.por_apagar.store(true, Ordering::Release);
        }
        r
    }

    /// Os índices em disco também têm o conteúdo do que saiu.
    fn tirar_dos_indices(&self) -> Result<(), HeraclitusError> {
        {
            let _vez = self.vez_das_views.lock().unwrap_or_else(|e| e.into_inner());
            let obras = self.views.lock().unwrap().obras_da_retencao();
            match obras {
                Some(obras) if obras.is_empty() => {}
                Some(obras) => self.refazer_ao_lado(obras, None)?,
                None => self.views.lock().unwrap().refazer_as_marcadas(&self.log)?,
            }
        }
        self.checkpoint_views()?;
        self.checkpoint_attr()?;
        // Só agora: uma selagem começada antes da ordem já acabou.
        let sujos = self.attr.read().unwrap().por_limpar();
        sujos.correr(|velho, novo| self.attr.write().unwrap().trocar(velho, novo))?;
        Ok(())
    }
}

/// O que obriga a guardar um registo, seja qual for a regra.
struct Guardas {
    suspensoes: Vec<(Lsn, Lsn)>,
    titulares: HashSet<String>,
}

impl Guardas {
    fn ler(engine: &Engine, agora: u64) -> Result<Self, HeraclitusError> {
        let estado =
            RegulatoryState::replay(engine.log.as_ref(), engine.log.head()).map_err(|e| {
                HeraclitusError::Config(format!(
                    "retenção parada: estado regulatório inválido: {e}"
                ))
            })?;
        let segmentos = engine
            .log
            .so_v6()?
            .manifest()
            .segments_v2
            .into_iter()
            .filter(|d| d.retention.legal_hold)
            .map(|d| (d.first_lsn, d.last_lsn));
        Ok(Self {
            suspensoes: estado
                .active_holds()
                .map(|r| (r.hold.scope.lsn_start, r.hold.scope.lsn_end))
                .chain(segmentos)
                .collect(),
            titulares: engine
                .titulares_a_guardar(&estado, agora)
                .into_iter()
                .map(|(titular, _)| titular)
                .collect(),
        })
    }

    fn guarda(&self, lsn: Lsn, e: &Episode) -> bool {
        self.suspensoes
            .iter()
            .any(|(de, ate)| *de <= lsn && lsn <= *ate)
            || self.titulares.contains(&e.agent_id)
            || classe_a_guardar(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::HeraclitusConfig;
    use heraclitus_query::execute;

    fn abrir(dir: &std::path::Path) -> Engine {
        abrir_cifrada(dir, false)
    }

    fn abrir_cifrada(dir: &std::path::Path, cifrada: bool) -> Engine {
        Engine::open(&HeraclitusConfig {
            data_dir: dir.into(),
            audit_admin: true,
            encryption_at_rest: cifrada,
            ..Default::default()
        })
        .unwrap()
    }

    fn registo(kind: &str, n: u64) -> Episode {
        let mut e = Episode::new(
            format!("orgao-{}", n % 3),
            EventKind::Custom(kind.into()),
            format!("conteudo {n}").into_bytes(),
        );
        e.attrs.insert("processo".into(), format!("p-{n}"));
        e
    }

    fn regra(name: &str, kind: &str, days: u32) -> Regra {
        Regra {
            name: name.into(),
            kind: Some(kind.into()),
            attr: None,
            days,
        }
    }

    fn quantos(e: &Engine, kind: &str) -> usize {
        execute(&format!("MATCH (n:{kind}) RETURN n"), e)
            .unwrap()
            .as_array()
            .map_or(0, Vec::len)
    }

    const DEPOIS: u64 = 40 * DIA_MS;

    #[test]
    fn a_retencao_leva_so_o_que_a_regra_apanha() {
        let dir = tempfile::tempdir().unwrap();
        let e = abrir(dir.path());
        for n in 0..20 {
            e.append(registo(if n % 2 == 0 { "Sessao" } else { "Processo" }, n))
                .unwrap();
        }
        let antes = e.log.so_v6().unwrap().estado_duravel().unwrap();
        assert!(e.passar_retencao(false).unwrap().is_empty());
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 30))
            .unwrap();

        // Ainda não passou o prazo.
        assert_eq!(e.passar_retencao(false).unwrap()[0].records, 0);
        let v = e.passar_retencao_em(agora_ms() + DEPOIS, true).unwrap();
        assert_eq!((v[0].records, v[0].orders.len()), (10, 0));
        assert_eq!(quantos(&e, "Sessao"), 10);

        let v = e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert_eq!((v[0].records, v[0].orders.len()), (10, 1));
        // Deixa de se ver logo, ainda antes de sair do disco.
        assert_eq!((quantos(&e, "Sessao"), quantos(&e, "Processo")), (0, 10));
        assert!(e
            .attr_lookup_lsns("processo", "p-4", None)
            .unwrap()
            .unwrap()
            .is_empty());
        let v = e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert_eq!(v[0].records, 0);

        let feito = e.apagar_descartados().unwrap().unwrap();
        assert_eq!(feito.registos, 10);
        assert_eq!(e.apagar_descartados().unwrap(), None);
        let hash = e.graph_state_hash();
        let confere = |e: &Engine| {
            assert_eq!((quantos(e, "Sessao"), quantos(e, "Processo")), (0, 10));
            assert_eq!(quantos(e, "Discarded"), 0);
            assert_eq!(e.descartados(), 10);
            let (_, vazio) = e.log.read(4).unwrap().unwrap();
            assert!(descartado(&vazio) && vazio.content.is_empty());
            let v = execute("MATCH (n) WHERE n.processo = \"p-4\" RETURN n", e).unwrap();
            assert_eq!(v.as_array().map_or(0, Vec::len), 0);
        };
        confere(&e);
        let pacote = e.evidencia(&[4, 5]).unwrap();
        let chave = heraclitus_proof::ChavePublica::ler(&e.chave_publica().unwrap()).unwrap();
        let (_, r) = heraclitus_proof::conferir(&pacote, &chave).unwrap();
        assert_eq!(r[0].conteudo, heraclitus_proof::Conteudo::Descartado);
        assert_eq!(r[1].conteudo, heraclitus_proof::Conteudo::EmClaro);
        let agora = e.log.so_v6().unwrap().estado_duravel().unwrap();
        let prova = e
            .log
            .so_v6()
            .unwrap()
            .prova_de_consistencia(antes.tamanho, agora.tamanho)
            .unwrap();
        assert!(heraclitus_proof::arvore::verificar_consistencia(
            antes.tamanho,
            agora.tamanho,
            &antes.raiz,
            &agora.raiz,
            &prova
        ));
        drop(e);

        let e = abrir(dir.path());
        confere(&e);
        assert_eq!(e.graph_state_hash(), hash);
        drop(e);
        // E também sem os índices guardados.
        std::fs::remove_dir_all(dir.path().join("views")).unwrap();
        let e = abrir(dir.path());
        confere(&e);
        assert_eq!(e.graph_state_hash(), hash);
        assert_eq!(
            e.regras_de_retencao().unwrap(),
            [regra("sessoes", "Sessao", 30)]
        );
        e.tirar_retencao("jose", "sessoes").unwrap();
        assert!(e.regras_de_retencao().unwrap().is_empty());
        assert!(e.tirar_retencao("jose", "sessoes").is_err());
    }

    /// As views que não sabem esquecer refazem-se ao lado, com a base a funcionar.
    #[cfg(all(target_os = "linux", feature = "search"))]
    #[test]
    fn refazer_a_busca_nao_para_as_escritas() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::open(&HeraclitusConfig {
            data_dir: dir.path().into(),
            ..crate::modulos::configuracao_com_tudo()
        })
        .unwrap();
        for n in 0..40 {
            e.append(registo(if n % 2 == 0 { "Sessao" } else { "Processo" }, n))
                .unwrap();
        }
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 30))
            .unwrap();
        e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        // Quem abre um FIFO para escrever fica preso até alguém o ler.
        let preso = e.attr_dir.join("text.ckpt.tmp");
        let feito = std::process::Command::new("mkfifo").arg(&preso).status();
        assert!(feito.unwrap().success());
        std::thread::scope(|s| {
            let apagar = s.spawn(|| e.apagar_descartados());
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!apagar.is_finished(), "devia estar preso");
            let (feito, espera) = std::sync::mpsc::channel();
            let e = &e;
            let escrever = s.spawn(move || {
                (40..80).for_each(|n| assert!(e.append(registo("Processo", n)).is_ok()));
                feito.send(()).unwrap();
            });
            let a_tempo = espera.recv_timeout(std::time::Duration::from_secs(20));
            std::io::copy(
                &mut std::fs::File::open(&preso).unwrap(),
                &mut std::io::sink(),
            )
            .unwrap();
            escrever.join().unwrap();
            assert!(apagar.join().unwrap().is_err(), "o FIFO faz falhar");
            a_tempo.expect("as escritas esperaram que se refizesse a busca");
        });
        let _ = std::fs::remove_file(&preso);
        e.apagar_descartados().unwrap().unwrap();
        let confere = |e: &Engine| {
            let idx = e.busca.as_ref().unwrap().text.read().unwrap();
            let mut achados: Vec<_> = idx.search("conteudo", 200).iter().map(|h| h.lsn).collect();
            achados.sort_unstable();
            let do_tipo = |lsn: &Lsn| {
                let (_, ep) = e.log.read(*lsn).unwrap().unwrap();
                ep.content.starts_with(b"conteudo")
            };
            let lsns: Vec<_> = (0..e.log.head()).filter(do_tipo).collect();
            assert_eq!((achados.len(), achados), (60, lsns));
        };
        confere(&e);
        e.checkpoint_views().unwrap();
        drop(e);
        confere(
            &Engine::open(&HeraclitusConfig {
                data_dir: dir.path().into(),
                ..crate::modulos::configuracao_com_tudo()
            })
            .unwrap(),
        );
    }

    /// Um cluster com um nó parado: o log espera.
    struct NoParado(std::sync::Weak<Engine>);

    impl ReplRouter for NoParado {
        fn append(&self, e: Episode) -> Result<Lsn, HeraclitusError> {
            Ok(self.append_lote(vec![e], Vec::new())?.unwrap())
        }
        fn append_lote(
            &self,
            episodios: Vec<Episode>,
            _: Vec<Condicao>,
        ) -> Result<Option<Lsn>, HeraclitusError> {
            let engine = self.0.upgrade().unwrap();
            let primeiro = engine.log.head();
            for e in episodios {
                let lsn = engine.log.append_replicated(engine.log.head(), e.clone())?;
                engine.index_applied(lsn, &e);
            }
            Ok(Some(primeiro))
        }
        fn status(&self) -> serde_json::Value {
            serde_json::Value::Null
        }
        fn lidera(&self) -> bool {
            true
        }
        fn pronto_a_descartar(&self, _: Lsn) -> Result<bool, HeraclitusError> {
            Ok(false)
        }
    }

    fn com_tudo(dir: &std::path::Path) -> Engine {
        Engine::open(&HeraclitusConfig {
            data_dir: dir.into(),
            ..crate::modulos::configuracao_com_tudo()
        })
        .unwrap()
    }

    fn com_vetor(kind: &str, n: u64, conteudo: &str, x: f32) -> Episode {
        let mut r = registo(kind, n);
        r.content = conteudo.into();
        r.embedding = Some(heraclitus_core::ProductPoint {
            hyp: vec![0.1, x],
            ..Default::default()
        });
        r
    }

    /// Da ordem em diante nenhum caminho de leitura devolve o conteúdo, mesmo que o
    /// disco tenha de esperar.
    #[test]
    fn o_que_saiu_nao_se_le_por_nenhum_caminho() {
        let dir = tempfile::tempdir().unwrap();
        let e = Arc::new(com_tudo(dir.path()));
        let mut ids = Vec::new();
        for n in 0..4 {
            let r = com_vetor("Sessao", n, &format!("segredo numero{n}"), 0.1 * n as f32);
            ids.push(r.id.to_string());
            e.append(r).unwrap();
        }
        let perguntas = [
            "MATCH (n) WHERE n.lsn = 2 RETURN n".to_string(),
            format!("MATCH (n) WHERE n.id = \"{}\" RETURN n", ids[2]),
            "MATCH (n) WHERE n.agent_id = \"orgao-2\" RETURN n".to_string(),
            "RECALL(\"numero2\", 5)".to_string(),
            "NEAREST([0.1, 0.2], 5)".to_string(),
            "FUSE(\"numero2\", [0.1, 0.2], \"orgao-2\", 5)".to_string(),
        ];
        // Os caminhos por onde se lê o registo 2.
        let por_onde = || {
            let mut viram = Vec::new();
            for q in &perguntas {
                let r = format!("{:?}", execute(q, &*e).map(|v| v.to_string()));
                // O `FUSE` diz só quais, e isso já diz o que tinham dentro.
                if r.contains("segredo") || r.contains("lsn\\\":2,") {
                    viram.push(q.clone());
                }
            }
            // `HISTORY` repete o que se perguntou.
            let r = execute("HISTORY(\"p-2\", \"processo\")", &*e).unwrap();
            if !r.to_string().contains("\"total_versions\":0") {
                viram.push("HISTORY".into());
            }
            let prova = e.evidencia(&[2]).map(|p| p.to_string());
            if format!("{prova:?}").contains("record\\\":\\\"") {
                viram.push("prove".into());
            }
            #[cfg(feature = "analytics")]
            {
                let ve = |lsn, ep: &Episode| e.a_vista(lsn, ep);
                let rt = tokio::runtime::Runtime::new().unwrap();
                let a = heraclitus_analytics::LogAnalytics::from_log_visible(
                    &e.log,
                    None,
                    1000,
                    1 << 20,
                    &ve,
                );
                let r = rt.block_on(a.unwrap().sql("SELECT content FROM events"));
                if format!("{:?}", r.unwrap()).contains("segredo") {
                    viram.push("SQL".into());
                }
                let ipc =
                    heraclitus_analytics::flight::events_as_single_ipc(&e.log, None, &ve).unwrap();
                if ipc
                    .windows(8)
                    .any(|b| b == b"orgao-2\0" || b == b"orgao-2o")
                {
                    viram.push("flight".into());
                }
            }
            viram
        };
        let antes = por_onde();
        // Sem a feature `search` não há as três buscas; sem `analytics`, nem SQL nem Flight.
        let buscas = 3 * usize::from(cfg!(feature = "search"));
        let exporta = 2 * usize::from(cfg!(feature = "analytics"));
        assert_eq!(
            antes.len(),
            5 + buscas + exporta,
            "só se lia por {antes:#?}"
        );

        e.definir_retencao("jose", &regra("sessoes", "Sessao", 1))
            .unwrap();
        e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert_eq!(por_onde(), [""; 0], "depois da ordem");
        e.apagar_descartados().unwrap().unwrap();
        assert_eq!(por_onde(), [""; 0], "depois de sair do disco");
    }

    /// Um nó parado faz o log esperar, mas não os índices.
    #[test]
    fn os_indices_largam_o_conteudo_sem_esperar_pelo_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let e = Arc::new(com_tudo(dir.path()));
        for n in 0..4 {
            e.append(com_vetor("Sessao", n, "segredoso", 0.1)).unwrap();
        }
        e.checkpoint_views().unwrap();
        e.checkpoint_attr().unwrap();
        let nos_indices = || {
            let tem = |p: &std::path::Path| {
                let bytes = std::fs::read(p).unwrap();
                ["segredoso", "p-2"]
                    .iter()
                    .any(|t| bytes.windows(t.len()).any(|b| b == t.as_bytes()))
            };
            let pasta = std::fs::read_dir(&e.attr_dir).unwrap();
            let ficheiros = pasta.map(|f| f.unwrap().path()).filter(|p| p.is_file());
            ficheiros.filter(|p| tem(p)).collect::<Vec<_>>()
        };
        assert!(!nos_indices().is_empty());
        e.set_replication(Arc::new(NoParado(Arc::downgrade(&e))));
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 1))
            .unwrap();
        e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert!(e.apagar_descartados().unwrap().is_none());
        assert_eq!(nos_indices(), Vec::<std::path::PathBuf>::new());
        assert!(e.retencao.por_apagar.load(Ordering::Acquire));
        // Enquanto espera não os volta a gravar.
        assert_eq!(*e.retencao.vez.lock().unwrap(), 4);
    }

    /// Os que saíram não ocupam o lugar dos que ficaram.
    #[cfg(feature = "search")]
    #[test]
    fn a_busca_acha_o_que_ficou_atras_do_que_saiu() {
        let dir = tempfile::tempdir().unwrap();
        let e = com_tudo(dir.path());
        for n in 0..3 {
            let texto = format!("comum no meio de outras palavras {n}");
            e.append(com_vetor("Processo", n, &texto, 0.5)).unwrap();
        }
        for n in 0..300 {
            e.append(com_vetor("Sessao", n, "comum comum", 0.001 * n as f32))
                .unwrap();
        }
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 1))
            .unwrap();
        e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        // Os dois registos da própria retenção são os mais recentes, e contam.
        for q in ["RECALL(\"comum\", 5)", "NEAREST([0.1, 0.1], 3)"] {
            let r = execute(q, &e).unwrap().to_string();
            assert_eq!(r.matches("no meio de outras").count(), 3, "{q}: {r}");
        }
    }

    /// A queda entre a ordem e o disco: o arranque ainda encontra o conteúdo.
    #[test]
    fn uma_ordem_por_cumprir_cumpre_se_depois() {
        let dir = tempfile::tempdir().unwrap();
        let e = abrir(dir.path());
        for n in 0..6 {
            e.append(registo("Sessao", n)).unwrap();
        }
        e.checkpoint_attr().unwrap();
        e.checkpoint_views().unwrap();
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 1))
            .unwrap();
        e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        let hash = e.graph_state_hash();
        drop(e);
        let e = abrir(dir.path());
        assert_eq!((quantos(&e, "Sessao"), e.graph_state_hash()), (0, hash));
        assert_eq!(e.apagar_descartados().unwrap().unwrap().registos, 6);
    }

    /// Com muitos registos o índice de atributos passa para ficheiros próprios, que o
    /// checkpoint não reescreve. Numa base que cifra vão cifrados, com uma chave que
    /// continua viva: o que sai tem de sair deles também.
    #[test]
    fn os_indices_em_disco_tambem_perdem_o_que_sai() {
        perdem_o_que_sai(false);
        perdem_o_que_sai(true);
    }

    fn perdem_o_que_sai(cifrada: bool) {
        let dir = tempfile::tempdir().unwrap();
        let views = dir.path().join("views");
        let no_disco = |texto: &str| {
            use heraclitus_views::ckpt::{chave_de, SealedReader};
            use std::io::Read;
            let tem = |b: &[u8]| b.windows(texto.len()).any(|w| w == texto.as_bytes());
            std::fs::read_dir(&views)
                .unwrap()
                .map(|f| f.unwrap().path())
                .filter(|p| p.is_file())
                .any(|p| {
                    let bytes = std::fs::read(&p).unwrap();
                    let nome = p.file_name().unwrap().to_string_lossy();
                    if !cifrada || !nome.starts_with("attr_") {
                        return tem(&bytes);
                    }
                    assert!(!tem(&bytes), "{texto} em claro em {nome}");
                    let chave = chave_de(&views).unwrap();
                    let mut claro = Vec::new();
                    SealedReader::new(&bytes[..], &chave, &nome)
                        .and_then(|mut r| r.read_to_end(&mut claro))
                        .unwrap();
                    tem(&claro)
                })
        };
        let e = abrir_cifrada(dir.path(), cifrada);
        for n in 0..30 {
            e.append(registo(if n % 2 == 0 { "Sessao" } else { "Processo" }, n))
                .unwrap();
            if n % 10 == 9 {
                e.attr.write().unwrap().selar();
            }
        }
        e.append_idempotent(registo("Sessao", 30), "chave-da-sessao")
            .unwrap();
        e.attr.write().unwrap().selar();
        e.checkpoint_attr().unwrap();
        assert!(no_disco("p-24") && no_disco("p-25") && no_disco("chave-da-sessao"));
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 1))
            .unwrap();
        let v = e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert_eq!(v[0].records, 16);
        assert_eq!((quantos(&e, "Sessao"), quantos(&e, "Processo")), (0, 15));
        drop(e);

        // O arranque antes de o disco estar limpo, e depois de estar.
        let e = abrir_cifrada(dir.path(), cifrada);
        assert_eq!((quantos(&e, "Sessao"), quantos(&e, "Processo")), (0, 15));
        assert!(no_disco("p-24"));
        assert_eq!(e.apagar_descartados().unwrap().unwrap().registos, 16);
        assert!(!no_disco("p-24") && !no_disco("chave-da-sessao"));
        assert!(no_disco("p-25"));
        drop(e);
        let e = abrir_cifrada(dir.path(), cifrada);
        assert_eq!((quantos(&e, "Sessao"), quantos(&e, "Processo")), (0, 15));
        let v = execute("MATCH (n) WHERE n.processo = \"p-25\" RETURN n", &e).unwrap();
        assert_eq!(v.as_array().map_or(0, Vec::len), 1);
    }

    #[test]
    fn a_suspensao_legal_e_a_auditoria_ficam() {
        let dir = tempfile::tempdir().unwrap();
        let e = abrir(dir.path());
        for n in 0..6 {
            let mut r = registo("Sessao", n);
            if n == 5 {
                r.attrs
                    .insert("retention.class".into(), "permanent_archive".into());
            }
            e.append(r).unwrap();
        }
        let log = e.log.so_v6().unwrap();
        log.seal_active().unwrap();
        log.set_legal_hold_range(0, 5, true).unwrap();
        for n in 6..9 {
            e.append(registo("Sessao", n)).unwrap();
        }
        e.audit_admin("backup", true, "jose");
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 1))
            .unwrap();
        let v = e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert_eq!((v[0].records, v[0].kept), (3, 6));
        assert_eq!(e.apagar_descartados().unwrap().unwrap().registos, 3);
        log.set_legal_hold_range(0, 5, false).unwrap();
        let v = e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        assert_eq!((v[0].records, v[0].kept), (5, 1));
        for kind in [
            "AuditAdmin",
            "RetentionPolicy",
            "RetentionApplied",
            "LegalHold",
        ] {
            assert!(
                e.definir_retencao("jose", &regra("x", kind, 1)).is_err(),
                "{kind}"
            );
        }
        for (name, days) in [("", 1), ("com espaço", 1), ("x", 0)] {
            assert!(e
                .definir_retencao("jose", &regra(name, "Sessao", days))
                .is_err());
        }
    }

    #[test]
    fn um_cliente_nao_manda_descartar_nem_forja_uma_casca() {
        let dir = tempfile::tempdir().unwrap();
        let e = abrir(dir.path());
        e.append(registo("Sessao", 1)).unwrap();
        let ordem = Ordem {
            regra: "x".into(),
            antes_de_ms: 0,
            saem: vec![(0, 1)].try_into().unwrap(),
        };
        let mut sem_agente = ordem.episodio();
        sem_agente.agent_id = "cliente".into();
        let casca = heraclitus_log::casca::Casca {
            id: heraclitus_core::EventId::new(),
            ts_hlc: 1,
            folha: [0; 32],
        };
        for mau in [ordem.episodio(), sem_agente, casca.episodio()] {
            assert!(e.append(mau.clone()).is_err());
            assert!(e.append_idempotent(mau.clone(), "k").is_err());
            assert!(e.validar_append(&mau, "").is_err());
        }
        let gql = "CREATE (n:Discarded {__heraclitus_discarded: 'ab'}) RETURN n";
        assert!(execute(gql, &e).is_err());
        assert_eq!(e.descartados(), 0);
    }

    /// Quem segue o log vê que o registo existiu, e nunca o que dizia.
    #[tokio::test]
    async fn uma_subscricao_nao_mostra_o_que_saiu() {
        use heraclitus_proto::v1::{self as pb, heraclitus_server::Heraclitus};
        use tokio_stream::StreamExt;
        let dir = tempfile::tempdir().unwrap();
        let e = Arc::new(abrir(dir.path()));
        for n in 0..6 {
            let kind = if n % 2 == 0 { "Sessao" } else { "Processo" };
            e.append(registo(kind, n)).unwrap();
        }
        let svc = crate::grpc::Service::new(e.clone());
        let quem = crate::auth::Authenticator::from_config(&HeraclitusConfig::default())
            .unwrap()
            .resolver(None)
            .unwrap();
        let ler = || async {
            let mut r = tonic::Request::new(pb::SubscribeRequest::default());
            r.extensions_mut().insert(quem.clone());
            let fio = svc.subscribe(r).await.unwrap().into_inner();
            let v: Vec<_> = fio.take(6).collect().await;
            v.into_iter()
                .map(|m| {
                    let m = m.unwrap().episode_json;
                    serde_json::from_str::<serde_json::Value>(&m).unwrap()
                })
                .collect::<Vec<_>>()
        };
        let antes = ler().await;
        e.definir_retencao("jose", &regra("sessoes", "Sessao", 30))
            .unwrap();
        e.passar_retencao_em(agora_ms() + DEPOIS, false).unwrap();
        // O conteúdo ainda está no disco: só há a ordem. Uma prova também não o mostra.
        let prova = e.evidencia(&[0, 1]).unwrap();
        let prova: serde_json::Value = serde_json::from_str(&prova).unwrap();
        assert!(prova["records"][0]["record"].is_null());
        let ordenado = ler().await;
        for (n, (a, d)) in antes.iter().zip(&ordenado).enumerate() {
            if n % 2 == 1 {
                assert_eq!(a, d);
                continue;
            }
            assert_eq!(
                (&d["kind"], &d["content"]),
                (&"Discarded".into(), &"".into())
            );
            assert_eq!((&d["id"], &d["ts_hlc"]), (&a["id"], &a["ts_hlc"]));
        }
        e.apagar_descartados().unwrap().unwrap();
        assert_eq!(ler().await, ordenado);
        let depois = e.evidencia(&[0]).unwrap();
        let depois: serde_json::Value = serde_json::from_str(&depois).unwrap();
        assert_eq!(
            depois["records"][0]["discarded"],
            prova["records"][0]["discarded"]
        );
    }
}
