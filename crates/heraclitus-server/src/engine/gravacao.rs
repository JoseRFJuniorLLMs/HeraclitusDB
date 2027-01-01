//! Gravações que são mais do que um registo solto: vários de uma vez, com
//! condição, e o comprovante de cada uma.

use super::*;
use crate::auth::Principal;
use heraclitus_crypto::assinatura::{ChaveDeEstado, Cofre};
use heraclitus_crypto::autoria::{Autoria, ATRIBUTO_CHAVE};
use heraclitus_log::v6::{EstadoDaArvore, Provado};

/// Um registo por gravar, como o cliente o pediu.
pub struct Pedido {
    pub episodio: Episode,
    /// Chave de idempotência; vazia se não há.
    pub chave: String,
    pub condicao: Option<Condicao>,
    /// A assinatura de quem o envia.
    pub autoria: Option<Autoria>,
    /// O envio que este registo conclui. Só o põe quem já conferiu as partes.
    pub(crate) ficheiro: Option<String>,
}

impl Pedido {
    pub fn novo(episodio: Episode, chave: String, condicao: Option<Condicao>) -> Self {
        Self {
            episodio,
            chave,
            condicao,
            autoria: None,
            ficheiro: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gravado {
    pub lsn: Lsn,
    /// Já lá estava, de um envio anterior igual.
    pub repetido: bool,
    pub id: String,
}

/// Assina o estado do log e guarda a última nota, para mil comprovantes do mesmo
/// instante não custarem mil assinaturas.
pub(super) struct Notario {
    pub(super) chave: ChaveDeEstado,
    ultima: Mutex<Option<(EstadoDaArvore, u64, Arc<str>)>>,
    pub(super) testemunhado: testemunhas::Testemunhado,
}

impl Notario {
    pub(super) fn abrir(
        config: &HeraclitusConfig,
        log: &AnyLog,
    ) -> Result<Option<Self>, HeraclitusError> {
        let cofre = abrir_cofre(config)?;
        let AnyLog::V6(log) = log else {
            return Ok(None);
        };
        let dir = config.signing_dir();
        let chave = ChaveDeEstado::abrir_ou_criar_em(&dir, &nome_da_base(log), cofre.as_deref())?;
        Ok(Some(Self {
            testemunhado: testemunhas::Testemunhado::abrir(&dir, &chave),
            chave,
            ultima: Mutex::new(None),
        }))
    }

    fn assinar(&self, e: &EstadoDaArvore) -> Result<Arc<str>, HeraclitusError> {
        let agora = agora_ms();
        let mut ultima = self.ultima.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((estado, quando, nota)) = ultima.as_ref() {
            if estado == e && agora.abs_diff(*quando) < 1000 {
                return Ok(nota.clone());
            }
        }
        let nota: Arc<str> = self
            .chave
            .assinar_estado(
                e.tamanho,
                &e.raiz,
                e.base,
                &heraclitus_core::data::iso_ms_utc(agora as i64),
            )
            .map_err(|e| {
                // Os registos estão gravados: falta quem assine, e isso passa.
                HeraclitusError::NotReady(format!("o estado não pôde ser assinado: {e}"))
            })?
            .into();
        *ultima = Some((*e, agora, nota.clone()));
        Ok(nota)
    }
}

/// O HSM da configuração. Pedi-lo a um programa que não o traz impede o arranque:
/// assinar com um ficheiro calado seria pior.
#[cfg(feature = "hsm")]
fn abrir_cofre(config: &HeraclitusConfig) -> Result<Option<Box<dyn Cofre>>, HeraclitusError> {
    let Some(c) = &config.signing_hsm else {
        return Ok(None);
    };
    let h = heraclitus_hsm::Acesso::com_pin_em(&c.module, &c.token, &c.pin_file)
        .and_then(heraclitus_hsm::Hsm::abrir)
        .map_err(|e| HeraclitusError::Config(format!("signing_hsm: {e}")))?;
    Ok(Some(Box::new(h)))
}
#[cfg(not(feature = "hsm"))]
fn abrir_cofre(config: &HeraclitusConfig) -> Result<Option<Box<dyn Cofre>>, HeraclitusError> {
    if config.signing_hsm.is_none() {
        return Ok(None);
    }
    Err(HeraclitusError::Config(
        "signing_hsm está configurado, mas esta edição do servidor não fala com um HSM; use a \
         completa (cargo build --features full, ou a imagem -full)"
            .into(),
    ))
}

/// O nome que entra em tudo o que esta base assina.
pub fn nome_da_base(log: &heraclitus_log::v6::V6Log) -> String {
    let id: String = log
        .manifest()
        .storage_namespace_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("heraclitusdb/{id}")
}

fn agora_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn b64(b: &[u8]) -> String {
    heraclitus_crypto::assinatura::base64(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// "Grava só se esta chave de idempotência ainda não gravou nada."
///
/// Com réplicas o líder não chega para o decidir: quem acabou de ser eleito pode
/// ainda não ter aplicado a gravação que o cliente está a repetir, e uma que
/// passou do prazo pode ser aplicada depois. Decide-se ao aplicar, em cada nó.
pub(super) fn chave_por_usar(chave: &str) -> Condicao {
    Condicao {
        atributo: IDEMPOTENCY_KEY_ATTR.into(),
        valor: chave.into(),
        ultimo: None,
        alcance: Vec::new(),
    }
}

/// Atributo sintético da condição de dedupe por id do episódio: não é um
/// atributo gravado, avalia-se pelo índice de grafo (id → LSN).
pub(crate) const EPISODE_ID_ATTR: &str = "_episode_id";

/// "Grava só se este episódio ainda não gravou nada." É o que torna um
/// retry depois de um timeout ambíguo seguro mesmo sem chave de
/// idempotência do cliente: o mesmo episódio, repetido, é recusado no
/// apply em todos os nós (auditoria recursiva 2027-01-01, #8).
#[cfg(feature = "replication")]
pub(crate) fn episodio_por_gravar(id: &heraclitus_core::EventId) -> Condicao {
    Condicao {
        atributo: EPISODE_ID_ATTR.into(),
        valor: id.to_string(),
        ultimo: None,
        alcance: Vec::new(),
    }
}

impl Engine {
    /// Uma condição que o índice sabe avaliar. Confere-se ao receber o pedido: com
    /// réplicas, um erro ao aplicar não recusava o pedido, parava todos os nós.
    fn validar_condicao(c: &Condicao) -> Result<(), HeraclitusError> {
        if c.atributo.is_empty()
            || c.valor != c.valor.trim()
            || c.valor.is_empty()
            || !heraclitus_index_attr::valor_indexavel(&c.valor)
        {
            return Err(HeraclitusError::Query(format!(
                "não é possível pôr uma condição em {} = '{}': o valor tem de ser um \
                 identificador que o índice guarde",
                c.atributo, c.valor
            )));
        }
        Ok(())
    }

    /// O LSN onde este episódio já gravou, se gravou (índice de grafo).
    pub(crate) fn lsn_do_episodio(&self, id: &heraclitus_core::EventId) -> Option<Lsn> {
        self.graph
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lsn_of(id)
    }

    /// O LSN da última versão que conta para `c`, ou `None` se não há nenhuma.
    pub(crate) fn ultima_versao(&self, c: &Condicao) -> Result<Option<Lsn>, HeraclitusError> {
        if c.atributo == EPISODE_ID_ATTR {
            // Dedupe por id: quem responde é o grafo, não o índice de
            // atributos. Um id ilegível nunca gravou.
            return Ok(c
                .valor
                .parse::<heraclitus_core::EventId>()
                .ok()
                .and_then(|id| self.lsn_do_episodio(&id))
                // O grafo de cada nó só perde o que a retenção levou quando o nó limpa
                // o disco. A resposta tem de ser a mesma em todos, logo à ordem.
                .filter(|lsn| !self.descartado(*lsn)));
        }
        if self.attr_incompleto() {
            return Err(HeraclitusError::NotReady(
                "este servidor arrancou sem índices e não consegue avaliar condições".into(),
            ));
        }
        let lsns = self.no_indice(|i| i.lookup(&c.atributo, &c.valor).to_vec())?;
        for lsn in lsns.into_iter().rev() {
            // Sem alcance conta qualquer um, e não é preciso lê-lo.
            let conta =
                c.alcance.is_empty() || self.log.read(lsn)?.is_some_and(|(_, e)| c.conta(&e));
            if conta {
                return Ok(Some(lsn));
            }
        }
        Ok(None)
    }

    /// Grava todos os pedidos, seguidos, ou nenhum. As condições avaliam-se antes
    /// do primeiro, sem que outra gravação se possa meter no meio.
    ///
    /// Um lote reenviado com as mesmas chaves devolve o original. Se só parte dele
    /// já existe, não é o mesmo lote e é recusado.
    pub fn gravar_junto(
        &self,
        principal: &Principal,
        pedidos: Vec<Pedido>,
    ) -> Result<Vec<Gravado>, HeraclitusError> {
        self.verificar_teto_de_memoria()?;
        self.log.so_v6()?;
        if self.log_only {
            return Err(HeraclitusError::Config(
                "gravações com condição ou em lote não são permitidas em HERACLITUS_LOG_ONLY"
                    .into(),
            ));
        }
        let mut episodios = Vec::with_capacity(pedidos.len());
        let mut chaves = Vec::with_capacity(pedidos.len());
        let mut autorias = Vec::with_capacity(pedidos.len());
        let mut condicoes = Vec::new();
        for mut p in pedidos {
            self.validar_pedido(&p)?;
            let propria = principal.autorizar_escrita(self, &p.episodio, &p.chave)?;
            chaves.push(match &p.autoria {
                Some(a) => self.marcar_autor(&mut p.episodio, a),
                None => propria,
            });
            if let Some(envio) = p.ficheiro {
                p.episodio.attrs.insert(FICHEIRO_ATTR.into(), envio);
            }
            episodios.push(p.episodio);
            autorias.push(p.autoria);
            if let Some(c) = p.condicao {
                Self::validar_condicao(&c)?;
                condicoes.push(Condicao {
                    alcance: principal.scopes.to_vec(),
                    ..c
                });
            }
        }
        self.gravar_episodios(episodios, chaves, condicoes, |episodios| {
            episodios
                .iter_mut()
                .zip(&autorias)
                .filter_map(|(e, a)| Some(self.conferir_autoria(e, a.as_ref()?)))
                .collect()
        })
    }

    /// O resto de [`Engine::gravar_junto`]. `conferir` corre quando já se sabe que
    /// o lote não é uma repetição, e pode juntar condições.
    pub(super) fn gravar_episodios(
        &self,
        mut episodios: Vec<Episode>,
        chaves: Vec<String>,
        mut condicoes: Vec<Condicao>,
        conferir: impl FnOnce(&mut [Episode]) -> Result<Vec<Condicao>, HeraclitusError>,
    ) -> Result<Vec<Gravado>, HeraclitusError> {
        let mut distintas = std::collections::HashSet::new();
        if let Some(k) = chaves
            .iter()
            .find(|k| !k.is_empty() && !distintas.insert(k.as_str()))
        {
            return Err(HeraclitusError::Query(format!(
                "a chave de idempotência {k} repete-se neste lote"
            )));
        }
        // Por ordem de endereço, para dois lotes com as mesmas chaves não ficarem
        // cada um à espera do outro.
        let mut trancas: Vec<_> = chaves
            .iter()
            .filter(|k| !k.is_empty())
            .map(|k| self.idempotency_shard(k))
            .collect();
        trancas.sort_by_key(|m| *m as *const _ as usize);
        trancas.dedup_by_key(|m| *m as *const _ as usize);
        let _trancas: Vec<_> = trancas
            .into_iter()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
            .collect();

        if let Some(repetidos) = self.lote_ja_gravado(&episodios, &chaves)? {
            return Ok(repetidos);
        }
        condicoes.extend(conferir(&mut episodios)?);
        let originais = self.replication.get().map(|_| episodios.clone());
        for (e, k) in episodios.iter_mut().zip(&chaves) {
            if !k.is_empty() {
                marcar_com_chave(e, k)?;
            }
        }
        let ids: Vec<String> = episodios.iter().map(|e| e.id.to_string()).collect();
        let primeiro = match self.replication.get() {
            // Com réplicas quem avalia é cada nó, ao aplicar: é aí que a ordem
            // está decidida.
            Some(router) => {
                let todas = chaves
                    .iter()
                    .filter(|k| !k.is_empty())
                    .map(|k| chave_por_usar(k))
                    .chain(condicoes.iter().cloned())
                    .collect();
                match router.append_lote(episodios, todas)? {
                    Some(lsn) => lsn,
                    None => {
                        return match self
                            .lote_ja_gravado(&originais.unwrap_or_default(), &chaves)?
                        {
                            Some(repetidos) => Ok(repetidos),
                            None => Err(self.condicao_falhada(&condicoes)?),
                        }
                    }
                }
            }
            None => {
                // O lado exclusivo da tranca por onde passam todas as gravações:
                // o índice está em dia com o log e fica assim até gravarmos.
                let sozinho = self.index_gate.write().unwrap_or_else(|e| e.into_inner());
                for c in &condicoes {
                    if self.ultima_versao(c)? != c.ultimo {
                        return Err(self.condicao_falhada(&condicoes)?);
                    }
                }
                let gravados = self.log.so_v6()?.append_lote_por_confirmar(episodios)?;
                let lsns: Vec<Lsn> = gravados
                    .into_iter()
                    .map(|(lsn, e)| {
                        self.index_applied_shared(lsn, e);
                        lsn
                    })
                    .collect();
                drop(sozinho);
                let (Some(&primeiro), Some(&ultimo)) = (lsns.first(), lsns.last()) else {
                    return Ok(Vec::new());
                };
                self.log.confirmar(ultimo)?;
                primeiro
            }
        };
        Ok((primeiro..)
            .zip(ids)
            .map(|(lsn, id)| Gravado {
                lsn,
                repetido: false,
                id,
            })
            .collect())
    }

    /// O que este lote já gravou, se todas as chaves dele já existem. Só parte
    /// delas é outro lote.
    fn lote_ja_gravado(
        &self,
        episodios: &[Episode],
        chaves: &[String],
    ) -> Result<Option<Vec<Gravado>>, HeraclitusError> {
        let mut repetidos = Vec::new();
        for (e, k) in episodios.iter().zip(chaves).filter(|(_, k)| !k.is_empty()) {
            repetidos.extend(self.ja_gravado(e, k)?);
        }
        if repetidos.is_empty() {
            return Ok(None);
        }
        if repetidos.len() != episodios.len() {
            return Err(HeraclitusError::Query(format!(
                "{} dos {} registros deste lote já foram gravados por outro pedido",
                repetidos.len(),
                episodios.len()
            )));
        }
        Ok(Some(
            repetidos
                .into_iter()
                .map(|(lsn, id)| Gravado {
                    lsn,
                    repetido: true,
                    id,
                })
                .collect(),
        ))
    }

    fn condicao_falhada(&self, condicoes: &[Condicao]) -> Result<HeraclitusError, HeraclitusError> {
        for c in condicoes {
            let ultimo = self.ultima_versao(c)?;
            if ultimo != c.ultimo && c.atributo == ATRIBUTO_CHAVE {
                return Ok(HeraclitusError::NotReady(format!(
                    "a chave de {} mudou durante a gravação; tente outra vez",
                    c.valor
                )));
            }
            if ultimo != c.ultimo {
                return Ok(HeraclitusError::ConditionFailed {
                    atributo: c.atributo.clone(),
                    valor: c.valor.clone(),
                    ultimo,
                });
            }
        }
        // Entre a recusa e esta leitura voltou a verificar-se: vale tentar outra vez.
        Ok(HeraclitusError::NotReady(
            "a condição não se verificava quando a gravação foi aplicada; tente outra vez".into(),
        ))
    }

    /// Grava um pedido: solto se não tem condição nem assinatura, exclusivo se tem.
    pub fn gravar(&self, principal: &Principal, p: Pedido) -> Result<Gravado, HeraclitusError> {
        if p.condicao.is_none() && p.autoria.is_none() {
            self.exigir_autoria(&p.episodio.kind)?;
            return self
                .append_de_com(principal, p.episodio, &p.chave, p.ficheiro)
                .map(|(lsn, repetido, id)| Gravado { lsn, repetido, id });
        }
        let chave = p.chave.clone();
        self.gravar_junto(principal, vec![p])
            .map_err(|e| match e {
                // A do pedido, e não a que sai do alcance ou do autor.
                HeraclitusError::IdempotencyConflict { .. } => {
                    HeraclitusError::IdempotencyConflict { key: chave }
                }
                e => e,
            })?
            .pop()
            .ok_or_else(|| HeraclitusError::StorageEngine("gravação sem registro".into()))
    }

    pub(super) fn notario(&self) -> Result<&Notario, HeraclitusError> {
        self.notario.as_ref().ok_or_else(|| {
            HeraclitusError::Config(
                "this operation needs storage_format v6; migrate the database first".into(),
            )
        })
    }

    /// A chave pública com que se conferem os estados desta base.
    pub fn chave_publica(&self) -> Result<String, HeraclitusError> {
        Ok(self.notario()?.chave.publica())
    }

    /// Um pacote de evidência com estes registos, provados contra o estado de
    /// agora. É o formato que o `heraclitus-verify` lê.
    pub fn evidencia(&self, lsns: &[Lsn]) -> Result<String, HeraclitusError> {
        let notario = self.notario()?;
        let log = self.log.so_v6()?;
        let lsns = self.com_declaracoes(lsns, Lsn::MAX)?;
        let Some(ultimo) = lsns.iter().max() else {
            return Err(HeraclitusError::Query("nenhum registro pedido".into()));
        };
        log.persistir_ate(*ultimo)?;
        let estado = log.estado_duravel()?;
        self.pacote(&lsns, &estado, &notario.assinar(&estado)?)
    }

    /// O pacote com estes registos, provados contra `estado`, que é o de `nota`.
    pub(super) fn pacote(
        &self,
        lsns: &[Lsn],
        estado: &EstadoDaArvore,
        nota: &str,
    ) -> Result<String, HeraclitusError> {
        let registos: Vec<_> = self
            .log
            .so_v6()?
            .provar(lsns, estado)?
            .into_iter()
            .map(|Provado { registo, caminho }| {
                let mut r = serde_json::json!({
                    "path": caminho.iter().map(|h| hex(h)).collect::<Vec<_>>(),
                });
                // O que a retenção mandou sair não sai por aqui, mesmo que o disco ainda
                // o tenha.
                let saiu = self.descartado(registo.lsn);
                match registo.descartado.or_else(|| saiu.then(|| registo.folha())) {
                    Some(folha) => {
                        r["discarded"] = serde_json::json!({
                            "lsn": registo.lsn,
                            "record_hash": hex(&folha),
                        });
                    }
                    None => r["record"] = b64(&registo.canonico).into(),
                }
                if let Some(a) = registo.abertura.filter(|_| !saiu) {
                    r["opening"] = serde_json::json!({
                        "salt": hex(&a.sal),
                        "record": b64(&a.canonico),
                    });
                }
                r
            })
            .collect();
        Ok(serde_json::json!({
            "format": "heraclitusdb/evidence/v1",
            "state": nota,
            "records": registos,
        })
        .to_string())
    }

    /// O estado assinado de agora e a prova de que continua o que tinha
    /// `conhecido` registos.
    ///
    /// Pedido um estado maior do que o actual, devolve o actual tal como é: quem
    /// pediu tem na mão a prova de que o log encolheu.
    pub fn estado_assinado(&self, conhecido: Lsn) -> Result<String, HeraclitusError> {
        let notario = self.notario()?;
        let log = self.log.so_v6()?;
        log.flush()?;
        let estado = log.estado_duravel()?;
        self.continuacao(conhecido, &estado, &notario.assinar(&estado)?)
    }

    pub(super) fn continuacao(
        &self,
        conhecido: Lsn,
        estado: &EstadoDaArvore,
        nota: &str,
    ) -> Result<String, HeraclitusError> {
        let prova = if conhecido <= estado.tamanho {
            self.log
                .so_v6()?
                .prova_de_consistencia(conhecido, estado.tamanho)?
        } else {
            Vec::new()
        };
        Ok(serde_json::json!({
            "format": "heraclitusdb/consistency/v1",
            "from_size": conhecido,
            "state": nota,
            "proof": prova.iter().map(|h| hex(h)).collect::<Vec<_>>(),
            "key_rotations": self.notario()?.chave.trocas(),
        })
        .to_string())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::sync::Weak;

    /// O consenso de um líder acabado de eleger: entre o pedido entrar e ser
    /// aplicado, aplica-se o que o líder anterior já tinha comitado.
    pub(in crate::engine) struct LiderNovo {
        pub engine: Weak<Engine>,
        pub por_aplicar: Mutex<Vec<Episode>>,
    }

    impl ReplRouter for LiderNovo {
        fn append(&self, e: Episode) -> Result<Lsn, HeraclitusError> {
            Ok(self.append_lote(vec![e], Vec::new())?.unwrap())
        }
        fn append_lote(
            &self,
            episodios: Vec<Episode>,
            condicoes: Vec<Condicao>,
        ) -> Result<Option<Lsn>, HeraclitusError> {
            let engine = self.engine.upgrade().unwrap();
            let aplicar = |e: Episode| {
                let lsn = engine.log.append_replicated(engine.log.head(), e.clone());
                engine.index_applied(*lsn.as_ref().unwrap(), &e);
                lsn
            };
            for e in self.por_aplicar.lock().unwrap().drain(..) {
                aplicar(e)?;
            }
            for c in &condicoes {
                if engine.ultima_versao(c)? != c.ultimo {
                    return Ok(None);
                }
            }
            let primeiro = engine.log.head();
            for e in episodios {
                aplicar(e)?;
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
            Ok(true)
        }
    }

    #[test]
    fn a_repeticao_num_lider_novo_nao_grava_duas_vezes() {
        let dir = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: dir.path().into(),
            ..Default::default()
        };
        let engine = Arc::new(Engine::open(&config).unwrap());
        let quem = crate::auth::Authenticator::from_config(&config)
            .unwrap()
            .resolver(None)
            .unwrap();
        let e = |texto: &str| Episode::new("a", EventKind::Observation, texto.into());
        let gravado_antes = |texto: &str, chave: &str| {
            let mut e = e(texto);
            marcar_com_chave(&mut e, chave).unwrap();
            e
        };
        let consenso = Arc::new(LiderNovo {
            engine: Arc::downgrade(&engine),
            por_aplicar: Mutex::default(),
        });
        engine.set_replication(consenso.clone());
        let antes = |v: Vec<Episode>| *consenso.por_aplicar.lock().unwrap() = v;

        antes(vec![gravado_antes("um", "k1")]);
        let (lsn, repetido, _) = engine.append_de(&quem, e("um"), "k1").unwrap();
        assert_eq!((lsn, repetido, engine.log.head()), (0, true, 1));

        antes(vec![gravado_antes("dois", "k2")]);
        let r = engine.append_de(&quem, e("outra coisa"), "k2");
        assert!(
            matches!(r, Err(HeraclitusError::IdempotencyConflict { .. })),
            "{r:?}"
        );
        assert_eq!(engine.log.head(), 2);

        let lote = |chaves: [&str; 2]| chaves.map(|k| Pedido::novo(e(k), k.into(), None)).into();
        antes(vec![gravado_antes("k3", "k3"), gravado_antes("k4", "k4")]);
        let r = engine.gravar_junto(&quem, lote(["k3", "k4"])).unwrap();
        assert!(r.iter().all(|g| g.repetido), "{r:?}");
        assert_eq!((r[0].lsn, r[1].lsn, engine.log.head()), (2, 3, 4));

        engine
            .gravar_junto(&quem, lote(["k5", "k5"]))
            .expect_err("a mesma chave duas vezes no lote");
        assert!(!engine.append_de(&quem, e("cinco"), "k5").unwrap().1);
        assert_eq!(engine.log.head(), 5);
    }
}
