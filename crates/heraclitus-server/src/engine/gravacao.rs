//! Gravações que são mais do que um registo solto: vários de uma vez, com
//! condição, e o comprovante de cada uma.

use super::*;
use crate::auth::Principal;
use heraclitus_crypto::assinatura::ChaveDeEstado;
use heraclitus_log::v6::{EstadoDaArvore, Provado};

/// Um registo por gravar, como o cliente o pediu.
pub struct Pedido {
    pub episodio: Episode,
    /// Chave de idempotência; vazia se não há.
    pub chave: String,
    pub condicao: Option<Condicao>,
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
    chave: ChaveDeEstado,
    ultima: Mutex<Option<(EstadoDaArvore, u64, Arc<str>)>>,
}

impl Notario {
    pub(super) fn abrir(
        dir: &std::path::Path,
        log: &AnyLog,
    ) -> Result<Option<Self>, HeraclitusError> {
        let AnyLog::V6(log) = log else {
            return Ok(None);
        };
        Ok(Some(Self {
            chave: ChaveDeEstado::abrir_ou_criar(dir, &nome_da_base(log))?,
            ultima: Mutex::new(None),
        }))
    }

    fn assinar(&self, e: &EstadoDaArvore) -> Arc<str> {
        let agora = agora_ms();
        let mut ultima = self.ultima.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((estado, quando, nota)) = ultima.as_ref() {
            if estado == e && agora.abs_diff(*quando) < 1000 {
                return nota.clone();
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
            .into();
        *ultima = Some((*e, agora, nota.clone()));
        nota
    }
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

impl Engine {
    /// O LSN da última versão que conta para `c`, ou `None` se não há nenhuma.
    pub(crate) fn ultima_versao(&self, c: &Condicao) -> Result<Option<Lsn>, HeraclitusError> {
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
        if self.attr_incompleto() {
            return Err(HeraclitusError::NotReady(
                "este servidor arrancou sem índices e não consegue avaliar condições".into(),
            ));
        }
        let lsns = self
            .attr
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(&c.atributo, &c.valor)
            .to_vec();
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
        let mut condicoes = Vec::new();
        for p in pedidos {
            self.validar_append(&p.episodio, &p.chave)?;
            chaves.push(principal.autorizar_escrita(self, &p.episodio, &p.chave)?);
            episodios.push(p.episodio);
            condicoes.extend(p.condicao.map(|c| Condicao {
                alcance: principal.scopes.to_vec(),
                ..c
            }));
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

        let mut repetidos = Vec::new();
        for (e, k) in episodios.iter().zip(&chaves).filter(|(_, k)| !k.is_empty()) {
            repetidos.extend(self.ja_gravado(e, k)?);
        }
        if !repetidos.is_empty() {
            if repetidos.len() != episodios.len() {
                return Err(HeraclitusError::Query(format!(
                    "{} dos {} registos deste lote já foram gravados por outro pedido",
                    repetidos.len(),
                    episodios.len()
                )));
            }
            return Ok(repetidos
                .into_iter()
                .map(|(lsn, id)| Gravado {
                    lsn,
                    repetido: true,
                    id,
                })
                .collect());
        }
        for (e, k) in episodios.iter_mut().zip(&chaves) {
            if !k.is_empty() {
                marcar_com_chave(e, k)?;
            }
        }
        let ids: Vec<String> = episodios.iter().map(|e| e.id.to_string()).collect();
        let primeiro = match self.replication.get() {
            // Com réplicas quem avalia é cada nó, ao aplicar: é aí que a ordem
            // está decidida.
            Some(router) => match router.append_lote(episodios, condicoes.clone())? {
                Some(lsn) => lsn,
                None => return Err(self.condicao_falhada(&condicoes)?),
            },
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

    fn condicao_falhada(&self, condicoes: &[Condicao]) -> Result<HeraclitusError, HeraclitusError> {
        for c in condicoes {
            let ultimo = self.ultima_versao(c)?;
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

    /// Grava um pedido: solto se não tem condição, exclusivo se tem.
    pub fn gravar(&self, principal: &Principal, p: Pedido) -> Result<Gravado, HeraclitusError> {
        if p.condicao.is_none() {
            return self
                .append_de(principal, p.episodio, &p.chave)
                .map(|(lsn, repetido, id)| Gravado { lsn, repetido, id });
        }
        self.gravar_junto(principal, vec![p])?
            .pop()
            .ok_or_else(|| HeraclitusError::StorageEngine("gravação sem registo".into()))
    }

    fn notario(&self) -> Result<&Notario, HeraclitusError> {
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
        let Some(ultimo) = lsns.iter().max() else {
            return Err(HeraclitusError::Query("nenhum registo pedido".into()));
        };
        log.persistir_ate(*ultimo)?;
        let estado = log.estado_duravel()?;
        let registos: Vec<_> = log
            .provar(lsns, &estado)?
            .into_iter()
            .map(|Provado { registo, caminho }| {
                let mut r = serde_json::json!({
                    "record": b64(&registo.canonico),
                    "path": caminho.iter().map(|h| hex(h)).collect::<Vec<_>>(),
                });
                if let Some(a) = registo.abertura {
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
            "state": &*notario.assinar(&estado),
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
        let prova = if conhecido <= estado.tamanho {
            log.prova_de_consistencia(conhecido, estado.tamanho)?
        } else {
            Vec::new()
        };
        Ok(serde_json::json!({
            "format": "heraclitusdb/consistency/v1",
            "from_size": conhecido,
            "state": &*notario.assinar(&estado),
            "proof": prova.iter().map(|h| hex(h)).collect::<Vec<_>>(),
            "key_rotations": notario.chave.trocas(),
        })
        .to_string())
    }
}
