//! Registos assinados por quem os envia. Desligado sem `[authors]`.
//!
//! As chaves dos autores vivem no log, em declarações assinadas, e não há outra
//! lista. Um registo assinado grava-se com a condição de a última declaração do
//! autor ainda ser a que lhe dá a chave: um cancelamento e uma gravação ao mesmo
//! tempo ficam sempre numa ordem que se consegue conferir. Ver
//! `docs/md/ASSINATURA_DE_AUTORIA.md`.

use super::gravacao::{nome_da_base, Gravado, Pedido};
use super::*;
use heraclitus_core::data::iso_ms_utc;
use heraclitus_crypto::assinatura::{Papel, Publica};
pub(super) use heraclitus_crypto::autoria::ATRIBUTO_PROVA;
use heraclitus_crypto::autoria::{
    validar_nome, Acto, Autoria, Declaracao, Envio, AGENTE_DECLARACAO, ATRIBUTO_AUTOR,
    ATRIBUTO_CHAVE, TIPO_DECLARACAO,
};

/// Quanto o relógio do autor pode estar adiantado.
const ADIANTADO_MS: u64 = 5 * 60 * 1000;

pub(super) struct Autores {
    base: String,
    registadores: Vec<Publica>,
    exigidos: Vec<String>,
}

pub(super) const RESERVADO: &str =
    "o kind AuthorKey e o agente heraclitus-authors são reservados às chaves dos autores";

pub(super) fn is_author_reserved(e: &Episode) -> bool {
    e.agent_id == AGENTE_DECLARACAO
        || matches!(&e.kind, EventKind::Custom(k) if k == TIPO_DECLARACAO)
}

/// A chave de idempotência de um envio assinado. É do autor e não da credencial:
/// reenviado por outra, o mesmo envio continua a ser o mesmo.
fn chave_do_envio(a: &Autoria) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"heraclitus:idempotencia:autor:v1");
    h.update(&(a.autor.len() as u64).to_le_bytes());
    h.update(a.autor.as_bytes());
    h.update(a.envio.as_bytes());
    format!("aut-{}", h.finalize().to_hex())
}

impl Autores {
    pub(super) fn abrir(
        config: &HeraclitusConfig,
        log: &AnyLog,
    ) -> Result<Option<Self>, HeraclitusError> {
        let Some(c) = &config.authors else {
            return Ok(None);
        };
        let mau = |m: String| HeraclitusError::Config(format!("authors: {m}"));
        let AnyLog::V6(log) = log else {
            return Err(mau("precisa do storage_format v6; migre a base".into()));
        };
        if c.registrars.is_empty() {
            return Err(mau("falta a chave de quem inscreve, em registrars".into()));
        }
        let base = match &c.database {
            Some(b) if b.is_empty() || b.contains(char::is_whitespace) => {
                return Err(mau("database não pode ter espaços".into()))
            }
            Some(b) => b.clone(),
            None if config.replication.is_some() => {
                return Err(mau(
                    "num cluster é preciso database, igual em todos os servidores".into(),
                ))
            }
            None => nome_da_base(log),
        };
        let registadores = c
            .registrars
            .iter()
            .map(|k| Publica::ler(k, Papel::Nota).map_err(|e| mau(e.to_string())))
            .collect::<Result<_, _>>()?;
        Ok(Some(Self {
            base,
            registadores,
            exigidos: c.require.clone(),
        }))
    }
}

impl Engine {
    fn autores(&self) -> Result<&Autores, HeraclitusError> {
        self.autores.as_ref().ok_or_else(|| {
            HeraclitusError::Query(
                "este servidor não aceita registros assinados por quem os envia; ver [authors] na \
                 configuração"
                    .into(),
            )
        })
    }

    /// Recusa um registo sem assinatura de um tipo que só entra assinado.
    pub(super) fn exigir_autoria(&self, kind: &EventKind) -> Result<(), HeraclitusError> {
        let Some(a) = &self.autores else {
            return Ok(());
        };
        if a.exigidos.is_empty() {
            return Ok(());
        }
        let tipo = kind.label();
        if a.exigidos.iter().any(|t| t == "*" || *t == tipo) {
            return Err(HeraclitusError::Forbidden(format!(
                "um registro do tipo {tipo} só entra assinado por quem o envia"
            )));
        }
        Ok(())
    }

    /// O que se pode recusar num pedido antes de gravar seja o que for.
    pub fn validar_pedido(&self, p: &Pedido) -> Result<(), HeraclitusError> {
        self.validar_append(&p.episodio, &p.chave)?;
        let Some(a) = &p.autoria else {
            return self.exigir_autoria(&p.episodio.kind);
        };
        self.autores()?;
        validar_nome(&a.autor).map_err(|e| HeraclitusError::Query(e.to_string()))?;
        if a.envio.is_empty() {
            return Err(HeraclitusError::Query(
                "um registro assinado precisa de idempotency_key: faz parte do que se assina"
                    .into(),
            ));
        }
        if a.hora > agora().saturating_add(ADIANTADO_MS) {
            return Err(HeraclitusError::Query(format!(
                "a hora da assinatura, {}, está no futuro; acerte o relógio de quem assina",
                iso(a.hora)
            )));
        }
        Ok(())
    }

    /// Põe o nome do autor no registo e devolve a chave de idempotência dele. A
    /// assinatura só se confere depois de se saber que não é uma repetição.
    pub(super) fn marcar_autor(&self, e: &mut Episode, a: &Autoria) -> String {
        e.attrs.insert(ATRIBUTO_AUTOR.into(), a.autor.clone());
        chave_do_envio(a)
    }

    /// Confere a assinatura contra a chave ativa do autor e junta-a ao registo.
    /// Devolve o que tem de continuar a ser verdade quando se gravar.
    pub(super) fn conferir_autoria(
        &self,
        e: &mut Episode,
        a: &Autoria,
    ) -> Result<Condicao, HeraclitusError> {
        let autores = self.autores()?;
        let ultima = self.ultima_declaracao(&a.autor)?;
        let Some((lsn, chave)) = ultima
            .as_ref()
            .and_then(|(lsn, d)| Some((*lsn, d.activa()?)))
        else {
            return Err(HeraclitusError::Forbidden(match ultima {
                None => format!("não há nenhum autor inscrito com o nome {}", a.autor),
                Some((lsn, _)) => format!("a chave de {} foi cancelada no LSN {lsn}", a.autor),
            }));
        };
        if !a.conferir(&autores.base, &Envio::de(e), chave) {
            return Err(HeraclitusError::Forbidden(format!(
                "a assinatura não é da chave ativa de {}, a {}, sobre este registro na base {}",
                a.autor,
                chave.identificacao(),
                autores.base
            )));
        }
        e.attrs.insert(ATRIBUTO_PROVA.into(), a.prova(lsn));
        Ok(ainda_e_a_ultima(&a.autor, Some(lsn)))
    }

    /// Os LSN de todas as declarações de um autor, por ordem.
    fn declaracoes_de(&self, autor: &str) -> Result<Vec<Lsn>, HeraclitusError> {
        if self.attr_incompleto() {
            return Err(HeraclitusError::NotReady(
                "este servidor arrancou sem índices e não sabe que chaves tem cada autor".into(),
            ));
        }
        // Uma declaração que não se lesse podia ser o cancelamento da chave.
        self.no_indice(|i| i.lookup(ATRIBUTO_CHAVE, autor).to_vec())
    }

    fn ler_declaracao(&self, lsn: Lsn) -> Result<(Episode, Declaracao, String), HeraclitusError> {
        let estragada = |detail: String| HeraclitusError::Corruption {
            context: "author keys".into(),
            detail: format!("LSN {lsn}: {detail}"),
        };
        let (_, e) = self
            .log
            .read(lsn)?
            .ok_or_else(|| estragada("não existe".into()))?;
        let nota = String::from_utf8(e.content.clone()).map_err(|e| estragada(e.to_string()))?;
        let d = Declaracao::ler(&nota)
            .map_err(|e| estragada(e.to_string()))?
            .0;
        Ok((e, d, nota))
    }

    fn ultima_declaracao(&self, autor: &str) -> Result<Option<(Lsn, Declaracao)>, HeraclitusError> {
        self.declaracoes_de(autor)?
            .last()
            .map(|&lsn| Ok((lsn, self.ler_declaracao(lsn)?.1)))
            .transpose()
    }

    /// Grava uma mudança na chave de um autor. A autoridade está nas assinaturas da
    /// nota, e não na credencial de quem a entrega.
    pub fn declarar_chave(
        &self,
        principal: &crate::auth::Principal,
        nota: &str,
    ) -> Result<Gravado, HeraclitusError> {
        let autores = self.autores()?;
        let recusa = |m: String| HeraclitusError::Forbidden(m);
        if nota.len() > 4096 {
            return Err(recusa("a declaração é grande demais".into()));
        }
        let d = Declaracao::conferir(nota, &autores.base, &autores.registadores)
            .map_err(|e| recusa(e.to_string()))?;
        if d.hora > agora().saturating_add(ADIANTADO_MS) {
            return Err(recusa("a hora da declaração está no futuro".into()));
        }
        let ultima = self.ultima_declaracao(d.autor())?;
        if let Some((lsn, u)) = &ultima {
            if *u == d {
                // A mesma, outra vez: quem a enviou não chegou a ver a resposta.
                let (e, ..) = self.ler_declaracao(*lsn)?;
                self.log.confirmar(*lsn)?;
                return Ok(Gravado {
                    lsn: *lsn,
                    repetido: true,
                    id: e.id.to_string(),
                });
            }
        }
        if let Some(m) = d.recusa(ultima.as_ref().map(|(l, d)| (*l, d))) {
            return Err(recusa(m));
        }
        let mut e = Episode::new(
            AGENTE_DECLARACAO,
            EventKind::Custom(TIPO_DECLARACAO.into()),
            nota.into(),
        );
        e.attrs.insert(ATRIBUTO_CHAVE.into(), d.autor().into());
        e.attrs
            .insert(PRINCIPAL_ATTR.into(), principal.name.to_string());
        let condicao = ainda_e_a_ultima(d.autor(), d.depois);
        let mut v = self.gravar_episodios(vec![e], vec![String::new()], vec![condicao], |_| {
            Ok(Vec::new())
        })?;
        v.pop()
            .ok_or_else(|| HeraclitusError::StorageEngine("gravação sem registro".into()))
    }

    /// `lsns` e as declarações dos autores deles até ao LSN `ate`: sem elas não se
    /// confere quem assinou.
    pub(super) fn com_declaracoes(
        &self,
        lsns: &[Lsn],
        ate: Lsn,
    ) -> Result<Vec<Lsn>, HeraclitusError> {
        let mut todos = lsns.to_vec();
        let ha_autores = self.no_indice(|i| i.conhece_campo(ATRIBUTO_CHAVE))?;
        if ha_autores {
            let mut vistos = std::collections::BTreeSet::new();
            for lsn in lsns {
                let autor = self
                    .log
                    .read(*lsn)?
                    .and_then(|(_, mut e)| e.attrs.remove(ATRIBUTO_AUTOR));
                if let Some(a) = autor.filter(|a| vistos.insert(a.clone())) {
                    for d in self.declaracoes_de(&a)? {
                        if d < ate && !todos.contains(&d) {
                            todos.push(d);
                        }
                    }
                }
            }
        }
        Ok(todos)
    }

    /// Todas as chaves que um autor já teve, e de quando a quando.
    pub fn chaves_do_autor(&self, autor: &str) -> Result<String, HeraclitusError> {
        struct Periodo {
            chave: String,
            de: (Lsn, u64),
            ate: Option<(Lsn, u64, &'static str)>,
            duvidosa: Option<u64>,
        }
        let mut chaves: Vec<Periodo> = Vec::new();
        let mut declaracoes = Vec::new();
        for lsn in self.declaracoes_de(autor)? {
            let (e, d, nota) = self.ler_declaracao(lsn)?;
            let quando = e.ts_hlc >> 16;
            let (porque, desde) = match &d.acto {
                Acto::Cancelar { desde } => ("revoked", *desde),
                _ => ("rotated", None),
            };
            if let Some(k) = chaves.last_mut().filter(|k| k.ate.is_none()) {
                k.ate = Some((lsn, quando, porque));
            }
            if let Some(desde) = desde {
                // Todas as que o autor teve desde essa data, e não só a última.
                for k in &mut chaves {
                    if k.ate.is_some_and(|(_, ate, _)| ate >= desde) {
                        k.duvidosa = Some(k.duvidosa.map_or(desde, |d| d.min(desde)));
                    }
                }
            }
            if let Some(k) = d.activa() {
                chaves.push(Periodo {
                    chave: k.to_string(),
                    de: (lsn, quando),
                    ate: None,
                    duvidosa: None,
                });
            }
            declaracoes.push(serde_json::json!({
                "lsn": lsn,
                "event_id": e.id.to_string(),
                "recorded_at": iso(quando),
                "statement": nota,
            }));
        }
        let base = match &self.autores {
            Some(a) => a.base.clone(),
            None => nome_da_base(self.log.so_v6()?),
        };
        Ok(serde_json::json!({
            "database": base,
            "author": autor,
            "last_lsn": declaracoes.last().map(|d| d["lsn"].clone()),
            "keys": chaves.iter().map(|k| serde_json::json!({
                "key": k.chave,
                "from_lsn": k.de.0,
                "from": iso(k.de.1),
                "to_lsn": k.ate.map(|a| a.0),
                "to": k.ate.map(|a| iso(a.1)),
                "ended": k.ate.map(|a| a.2),
                "doubtful_since": k.duvidosa.map(iso),
            })).collect::<Vec<_>>(),
            "statements": declaracoes,
        })
        .to_string())
    }
}

fn iso(ms: u64) -> String {
    iso_ms_utc(ms as i64)
}

fn agora() -> u64 {
    heraclitus_core::mundo::relogio::agora_ms()
}

fn ainda_e_a_ultima(autor: &str, ultimo: Option<Lsn>) -> Condicao {
    Condicao {
        atributo: ATRIBUTO_CHAVE.into(),
        valor: autor.into(),
        ultimo,
        alcance: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Authenticator, Principal};
    use heraclitus_core::config::AuthorsConfig;
    use heraclitus_crypto::assinatura::{criar_ficheiro, ChaveComNome};
    use heraclitus_proof::{conferir, conferir_autoria, ChavePublica, Erro};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Banca {
        dir: tempfile::TempDir,
        cfg: HeraclitusConfig,
        engine: Arc<Engine>,
        quem: Principal,
        registo: ChaveComNome,
    }

    impl Banca {
        fn nova(mexer: impl FnOnce(&mut HeraclitusConfig)) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let k = criar_ficheiro(&dir.path().join("registo")).unwrap();
            let registo = ChaveComNome::nova("orgao/registo", Papel::Nota, k).unwrap();
            let mut cfg = HeraclitusConfig {
                data_dir: dir.path().join("dados"),
                authors: Some(AuthorsConfig {
                    registrars: vec![registo.publica().to_string()],
                    ..Default::default()
                }),
                ..Default::default()
            };
            mexer(&mut cfg);
            let engine = Arc::new(Engine::open(&cfg).unwrap());
            let quem = Authenticator::from_config(&HeraclitusConfig::default())
                .unwrap()
                .resolver(None)
                .unwrap();
            Self {
                dir,
                cfg,
                engine,
                quem,
                registo,
            }
        }
        fn chave(&self, ficheiro: &str, nome: &str) -> ChaveComNome {
            let k = criar_ficheiro(&self.dir.path().join(ficheiro)).unwrap();
            ChaveComNome::nova(nome, Papel::Nota, k).unwrap()
        }
        fn base(&self) -> String {
            nome_da_base(self.engine.log.so_v6().unwrap())
        }
        fn declarar(
            &self,
            acto: Acto,
            chave: &ChaveComNome,
            assinam: &[&ChaveComNome],
        ) -> Result<Gravado, HeraclitusError> {
            let ultima = self.engine.ultima_declaracao(chave.publica().nome())?;
            let d = Declaracao {
                base: self.base(),
                acto,
                depois: ultima.map(|(l, _)| l),
                chave: chave.publica().clone(),
                hora: agora(),
            };
            self.engine
                .declarar_chave(&self.quem, &d.assinar(assinam).unwrap())
        }
        fn inscrever(&self, k: &ChaveComNome) -> Lsn {
            self.declarar(Acto::Inscrever, k, &[k, &self.registo])
                .unwrap()
                .lsn
        }
        fn pedido(&self, k: &ChaveComNome, envio: &str, texto: &str) -> Pedido {
            let mut e = Episode::new("titular", EventKind::Observation, texto.into());
            e.attrs.insert("doc_id".into(), envio.into());
            let base = self.base();
            let a = Autoria::assinar(k, &base, envio, &Envio::de(&e), agora()).unwrap();
            Pedido {
                autoria: Some(a),
                ..Pedido::novo(e, envio.into(), None)
            }
        }
        fn gravar(&self, p: Pedido) -> Result<Gravado, HeraclitusError> {
            self.engine.gravar(&self.quem, p)
        }
        /// Como quem recebe o pacote: a chave da base, a de quem inscreve e mais nada.
        fn conferir(&self, lsns: &[Lsn]) -> Result<Vec<Option<heraclitus_proof::Autoria>>, Erro> {
            let base = ChavePublica::ler(&self.engine.chave_publica().unwrap()).unwrap();
            let (estado, registos) = conferir(&self.engine.evidencia(lsns).unwrap(), &base)?;
            let registo = ChavePublica::ler(&self.registo.publica().to_string()).unwrap();
            let mut v = conferir_autoria(&registos, &estado.origem, &[registo])?;
            v.truncate(lsns.len());
            Ok(v)
        }
    }

    fn recusado<T: std::fmt::Debug>(r: Result<T, HeraclitusError>, diz: &str) {
        match r {
            Err(HeraclitusError::Forbidden(m) | HeraclitusError::Query(m)) => {
                assert!(m.contains(diz), "{m}")
            }
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn desligado_nada_muda_e_uma_assinatura_nao_se_perde_calada() {
        let b = Banca::nova(|c| c.authors = None);
        let k = b.chave("k", "maria");
        let p = b.pedido(&k, "e1", "x");
        recusado(b.gravar(p), "[authors]");
        let nota = Declaracao {
            base: b.base(),
            acto: Acto::Inscrever,
            depois: None,
            chave: k.publica().clone(),
            hora: 1,
        };
        let nota = nota.assinar(&[&k, &b.registo]).unwrap();
        recusado(b.engine.declarar_chave(&b.quem, &nota), "[authors]");
        let solto = Pedido {
            autoria: None,
            ..b.pedido(&k, "e1", "x")
        };
        assert_eq!(b.gravar(solto).unwrap().lsn, 0);
        assert_eq!(b.conferir(&[0]).unwrap(), [None]);
    }

    #[test]
    fn uma_configuracao_incompleta_nao_arranca() {
        let com = |a: AuthorsConfig, cluster: bool| {
            let d = tempfile::tempdir().unwrap();
            let cfg = HeraclitusConfig {
                data_dir: d.path().into(),
                authors: Some(a),
                replication: cluster.then(Default::default),
                ..Default::default()
            };
            Engine::open(&cfg).err().map(|e| e.to_string())
        };
        assert!(com(AuthorsConfig::default(), false)
            .unwrap()
            .contains("registrars"));
        let mau = AuthorsConfig {
            registrars: vec!["orgao+00+AA==".into()],
            ..Default::default()
        };
        assert!(com(mau, false).unwrap().contains("authors"));
        let b = Banca::nova(|_| {});
        let mut bom = b.cfg.authors.clone().unwrap();
        assert!(com(bom.clone(), true).unwrap().contains("cluster"));
        bom.database = Some("orgao/processos".into());
        assert_eq!(com(bom, true), None);
    }

    #[test]
    fn so_grava_o_que_a_chave_ativa_assinou() {
        let b = Banca::nova(|_| {});
        let (k, outra) = (b.chave("k", "maria"), b.chave("o", "maria"));
        recusado(b.gravar(b.pedido(&k, "e1", "x")), "não há nenhum autor");
        // Sem quem inscreve, ninguém se inscreve.
        recusado(
            b.declarar(Acto::Inscrever, &k, &[&k, &outra]),
            "quem inscreve",
        );
        let decl = b.inscrever(&k);
        recusado(
            b.declarar(Acto::Inscrever, &outra, &[&outra, &b.registo]),
            "já tem",
        );

        let g = b.gravar(b.pedido(&k, "e1", "x")).unwrap();
        let v = b.conferir(&[g.lsn]).unwrap();
        let a = v[0].as_ref().unwrap();
        assert_eq!((&*a.autor, a.duvidosa_desde), ("maria", None));
        assert_eq!(a.inscrita_por.as_deref(), Some("orgao/registo"));

        recusado(
            b.gravar(b.pedido(&outra, "e2", "x")),
            "não é da chave ativa",
        );
        let mut mexido = b.pedido(&k, "e2", "x");
        mexido.episodio.content = b"y".to_vec();
        recusado(b.gravar(mexido), "não é da chave ativa");
        // Trocar o envio de um pedido apanhado a passar não o faz entrar outra vez.
        let mut reenvio = b.pedido(&k, "e1", "x");
        reenvio.chave = "e9".into();
        reenvio.autoria.as_mut().unwrap().envio = "e9".into();
        recusado(b.gravar(reenvio), "não é da chave ativa");
        let mut sem = b.pedido(&k, "e3", "x");
        sem.autoria.as_mut().unwrap().envio.clear();
        recusado(b.gravar(sem), "idempotency_key");
        let mut futuro = b.pedido(&k, "e3", "x");
        futuro.autoria.as_mut().unwrap().hora = agora() + 2 * ADIANTADO_MS;
        recusado(b.gravar(futuro), "futuro");
        assert_eq!((decl, b.engine.head()), (0, 2));
    }

    #[test]
    fn o_mesmo_envio_assinado_so_entra_uma_vez() {
        let b = Banca::nova(|_| {});
        let k = b.chave("k", "maria");
        b.inscrever(&k);
        let um = b.gravar(b.pedido(&k, "e1", "x")).unwrap();
        // Assinado outra vez, a outra hora, e entregue por outra credencial.
        std::thread::sleep(std::time::Duration::from_millis(3));
        let mut outro = b.quem.clone();
        outro.name = "outra-credencial".into();
        let dois = b.engine.gravar(&outro, b.pedido(&k, "e1", "x")).unwrap();
        assert_eq!((dois.lsn, dois.repetido), (um.lsn, true));
        let r = b.gravar(b.pedido(&k, "e1", "outra coisa"));
        assert!(
            matches!(&r, Err(HeraclitusError::IdempotencyConflict { key }) if key == "e1"),
            "{r:?}"
        );
        // A resposta perdeu-se, a chave mudou, e o cliente insiste.
        let nova = b.chave("n", "maria");
        let antiga = k.publica().clone();
        b.declarar(Acto::Trocar { antiga }, &nova, &[&k, &nova])
            .unwrap();
        assert!(b.gravar(b.pedido(&k, "e1", "x")).unwrap().repetido);
        recusado(b.gravar(b.pedido(&k, "e2", "x")), "não é da chave ativa");
        // O envio de outro autor com o mesmo nome é outro.
        let j = b.chave("j", "joana");
        b.inscrever(&j);
        assert!(!b.gravar(b.pedido(&j, "e1", "x")).unwrap().repetido);
    }

    #[test]
    fn de_quem_era_a_chave_em_cada_altura() {
        let b = Banca::nova(|_| {});
        let (k1, k2, k3) = (
            b.chave("1", "maria"),
            b.chave("2", "maria"),
            b.chave("3", "maria"),
        );
        b.inscrever(&k1);
        let a = b.gravar(b.pedido(&k1, "a", "x")).unwrap().lsn;
        let antiga = k1.publica().clone();
        b.declarar(Acto::Trocar { antiga }, &k2, &[&k1, &k2])
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let desde = Some(agora());
        let c = b.gravar(b.pedido(&k2, "c", "x")).unwrap().lsn;
        let nota = b
            .declarar(Acto::Cancelar { desde }, &k2, &[&b.registo])
            .unwrap();
        recusado(b.gravar(b.pedido(&k2, "d", "x")), "cancelada");
        b.inscrever(&k3);
        let e = b.gravar(b.pedido(&k3, "e", "x")).unwrap().lsn;

        let v = b.conferir(&[a, c, e]).unwrap();
        let ids: Vec<_> = v
            .iter()
            .map(|x| x.as_ref().unwrap().chave.id_hex())
            .collect();
        let certos = [&k1, &k2, &k3].map(|k| k.publica().identificacao());
        assert_eq!(ids, certos);
        let duvidosos: Vec<_> = v
            .iter()
            .map(|x| x.as_ref().unwrap().duvidosa_desde)
            .collect();
        assert_eq!(duvidosos, [None, desde, None]);

        let j: serde_json::Value =
            serde_json::from_str(&b.engine.chaves_do_autor("maria").unwrap()).unwrap();
        let fins: Vec<_> = j["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| (k["ended"].as_str(), k["doubtful_since"].is_string()))
            .collect();
        assert_eq!(
            fins,
            [
                (Some("rotated"), false),
                (Some("revoked"), true),
                (None, false)
            ]
        );
        assert_eq!(j["keys"][1]["to_lsn"], nota.lsn);

        // A inscrição de antes, repetida, não traz a chave cancelada de volta.
        let antes = b.engine.ler_declaracao(0).unwrap().2;
        recusado(
            b.engine.declarar_chave(&b.quem, &antes),
            "última declaração",
        );
        // A última, repetida por quem não viu a resposta, devolve o que já há.
        let ultima = b.engine.ler_declaracao(e - 1).unwrap().2;
        let g = b.engine.declarar_chave(&b.quem, &ultima).unwrap();
        assert_eq!((g.lsn, g.repetido), (e - 1, true));
        // Depois de reabrir, o mesmo.
        let antes = b.engine.chaves_do_autor("maria").unwrap();
        let Banca {
            dir: _dir,
            cfg,
            engine,
            ..
        } = b;
        drop(engine);
        let engine = Engine::open(&cfg).unwrap();
        assert_eq!(engine.chaves_do_autor("maria").unwrap(), antes);
    }

    #[test]
    fn nenhum_registo_entra_depois_do_cancelamento() {
        for volta in 0..20 {
            let b = Banca::nova(|_| {});
            let k = b.chave("k", "maria");
            b.inscrever(&k);
            let parar = AtomicBool::new(false);
            let cancelada = std::thread::scope(|s| {
                for t in 0..3 {
                    let (b, k, parar) = (&b, &k, &parar);
                    s.spawn(move || {
                        for i in 0.. {
                            let r = b.gravar(b.pedido(k, &format!("{t}-{i}"), "x"));
                            if parar.load(Ordering::Relaxed) && r.is_err() {
                                break;
                            }
                        }
                    });
                }
                std::thread::sleep(std::time::Duration::from_millis(1 + volta % 5));
                let desde = None;
                let lsn = b
                    .declarar(Acto::Cancelar { desde }, &k, &[&b.registo])
                    .unwrap()
                    .lsn;
                parar.store(true, Ordering::Relaxed);
                lsn
            });
            for lsn in cancelada + 1..b.engine.head() {
                let (_, e) = b.engine.log.read(lsn).unwrap().unwrap();
                assert!(!e.attrs.contains_key(ATRIBUTO_AUTOR), "LSN {lsn}");
            }
            let assinados: Vec<_> = (1..cancelada).collect();
            if !assinados.is_empty() {
                assert!(b.conferir(&assinados).unwrap().iter().all(Option::is_some));
            }
        }
    }

    /// Com réplicas: o cancelamento já estava comitado, e quem recebeu o pedido ainda
    /// não o tinha aplicado.
    #[test]
    fn num_cluster_decide_a_ordem_em_que_se_aplica() {
        let b = Banca::nova(|_| {});
        let k = b.chave("k", "maria");
        b.inscrever(&k);
        let consenso = Arc::new(crate::engine::gravacao::tests::LiderNovo {
            engine: Arc::downgrade(&b.engine),
            por_aplicar: Mutex::default(),
        });
        b.engine.set_replication(consenso.clone());
        let g = b.gravar(b.pedido(&k, "e1", "x")).unwrap();
        assert_eq!((g.lsn, g.repetido), (1, false));
        assert!(b.gravar(b.pedido(&k, "e1", "x")).unwrap().repetido);

        let (_, inscricao) = b.engine.log.read(0).unwrap().unwrap();
        let d = Declaracao {
            base: b.base(),
            acto: Acto::Cancelar { desde: None },
            depois: Some(0),
            chave: k.publica().clone(),
            hora: agora(),
        };
        let mut cancelamento = inscricao;
        cancelamento.id = heraclitus_core::EventId::new();
        cancelamento.content = d.assinar(&[&b.registo]).unwrap().into();
        consenso.por_aplicar.lock().unwrap().push(cancelamento);
        let r = b.gravar(b.pedido(&k, "e2", "x"));
        assert!(matches!(r, Err(HeraclitusError::NotReady(_))), "{r:?}");
        assert_eq!(b.engine.head(), 3);
        recusado(b.gravar(b.pedido(&k, "e2", "x")), "cancelada");
    }

    #[test]
    fn um_tipo_que_so_entra_assinado() {
        let b = Banca::nova(|c| {
            c.authors.as_mut().unwrap().require = vec!["Decisao".into()];
        });
        let k = b.chave("k", "maria");
        b.inscrever(&k);
        let solto = |tipo: &str| {
            let kind = EventKind::Custom(tipo.into());
            let e = Episode::new("a", kind, b"x".to_vec());
            Pedido::novo(e, String::new(), None)
        };
        b.gravar(solto("Nota")).unwrap();
        recusado(b.gravar(solto("Decisao")), "só entra assinado");
        recusado(
            b.engine
                .gravar_junto(&b.quem, vec![solto("Nota"), solto("Decisao")]),
            "só entra assinado",
        );
        let criar = |t| heraclitus_query::execute(&format!("CREATE (n:{t})"), b.engine.as_ref());
        recusado(criar("Decisao"), "só entra assinado");
        criar("Nota").unwrap();
        // Assinado e solto no mesmo lote.
        let lote = vec![
            b.pedido(&k, "e1", "x"),
            solto("Nota"),
            b.pedido(&k, "e2", "x"),
        ];
        let g = b.engine.gravar_junto(&b.quem, lote).unwrap();
        assert_eq!(g.iter().map(|g| g.lsn).collect::<Vec<_>>(), [3, 4, 5]);
        let v = b.conferir(&[3, 4, 5]).unwrap();
        assert_eq!(
            v.iter().map(Option::is_some).collect::<Vec<_>>(),
            [true, false, true]
        );
        // Um que não presta deixa o lote todo de fora.
        let mut mau = b.pedido(&k, "e4", "x");
        mau.episodio.content = b"y".to_vec();
        let lote = vec![b.pedido(&k, "e3", "x"), mau];
        recusado(b.engine.gravar_junto(&b.quem, lote), "não é da chave ativa");
        assert_eq!(b.engine.head(), 6);
    }

    /// As declarações de uma chave podem estar em ficheiros diferentes do índice. Se um
    /// deles não se lê, ninguém fica a saber se a chave foi cancelada, e nada entra.
    #[test]
    fn com_o_indice_em_disco_e_um_ficheiro_dele_estragado() {
        let b = Banca::nova(|_| {});
        let selar = |b: &Banca| b.engine.attr.write().unwrap().selar();
        let (k, outra) = (b.chave("k", "maria"), b.chave("o", "rui"));
        b.inscrever(&k);
        b.inscrever(&outra);
        selar(&b);
        let g = b.gravar(b.pedido(&k, "e1", "x")).unwrap();
        selar(&b);
        b.declarar(Acto::Cancelar { desde: None }, &k, &[&b.registo])
            .unwrap();
        selar(&b);
        recusado(b.gravar(b.pedido(&k, "e2", "x")), "foi cancelada");
        b.gravar(b.pedido(&outra, "e3", "x")).unwrap();
        assert!(b.conferir(&[g.lsn]).unwrap()[0].is_some());
        b.engine.checkpoint_attr().unwrap();
        let Banca {
            dir,
            cfg,
            engine,
            quem,
            registo,
        } = b;
        drop(engine);
        let engine = Arc::new(Engine::open(&cfg).unwrap());
        let b = Banca {
            dir,
            cfg,
            engine,
            quem,
            registo,
        };
        recusado(b.gravar(b.pedido(&k, "e2", "x")), "foi cancelada");

        let mut em_disco: Vec<_> = std::fs::read_dir(&b.engine.attr_dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|f| f.to_string_lossy().contains("attr_seg_"))
            .collect();
        em_disco.sort();
        assert_eq!(em_disco.len(), 3);
        let f = std::fs::File::options().write(true).open(&em_disco[2]);
        f.unwrap().set_len(10).unwrap();
        let antes = b.engine.head();
        for k in [&k, &outra] {
            let r = b.gravar(b.pedido(k, "e4", "x"));
            assert!(matches!(r, Err(HeraclitusError::Storage(_))), "{r:?}");
        }
        assert!(b.engine.chaves_do_autor("maria").is_err());
        assert_eq!(b.engine.head(), antes);
    }

    /// O registo de um ficheiro não se assina, e nem por isso escapa à exigência.
    #[test]
    fn um_ficheiro_nao_passa_ao_lado_da_assinatura() {
        use crate::engine::partes::tests::conclusao;
        let enviar = |exigidos: &[&str]| {
            let b = Banca::nova(|c| {
                let a = c.authors.as_mut().unwrap();
                a.require = exigidos.iter().map(|t| t.to_string()).collect();
            });
            let parte = b
                .engine
                .gravar_parte(&b.quem, "e", "titular", 1, b"abc".to_vec());
            let fim = b
                .engine
                .concluir_ficheiro(&b.quem, conclusao("e", 1, b"abc"));
            (parte, fim)
        };
        let (parte, fim) = enviar(&["Decisao"]);
        assert!(parte.is_ok() && fim.is_ok(), "{fim:?}");
        let (parte, fim) = enviar(&["File"]);
        assert!(parte.is_ok());
        recusado(fim, "só entra assinado");
        // Com tudo assinado, a recusa vem antes de se mandar o ficheiro.
        recusado(enviar(&["*"]).0, "só entra assinado");
    }

    #[test]
    fn ninguem_escreve_uma_declaracao_por_fora() {
        let b = Banca::nova(|_| {});
        for (agente, tipo) in [("a", TIPO_DECLARACAO), (AGENTE_DECLARACAO, "Nota")] {
            let e = Episode::new(agente, EventKind::Custom(tipo.into()), vec![]);
            recusado(b.engine.append(e.clone()), "reservados");
            recusado(b.engine.append_de(&b.quem, e, "k"), "reservados");
        }
        recusado(
            heraclitus_query::execute("CREATE (n:AuthorKey)", b.engine.as_ref()),
            "reservados",
        );
    }

    #[test]
    fn com_a_base_cifrada() {
        let b = Banca::nova(|c| c.encryption_at_rest = true);
        let k = b.chave("k", "maria");
        b.inscrever(&k);
        let g = b.gravar(b.pedido(&k, "e1", "x")).unwrap();
        let v = b.conferir(&[g.lsn]).unwrap();
        assert_eq!(v[0].as_ref().unwrap().autor, "maria");
        assert!(b.engine.shred(AGENTE_DECLARACAO).is_err());
        // Apagado o titular, vai com ele quem assinou; a prova de que existiu fica.
        b.engine.shred("titular").unwrap();
        assert_eq!(b.conferir(&[g.lsn]).unwrap(), [None]);
        assert!(!b
            .engine
            .chaves_do_autor("maria")
            .unwrap()
            .contains("\"keys\":[]"));
    }
}
