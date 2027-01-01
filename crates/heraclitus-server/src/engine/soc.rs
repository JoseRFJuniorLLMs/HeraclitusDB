//! Módulo `soc` do motor: saúde de telemetria, eventos de segurança, casos e
//! Content Hub (SPEC-0071). Sem a feature `soc` este ficheiro não é compilado.

use super::*;
use heraclitus_telemetry_health::{SensorIdentity, TelemetryHealthSnapshot};

impl Engine {
    /// Estado derivado de saúde de um sensor. `as_of_lsn` é exclusivo, como
    /// nas consultas `AS OF LSN n`; sem limite usa o head atual do log.
    pub fn telemetry_health(
        &self,
        identity: &SensorIdentity,
        as_of_lsn: Option<Lsn>,
    ) -> Option<TelemetryHealthSnapshot> {
        let bound = as_of_lsn.unwrap_or_else(|| self.log.head());
        self.telemetry_health
            .as_ref()?
            .write()
            .unwrap()
            .snapshot_as_of(identity, bound)
    }

    /// A view de saúde, partilhada.
    ///
    /// SPEC-0071 §9.1 — o health gate da política lê daqui, através do
    /// [`crate::telemetry_probe::ViewTelemetryProbe`].
    pub fn telemetry_health_graph(&self) -> Option<Arc<RwLock<TelemetryHealthGraph>>> {
        self.telemetry_health.clone()
    }

    /// Snapshot ordenado de todos os sensores conhecidos até o LSN exclusivo.
    pub fn telemetry_health_all(&self, as_of_lsn: Option<Lsn>) -> Vec<TelemetryHealthSnapshot> {
        self.try_telemetry_health_all(as_of_lsn).unwrap_or_default()
    }

    pub fn try_telemetry_health_all(
        &self,
        as_of_lsn: Option<Lsn>,
    ) -> Result<Vec<TelemetryHealthSnapshot>, HeraclitusError> {
        let bound = as_of_lsn.unwrap_or_else(|| self.log.head());
        self.telemetry_health
            .as_ref()
            .ok_or_else(|| Modulo::Soc.ausente())?
            .read()
            .map_err(|_| HeraclitusError::StorageEngine("telemetry view lock poisoned".into()))?
            .try_snapshots_as_of(bound)
    }

    /// SPEC-0071 §3/§4.1 — os eventos canónicos de segurança, `AS OF LSN`.
    ///
    /// É uma projecção **derivada** dos atributos `security_*` que o
    /// `bridge.py` já escreve no log; não há estado persistido nem índice
    /// próprio, e é por isso que reconstruir com um `as_of_lsn` mais antigo dá
    /// exactamente o que estava lá nesse ponto.
    ///
    /// Varre em janelas em vez de materializar o log: o mesmo padrão de todas
    /// as outras varreduras deste ficheiro, e pela mesma razão — uma consulta
    /// que traz a base inteira para RAM deixa de ser uma consulta e passa a ser
    /// um incidente.
    pub fn security_events(
        &self,
        filtro: &heraclitus_telemetry_health::SecurityEventFilter,
        as_of_lsn: Option<Lsn>,
        limite: usize,
    ) -> Result<Vec<heraclitus_telemetry_health::SecurityEventView>, HeraclitusError> {
        self.security_events_desde(filtro, 0, as_of_lsn, limite)
    }

    /// Como [`Engine::security_events`], mas a varredura começa em `desde`
    /// (inclusive) em vez de no LSN 0.
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: a varredura começava SEMPRE
    /// no LSN 0 e parava nos primeiros `limite` resultados, pelo que, com mais
    /// eventos a bater no filtro do que o tecto do REST (1000), os mais
    /// recentes eram inalcançáveis — o `as_of_lsn` só baixa o limite superior.
    /// O limite inferior é o cursor que deixa o cliente paginar até ao fim,
    /// mantendo a ordem crescente de LSN.
    pub fn security_events_desde(
        &self,
        filtro: &heraclitus_telemetry_health::SecurityEventFilter,
        desde: Lsn,
        as_of_lsn: Option<Lsn>,
        limite: usize,
    ) -> Result<Vec<heraclitus_telemetry_health::SecurityEventView>, HeraclitusError> {
        use heraclitus_telemetry_health::SecurityEventView;
        const JANELA: usize = 20_000;
        self.modulos.exigir(Modulo::Soc)?;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut encontrados = Vec::new();
        let mut cursor = desde;
        while cursor < ate && encontrados.len() < limite {
            let linhas = self.log.scan_leve(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (lsn, episode) in linhas.into_iter().filter(|(l, e)| self.a_vista(*l, e)) {
                if encontrados.len() >= limite {
                    break;
                }
                if let Some(v) = SecurityEventView::projectar(lsn, &episode) {
                    if filtro.aceita(&v) {
                        encontrados.push(v);
                    }
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(encontrados)
    }

    /// Contagens por categoria, datasource e outcome, `AS OF LSN`.
    pub fn security_event_counts(
        &self,
        as_of_lsn: Option<Lsn>,
    ) -> Result<heraclitus_telemetry_health::SecurityEventCounts, HeraclitusError> {
        use heraclitus_telemetry_health::{SecurityEventCounts, SecurityEventView};
        const JANELA: usize = 20_000;
        self.modulos.exigir(Modulo::Soc)?;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut contagens = SecurityEventCounts::default();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_leve(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (lsn, episode) in linhas.into_iter().filter(|(l, e)| self.a_vista(*l, e)) {
                if let Some(v) = SecurityEventView::projectar(lsn, &episode) {
                    contagens.contar(&v);
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(contagens)
    }
}

#[cfg(test)]
mod testes_security_events_spec0071 {
    use super::*;
    use heraclitus_telemetry_health::{SecurityEventFilter, SECURITY_EVENT_SCHEMA};

    fn motor() -> (tempfile::TempDir, Engine) {
        let temp = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: temp.path().to_path_buf(),
            ..crate::modulos::configuracao_com_tudo()
        };
        let engine = Engine::open(&config).unwrap();
        (temp, engine)
    }

    fn facto_de_seguranca(categoria: &str, outcome: &str, severidade: u8) -> Episode {
        let mut e = Episode::new(
            "forge-bridge",
            EventKind::Observation,
            b"{\"operational\":true}".to_vec(),
        );
        for (k, v) in [
            ("security_schema", SECURITY_EVENT_SCHEMA.to_string()),
            ("security_category", categoria.to_string()),
            ("security_event_type", "login".to_string()),
            ("security_outcome", outcome.to_string()),
            ("security_severity", severidade.to_string()),
            ("security_tenant_id", "tenant-a".to_string()),
            ("security_datasource_id", "identity".to_string()),
        ] {
            e.attrs.insert(k.to_string(), v);
        }
        e
    }

    /// SPEC-0071 §3 — o evento canonico passa a ser consultavel do lado do
    /// banco, tipado e filtravel. Antes disto os attrs `security_*` estavam no
    /// log e nao havia como perguntar nada sobre eles.
    #[test]
    fn os_eventos_canonicos_sao_filtraveis_e_um_facto_legado_nao_entra() {
        let (_t, engine) = motor();
        engine
            .append(facto_de_seguranca("authentication", "failure", 7))
            .unwrap();
        engine
            .append(facto_de_seguranca("authentication", "success", 2))
            .unwrap();
        engine
            .append(facto_de_seguranca("network", "failure", 9))
            .unwrap();
        // Um facto legado, sem bloco `security`: nao pode entrar na vista.
        engine
            .append(Episode::new(
                "collector",
                EventKind::Observation,
                b"sem seguranca".to_vec(),
            ))
            .unwrap();

        let todos = engine
            .security_events(&SecurityEventFilter::default(), None, 100)
            .unwrap();
        assert_eq!(todos.len(), 3, "o facto legado nao devia projectar");

        let falhas_de_auth = engine
            .security_events(
                &SecurityEventFilter {
                    category: Some("authentication".into()),
                    outcome: Some("failure".into()),
                    ..Default::default()
                },
                None,
                100,
            )
            .unwrap();
        assert_eq!(falhas_de_auth.len(), 1);
        assert_eq!(falhas_de_auth[0].severity, Some(7));

        let graves = engine
            .security_events(
                &SecurityEventFilter {
                    severidade_minima: Some(8),
                    ..Default::default()
                },
                None,
                100,
            )
            .unwrap();
        assert_eq!(graves.len(), 1);
        assert_eq!(graves[0].category, "network");
    }

    /// A vista e DERIVADA: reconstruir `AS OF LSN n` da o que estava la nesse
    /// ponto, e nao o que se acrescentou depois.
    #[test]
    fn a_vista_e_reconstruivel_as_of_lsn() {
        let (_t, engine) = motor();
        let primeiro = engine
            .append(facto_de_seguranca("authentication", "failure", 7))
            .unwrap();
        engine
            .append(facto_de_seguranca("network", "failure", 9))
            .unwrap();

        let ate_ao_primeiro = engine
            .security_events(&SecurityEventFilter::default(), Some(primeiro + 1), 100)
            .unwrap();
        assert_eq!(
            ate_ao_primeiro.len(),
            1,
            "AS OF nao pode ver o que veio depois"
        );
        assert_eq!(ate_ao_primeiro[0].lsn, primeiro);

        let agora = engine
            .security_events(&SecurityEventFilter::default(), None, 100)
            .unwrap();
        assert_eq!(agora.len(), 2);
    }

    #[test]
    fn as_contagens_agrupam_por_dimensao() {
        let (_t, engine) = motor();
        engine
            .append(facto_de_seguranca("authentication", "failure", 7))
            .unwrap();
        engine
            .append(facto_de_seguranca("authentication", "failure", 5))
            .unwrap();
        engine
            .append(facto_de_seguranca("network", "success", 1))
            .unwrap();

        let c = engine.security_event_counts(None).unwrap();
        assert_eq!(c.total, 3);
        assert_eq!(c.por_categoria["authentication"], 2);
        assert_eq!(c.por_categoria["network"], 1);
        assert_eq!(c.por_outcome["failure"], 2);
        assert_eq!(c.por_datasource["identity"], 3);
        assert_eq!(c.esquema_desconhecido, 0);
    }

    #[test]
    fn o_limite_e_respeitado() {
        let (_t, engine) = motor();
        for _ in 0..10 {
            engine
                .append(facto_de_seguranca("authentication", "failure", 7))
                .unwrap();
        }
        let poucos = engine
            .security_events(&SecurityEventFilter::default(), None, 3)
            .unwrap();
        assert_eq!(poucos.len(), 3);
    }

    /// Auditoria recursiva 2026-10-03, iteração 1 — com mais eventos do que o
    /// limite, os mais recentes têm de continuar alcançáveis: a varredura a
    /// partir de `desde` devolve o que vem depois, e não outra vez os primeiros.
    #[test]
    fn a_varredura_a_partir_de_um_lsn_alcanca_os_eventos_recentes() {
        let (_t, engine) = motor();
        let mut lsns = Vec::new();
        for _ in 0..10 {
            lsns.push(
                engine
                    .append(facto_de_seguranca("authentication", "failure", 7))
                    .unwrap(),
            );
        }
        let filtro = SecurityEventFilter::default();
        let primeiros = engine.security_events(&filtro, None, 3).unwrap();
        assert_eq!(
            primeiros.iter().map(|v| v.lsn).collect::<Vec<_>>(),
            lsns[..3].to_vec()
        );
        let ultimos = engine
            .security_events_desde(&filtro, lsns[7], None, 100)
            .unwrap();
        assert_eq!(
            ultimos.iter().map(|v| v.lsn).collect::<Vec<_>>(),
            lsns[7..].to_vec(),
            "o evento mais recente tem de ser alcançável"
        );
    }
}

impl Engine {
    /// SPEC-0071 §8 — aplica um comando de caso ao log.
    ///
    /// Reconstrói o estado, valida a revisão esperada e a idempotência, e só
    /// depois apende. A ordem importa: apender primeiro e validar depois
    /// deixaria no log comandos em conflito, que a reconstrução teria de
    /// aprender a ignorar — e um log que precisa de saber ignorar-se a si
    /// próprio deixa de ser canónico.
    ///
    /// Devolve `(lsn, aplicado)`. `aplicado = false` é a repetição idempotente
    /// da §8.3: o comando já tinha entrado, nada foi escrito, e o LSN é o da
    /// entrada original.
    pub fn case_command(
        &self,
        envelope: &heraclitus_case::CaseEnvelope,
    ) -> Result<(Lsn, bool), HeraclitusError> {
        self.modulos.exigir(Modulo::Soc)?;
        envelope
            .validar()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;

        // Auditoria 2026-09-05, A02 — a validação abaixo só vale se o par
        // (ler revisão → apender) for ATÓMICO para este `case_id`. Sem o
        // guard, dois comandos concorrentes liam a mesma revisão, ambos
        // passavam a comparação `expected_revision != e.revision` e ambos
        // entravam no log; a reconstrução aplicava o primeiro e rejeitava o
        // segundo com `Err(Conflito)` a cada leitura, para sempre. Num log
        // append-only não há forma de retirar o segundo: o caso ficava
        // ilegível de forma irreparável. O guard vive até depois do `append`
        // por isso mesmo. Só um lock (largado no fim da função), portanto sem
        // aninhamento e sem risco de deadlock — o `append` daqui não é o
        // idempotente, não toca em `idempotency_locks`.
        let _guarda = self.case_shard(&envelope.case_id).lock().unwrap();

        let (estado, lsn_do_comando) = self.case_state_interno(&envelope.case_id, None)?;

        // Idempotência antes de tudo (§8.3): um cliente que repete por timeout
        // traz a revisão que tinha quando tentou.
        if let Some(lsn) = lsn_do_comando.get(&envelope.command_id) {
            return Ok((*lsn, false));
        }

        match &estado {
            Some(e) => {
                if envelope.expected_revision != e.revision {
                    return Err(HeraclitusError::Config(
                        heraclitus_case::CaseError::Conflito {
                            case_id: envelope.case_id.clone(),
                            esperada: envelope.expected_revision,
                            actual: e.revision,
                        }
                        .to_string(),
                    ));
                }
                // Revisão do commit 48035c8 — `CaseState::aplicar` passou a
                // recusar um segundo `CaseOpened` (JaAberto), mas aqui só se
                // comparava a revisão: o comando entrava no log, o cliente
                // ouvia "aplicado" e `reconstruir` saltava-o em silêncio. O
                // ensaio sobre uma cópia aplica na fronteira do comando as
                // MESMAS regras que a reconstrução vai aplicar ao ler.
                e.clone()
                    .aplicar(envelope)
                    .map_err(|erro| HeraclitusError::Config(erro.to_string()))?;
            }
            None => {
                if !matches!(
                    envelope.event,
                    heraclitus_case::CaseEvent::CaseOpened { .. }
                ) {
                    return Err(HeraclitusError::Config(
                        heraclitus_case::CaseError::Inexistente(envelope.case_id.clone())
                            .to_string(),
                    ));
                }
                if envelope.expected_revision != 0 {
                    return Err(HeraclitusError::Config(
                        heraclitus_case::CaseError::Conflito {
                            case_id: envelope.case_id.clone(),
                            esperada: envelope.expected_revision,
                            actual: 0,
                        }
                        .to_string(),
                    ));
                }
            }
        }

        let episode = envelope
            .para_episodio()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        let lsn = self.append(episode)?;
        Ok((lsn, true))
    }

    /// O estado de um caso, `AS OF LSN`. `None` se o caso nunca foi aberto.
    pub fn case_state(
        &self,
        case_id: &str,
        as_of_lsn: Option<Lsn>,
    ) -> Result<Option<heraclitus_case::CaseState>, HeraclitusError> {
        Ok(self.case_state_interno(case_id, as_of_lsn)?.0)
    }

    /// Reconstrói, devolvendo também onde cada `command_id` entrou — que é o
    /// que permite a repetição idempotente devolver o LSN original em vez de
    /// um LSN novo.
    fn case_state_interno(
        &self,
        case_id: &str,
        as_of_lsn: Option<Lsn>,
    ) -> Result<
        (
            Option<heraclitus_case::CaseState>,
            std::collections::BTreeMap<String, Lsn>,
        ),
        HeraclitusError,
    > {
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut envelopes: Vec<heraclitus_case::CaseEnvelope> = Vec::new();
        let mut onde: std::collections::BTreeMap<String, Lsn> = std::collections::BTreeMap::new();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (lsn, episode) in linhas.into_iter().filter(|(l, e)| self.a_vista(*l, e)) {
                if let Some(env) = heraclitus_case::do_episodio(&episode) {
                    if env.case_id == case_id {
                        onde.entry(env.command_id.clone()).or_insert(lsn);
                        envelopes.push(env);
                    }
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        let estado = heraclitus_case::reconstruir(case_id, &envelopes)
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        Ok((estado, onde))
    }

    /// Lista os `case_id` conhecidos até ao LSN exclusivo.
    pub fn case_ids(&self, as_of_lsn: Option<Lsn>) -> Result<Vec<String>, HeraclitusError> {
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut ids = std::collections::BTreeSet::new();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (_, episode) in linhas.into_iter().filter(|(l, e)| self.a_vista(*l, e)) {
                if let Some(id) = episode.attrs.get("case.id") {
                    ids.insert(id.clone());
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(ids.into_iter().collect())
    }
}

#[cfg(test)]
mod testes_case_spec0071 {
    use super::*;
    use heraclitus_case::{CaseEnvelope, CaseEvent, CasePriority, CaseStatus, SlaDeadlines};

    fn motor() -> (tempfile::TempDir, Engine) {
        let temp = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: temp.path().to_path_buf(),
            ..crate::modulos::configuracao_com_tudo()
        };
        (temp, Engine::open(&config).unwrap())
    }

    fn sla() -> SlaDeadlines {
        SlaDeadlines {
            policy_version: "sla-v1".into(),
            triage_due_micros: Some(1_000),
            investigation_due_micros: None,
            containment_due_micros: None,
            review_due_micros: None,
            regulatory_due_micros: None,
        }
    }

    fn abrir(cmd: &str) -> CaseEnvelope {
        CaseEnvelope::novo(
            "case-1",
            cmd,
            0,
            "analista-a",
            "sinal do Sentinel",
            CaseEvent::CaseOpened {
                title: "Acessos falhados".into(),
                priority: CasePriority::High,
                opened_by: "analista-a".into(),
                sla: sla(),
            },
        )
    }

    #[test]
    fn um_caso_abre_e_le_se_pelo_log() {
        let (_t, engine) = motor();
        let (_lsn, aplicado) = engine.case_command(&abrir("c1")).unwrap();
        assert!(aplicado);

        let estado = engine.case_state("case-1", None).unwrap().unwrap();
        assert_eq!(estado.revision, 1);
        assert_eq!(estado.title, "Acessos falhados");
        assert_eq!(estado.status, CaseStatus::Open);
        assert_eq!(engine.case_ids(None).unwrap(), vec!["case-1".to_string()]);
    }

    /// §8.3 — repetir o comando devolve o LSN ORIGINAL e nao escreve nada.
    #[test]
    fn repetir_o_comando_nao_escreve_segunda_vez() {
        let (_t, engine) = motor();
        let (lsn1, aplicado1) = engine.case_command(&abrir("c1")).unwrap();
        let head_depois = engine.head();

        let (lsn2, aplicado2) = engine.case_command(&abrir("c1")).unwrap();
        assert!(aplicado1 && !aplicado2);
        assert_eq!(lsn1, lsn2, "a repeticao devolve o LSN original");
        assert_eq!(engine.head(), head_depois, "e nao acrescenta ao log");
    }

    /// §8.3 — conflito EXPLICITO, e o comando NAO entra no log.
    ///
    /// Validar antes de apender e o que impede o log de ficar com comandos em
    /// conflito que a reconstrucao teria de aprender a ignorar.
    #[test]
    fn uma_revisao_divergente_e_recusada_e_nao_suja_o_log() {
        let (_t, engine) = motor();
        engine.case_command(&abrir("c1")).unwrap();
        let head_antes = engine.head();

        let atrasado = CaseEnvelope::novo(
            "case-1",
            "c2",
            0, // ja e 1
            "analista-b",
            "fechar",
            CaseEvent::CaseClosed {
                resolution: "engano".into(),
            },
        );
        let erro = engine.case_command(&atrasado).unwrap_err();
        assert!(erro.to_string().contains("conflito de revisão"), "{erro}");
        assert_eq!(
            engine.head(),
            head_antes,
            "o comando em conflito nao entrou"
        );
    }

    /// Revisão do commit 48035c8 — um segundo `CaseOpened` com a revisão
    /// CERTA passava a comparação de revisão, entrava no log e o cliente
    /// ouvia "aplicado"; a reconstrução saltava-o depois (JaAberto). Tem de
    /// ser recusado ANTES de apender, sem tocar no SLA original.
    #[test]
    fn um_segundo_case_opened_e_recusado_e_nao_suja_o_log() {
        let (_t, engine) = motor();
        engine.case_command(&abrir("c1")).unwrap();
        let head_antes = engine.head();

        let reabrir = CaseEnvelope::novo(
            "case-1",
            "c2",
            1, // revisão corrente: só o JaAberto o pode travar
            "analista-b",
            "reabrir do zero",
            CaseEvent::CaseOpened {
                title: "Titulo forjado".into(),
                priority: CasePriority::Low,
                opened_by: "analista-b".into(),
                sla: sla(),
            },
        );
        let erro = engine.case_command(&reabrir).unwrap_err();
        assert!(erro.to_string().contains("já foi aberto"), "{erro}");
        assert_eq!(engine.head(), head_antes, "o segundo CaseOpened nao entrou");
        let estado = engine.case_state("case-1", None).unwrap().unwrap();
        assert_eq!(estado.title, "Acessos falhados");
        assert_eq!(estado.revision, 1);
    }

    #[test]
    fn um_comando_sobre_um_caso_inexistente_e_recusado() {
        let (_t, engine) = motor();
        let solto = CaseEnvelope::novo(
            "case-nao-existe",
            "c1",
            0,
            "p",
            "r",
            CaseEvent::CaseClosed {
                resolution: "?".into(),
            },
        );
        assert!(engine.case_command(&solto).is_err());
    }

    /// O estado e DERIVADO: `AS OF` um LSN antigo nao ve o que veio depois.
    #[test]
    fn o_estado_e_reconstruivel_as_of_lsn() {
        let (_t, engine) = motor();
        let (lsn_abertura, _) = engine.case_command(&abrir("c1")).unwrap();
        engine
            .case_command(&CaseEnvelope::novo(
                "case-1",
                "c2",
                1,
                "analista-a",
                "resolvido",
                CaseEvent::CaseClosed {
                    resolution: "falso positivo".into(),
                },
            ))
            .unwrap();

        let agora = engine.case_state("case-1", None).unwrap().unwrap();
        assert_eq!(agora.status, CaseStatus::Closed);

        let antes = engine
            .case_state("case-1", Some(lsn_abertura + 1))
            .unwrap()
            .unwrap();
        assert_eq!(
            antes.status,
            CaseStatus::Open,
            "AS OF nao pode ver o fecho que veio depois"
        );
    }

    /// ENVENENAMENTO PERMANENTE (auditoria 2026-09-05, A02).
    ///
    /// `case_command` lia o estado e apendia sem seccao critica nenhuma. Dois
    /// POST /cases concorrentes (cada pedido corre no seu `spawn_blocking`)
    /// liam a MESMA revisao, ambos validavam OK e ambos entravam no log. A
    /// partir dai `reconstruir` aplica o primeiro (revisao +1) e o segundo,
    /// cuja `expected_revision` ja nao bate, devolve `Err(Conflito)` — PARA
    /// SEMPRE, porque o log e append-only e nao ha como retirar o segundo. O
    /// caso morre nos dois sentidos: o GET responde 500 e todo o comando
    /// seguinte falha na leitura antes de chegar a apender.
    ///
    /// O teste nao mede latencia nem contagens: mede se o caso continua
    /// LEGIVEL depois da corrida, que e o invariante que se perdia.
    #[test]
    fn dois_comandos_concorrentes_na_mesma_revisao_nao_envenenam_o_caso() {
        let (_t, engine) = motor();

        // Varias rondas com case_id distintos: a janela e estreita e uma so
        // tentativa apanha-a de forma pouco fiavel.
        for ronda in 0..25 {
            let caso = format!("case-corrida-{ronda}");
            engine
                .case_command(&CaseEnvelope::novo(
                    &caso,
                    "abrir",
                    0,
                    "analista-a",
                    "sinal do Sentinel",
                    CaseEvent::CaseOpened {
                        title: "Acessos falhados".into(),
                        priority: CasePriority::High,
                        opened_by: "analista-a".into(),
                        sla: sla(),
                    },
                ))
                .unwrap();

            // Dois comandos DISTINTOS (command_id diferentes, logo a guarda de
            // idempotencia nao os cobre) validados contra a MESMA revisao 1.
            let a = CaseEnvelope::novo(
                &caso,
                "cmd-a",
                1,
                "analista-a",
                "dono",
                CaseEvent::CaseOwnerAssigned {
                    owner: "analista-a".into(),
                },
            );
            let b = CaseEnvelope::novo(
                &caso,
                "cmd-b",
                1,
                "analista-b",
                "titulo",
                CaseEvent::CaseTitleChanged {
                    title: "Acessos falhados (revisto)".into(),
                },
            );

            let porta = std::sync::Barrier::new(2);
            let (r_a, r_b) = std::thread::scope(|s| {
                let ta = s.spawn(|| {
                    porta.wait();
                    engine.case_command(&a)
                });
                let tb = s.spawn(|| {
                    porta.wait();
                    engine.case_command(&b)
                });
                (ta.join().unwrap(), tb.join().unwrap())
            });

            let aplicados = [&r_a, &r_b]
                .iter()
                .filter(|r| matches!(r, Ok((_, true))))
                .count();
            assert_eq!(
                aplicados, 1,
                "ronda {ronda}: exactamente UM comando pode aplicar sobre a revisao 1 \
                 (r_a={r_a:?}, r_b={r_b:?})"
            );

            let estado = engine
                .case_state(&caso, None)
                .unwrap_or_else(|e| panic!("ronda {ronda}: o caso ficou ILEGIVEL para sempre: {e}"))
                .unwrap();
            assert_eq!(
                estado.revision, 2,
                "ronda {ronda}: uma abertura + um comando aplicado = revisao 2"
            );
        }
    }
}

impl Engine {
    /// SPEC-0071 §7 — aplica um comando do Content Hub ao log.
    ///
    /// Valida contra o estado reconstruído ANTES de apender, pela mesma razão
    /// dos casos: um log que aceita comandos que a spec proíbe obriga a
    /// reconstrução a saber ignorá-los, e um log que se ignora a si próprio
    /// deixa de ser canónico.
    pub fn content_command(
        &self,
        envelope: &heraclitus_content::ContentEnvelope,
    ) -> Result<Lsn, HeraclitusError> {
        envelope
            .validar()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        // Auditoria recursiva 2026-10-03, iteração 1 — a mesma corrida que
        // A02 fechou em `case_command`. A validação abaixo só vale se o par
        // (reconstruir → apender) for atómico: sem o guard, dois comandos
        // concorrentes validavam contra o MESMO estado, ambos recebiam
        // `Ok(lsn)`, e `reconstruir` ignorava depois o perdedor (p.ex. um
        // rollout que chega atrás de uma revogação) — o cliente ouvia
        // "aplicado" sobre um comando que nunca tem efeito. O guard vive até
        // depois do `append`; é o único lock tomado aqui e o `append` não é
        // o idempotente, logo sem aninhamento nem risco de deadlock.
        let _guarda = self.content_lock.lock().unwrap();
        let mut estado = self.content_state(None)?;
        estado
            .aplicar(envelope)
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        let episode = envelope
            .para_episodio()
            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
        self.append(episode)
    }

    /// O estado do Content Hub, `AS OF LSN`.
    pub fn content_state(
        &self,
        as_of_lsn: Option<Lsn>,
    ) -> Result<heraclitus_content::ContentState, HeraclitusError> {
        const JANELA: usize = 20_000;
        let ate = as_of_lsn.unwrap_or_else(|| self.log.head());
        let mut envelopes = Vec::new();
        let mut cursor = 0u64;
        while cursor < ate {
            let linhas = self.log.scan_capped(cursor, ate, JANELA)?;
            if linhas.is_empty() {
                break;
            }
            let ultimo = linhas.last().map(|(lsn, _)| *lsn).unwrap_or(cursor);
            for (_, episode) in linhas.into_iter().filter(|(l, e)| self.a_vista(*l, e)) {
                if let Some(env) = heraclitus_content::do_episodio(&episode) {
                    envelopes.push(env);
                }
            }
            cursor = ultimo.saturating_add(1);
        }
        Ok(heraclitus_content::reconstruir(&envelopes))
    }
}

#[cfg(test)]
mod testes_content_spec0071 {
    use super::*;
    use heraclitus_content::{ContentEnvelope, ContentEvent, ContentRef, TenantRollout};

    fn motor() -> (tempfile::TempDir, Engine) {
        let temp = tempfile::tempdir().unwrap();
        let config = HeraclitusConfig {
            data_dir: temp.path().to_path_buf(),
            ..crate::modulos::configuracao_com_tudo()
        };
        (temp, Engine::open(&config).unwrap())
    }

    fn artefacto(id: &str) -> ContentRef {
        ContentRef {
            content_id: id.into(),
            version: "1.0.0".into(),
            digest: "ab".repeat(32),
        }
    }

    /// SUCESSO FALSO (auditoria recursiva 2026-10-03, iteração 1).
    ///
    /// `content_command` reconstruía o estado, validava e apendia sem secção
    /// crítica nenhuma — a mesma corrida que A02 fechou nos casos. Um Revoked
    /// e um RolloutChanged concorrentes viam ambos o artefacto Publicado,
    /// ambos validavam e ambos entravam no log (Revoke primeiro). O cliente
    /// do rollout recebia `Ok(lsn)`, mas `reconstruir` descarta o seu comando
    /// em silêncio (`Revogado`), e o estado AS OF o próprio LSN devolvido
    /// não mostra o rollout que lhe foi confirmado.
    ///
    /// O invariante medido: um comando confirmado com `Ok(lsn)` tem efeito
    /// no estado AS OF esse LSN. Com os dois serializados, ou o rollout entra
    /// antes da revogação (e é visível no seu LSN), ou é recusado.
    #[test]
    fn rollout_concorrente_com_revogacao_nao_e_confirmado_sem_efeito() {
        let (_t, engine) = motor();

        // Lastro no log: alarga a janela entre a reconstrução (que varre o
        // log todo) e o append, para a corrida ser apanhada de forma fiável
        // no código antigo.
        for i in 0..2_000 {
            engine
                .append(Episode::new(
                    "lastro",
                    EventKind::Custom("Lastro".into()),
                    format!("e{i}").into_bytes(),
                ))
                .unwrap();
        }

        for ronda in 0..25 {
            let x = artefacto(&format!("conector-{ronda}"));
            engine
                .content_command(&ContentEnvelope::novo(
                    format!("pub-{ronda}"),
                    "publisher",
                    "publicar",
                    ContentEvent::Published {
                        artefacto: x.clone(),
                        publisher: "forge".into(),
                        signing_key: "ed25519:k".into(),
                    },
                ))
                .unwrap();

            let revogar = ContentEnvelope::novo(
                format!("rev-{ronda}"),
                "operador-a",
                "comprometido",
                ContentEvent::Revoked {
                    artefacto: x.clone(),
                    reason: "chave comprometida".into(),
                },
            );
            let activar = ContentEnvelope::novo(
                format!("roll-{ronda}"),
                "operador-b",
                "activar",
                ContentEvent::RolloutChanged {
                    artefacto: x.clone(),
                    tenant_id: "tenant-t".into(),
                    rollout: TenantRollout::Active,
                    datasources: Vec::new(),
                },
            );

            let porta = std::sync::Barrier::new(2);
            let (r_rev, r_roll) = std::thread::scope(|s| {
                let ta = s.spawn(|| {
                    porta.wait();
                    engine.content_command(&revogar)
                });
                let tb = s.spawn(|| {
                    porta.wait();
                    engine.content_command(&activar)
                });
                (ta.join().unwrap(), tb.join().unwrap())
            });

            r_rev.unwrap_or_else(|e| panic!("ronda {ronda}: a revogação nunca falha: {e}"));
            if let Ok(lsn) = r_roll {
                let estado = engine.content_state(Some(lsn + 1)).unwrap();
                assert!(
                    estado.esta_activo(&x, "tenant-t"),
                    "ronda {ronda}: rollout confirmado em {lsn} mas sem efeito AS OF esse LSN"
                );
            }
            // Em qualquer ordem, a revogação ganha no fim.
            assert!(!engine
                .content_state(None)
                .unwrap()
                .esta_activo(&x, "tenant-t"));
        }
    }
}
