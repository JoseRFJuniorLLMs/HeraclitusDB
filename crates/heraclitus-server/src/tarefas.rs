//! O que cada banco faz sozinho: checkpoints, selagem, empacotamento, recolha,
//! vigia, retenção e relatórios. Um servidor com vários bancos tem um conjunto
//! destes por banco.

use crate::boot::Boot;
use crate::*;

/// As tarefas de um banco. Param quando se mandam parar.
pub struct Tarefas {
    fios: Vec<tokio::task::JoinHandle<()>>,
    ronda: Option<vigia::Ronda>,
}

impl Tarefas {
    pub async fn parar(self) {
        for f in &self.fios {
            f.abort();
        }
        // O vigia espera pelo pedaço que está a ler.
        let ronda = self.ronda;
        let _ = tokio::task::spawn_blocking(move || drop(ronda)).await;
    }
}

pub async fn lancar(
    engine: &Arc<Engine>,
    config: &HeraclitusConfig,
    sentinel_runtime: Option<Arc<modulos::SentinelRuntime>>,
    boot: &Boot,
) -> Result<Tarefas, HeraclitusError> {
    let engine = engine.clone();
    // Checkpoint PERIÓDICO das views (fast boot): limita a cauda que um boot
    // pós-crash tem de replayar — sem isto só havia checkpoint no arranque e
    // no shutdown gracioso. Nunca no caminho de escrita (spawn_blocking).
    let checkpoint_task = if config.checkpoint_interval_secs > 0 {
        let engine_ck = engine.clone();
        let sentinel_ck = sentinel_runtime.clone();
        let every = std::time::Duration::from_secs(config.checkpoint_interval_secs);
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // o primeiro tick dispara já; salta-o (o boot acabou de checkpointar)
            loop {
                tick.tick().await;
                let e = engine_ck.clone();
                let sentinel = sentinel_ck.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = e.checkpoint_views() {
                        tracing::warn!(error = %err, "checkpoint periódico falhou (próximo boot replaya mais cauda)");
                    }
                    if let Some(runtime) = sentinel {
                        if let Err(err) = runtime.checkpoint() {
                            tracing::warn!(error = %err, "checkpoint do Sentinel falhou (próximo boot replaya a cauda)");
                        }
                    }
                })
                .await;
            }
        }))
    } else {
        None
    };

    // Amostragem da memória dos índices (teto `index_memory_budget_bytes`):
    // percorre cada índice sob o lock de leitura dele, por isso fica fora do
    // caminho de escrita, como o checkpoint. A primeira amostra saiu do boot.
    let memoria_task = if config.index_memory_sample_secs > 0 {
        let engine_mem = engine.clone();
        let every = std::time::Duration::from_secs(config.index_memory_sample_secs);
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                let e = engine_mem.clone();
                let _ = tokio::task::spawn_blocking(move || e.amostrar_memoria_dos_indices()).await;
            }
        }))
    } else {
        None
    };

    // SPEC-027 — telemetria endógena: os vitais do motor entram no PRÓPRIO log
    // como episódios `SystemMetric` (opt-in via telemetry_interval_secs > 0),
    // consultáveis por GQL. Nunca no caminho de escrita do cliente.
    let telemetry_task = if config.telemetry_interval_secs > 0 {
        let engine_tl = engine.clone();
        let every = std::time::Duration::from_secs(config.telemetry_interval_secs);
        boot.warn_line(
            "Telemetria endógena",
            &format!("SystemMetric a cada {}s", config.telemetry_interval_secs),
        );
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // primeiro tick dispara já; salta-o
            loop {
                tick.tick().await;
                let e = engine_tl.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = e.emit_telemetry() {
                        tracing::warn!(error = %err, "telemetria endógena falhou neste tick");
                    }
                })
                .await;
            }
        }))
    } else {
        None
    };

    // Selagem por idade: sem ela só o tamanho fecha um segmento, e um registo
    // sem segmento fechado não tem prova de inclusão nem entra num selo.
    let v6_seal_task = if config.storage_format == heraclitus_core::StorageFormat::V6
        && config.v6_seal_interval_secs > 0
    {
        let log = engine.log.v6_arc().ok_or_else(|| {
            HeraclitusError::StorageEngine(
                "configuração v6 abriu um backend que não é V6Log".into(),
            )
        })?;
        let idade = std::time::Duration::from_secs(config.v6_seal_interval_secs);
        boot.ok_line(
            "Selagem HRKL v6",
            &format!("por tamanho ou ao fim de {}s", config.v6_seal_interval_secs),
        );
        Some(tokio::spawn(async move {
            // Verificar mais vezes do que a idade pedida limita o atraso a um
            // décimo dela; o tecto evita que uma idade de horas espere horas.
            let mut tick = tokio::time::interval((idade / 10).clamp(
                std::time::Duration::from_millis(500),
                std::time::Duration::from_secs(30),
            ));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let log = log.clone();
                match tokio::task::spawn_blocking(move || log.selar_se_mais_antigo(idade)).await {
                    Ok(Ok(None)) => {}
                    Ok(Ok(Some(s))) => tracing::info!(
                        segment = s.segment_id,
                        records = s.record_count,
                        "segmento HRKL v6 selado por idade"
                    ),
                    Ok(Err(err)) => tracing::warn!(error = %err, "selagem HRKL v6 falhou"),
                    Err(err) => tracing::warn!(error = %err, "task de selagem HRKL v6 falhou"),
                }
            }
        }))
    } else {
        None
    };

    let ritmo = (config.scrub_interval_secs > 0).then(|| vigia::Ritmo {
        intervalo: std::time::Duration::from_secs(config.scrub_interval_secs),
        por_segundo: config.scrub_records_per_sec,
        reparar: config.scrub_repair,
    });
    let ronda = vigia::lancar(&engine, ritmo);
    if ritmo.is_some() && ronda.is_some() {
        boot.ok_line(
            "Vigia do disco",
            &format!(
                "uma volta à base a cada {}s, até {} registros/s",
                config.scrub_interval_secs, config.scrub_records_per_sec
            ),
        );
    }

    // SPEC-0050 Fase 2 — packing RAW→PACKED em background. A implementação
    // desloca compressão/fsync para `spawn_blocking` e só toma o mutex do
    // writer durante o publish curto do HRKM; append nunca espera por Zstd.
    let v6_packing_task = if config.storage_format == heraclitus_core::StorageFormat::V6
        && config.v6_packing_interval_secs > 0
    {
        let log = engine.log.v6_arc().ok_or_else(|| {
            HeraclitusError::StorageEngine(
                "configuração v6 abriu um backend que não é V6Log".into(),
            )
        })?;
        let every = std::time::Duration::from_secs(config.v6_packing_interval_secs);
        boot.ok_line(
            "Packer HRKL v6",
            &format!("background a cada {}s", config.v6_packing_interval_secs),
        );
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                match log
                    .clone()
                    .pack_pending_async(heraclitus_log::v6::PackingProfile::Balanced)
                    .await
                {
                    Ok(outcomes) => {
                        for outcome in outcomes {
                            tracing::info!(
                                segment = outcome.receipt.segment_id,
                                records = outcome.stats.record_count,
                                blocks = outcome.stats.block_count,
                                physical_bytes = outcome.stats.physical_size,
                                compression_ratio = outcome.stats.compression_ratio(),
                                "packing HRKL v6 publicado"
                            );
                        }
                    }
                    Err(err) => tracing::warn!(error = %err, "packing HRKL v6 falhou"),
                }
            }
        }))
    } else {
        None
    };

    // SPEC-0050 §90–§97 — GC de gerações físicas.
    //
    // Até 2026-08-29 o `plan_gc`/`commit_gc` não tinham chamador nenhum: a
    // política estava escrita, testada e com injecção de crash, e nunca corria.
    // O efeito era invisível e caro — o `record_pack` marca a geração RAW como
    // `Superseded` e nada a removia, portanto cada banco guardava RAW **e**
    // PACKED de tudo, para sempre.
    let v6_gc_task = if config.storage_format == heraclitus_core::StorageFormat::V6
        && config.v6_gc_interval_secs > 0
    {
        let log = engine.log.v6_arc().ok_or_else(|| {
            HeraclitusError::StorageEngine(
                "configuração v6 abriu um backend que não é V6Log".into(),
            )
        })?;
        // O mesmo log visto como `AnyLog`, que e o que o motor regulatorio
        // aceita: a reconciliacao de §94 corre neste mesmo ciclo.
        let log_regulatorio = engine.log.clone();
        // SPEC-0046 §94 — o bit `legal_hold` vive no HRKM; os holds vivem no
        // log. Um restauro de manifesto, uma migração, ou um arranque sobre um
        // HRKM mais antigo que o log deixam os dois a discordar — e quem perde
        // é o hold, porque o default de `RetentionPolicy` é `legal_hold: false`.
        // O log é a autoridade; o HRKM é derivado.
        //
        // Esta reconciliação corria aqui, SÍNCRONA e na thread do reactor, e
        // custava um replay do log inteiro. Não escrevia linha nenhuma quando
        // não encontrava nada (`Ok(0) => {}`), portanto era um custo invisível
        // — num arranque medido, o vão sem log entre a linha do Packer e o bind
        // do gRPC foi de 6m46s, 41% do arranque.
        //
        // Sai do caminho de arranque sem perder a garantia: o ciclo do GC
        // reconcilia ANTES de cada colheita e, se a reconciliação falhar, salta
        // a colheita dessa passagem (`continue`). Nenhuma coleta pode acontecer
        // sem uma reconciliação fresca imediatamente antes — que é a
        // propriedade que interessa. Correr também no arranque era cinto e
        // suspensórios, pagos na latência de abertura da base.
        //
        // Fica na tarefa periódica, executada uma vez à entrada e em
        // `spawn_blocking`, para não bloquear o reactor como bloqueava aqui.
        let every = std::time::Duration::from_secs(config.v6_gc_interval_secs);
        let opts = heraclitus_log::v6::GcRunOptions {
            keep_manifests: config.v6_gc_keep_manifests,
            // §127: uma passagem automática NUNCA coleta quarentena. Isso é um
            // pedido explícito de um operador que sabe que está a destruir
            // evidência.
            collect_quarantined: false,
        };
        match log.gc_reclaimable_bytes() {
            Ok(bytes) if bytes > 0 => boot.ok_line(
                "GC HRKL v6",
                &format!(
                    "background a cada {}s; {} recuperáveis agora",
                    config.v6_gc_interval_secs,
                    human_bytes(bytes)
                ),
            ),
            _ => boot.ok_line(
                "GC HRKL v6",
                &format!("background a cada {}s", config.v6_gc_interval_secs),
            ),
        }
        // A cache do estado regulatório vive no Engine; as reconciliações
        // desta tarefa estendem-na pela cauda em vez de replayar o log inteiro.
        let cache_regulatoria = engine.regulatory_cache.clone();
        Some(tokio::spawn(async move {
            // A reconciliação que corria no arranque passa para aqui: acontece
            // logo, sem esperar pelo primeiro tick, mas em `spawn_blocking` e
            // fora do caminho que a base tem de percorrer para abrir.
            {
                let inicial = log_regulatorio.clone();
                let cache = cache_regulatoria.clone();
                match tokio::task::spawn_blocking(move || {
                    heraclitus_compliance::RegulatoryPolicyEngine::new(inicial)
                        .with_cache(cache)
                        .reconcile_legal_holds()
                })
                .await
                {
                    Ok(Ok(marcados)) if marcados > 0 => tracing::info!(
                        segmentos = marcados,
                        "legal holds reconciliados no arranque (§94)"
                    ),
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => tracing::warn!(
                        error = %error,
                        "reconciliacao inicial de legal holds falhou; o GC volta a tentar antes de coletar"
                    ),
                    Err(error) => tracing::warn!(
                        error = %error,
                        "worker da reconciliacao inicial de legal holds falhou"
                    ),
                }
            }
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                // SPEC-0046 §94 — reconciliar ANTES de coletar, e nao por
                // simetria: o `set_legal_hold_range` so marca os segmentos que
                // existiam no momento em que o hold foi colocado. Um segmento
                // selado DEPOIS disso, dentro do mesmo intervalo de LSN, fica
                // sem o bit no HRKM e o GC coletava-o — apagando prova sob
                // retencao judicial sem nada o assinalar.
                //
                // A janela era teorica enquanto nada em producao conseguia
                // colocar um hold. Deixou de ser quando o RPC `admin` passou a
                // conseguir. Reconciliar aqui e barato (le o estado por replay
                // e carimba os segmentos em falta) e fecha-a.
                //
                // Uma falha na reconciliacao SALTA a coleta desta passagem: e a
                // ordem fail-closed. Coletar com holds possivelmente por
                // aplicar seria trocar prova por espaco em disco.
                let reconciliado = {
                    let gc_log = log_regulatorio.clone();
                    let cache = cache_regulatoria.clone();
                    tokio::task::spawn_blocking(move || {
                        heraclitus_compliance::RegulatoryPolicyEngine::new(gc_log)
                            .with_cache(cache)
                            .reconcile_legal_holds()
                    })
                    .await
                };
                match reconciliado {
                    Ok(Ok(marcados)) => {
                        if marcados > 0 {
                            tracing::info!(
                                segmentos = marcados,
                                "legal holds reconciliados antes do GC"
                            );
                        }
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(
                            error = %error,
                            "reconciliacao de legal holds falhou: GC adiado nesta passagem"
                        );
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "worker de reconciliacao de legal holds falhou: GC adiado"
                        );
                        continue;
                    }
                }
                match log.clone().collect_garbage_async(opts).await {
                    Ok(execution) => {
                        // A esmagadora maioria das passagens não encontra nada;
                        // registá-las encheria o log de ruído e escondia as que
                        // interessam.
                        if !execution.removed.is_empty()
                            || !execution.orphaned.is_empty()
                            || !execution.cold_detached.is_empty()
                        {
                            tracing::info!(
                                manifest_generation = execution.manifest_generation,
                                removed = execution.removed.len(),
                                orphaned = execution.orphaned.len(),
                                cold_detached = execution.cold_detached.len(),
                                lakehouse_detached = execution.lakehouse_detached.len(),
                                "GC HRKL v6"
                            );
                        }
                        // §176/§82 — o que este GC desligou do HRKM mas não pode
                        // apagar. Reportar a dívida é honesto; fingir a remoção
                        // não é, e um objecto vivo num bucket contado como
                        // removido é espaço que ninguém volta a procurar.
                        for location in &execution.cold_detached {
                            tracing::warn!(
                                location = %location,
                                "geração fria desligada do HRKM: os bytes ficam no object store até o tier os coletar"
                            );
                        }
                        for location in &execution.lakehouse_detached {
                            tracing::warn!(
                                location = %location,
                                "projecção lakehouse desligada do HRKM: a remoção é das regras do lakehouse (§176)"
                            );
                        }
                    }
                    Err(err) => tracing::warn!(error = %err, "GC HRKL v6 falhou"),
                }
            }
        }))
    } else {
        if config.storage_format == heraclitus_core::StorageFormat::V6 {
            // Desligado é uma escolha legítima — mas tem de ser uma escolha
            // informada, e o número é o que a torna informada.
            let detalhe = match engine.log.v6_arc().map(|l| l.gc_reclaimable_bytes()) {
                Some(Ok(bytes)) if bytes > 0 => format!(
                    "DESLIGADO (v6_gc_interval_secs = 0): {} de gerações superseded ficam em disco",
                    human_bytes(bytes)
                ),
                _ => "DESLIGADO (v6_gc_interval_secs = 0)".to_string(),
            };
            boot.warn_line("GC HRKL v6", &detalhe);
        }
        None
    };

    // SPEC-0050 Fase 4 — a fila nasce do HRKM e sobrevive a restart. Sidecar
    // ausente/corrompido só custa pruning; o worker reconstrói-o depois do
    // packing e nunca bloqueia append.
    let v6_hrki_task = if config.storage_format == heraclitus_core::StorageFormat::V6
        && config.v6_hrki_interval_secs > 0
    {
        let log = engine.log.v6_arc().ok_or_else(|| {
            HeraclitusError::StorageEngine(
                "configuração v6 abriu um backend que não é V6Log".into(),
            )
        })?;
        let mut policy = heraclitus_log::v6::hrki::IndexPolicySet::new();
        if config.v6_hrki_index_agent_id {
            policy = policy.com(
                "agent_id",
                heraclitus_log::v6::hrki::IndexPolicy::PublicTechnical,
            );
        }
        if config.v6_hrki_index_session_id {
            policy = policy.com(
                "session_id",
                heraclitus_log::v6::hrki::IndexPolicy::PublicTechnical,
            );
        }
        let fpr = config.v6_hrki_bloom_fpr;
        let every = std::time::Duration::from_secs(config.v6_hrki_interval_secs);
        boot.ok_line(
            "HRKI v6",
            &format!(
                "background a cada {}s; Bloom FPR {}",
                config.v6_hrki_interval_secs, fpr
            ),
        );
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                match log
                    .clone()
                    .build_pending_hrki_async(policy.clone(), None, fpr)
                    .await
                {
                    Ok(outcomes) => {
                        for outcome in outcomes {
                            tracing::info!(
                                segment = outcome.segment_id,
                                generation = outcome.generation,
                                bytes = outcome.size,
                                path = %outcome.path.display(),
                                "sidecar HRKI publicado"
                            );
                        }
                    }
                    Err(err) => tracing::warn!(error = %err, "reconstrução HRKI falhou"),
                }
            }
        }))
    } else {
        None
    };

    // SPEC-0050 Fase 6 — projecção lakehouse em background.
    //
    // É a prioridade mais baixa do trabalho de fundo (§147): a fila nasce do
    // HRKM, um segmento só entra nela depois de selado E empacotado, e falhar
    // aqui nunca toca no caminho de escrita — §209 exige exactamente isso.
    // Fica atrás da feature `tier` porque é lá que Parquet/Iceberg/Delta e o
    // `object_store` vivem; o log continua a não os conhecer.
    #[cfg(feature = "tier")]
    let v6_lakehouse_task = if config.storage_format == heraclitus_core::StorageFormat::V6
        && config.v6_lakehouse_interval_secs > 0
    {
        let log = engine.log.v6_arc().ok_or_else(|| {
            HeraclitusError::StorageEngine(
                "configuração v6 abriu um backend que não é V6Log".into(),
            )
        })?;
        // O destino tem de estar utilizável ANTES de o servidor declarar a
        // task viva. Descobrir no primeiro tick que o caminho não existe daria
        // um servidor que anuncia exportação e nunca exporta.
        let destino = config.v6_lakehouse_path.clone();
        if let Some(pai) = std::path::Path::new(&destino).parent() {
            if !destino.contains("://") && !pai.as_os_str().is_empty() {
                std::fs::create_dir_all(&destino)?;
            }
        }
        let worker = heraclitus_tier::LakehouseWorker::open_location(
            &destino,
            config.v6_lakehouse_table.clone(),
            log.manifest().storage_namespace_id,
        )?;
        let every = std::time::Duration::from_secs(config.v6_lakehouse_interval_secs);
        boot.ok_line(
            "Lakehouse v6",
            &format!(
                "background a cada {}s; tabela `{}` em {}",
                config.v6_lakehouse_interval_secs, config.v6_lakehouse_table, destino
            ),
        );
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                match worker.export_pending(&log).await {
                    Ok(saidas) => {
                        for saida in saidas {
                            tracing::info!(
                                segment = saida.segment_id,
                                generation = saida.generation,
                                rows = saida.rows,
                                bytes = saida.size,
                                delta_version = ?saida.delta_version,
                                attached = saida.attached,
                                path = %saida.path,
                                "projecção lakehouse publicada"
                            );
                        }
                    }
                    Err(err) => tracing::warn!(error = %err, "exportação lakehouse falhou"),
                }
            }
        }))
    } else {
        None
    };

    // C2.6 — task de compaction do cold tier (feature `tier`, opt-in via
    // tier_compaction_interval_secs > 0). A cada tick, segmentos demotados com
    // fração de tombstones acima da CompactionPolicy são reescritos sem eles.
    // Nunca sob replicação (o object store é local ao nó) e nunca no caminho
    // de escrita do cliente.
    #[cfg(feature = "tier")]
    let tier_compaction_task = if config.tier_compaction_interval_secs > 0
        && config.storage_format != heraclitus_core::StorageFormat::V6
    {
        let engine_tc = engine.clone();
        let every = std::time::Duration::from_secs(config.tier_compaction_interval_secs);
        boot.warn_line(
            "Compaction do cold tier",
            &format!("tick a cada {}s", config.tier_compaction_interval_secs),
        );
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // primeiro tick dispara já; salta-o
            let policy = heraclitus_tier::CompactionPolicy::default();
            loop {
                tick.tick().await;
                if engine_tc.is_replicated() {
                    continue; // objetos cold são locais ao nó — não compactar em cluster
                }
                match engine_tc.tier_compaction_tick(&policy).await {
                    Ok(rs) if !rs.is_empty() => {
                        for r in rs {
                            tracing::info!(
                                segment = r.segment_id,
                                dropped = r.dropped,
                                kept = r.record_count,
                                "tier: segmento cold compactado (novo recibo Merkle)"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "tier: tick de compaction falhou")
                    }
                }
            }
        }))
    } else {
        None
    };

    // §3.9 — task de consolidação (distill, feature `distill`, opt-in via
    // distill_interval_secs > 0). A cada tick agrupa os episódios novos e
    // emite Facts no log via Engine::append. Nunca sob replicação (cursor
    // local ao nó, v0) e nunca no caminho de escrita do cliente.
    #[cfg(feature = "distill")]
    let distill_task = if config.distill_interval_secs > 0 {
        let engine_ds = engine.clone();
        let every = std::time::Duration::from_secs(config.distill_interval_secs);
        boot.warn_line(
            "Consolidação (distill)",
            &format!("tick a cada {}s", config.distill_interval_secs),
        );
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // primeiro tick dispara já; salta-o
            let cfg = heraclitus_distill::DistillConfig::default();
            loop {
                tick.tick().await;
                if engine_ds.is_replicated() {
                    continue; // v0: cursor local ao nó — não consolidar em cluster
                }
                let e = engine_ds.clone();
                let cfg = cfg.clone();
                let _ = tokio::task::spawn_blocking(move || match e.distill_tick(&cfg) {
                    Ok(lsns) if !lsns.is_empty() => {
                        tracing::info!(facts = lsns.len(), "distill: novos Facts consolidados")
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!(error = %err, "distill: tick falhou"),
                })
                .await;
            }
        }))
    } else {
        None
    };

    // Compliance daemon (RFC 3161 watermark timestamping). Off by default; never
    // on the append path. Receipts under `<data_dir>/receipts`.
    // (a guarda de soberania vive em `instalar_guarda_de_soberania`, abaixo)
    let compliance_task = if config.compliance_enabled {
        use heraclitus_compliance::icp::TimestampValidationPolicy;
        use heraclitus_compliance::secure_tsa::{SecureTsaClient, TlsPolicy};
        use heraclitus_compliance::trust_store::TrustStore;
        use heraclitus_compliance::{run_worker, HttpTsa, LocalTsa, TsaClient, WorkerConfig};
        use std::time::Duration;

        let modo = config.compliance_tsa_mode.to_ascii_lowercase();
        // Auditoria 2027-01-01: a guarda de soberania só era instalada no
        // ramo https; com sovereignty=controlled/strict e tsa_mode=http o
        // egress acontecia sem decisão nenhuma — a configuração dizia uma
        // coisa e o processo fazia outra. Recusar arrancar.
        if !matches!(
            config
                .compliance_sovereignty_mode
                .to_ascii_lowercase()
                .as_str(),
            "off" | ""
        ) && modo != "https"
        {
            return Err(HeraclitusError::Config(format!(
                "compliance_sovereignty_mode={} exige compliance_tsa_mode=https (está `{modo}`): \
                 sem isso o egress da ACT contornava a guarda de soberania",
                config.compliance_sovereignty_mode
            )));
        }
        let (tsa, evidence_status): (std::sync::Arc<dyn TsaClient + Send + Sync>, String) =
            match modo.as_str() {
                // SPEC-0046 §10/§11 — o caminho de produção.
                "https" => {
                    let dir = config.compliance_trust_store_dir.as_ref().ok_or_else(|| {
                        HeraclitusError::Config(
                            "compliance_tsa_mode=https exige HERACLITUS_COMPLIANCE_TRUST_STORE com as âncoras do órgão (§11)"
                                .into(),
                        )
                    })?;
                    let (store, relatorio) = TrustStore::load_dir(dir)
                        .map_err(|e| HeraclitusError::Config(format!("trust store: {e}")))?;
                    // Arrancar com o trust store vazio daria um servidor que
                    // aceita carimbos que ninguém autenticou e os grava como
                    // recibos. Recusar arrancar é a resposta certa: a falha é de
                    // configuração e tem correcção óbvia.
                    if store.is_empty() {
                        return Err(HeraclitusError::Config(format!(
                            "trust store `{}` sem âncoras utilizáveis ({} ficheiro(s) vistos, {} recusado(s)): sem âncoras não há ACT a autenticar",
                            dir.display(),
                            relatorio.files_seen,
                            relatorio.files_seen.saturating_sub(store.len())
                        )));
                    }
                    boot.ok_line(
                        "Trust store",
                        &format!("{} âncora(s) de {}", store.len(), dir.display()),
                    );
                    // §9 — revogação, quando o operador instalou CRLs.
                    let crls = match config.compliance_crl_dir.as_ref() {
                        Some(d) => {
                            let (crls, rel) = heraclitus_compliance::crl::CrlStore::load_dir(d)
                                .map_err(|e| HeraclitusError::Config(format!("CRLs: {e}")))?;
                            // Pedir consulta de revogação e não a poder fazer
                            // pararia toda a ancoragem no primeiro carimbo,
                            // com um erro por marco em vez de um no arranque.
                            if crls.is_empty() {
                                return Err(HeraclitusError::Config(format!(
                                    "pasta de CRLs `{}` sem CRLs utilizáveis ({} ficheiro(s) vistos)",
                                    d.display(),
                                    rel.files_seen
                                )));
                            }
                            boot.ok_line(
                                "CRLs",
                                &format!("{} CRL(s) de {}", crls.len(), d.display()),
                            );
                            Some(crls)
                        }
                        None => None,
                    };
                    let revogacao_ligada = crls.is_some();

                    let mut timestamp_policy = TimestampValidationPolicy::default();
                    if let Some(oid) = config.compliance_tsa_policy_oid.as_deref() {
                        timestamp_policy.required_policy_oid = Some(oid.parse().map_err(|e| {
                            HeraclitusError::Config(format!(
                                "HERACLITUS_COMPLIANCE_TSA_POLICY_OID `{oid}`: {e}"
                            ))
                        })?);
                        boot.ok_line("Política RFC 3161", oid);
                    }

                    let mut cliente = SecureTsaClient::new(
                        config.compliance_tsa_url.clone(),
                        config.compliance_tsa_policy.clone(),
                        store,
                        TlsPolicy::default(),
                        Duration::from_secs(15),
                    )
                    .map_err(|e| HeraclitusError::Config(format!("cliente ACT: {e}")))?
                    .with_verifier(timestamp_policy);
                    if let Some(crls) = crls {
                        cliente = cliente
                            .with_crls(
                                crls,
                                heraclitus_compliance::crl::CrlPolicy {
                                    max_staleness: Duration::from_secs(
                                        config.compliance_crl_max_staleness_secs,
                                    ),
                                    exigir_next_update: config.compliance_crl_exigir_next_update,
                                },
                            )
                            .map_err(|e| HeraclitusError::Config(e.to_string()))?;
                    }

                    let estado = if revogacao_ligada {
                        "token externo VERIFICADO contra âncoras instaladas · revogação \
                         consultada por CRL"
                            .to_string()
                    } else {
                        "token externo VERIFICADO contra âncoras instaladas · revogação NÃO \
                         consultada (sem HERACLITUS_COMPLIANCE_CRL_DIR)"
                            .to_string()
                    };
                    (
                        instalar_guarda_de_soberania(
                            cliente,
                            config,
                            engine.log.clone(),
                            engine.clone(),
                        )?,
                        estado,
                    )
                }
                "http" => (
                    std::sync::Arc::new(HttpTsa::new(
                        config.compliance_tsa_url.clone(),
                        config.compliance_tsa_policy.clone(),
                    )),
                    "token externo SEM validação CMS/X.509/ICP-Brasil e em claro na rede".into(),
                ),
                _ => (
                    std::sync::Arc::new(LocalTsa::generate(config.compliance_tsa_policy.clone())),
                    "token de desenvolvimento; não é ICP-Brasil".into(),
                ),
            };
        let wcfg = WorkerConfig::new(
            Duration::from_secs(config.compliance_interval_secs.max(1)),
            config.compliance_min_lsn_step,
            config.data_dir.join("receipts"),
        );
        let linha = format!(
            "ancoragem ATIVA · modo {} · {}",
            config.compliance_tsa_mode, evidence_status
        );
        if modo == "https" {
            boot.ok_line("Compliance evidence", &linha);
        } else {
            boot.warn_line("Compliance evidence", &linha);
        }
        // SPEC-0050 §7.2 — o worker corre sobre `AnyLog`, não sobre o `Log`
        // legado. O compromisso é calculado a partir do `DatabaseManifest`,
        // que ambos os backends publicam: o legado dá raízes Merkle físicas,
        // o HRKL v6 dá raízes lógicas canónicas, e os dois domínios são
        // separados no imprint para que um verificador não possa aplicar o
        // errado e reportar fraude onde não há.
        let log = engine.log.clone();
        Some(tokio::spawn(run_worker(
            log,
            tsa,
            wcfg,
            std::future::pending::<()>(),
        )))
    } else {
        None
    };

    // Retenção: as regras aplicam-se de tempos a tempos; apagar do disco o que já se
    // mandou sair tenta-se mais vezes, porque pode ter ficado à espera de alguém.
    let retencao_task = if config.retention_interval_secs > 0 && engine.log.v6_arc().is_some() {
        let engine = engine.clone();
        let passagem = std::time::Duration::from_secs(config.retention_interval_secs);
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(passagem.min(std::time::Duration::from_secs(30)));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ultima: Option<std::time::Instant> = None;
            loop {
                tick.tick().await;
                let regras = ultima.is_none_or(|u| u.elapsed() >= passagem);
                if regras {
                    ultima = Some(std::time::Instant::now());
                }
                let engine = engine.clone();
                let r = tokio::task::spawn_blocking(move || {
                    if regras && engine.lidera() {
                        engine.passar_retencao(false)?;
                    }
                    engine.apagar_descartados()
                })
                .await;
                match r {
                    Ok(Ok(Some(f))) if f.registos > 0 => tracing::info!(
                        registos = f.registos,
                        segmentos = f.segmentos,
                        bytes = f.bytes,
                        suspensos = f.suspensos.len(),
                        "retenção: conteúdo apagado do disco"
                    ),
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::error!(error = %e, "a retenção falhou"),
                    Err(e) => tracing::error!(error = %e, "a retenção parou a meio"),
                }
            }
        }))
    } else {
        None
    };

    #[allow(unused_mut)]
    let mut fios = vec![
        retencao_task,
        checkpoint_task,
        memoria_task,
        telemetry_task,
        v6_seal_task,
        v6_packing_task,
        v6_gc_task,
        v6_hrki_task,
        compliance_task,
    ];
    #[cfg(feature = "tier")]
    fios.extend([v6_lakehouse_task, tier_compaction_task]);
    #[cfg(feature = "distill")]
    fios.push(distill_task);
    Ok(Tarefas {
        fios: fios.into_iter().flatten().collect(),
        ronda,
    })
}
