//! heraclitus-server — gRPC (tonic) + minimal REST (axum), §3.14.
//! The server composes; the storage knows nothing about HTTP or LLMs.

#[cfg(feature = "agent")]
pub mod agent_plane;
pub mod alcance; // que registos cada credencial vê e grava
mod auth;
pub mod boot;
#[cfg(feature = "replication")]
pub mod cluster; // SPEC-015/021: wiring do consenso Raft (nó de cluster sobre o log)
pub mod embedded;
pub mod engine;
pub mod external_intent;
#[cfg(feature = "analytics")]
pub mod flight_grpc; // SPEC-016: protocolo Arrow Flight real (gRPC, tonic 0.14)
pub mod grpc;
#[cfg(feature = "soc")]
mod grpc_soc;
pub mod limites; // o que cada cliente pode ocupar
pub mod modulos; // o que é opcional, e o que está ligado
pub mod painel; // uma página para ver a base; desligada por omissão
#[cfg(feature = "agent")]
pub mod platform_source; // SPEC-0074/0075/0076: o plano de evidência de agentes
pub mod recusas; // quem foi impedido, no log
pub mod rest;
#[cfg(feature = "soc")]
pub mod telemetry_probe;
pub mod trusted_admin;
pub mod vigia; // relê a base aos poucos e avisa se o disco mudou

pub use embedded::Embedded;
pub use engine::Engine;

use crate::boot::{group, Boot};
use heraclitus_core::{FsyncPolicy, HeraclitusConfig, HeraclitusError};
use heraclitus_proto::v1::heraclitus_server::HeraclitusServer;
use std::sync::Arc;

/// Serve gRPC on `config.grpc_addr` and REST on `config.rest_addr` until
/// the provided shutdown future resolves.
// tonic's interceptor must return `Result<_, Status>` by value; `Status` is a
// large enum, so the `result_large_err` lint fires on the auth closure. Boxing
// is not an option (the trait signature is fixed by tonic), so allow it here.
#[allow(clippy::result_large_err)]
pub async fn serve(
    config: HeraclitusConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), HeraclitusError> {
    serve_with(config, shutdown, Boot::auto()).await
}

/// Como [`serve`], mas com o plano de evidência de agentes já lido do mesmo
/// ficheiro de configuração (SPEC-0074 §22).
///
/// O binário do servidor usa esta entrada porque é ele que conhece o caminho do
/// TOML; quem embebe o motor e não quer o plano de agentes continua a usar
/// [`serve`], que o lê só do ambiente (e portanto, por omissão, desligado).
#[cfg(feature = "agent")]
#[allow(clippy::result_large_err)]
pub async fn serve_with_agent_plane(
    config: HeraclitusConfig,
    plane: agent_plane::AgentPlane,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), HeraclitusError> {
    serve_inner(config, Some(plane), shutdown, Boot::auto(), None).await
}

/// Like [`serve`], but with an explicit boot narrator. `serve` uses
/// [`Boot::auto`] (a pretty console boot on a TTY, plain `tracing` otherwise);
/// pass [`Boot::silent`] to suppress the startup narration entirely.
#[allow(clippy::result_large_err)]
pub async fn serve_with(
    config: HeraclitusConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    boot: Boot,
) -> Result<(), HeraclitusError> {
    #[cfg(feature = "agent")]
    {
        serve_inner(config, None, shutdown, boot, None).await
    }
    #[cfg(not(feature = "agent"))]
    {
        serve_inner(config, shutdown, boot, None).await
    }
}

/// Recusa a configuração que pede o que este binário não traz. Ignorá-la seria
/// pior: um nó com `[replication]` e sem o código dela servia sozinho, e as
/// gravações que o operador julgava em três máquinas ficavam numa.
fn exigir_no_binario(config: &HeraclitusConfig) -> Result<(), HeraclitusError> {
    for (pedido, traz, chave, feature) in [
        (
            config.replication.is_some(),
            cfg!(feature = "replication"),
            "[replication]",
            "replication",
        ),
        (
            config.flight_addr.is_some(),
            cfg!(feature = "analytics"),
            "flight_addr",
            "analytics",
        ),
        (
            config.v6_lakehouse_interval_secs > 0,
            cfg!(feature = "tier"),
            "v6_lakehouse_interval_secs",
            "tier",
        ),
        (
            config.tier_compaction_interval_secs > 0,
            cfg!(feature = "tier"),
            "tier_compaction_interval_secs",
            "tier",
        ),
        (
            config.distill_interval_secs > 0,
            cfg!(feature = "distill"),
            "distill_interval_secs",
            "distill",
        ),
    ] {
        if pedido && !traz {
            return Err(HeraclitusError::Config(format!(
                "a configuração define {chave}, que este servidor não traz; use um compilado com \
                 --features {feature}{}, ou tire a chave",
                if feature == "replication" {
                    " (a edição completa já o é)"
                } else {
                    ""
                }
            )));
        }
    }
    Ok(())
}

/// Readiness fires after engine recovery and all listeners have bound.
pub async fn serve_with_readiness(
    config: HeraclitusConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ready: impl FnOnce() -> Result<(), HeraclitusError> + Send + 'static,
) -> Result<(), HeraclitusError> {
    #[cfg(feature = "agent")]
    {
        serve_inner(config, None, shutdown, Boot::auto(), Some(Box::new(ready))).await
    }
    #[cfg(not(feature = "agent"))]
    {
        serve_inner(config, shutdown, Boot::auto(), Some(Box::new(ready))).await
    }
}

#[allow(clippy::result_large_err)]
async fn serve_inner(
    config: HeraclitusConfig,
    #[cfg(feature = "agent")] agent: Option<agent_plane::AgentPlane>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    boot: Boot,
    ready: Option<Box<dyn FnOnce() -> Result<(), HeraclitusError> + Send>>,
) -> Result<(), HeraclitusError> {
    // `HeraclitusConfig` também pode ser construído diretamente por embedding
    // (sem `load`); os gates de segurança precisam valer nos dois caminhos.
    config.validate_security()?;
    exigir_no_binario(&config)?;
    let (avisar, a_parar) = tokio::sync::watch::channel(false);
    let shutdown = async move {
        shutdown.await;
        let _ = avisar.send(true);
    };
    // O provider do rustls escolhe-se aqui e não por omissão: com dois na árvore
    // (basta uma feature opcional trazer o segundo) o TLS do tonic entra em
    // pânico. `Err` é já haver um instalado por quem embebe o servidor.
    let _ = rustls::crypto::ring::default_provider().install_default();
    boot.banner(env!("CARGO_PKG_VERSION"));
    let fsync = match &config.fsync {
        FsyncPolicy::Always => "fsync sempre (durabilidade máxima)".to_string(),
        FsyncPolicy::Shared => {
            "cada gravação confirmada no disco, com fsync partilhado".to_string()
        }
        FsyncPolicy::GroupCommit { interval_ms } => format!("group-commit a cada {interval_ms}ms"),
    };
    boot.info_line("Dados", &config.data_dir.display().to_string());
    boot.info_line("Durabilidade", &fsync);
    boot.info_line(
        "Memtable",
        &format!("{} eventos", group(config.memtable_cap as u64)),
    );
    boot.info_line(
        "Plataforma",
        &format!(
            "{} | allocator: {}",
            heraclitus_platform::detect_capabilities().summary_line(),
            crate::boot::allocator_em_uso()
        ),
    );

    let engine = Arc::new(Engine::open_with_boot(&config, &boot)?);

    // SPEC-0074/0075/0076 — o plano de evidência de agentes.
    //
    // Sobe DEPOIS do motor (precisa do log) e ANTES do gRPC: se o operador
    // configurou o gateway em `enforce`, um servidor que aceitasse tráfego
    // antes de o proxy estar de pé seria uma janela em que nada é imposto.
    #[cfg(feature = "agent")]
    let (agent_stop, agent_services) = {
        let plane = match agent {
            Some(p) => p,
            None => agent_plane::AgentPlane::load(None)?,
        };
        let ligado = engine.modulos.tem(modulos::Modulo::Agent);
        if plane.enabled() && !ligado {
            return Err(HeraclitusError::Config(
                "[agent_black_box] ou [agent_gateway] está ligado, mas falta \"agent\" em \
                 `modules`"
                    .into(),
            ));
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        // SPEC-0077 §21/§48 — a Platform Console sobe INDEPENDENTEMENTE do
        // módulo de agentes. Antes, todo este bloco estava atrás de
        // `plane.enabled()`, e a consequência era que o único sítio onde o
        // HeraclitusDB tinha uma cara era dentro do módulo de agentes: quem
        // não os usava não tinha superfície nenhuma, e quem os usava via o
        // produto inteiro apresentado como um monitor de agentes.
        //
        // Só os listeners do MÓDULO continuam atrás do interruptor — o
        // `spawn` gateia OTLP/HTTP, OTLP/gRPC e o proxy MCP um a um.
        if !ligado {
            (tx, None)
        } else {
            // Validar SEMPRE, não só com o módulo ligado: a Consola sobe de
            // qualquer forma, e o gate de produção do `console.addr` vive aqui.
            // Auditoria recursiva 2026-10-03, iteração 2: atrás de
            // `plane.enabled()`, `production_mode = true` sem `[agent_black_box]`
            // servia a Consola em `0.0.0.0:8080` sem autenticação. Com o módulo
            // desligado os restantes gates (OTLP, gateway, enforce) já
            // devolvem Ok por si, por isso o perfil de dev não muda.
            plane.validate(&config)?;
            let runtime = agent_plane::build_runtime(engine.clone(), &plane, &config)?;
            let services = heraclitus_agent_gateway::spawn(runtime, rx).await?;
            // Duas linhas de arranque, porque são dois factos diferentes: onde
            // vive a superfície do produto, e se o módulo opcional está de pé.
            // Fundi-las era o que fazia o operador ler "Agent Black Box" como o
            // nome daquilo que tinha acabado de arrancar.
            if plane.black_box.console.enabled {
                boot.ok_line(
                    "Consola",
                    &format!(
                        "HeraclitusDB em http://{}/{}",
                        plane.black_box.console.addr,
                        if plane.enabled() {
                            " · módulo de agentes em /agent"
                        } else {
                            ""
                        }
                    ),
                );
            }
            if plane.enabled() {
                boot.ok_line(
                    "Módulo Agent Evidence",
                    &format!(
                        "captura {} · OTLP {} · gateway {}",
                        plane.black_box.capture_mode,
                        if plane.black_box.otlp.http_addr.is_empty() {
                            "off".to_string()
                        } else {
                            plane.black_box.otlp.http_addr.clone()
                        },
                        if plane.gateway.enabled {
                            plane.gateway.mode.label()
                        } else {
                            "off"
                        }
                    ),
                );
            }
            (tx, Some(services))
        }
    };

    // SPEC-015/021 — replicação por consenso Raft (opt-in). Quando configurada,
    // o nó junta-se/forma o cluster e as escritas passam a ir pelo líder.
    #[cfg(all(feature = "replication", feature = "soc"))]
    let mut sentinel_ownership: Option<Arc<dyn heraclitus_sentinel::LeaderOwnership>> = None;
    #[cfg(all(not(feature = "replication"), feature = "soc"))]
    let sentinel_ownership: Option<Arc<dyn heraclitus_sentinel::LeaderOwnership>> = None;
    #[cfg(feature = "replication")]
    let cluster_tasks = if let Some(rep) = config.replication.clone() {
        match cluster::spawn(&engine, &rep, &config.data_dir).await {
            Ok((handle, tasks)) => {
                #[cfg(feature = "soc")]
                {
                    sentinel_ownership = Some(handle.clone());
                }
                engine.set_replication(handle);
                boot.warn_line(
                    "Replicação Raft",
                    &format!(
                        "nó {} · TCP {} · {} membros{}",
                        rep.node_id,
                        rep.raft_addr,
                        rep.peers.len(),
                        if rep.bootstrap { " · semente" } else { "" }
                    ),
                );
                Some(tasks)
            }
            Err(e) => {
                // A replicação está CONFIGURADA mas não subiu. Antes o servidor
                // degradava em silêncio para escrita LOCAL não replicada
                // (`set_replication` nunca era chamado, `Engine::append` volta a
                // gravar direto no log e faz ack ao cliente). Duas consequências
                // graves: escritas que o operador julga replicadas não o são; e
                // o log enche-se de episódios locais que, no arranque seguinte
                // com a replicação a subir, o raft recusa (episódios não-raft
                // sobre um log durável) — ou, sem esse guarda, descartaria.
                //
                // Recusar arrancar é a postura segura: quem pediu replicação
                // não quer um nó que aceita escritas sozinho.
                return Err(HeraclitusError::Config(format!(
                    "replicação configurada mas o cluster não arrancou ({e}).                      Recusar servir escrita local não replicada — corrija o cluster                      ou remova a configuração de replicação."
                )));
            }
        }
    } else {
        None
    };

    // SPEC-0045 — derived writes go through Engine rather than AnyLog, keeping
    // live indexes coherent. In a Raft cluster every replica may maintain L0-L3
    // views, while the shared epoch gate permits only the current leader to
    // investigate, approve, or execute response actions.
    #[cfg(not(feature = "soc"))]
    let sentinel_runtime: Option<Arc<modulos::SentinelRuntime>> = None;
    #[cfg(feature = "soc")]
    let sentinel_runtime = if config.replication.is_some()
        && config.sentinel.enabled
        && sentinel_ownership.is_none()
    {
        boot.warn_line(
            "Heraclitus Sentinel",
            "não iniciou em modo replicado; ownership Raft indisponível",
        );
        None
    } else {
        match heraclitus_sentinel::SentinelRuntime::start_with_sink_and_ownership(
            engine.log.clone(),
            engine.clone(),
            config.sentinel.clone(),
            sentinel_ownership,
        ) {
            Ok(Some(runtime)) => {
                boot.ok_line(
                    "Heraclitus Sentinel",
                    &format!(
                        "L0{}{}{} ativo(s) · modo {:?} · fila {} · {} worker(s)",
                        if config.sentinel.l1.enabled {
                            "/L1"
                        } else {
                            ""
                        },
                        if config.sentinel.l2.enabled {
                            "/L2"
                        } else {
                            ""
                        },
                        if config.sentinel.l3.enabled {
                            "/L3"
                        } else {
                            ""
                        },
                        config.sentinel.mode,
                        config.sentinel.queue_capacity,
                        config.sentinel.worker_threads
                    ),
                );
                // SPEC-0071 §9.1 — liga a view de Telemetry Health ao health
                // gate da política. Sem isto o gate é mecanismo sem fonte: uma
                // regra que declare `required_telemetry` nunca poderia ser
                // satisfeita, e a acção automática ficaria bloqueada por falta
                // de sonda em vez de por falta de saúde.
                if let (Some(tenant), Some(saude)) = (
                    config.sentinel.health_gate_tenant_id.clone(),
                    engine.telemetry_health_graph(),
                ) {
                    runtime.set_telemetry_probe(Arc::new(
                        crate::telemetry_probe::ViewTelemetryProbe::new(
                            engine.log.clone(),
                            saude,
                            tenant,
                        ),
                    ));
                }
                Some(Arc::new(runtime))
            }
            Ok(None) => None,
            // SPEC-0072 §17/§34 — sob `strict` a recusa do Sentinel é FATAL.
            //
            // Todo o outro erro do Sentinel é degradação aceitável: o banco
            // continua a servir sem plano de segurança, com um aviso. Mas
            // `cursor_policy = "strict"` é uma escolha declarada para
            // ambientes forenses, e o que ela declara é "nenhuma recuperação
            // automática pode ocorrer sem um humano". Arrancar na mesma, com a
            // detecção desligada e um aviso na consola, seria conceder
            // exactamente o que o operador pediu para não acontecer — e da
            // maneira mais silenciosa possível, porque o serviço fica verde.
            Err(error)
                if config.sentinel.recovery.cursor_policy
                    == heraclitus_core::CursorPolicy::Strict =>
            {
                return Err(HeraclitusError::Config(format!(
                    "Sentinel recusou arrancar sob cursor_policy=strict: {error}"
                )));
            }
            Err(error) => {
                boot.warn_line(
                    "Heraclitus Sentinel",
                    &format!("não iniciou; o banco continua disponível: {error}"),
                );
                None
            }
        }
    };

    let grpc_addr: std::net::SocketAddr = config
        .grpc_addr
        .parse()
        .map_err(|e| HeraclitusError::Config(format!("grpc_addr: {e}")))?;
    let rest_addr: std::net::SocketAddr = config
        .rest_addr
        .parse()
        .map_err(|e| HeraclitusError::Config(format!("rest_addr: {e}")))?;

    // Autenticação multi-principal: tokens nunca ficam armazenados em claro;
    // cada request é associado a um Principal que os handlers autorizam por papel.
    // Partilhado com o REST: as duas superficies passam a resolver credenciais
    // pela MESMA politica, que era precisamente o que faltava — o gRPC exigia
    // papeis e o REST ignorava-os por completo.
    let authenticator = std::sync::Arc::new(auth::Authenticator::from_config(&config)?);
    if authenticator.is_required() {
        boot.warn_line(
            "Auth gRPC",
            &format!(
                "Bearer + RBAC EXIGIDO · {} principal(is)",
                config.access_credentials.len() + usize::from(config.auth_token.is_some())
            ),
        );
    } else if !grpc_addr.ip().is_loopback() {
        // Mesma política da superfície REST: o gRPC inclui ESCRITAS duráveis
        // (append) e admin destrutivo (shred, rebuild). Sem auth_token, o
        // interceptor é no-op — recusar expor isso fora do loopback.
        return Err(HeraclitusError::Config(format!(
            "grpc_addr {grpc_addr} não é loopback mas auth_token não está definido — \
             append/shred/rebuild ficariam abertos. Defina auth_token ou use 127.0.0.1."
        )));
    } else {
        // O caso que faltava dizer em voz alta. Sem credenciais, o interceptor
        // NAO e um no-op benigno: `Authenticator::authenticate` injecta um
        // Principal com `AccessRole::Admin` em TODAS as chamadas (auth.rs). O
        // loopback e a unica coisa entre isso e a rede — e quem conseguir
        // qualquer execucao local, ou um proxy mal configurado, e Admin.
        //
        // As outras duas hipoteses imprimem uma linha; esta imprimia zero, que
        // e exactamente ao contrario do que a gravidade pede.
        boot.warn_line(
            "Auth gRPC",
            &format!(
                "SEM AUTENTICACAO · {grpc_addr} · TODAS as chamadas correm como \n                 Admin (append/shred/rebuild) — so o loopback protege"
            ),
        );
    }
    let autenticador_rest = authenticator.clone();
    let autenticador_grpc = authenticator.clone();
    #[cfg(feature = "analytics")]
    let autenticador_flight = authenticator.clone();
    let auth = move |req| authenticator.authenticate(req);
    // O cliente (heraclitus-client/src/lib.rs:102) e o transporte do raft
    // (heraclitus-raft/src/grpc.rs:145) assumem 256 MiB nos dois sentidos, mas
    // o SERVIDOR nunca declarava limite nenhum — ficava com o default do tonic
    // de um lado e com um cliente a assumir outro. Declarar o mesmo tecto dos
    // dois lados torna o contrato explícito em vez de implícito, e impede que
    // uma mensagem enorme seja aceite antes de alguém decidir se cabe.
    //
    // Conferência de 2026-10-02 (auditoria 2026-10-01 F09/F10): os PEDIDOS
    // descem para 64 MiB. Uma mensagem de 256 MiB é descodificada, clonada para
    // o Episode, cifrada e indexada — vários múltiplos do tamanho em RAM por
    // pedido, antes de qualquer decisão. O Raft tem o seu próprio servidor e
    // tecto (heraclitus-raft), portanto isto só toca nos clientes. As RESPOSTAS
    // mantêm 256 MiB: um resultado de query grande é limitado pelos tectos do
    // planner, não por este número.
    const MAX_MSG: usize = 256 * 1024 * 1024;
    let svc = tonic::service::interceptor::InterceptedService::new(
        HeraclitusServer::new(
            grpc::Service::new_with_sentinel(engine.clone(), sentinel_runtime.clone())
                .com_paragem(a_parar)
                .com_autenticador(autenticador_grpc.clone()),
        )
        .max_decoding_message_size(grpc::MAX_REQUEST_BYTES)
        .max_encoding_message_size(MAX_MSG),
        auth,
    );
    let svc = recusas::ComRecusas::new(
        svc,
        engine.clone(),
        autenticador_grpc.clone(),
        engine.limites().clone(),
        "gRPC",
    );
    let credenciais_task = config
        .credentials_file
        .clone()
        .map(|f| vigiar_credenciais(f, autenticador_grpc, engine.clone()));
    // As tres linhas dizem tres coisas DIFERENTES de proposito. Antes havia so
    // "HTTP Basic EXIGIDO", que ao lado da linha do gRPC ("Bearer + RBAC
    // EXIGIDO · N principal(is)") levava o operador a concluir que as duas
    // superficies estavam protegidas do mesmo modo — e nao estavam.
    if autenticador_rest.tem_papeis() {
        boot.ok_line(
            "Auth REST",
            &format!(
                "Basic + RBAC EXIGIDO · {} principal(is) — os MESMOS papeis do gRPC",
                config.access_credentials.len()
            ),
        );
    } else if config.rest_basic_auth.is_some() {
        // A credencial unica legada autentica mas nao distingue papeis: quem a
        // conhece alcanca tudo, incluindo o que o gRPC reserva a Admin.
        boot.warn_line(
            "Auth REST",
            "HTTP Basic EXIGIDO · credencial UNICA que vale ADMIN — sem papeis",
        );
    } else if !rest_addr.ip().is_loopback() {
        // A superfície REST inclui ESCRITAS duráveis (/hvm/*, /tier/demote, /sql).
        // Recusar expô-las sem autenticação num endereço não-loopback.
        return Err(HeraclitusError::Config(format!(
            "rest_addr {rest_addr} não é loopback mas rest_basic_auth não está definido — \
             as rotas de escrita ficariam abertas. Defina rest_basic_auth ou use 127.0.0.1."
        )));
    } else {
        boot.warn_line(
            "Auth REST",
            "sem auth (loopback) — escritas locais /hvm//tier/sql abertas",
        );
    }
    let host_local = rest_addr.ip().is_loopback();
    let rest = rest::router_com_bind(
        engine.clone(),
        sentinel_runtime.clone(),
        config.rest_basic_auth.clone(),
        config.rest_cors_origins.clone(),
        config.rest_allow_erasure,
        Some(autenticador_rest),
        host_local,
    );
    let rest = if config.panel {
        // O painel entra DENTRO da proteccao Host/Origin: fundido depois do
        // router, ficava fora de todas as camadas (auditoria #4).
        rest::proteger_host_origin(
            rest.merge(painel::rotas(config.fuso()?.0)),
            host_local,
            &config.rest_cors_origins,
        )
    } else {
        rest
    };

    let rest_listener = tokio::net::TcpListener::bind(rest_addr).await?;
    boot.ok_line("Servidor REST (axum)", &format!("http://{rest_addr}"));
    if config.panel {
        boot.ok_line("Painel", &format!("http://{rest_addr}/painel"));
    }
    let limites_rest = engine.limites().clone();
    let rest_task = tokio::spawn(async move {
        let _ = axum::serve(rest_listener, rest::LigacoesRest::novas(rest, limites_rest)).await;
    });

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

    // SPEC-016 — servidor Arrow Flight (gRPC, tonic 0.14, listener próprio).
    // Opt-in via flight_addr; só existe com a feature `analytics`.
    #[cfg(feature = "analytics")]
    let flight_task = if let Some(addr) = config.flight_addr.clone() {
        // O Flight serve o LOG INTEIRO via DoGet. Autentica com as MESMAS
        // credenciais Bearer do gRPC (papel Reader) e meta-audita cada DoGet,
        // mas não tem TLS: fora do loopback o token viajaria em claro.
        let flight_sock: std::net::SocketAddr = addr
            .parse()
            .map_err(|e| HeraclitusError::Config(format!("flight_addr: {e}")))?;
        if !flight_sock.ip().is_loopback() {
            return Err(HeraclitusError::Config(format!(
                "flight_addr {flight_sock} não é loopback mas o Flight não tem TLS — \
                 o token Bearer e o log viajariam em claro. Use 127.0.0.1."
            )));
        }
        let audit_engine = engine.clone();
        let guard = flight_grpc::FlightGuard::new(autenticador_flight).with_audit(Arc::new(
            move |principal: &str, ticket: &str, ok: bool| {
                audit_engine
                    .audit_query(ticket, ok, principal)
                    .map_err(|e| e.to_string())
            },
        ));
        match flight_grpc::serve_flight(engine.log.clone(), &addr, guard).await {
            Ok((local, handle)) => {
                boot.ok_line("Arrow Flight (gRPC)", &format!("grpc://{local}"));
                Some(handle)
            }
            Err(e) => {
                boot.warn_line("Arrow Flight", &format!("falhou a arrancar: {e}"));
                None
            }
        }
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
                            &config,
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

    // SPEC-0073 §31 — TCP_NODELAY tambem no gRPC publico.
    //
    // A §31 fala de "small control RPCs", e a maioria do trafego desta
    // superficie e isso: um `Append` unario com um episodio pequeno, um
    // `Query` com uma resposta curta. O tonic expoe a opcao no builder, e o
    // default do sistema deixa o Nagle ligado.
    let mut grpc_server = tonic::transport::Server::builder().tcp_nodelay(true);
    if let (Some(cert_path), Some(key_path)) = (&config.tls_cert_path, &config.tls_key_path) {
        let cert = std::fs::read(cert_path).map_err(|e| {
            HeraclitusError::Config(format!("TLS cert {}: {e}", cert_path.display()))
        })?;
        let key = std::fs::read(key_path)
            .map_err(|e| HeraclitusError::Config(format!("TLS key {}: {e}", key_path.display())))?;
        let mut tls = tonic::transport::ServerTlsConfig::new()
            .identity(tonic::transport::Identity::from_pem(cert, key));
        if let Some(ca_path) = &config.tls_client_ca_path {
            let ca = std::fs::read(ca_path).map_err(|e| {
                HeraclitusError::Config(format!("TLS client CA {}: {e}", ca_path.display()))
            })?;
            tls = tls.client_ca_root(tonic::transport::Certificate::from_pem(ca));
            boot.warn_line("TLS gRPC", "mTLS obrigatório (CA de clientes configurada)");
        } else {
            boot.warn_line(
                "TLS gRPC",
                "TLS servidor ativo; certificado cliente não exigido",
            );
        }
        grpc_server = grpc_server
            .tls_config(tls)
            .map_err(|e| HeraclitusError::Config(format!("TLS gRPC: {e}")))?;
    }
    boot.ok_line(
        "Servidor gRPC (tonic)",
        &format!(
            "{}://{grpc_addr}",
            if config.tls_cert_path.is_some() {
                "https"
            } else {
                "http"
            }
        ),
    );
    let grpc_listener = tokio::net::TcpListener::bind(grpc_addr).await?;
    let grpc_local = grpc_listener.local_addr()?;
    let incoming = limites::limitar(engine.limites().clone(), incoming_sem_nagle(grpc_listener));
    if let Some(ready) = ready {
        ready()?;
    }
    boot.ready(&grpc_local.to_string(), &rest_addr.to_string());
    let _ = heraclitus_platform::notify_ready();
    grpc_server
        .add_service(svc)
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
        .map_err(|e| HeraclitusError::Config(format!("grpc serve: {e}")))?;
    #[cfg(feature = "agent")]
    {
        // Sinalizar a paragem ANTES de abortar: as superfícies do agente têm
        // shutdown gracioso, e abortá-las cortaria um append de evidência a
        // meio. O `abort` a seguir é só a rede para quem não desligou.
        let _ = agent_stop.send(true);
        if let Some(services) = &agent_services {
            for h in &services.handles {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while !h.is_finished() {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                })
                .await;
            }
            services.abort_all();
        }
    }
    rest_task.abort();
    let _ = tokio::task::spawn_blocking(move || drop(ronda)).await;
    if let Some(t) = compliance_task {
        t.abort();
    }
    if let Some(t) = checkpoint_task {
        t.abort();
    }
    if let Some(t) = memoria_task {
        t.abort();
    }
    if let Some(runtime) = sentinel_runtime {
        if let Err(error) = runtime.checkpoint() {
            tracing::warn!(error = %error, "checkpoint final do Sentinel falhou (próximo boot replaya a cauda)");
        }
        runtime.shutdown();
    }
    if let Some(t) = telemetry_task {
        t.abort();
    }
    if let Some(t) = v6_gc_task {
        t.abort();
    }
    if let Some(t) = v6_packing_task {
        t.abort();
    }
    if let Some(t) = credenciais_task {
        t.abort();
    }
    if let Some(t) = v6_seal_task {
        t.abort();
    }
    if let Some(t) = v6_hrki_task {
        t.abort();
    }
    #[cfg(feature = "tier")]
    if let Some(t) = v6_lakehouse_task {
        t.abort();
    }
    #[cfg(feature = "analytics")]
    if let Some(t) = flight_task {
        t.abort();
    }
    #[cfg(feature = "tier")]
    if let Some(t) = tier_compaction_task {
        t.abort();
    }
    #[cfg(feature = "distill")]
    if let Some(t) = distill_task {
        t.abort();
    }
    #[cfg(feature = "replication")]
    if let Some(t) = cluster_tasks {
        t.abort();
    }
    // Shutdown gracioso = checkpoint das views (fast boot): o próximo arranque
    // restaura os snapshots e replaya só a cauda. Falhar aqui não pode impedir
    // o encerramento — sem checkpoint, o boot cai no replay (mais lento, correto).
    if let Err(e) = engine.checkpoint_views() {
        tracing::warn!(error = %e, "checkpoint das views no shutdown falhou (boot seguinte replaya)");
    }
    Ok(())
}
/// Bytes em unidades que um humano lê sem contar dígitos.
///
/// Existe porque a linha de arranque do GC precisa de dizer um número que o
/// operador entenda à primeira: "1 234 567 890" não comunica nada; "1.15 GiB"
/// comunica.
fn human_bytes(bytes: u64) -> String {
    const UNIDADES: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut valor = bytes as f64;
    let mut i = 0;
    while valor >= 1024.0 && i + 1 < UNIDADES.len() {
        valor /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{valor:.2} {}", UNIDADES[i])
    }
}

/// SPEC-0046 — envolve o cliente da ACT na guarda de egresso, quando o operador
/// a pediu.
///
/// `off` devolve o cliente **cru**, e é o default. Instalar a guarda com uma
/// política que autoriza tudo seria pior do que não a instalar: daria a
/// aparência de um controlo de egresso a quem lesse a configuração, sem que
/// ninguém estivesse a decidir o que sai. Aqui, quando não há decisão, não há
/// guarda — e vê-se na linha de arranque.
fn instalar_guarda_de_soberania(
    cliente: heraclitus_compliance::secure_tsa::SecureTsaClient,
    config: &heraclitus_core::HeraclitusConfig,
    log: std::sync::Arc<heraclitus_log::AnyLog>,
    sink: std::sync::Arc<dyn heraclitus_compliance::ComplianceSink>,
) -> Result<std::sync::Arc<dyn heraclitus_compliance::TsaClient + Send + Sync>, HeraclitusError> {
    use heraclitus_compliance::sovereignty::{
        EgressEndpoint, EgressPurpose, GuardedTsaClient, SovereigntyMode, SovereigntyPolicy,
        SovereigntyRuntime,
    };

    let modo = match config
        .compliance_sovereignty_mode
        .to_ascii_lowercase()
        .as_str()
    {
        "off" | "" => return Ok(std::sync::Arc::new(cliente)),
        "controlled" | "controlled_egress" => SovereigntyMode::ControlledEgress,
        "strict" | "strict_air_gap" | "strict-air-gap" => SovereigntyMode::StrictAirGap,
        outro => {
            return Err(HeraclitusError::Config(format!(
                "compliance_sovereignty_mode `{outro}` desconhecido: use off, controlled ou \
                 strict-air-gap"
            )))
        }
    };

    // O destino da guarda é derivado do MESMO URL que o cliente vai usar. Se
    // fosse configurado à parte, a allowlist podia autorizar um host e o
    // cliente ligar a outro, e a guarda passaria a autorizar uma ligação que
    // não é a que acontece.
    let resto = config
        .compliance_tsa_url
        .strip_prefix("https://")
        .ok_or_else(|| {
            HeraclitusError::Config("guarda de soberania exige compliance_tsa_url https://".into())
        })?;
    let autoridade = resto.split('/').next().unwrap_or(resto);
    let (host, porto) = match autoridade.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| {
                HeraclitusError::Config(format!("porto inválido em `{autoridade}`"))
            })?,
        ),
        None => (autoridade.to_string(), 443u16),
    };
    let endpoint = EgressEndpoint {
        scheme: "https".into(),
        host,
        port: porto,
        purpose: EgressPurpose::TimestampAuthority,
    };

    // Em air-gap estrito a política PROÍBE endpoints — e é isso que se quer:
    // o carimbo em linha passa a ser negado e auditado, e a ancoragem tem de
    // ir pelo caminho diferido. Não é um erro de configuração, é a
    // configuração a fazer o que diz.
    let allowed = if modo == SovereigntyMode::StrictAirGap {
        Default::default()
    } else {
        [endpoint.clone()].into_iter().collect()
    };
    let policy = SovereigntyPolicy {
        policy_id: "compliance-anchor".into(),
        version: "1".into(),
        mode: modo,
        allowed_endpoints: allowed,
        allow_local_network_models: false,
        allow_external_models: false,
    };
    // As decisões de egresso/modelo são episódios de compliance: passam pelo
    // servidor (index_applied), não pelo log cru — o mesmo desenho do RPC admin.
    let runtime = SovereigntyRuntime::new(policy, log)
        .map_err(|e| HeraclitusError::Config(format!("política de soberania: {e}")))?
        .with_sink(sink);
    let guarded = GuardedTsaClient::new(cliente, runtime, endpoint, "compliance-anchor-worker")
        .map_err(|e| HeraclitusError::Config(format!("guarda de egresso: {e}")))?;
    Ok(std::sync::Arc::new(guarded))
}

/// O `incoming` dos servidores gRPC deste crate (o principal e o Flight), com
/// `TCP_NODELAY` nos sockets aceites.
///
/// `Server::tcp_nodelay(true)` só vale para o listener que o próprio tonic abre
/// em `serve`. Com um listener nosso (`serve_with_incoming*`) a opção tem de ir
/// no `TcpIncoming`. Sem ela o Nagle voltou a ligar-se nos sockets aceites
/// (cda5ba5, 2026-10-02) e cada `Query` curta passou a esperar ~40 ms pelo ACK
/// atrasado do cliente: o crash-loop de qualificação, que faz uma consulta por
/// append confirmado, foi de ~1,5 para mais de 60 minutos e a v3.0.2 ficou sem
/// binários.
pub(crate) fn incoming_sem_nagle(
    listener: tokio::net::TcpListener,
) -> tonic::transport::server::TcpIncoming {
    tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true))
}

/// Relê o ficheiro de credenciais quando ele muda. Um ficheiro inválido não
/// derruba nem abre nada: ficam as credenciais anteriores, com erro no diário do
/// processo e no log do banco.
fn vigiar_credenciais(
    ficheiro: std::path::PathBuf,
    autenticador: Arc<auth::Authenticator>,
    engine: Arc<Engine>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let ler = |f: &std::path::Path| std::fs::read(f).ok();
        let mut visto = ler(&ficheiro);
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let agora = ler(&ficheiro);
            if agora == visto {
                continue;
            }
            visto = agora;
            let resultado = heraclitus_core::config::ler_credenciais(&ficheiro)
                .and_then(|novas| autenticador.recarregar(&novas));
            match &resultado {
                Ok(()) => tracing::warn!("credenciais recarregadas"),
                Err(erro) => tracing::error!(%erro, "credenciais NÃO recarregadas"),
            }
            let engine = engine.clone();
            let ok = resultado.is_ok();
            let _ = tokio::task::spawn_blocking(move || {
                engine.audit_admin("credentials-reload", ok, "servidor")
            })
            .await;
        }
    })
}

#[cfg(test)]
mod testes_incoming {
    use tokio_stream::StreamExt as _;

    #[tokio::test]
    async fn os_sockets_aceites_pelo_grpc_tem_tcp_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut incoming = super::incoming_sem_nagle(listener);
        let _cliente = tokio::net::TcpStream::connect(addr).await.unwrap();
        let aceite = incoming.next().await.unwrap().unwrap();
        assert!(
            aceite.nodelay().unwrap(),
            "socket aceite com o Nagle ligado: cada resposta gRPC curta espera o ACK atrasado"
        );
    }
}
