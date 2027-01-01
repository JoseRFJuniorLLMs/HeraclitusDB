//! heraclitus-server — gRPC (tonic) + minimal REST (axum), §3.14.
//! The server composes; the storage knows nothing about HTTP or LLMs.

#[cfg(feature = "agent")]
pub mod agent_plane;
pub mod alcance; // que registos cada credencial vê e grava
mod auth;
pub mod bancos; // que motor atende cada pedido
pub mod boot;
#[cfg(feature = "replication")]
pub mod cluster; // SPEC-015/021: wiring do consenso Raft (nó de cluster sobre o log)
pub mod embedded;
pub mod engine;
pub mod external_intent;
#[cfg(feature = "analytics")]
pub mod flight_grpc; // SPEC-016: protocolo Arrow Flight real (gRPC, tonic 0.14)
pub mod grpc;
mod grpc_servidor;
#[cfg(feature = "soc")]
mod grpc_soc;
pub mod limites; // o que cada cliente pode ocupar
mod medidas; // o que o Prometheus lê
pub mod modulos; // o que é opcional, e o que está ligado
pub mod painel; // uma página para ver a base; desligada por omissão
#[cfg(feature = "agent")]
pub mod platform_source; // SPEC-0074/0075/0076: o plano de evidência de agentes
pub mod recusas; // quem foi impedido, no log
pub mod rest;
mod tarefas; // o que cada banco faz sozinho
#[cfg(feature = "soc")]
pub mod telemetry_probe;
pub mod trusted_admin;
pub mod vigia; // relê a base aos poucos e avisa se o disco mudou

pub use embedded::Embedded;
pub use engine::Engine;

use crate::boot::{group, Boot};
use heraclitus_core::{FsyncPolicy, HeraclitusConfig, HeraclitusError};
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
    let authenticator = std::sync::Arc::new(auth::Authenticator::com_utilizadores(
        &config,
        &engine.registo()?,
    )?);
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
    #[cfg(feature = "analytics")]
    let autenticador_flight = authenticator.clone();
    let bancos = bancos::Bancos::novos(
        &config,
        engine.clone(),
        authenticator.clone(),
        sentinel_runtime.clone(),
        #[cfg(feature = "replication")]
        cluster_tasks.as_ref().map(|c| c.no()),
    )?;
    let registo_task = bancos.seguir_o_registo();
    let credenciais_task = config
        .credentials_file
        .clone()
        .map(|f| vigiar_credenciais(f, authenticator.clone(), engine.clone()));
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
    let rest_listener = tokio::net::TcpListener::bind(rest_addr).await?;
    boot.ok_line("Servidor REST (axum)", &format!("http://{rest_addr}"));
    if config.panel {
        boot.ok_line("Painel", &format!("http://{rest_addr}/painel"));
    }
    let limites_rest = engine.limites().clone();
    let rotas = bancos.rotas();
    let rest_task = tokio::spawn(async move {
        let _ = axum::serve(
            rest_listener,
            rest::LigacoesRest::novas(rotas, limites_rest),
        )
        .await;
    });

    let tarefas = tarefas::lancar(&engine, &config, sentinel_runtime.clone(), &boot).await?;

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
        let motor = engine.clone();
        let guard = flight_grpc::FlightGuard::new(autenticador_flight)
            .with_audit(Arc::new(move |principal: &str, ticket: &str, ok: bool| {
                audit_engine
                    .audit_query(ticket, ok, principal)
                    .map_err(|e| e.to_string())
            }))
            .with_visivel(Arc::new(move |lsn, e| motor.a_vista(lsn, e)));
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
    let parar = std::sync::Arc::new(tokio::sync::Notify::new());
    let (de_saida, pediram) = (bancos.clone(), parar.clone());
    let servir = grpc_server
        .add_service(bancos::PorBanco(bancos.clone()))
        .serve_with_incoming_shutdown(incoming, async move {
            shutdown.await;
            de_saida.despedir();
            pediram.notify_one();
        });
    tokio::select! {
        r = servir => r.map_err(|e| HeraclitusError::Config(format!("grpc serve: {e}")))?,
        // Quem está a receber uma resposta tem tempo para a acabar, mas não todo o que
        // quiser.
        _ = async {
            parar.notified().await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        } => tracing::warn!("houve ligações que não acabaram a tempo; o servidor pára na mesma"),
    }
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
    registo_task.abort();
    bancos.fechar_todos().await;
    tarefas.parar().await;
    if let Some(runtime) = sentinel_runtime {
        if let Err(error) = runtime.checkpoint() {
            tracing::warn!(error = %error, "checkpoint final do Sentinel falhou (próximo boot replaya a cauda)");
        }
        runtime.shutdown();
    }
    if let Some(t) = credenciais_task {
        t.abort();
    }
    #[cfg(feature = "analytics")]
    if let Some(t) = flight_task {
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
