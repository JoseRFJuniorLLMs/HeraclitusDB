use heraclitus_core::config::LogFormat;
use heraclitus_core::HeraclitusConfig;

// SPEC-0073 §20 — allocator global do EXECUTAVEL servidor.
//
// Fica AQUI e em mais lado nenhum. A §20 e explicita: "crates de biblioteca
// SHALL NOT definir allocator global". Quem embebe o motor noutro binario
// escolhe o seu, e um crate de biblioteca a impor jemalloc tirar-lhe-ia essa
// escolha sem o dizer.
//
// Experimental e OFF por default. A §21 exige um benchmark A/B (write-heavy,
// query-heavy, mixed, com Sentinel/HNSW/analytics ligados, 64+ clientes
// concorrentes) medindo throughput, p99, RSS, RSS de pico, fragmentacao,
// residente-apos-idle, CPU e alocacoes/s — e so permite promover a default "se
// houver ganho comprovado". Ligar por teoria e exactamente o que o invariante
// I-5 proibe, e ja aconteceu uma vez neste repositorio com o mmap: foi medido,
// perdeu, e ficou deliberadamente desligado.
//
// Para medir:  cargo build --release -p heraclitus-server --features linux-jemalloc
#[cfg(all(target_os = "linux", feature = "linux-jemalloc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!(
            "heraclitus-server {} (git {} {}; source-epoch {})",
            env!("CARGO_PKG_VERSION"),
            env!("HERACLITUS_GIT_SHA"),
            env!("HERACLITUS_GIT_STATE"),
            env!("HERACLITUS_SOURCE_EPOCH")
        );
        return Ok(());
    }
    // Installer-only utility: secret travels over stdin, never argv or logs.
    if std::env::args().nth(1).as_deref() == Some("--credential-hash-stdin") {
        use std::io::Read;
        let mut secret = Vec::new();
        std::io::stdin().take(129).read_to_end(&mut secret)?;
        if !(32..=128).contains(&secret.len()) || !secret.iter().all(|b| (32..=126).contains(b)) {
            secret.fill(0);
            return Err("admin credential must contain 32..128 printable ASCII characters".into());
        }
        let digest = blake3::hash(&secret).to_hex();
        secret.fill(0);
        println!("{digest}");
        return Ok(());
    }
    // Enable ANSI virtual-terminal + UTF-8 on the Windows console up front, so
    // both the boot sequence and the runtime tracing logs render with colour
    // instead of raw `←[2m…` escapes in the classic conhost.
    heraclitus_server::boot::enable_ansi();
    let config_path = std::env::args().nth(1).map(std::path::PathBuf::from);
    let config = HeraclitusConfig::load(config_path.as_deref())?;
    iniciar_log(config.log_format);
    // SPEC-0074 §22 — `[agent_black_box]` e `[agent_gateway]` vivem no mesmo
    // ficheiro, mas são lidos com os tipos do `heraclitus-agent` (ver o
    // cabeçalho de `agent_plane` para a razão de não estarem no core).
    #[cfg(feature = "agent")]
    {
        let plane = heraclitus_server::agent_plane::AgentPlane::load(config_path.as_deref())?;
        heraclitus_server::serve_with_agent_plane(
            config,
            plane,
            heraclitus_platform::wait_for_shutdown_signal(),
        )
        .await?;
        return Ok(());
    }
    #[cfg(not(feature = "agent"))]
    {
        // Um ficheiro que liga o módulo de agentes não pode arrancar calado numa
        // edição que não o traz.
        if std::env::var("HERACLITUS_AGENT_ENABLED")
            .is_ok_and(|v| heraclitus_core::config::parse_strict_bool("", &v).unwrap_or(false))
        {
            return Err(
                "HERACLITUS_AGENT_ENABLED está ligado, mas esta edição do servidor não \
                        traz o módulo agent; use a edição completa"
                    .into(),
            );
        }
        if let Some(p) = &config_path {
            let toml: toml::Table = std::fs::read_to_string(p)?.parse()?;
            for tabela in ["agent_black_box", "agent_gateway"] {
                let ligado = toml.get(tabela).and_then(|t| t.get("enabled"));
                if ligado.and_then(toml::Value::as_bool) == Some(true) {
                    return Err(format!(
                        "[{tabela}] está ligado, mas esta edição do servidor não traz o módulo \
                         agent; use a edição completa"
                    )
                    .into());
                }
            }
        }
        heraclitus_server::serve(config, heraclitus_platform::wait_for_shutdown_signal()).await?;
        Ok(())
    }
}

/// `RUST_LOG` escolhe o que se escreve (`info` por omissão, `heraclitus_raft=debug`...).
fn iniciar_log(formato: LogFormat) {
    use std::io::IsTerminal;
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::prelude::*;
    let tudo = Targets::new().with_default(LevelFilter::INFO);
    let pedido = std::env::var("RUST_LOG").ok().and_then(|v| v.parse().ok());
    let log = tracing_subscriber::registry().with(pedido.unwrap_or(tudo));
    match formato {
        LogFormat::Json => {
            let linha = tracing_subscriber::fmt::layer().json();
            log.with(linha.flatten_event(true)).init();
        }
        LogFormat::Text => {
            // Num ficheiro ou no journal, as cores são lixo.
            let cores = std::io::stdout().is_terminal();
            log.with(tracing_subscriber::fmt::layer().with_ansi(cores))
                .init();
        }
    }
}
