//! `heraclitus-carontes`: leva eventos de outros sistemas para o HeraclitusDB.

mod envio;
mod fila;
mod http;
mod pg;

use clap::{Parser, Subcommand};
use envio::{ler, levar, Base};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// Leva eventos de outros sistemas para o HeraclitusDB, sem perder nem duplicar.
///
/// Corre ao lado do sistema de origem. Com a base parada, os eventos esperam numa
/// fila; quando ela volta, entram por ordem.
#[derive(Parser)]
#[command(name = "heraclitus-carontes", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Só existe um por processo: o tamanho não importa.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Recebe eventos por HTTP, guarda-os numa fila em disco e responde logo.
    ///
    /// POST /v1/events aceita o mesmo JSON que o servidor. GET /status diz quantos
    /// esperam. Um evento que a base recuse fica em `rejeitados.jsonl`.
    Http {
        #[command(flatten)]
        base: Base,
        /// Onde escutar.
        #[arg(long, default_value = "127.0.0.1:7480")]
        listen: std::net::SocketAddr,
        /// A pasta da fila.
        #[arg(long)]
        queue: PathBuf,
        /// Tamanho máximo da fila, em MiB. Cheia, responde 503.
        #[arg(long, default_value_t = 1024)]
        max_queue_mib: u64,
        /// Ficheiro com o token que se exige a quem envia. Obrigatório fora do
        /// próprio computador.
        #[arg(long)]
        accept_token_file: Option<PathBuf>,
    },
    /// Escreve o SQL que prepara a captura no PostgreSQL. Não liga a nada.
    PostgresSql {
        /// Tabelas a capturar, como esquema.tabela:coluna_chave[,outra].
        #[arg(required = true)]
        tables: Vec<String>,
    },
    /// Lê a tabela de saída do PostgreSQL e grava cada alteração na base.
    Postgres {
        #[command(flatten)]
        base: Base,
        #[command(flatten)]
        mapa: pg::Mapa,
        /// Ficheiro com a ligação, como postgresql://utilizador:senha@servidor/base.
        /// Também pode vir em HERACLITUS_PG_DSN.
        #[arg(long)]
        dsn_file: Option<PathBuf>,
        /// Autoridade do certificado do PostgreSQL, em PEM.
        #[arg(long)]
        pg_ca: Option<PathBuf>,
        /// Milissegundos entre leituras quando não há nada novo.
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(10..))]
        interval_ms: u64,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
    let r = tokio::select! {
        r = correr(Cli::parse().cmd) => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("heraclitus-carontes: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn correr(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::PostgresSql { tables } => {
            println!("{}", pg::sql(&tables)?);
            Ok(())
        }
        Cmd::Http {
            base,
            listen,
            queue,
            max_queue_mib,
            accept_token_file,
        } => {
            let token = accept_token_file.as_ref().map(ler).transpose()?;
            let token = token.as_deref().map(str::trim);
            if token.is_some_and(|t| t.len() < 32) {
                return Err("o token de entrada tem de ter pelo menos 32 caracteres".into());
            }
            if token.is_none() && !listen.ip().is_loopback() {
                return Err(format!(
                    "{listen} recebe de outras máquinas: exija um token com --accept-token-file"
                ));
            }
            let (fila, mut leitor) = fila::Fila::abrir(&queue, max_queue_mib << 20)?;
            let porta = Arc::new(http::Porta {
                fila: fila.clone(),
                pseudonimos: base.pseudonimos()?,
                token: token.map(|t| blake3::hash(t.as_bytes())),
            });
            let escuta = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| format!("{listen}: {e}"))?;
            tracing::info!(%listen, pendentes = fila.pendentes(), "à escuta");
            tokio::select! {
                r = axum::serve(escuta, http::rotas(porta)) => r.map_err(|e| e.to_string()),
                r = levar(&mut leitor, &base) => r,
            }
        }
        Cmd::Postgres {
            base,
            mut mapa,
            dsn_file,
            pg_ca,
            interval_ms,
        } => {
            mapa.pseudonimos = base.pseudonimos()?;
            let dsn = match &dsn_file {
                Some(f) => ler(f)?,
                None => std::env::var("HERACLITUS_PG_DSN")
                    .map_err(|_| "falta a ligação: use --dsn-file ou HERACLITUS_PG_DSN")?,
            };
            let ca = pg_ca.as_ref().map(ler).transpose()?;
            let ca = ca.as_ref().map(String::as_bytes);
            let endereco = heraclitus_pg::Endereco::ler(&dsn, "heraclitus-carontes", ca)?;
            let intervalo = Duration::from_millis(interval_ms);
            let mut saida = pg::Saida::nova(endereco, mapa, intervalo);
            levar(&mut saida, &base).await
        }
    }
}
