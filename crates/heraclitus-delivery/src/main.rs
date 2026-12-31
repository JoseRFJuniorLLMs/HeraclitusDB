//! `heraclitus-delivery`: entrega os registos do HeraclitusDB a outro sistema.

mod aviso;
mod levar;
mod pasta;
mod pg;
mod registo;
mod webhook;

use aviso::Aviso;
use clap::{Args, Parser, Subcommand};
use heraclitus_client::Servidor;
use heraclitus_http::{aviso::Destino as Avisar, Cliente, Endereco};
use levar::{Destino, Entrega, Opcoes};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Entrega cada registo do HeraclitusDB a outro sistema, por ordem, e só avança depois
/// de ele confirmar. Parado e arrancado outra vez, retoma onde ficou.
///
/// O token de acesso só precisa do papel Reader, e o alcance dele vale aqui.
///
/// Código de saída: 0 parado por quem o corre, 1 precisa de alguém, 2 configuração
/// inválida.
#[derive(Parser)]
#[command(name = "heraclitus-delivery", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Entrega por HTTP, num POST em JSON. Uma resposta 2xx confirma.
    Webhook {
        #[command(flatten)]
        servidor: Servidor,
        /// O endereço que recebe.
        #[arg(long)]
        to: String,
        /// Ficheiro com o segredo que assina cada pedido, de `new-secret`. Obrigatório
        /// fora do próprio computador.
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// Ficheiro com um token Bearer, se quem recebe o pede.
        #[arg(long)]
        bearer_file: Option<PathBuf>,
        /// Autoridade do certificado de quem recebe, se não for uma das do sistema.
        #[arg(long)]
        to_ca: Option<PathBuf>,
        /// Segundos à espera de cada resposta.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout: u64,
        /// A pasta onde fica até onde já se entregou. Uma por destino.
        #[arg(long)]
        state: PathBuf,
        /// Junta a cada lote o pacote de evidência, para quem recebe conferir com o
        /// heraclitus-verify. Os registos AuditQuery ficam de fora.
        #[arg(long)]
        evidence: bool,
        #[command(flatten)]
        opcoes: Opcoes,
        #[command(flatten)]
        avisos: Avisos,
    },
    /// Entrega numa tabela do PostgreSQL. Cada registo fica lá uma só vez.
    Postgres {
        #[command(flatten)]
        servidor: Servidor,
        /// Ficheiro com a ligação, como postgresql://utilizador:senha@servidor/base.
        /// Também pode vir em HERACLITUS_PG_DSN.
        #[arg(long)]
        dsn_file: Option<PathBuf>,
        /// Autoridade do certificado do PostgreSQL, em PEM.
        #[arg(long)]
        pg_ca: Option<PathBuf>,
        /// O nome desta entrega. Outra, com outro nome, começa do princípio.
        #[arg(long, default_value = "default")]
        name: String,
        #[command(flatten)]
        opcoes: Opcoes,
        #[command(flatten)]
        avisos: Avisos,
    },
    /// Escreve o SQL que prepara as tabelas. Não liga a nada.
    PostgresSql,
    /// Cria um segredo para o webhook.
    NewSecret,
    /// Mostra até onde uma entrega por webhook já chegou.
    Status {
        #[arg(long)]
        state: PathBuf,
    },
}

#[derive(Args)]
struct Avisos {
    /// Endereço que recebe um aviso, por POST em JSON, quando a entrega para e quando
    /// volta.
    #[arg(long, env = "HERACLITUS_DELIVERY_ALERT", hide_env_values = true)]
    alert: Option<String>,
    /// Ficheiro com o token Bearer do endereço de avisos.
    #[arg(long)]
    alert_token_file: Option<PathBuf>,
    /// Segundos parada antes de avisar.
    #[arg(long, default_value_t = 300)]
    alert_after: u64,
}

fn ler(p: &PathBuf) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

impl Avisos {
    fn abrir(&self, nome: String) -> Result<Aviso, String> {
        let token = self.alert_token_file.as_ref().map(ler).transpose()?;
        let destino = self
            .alert
            .as_ref()
            .map(|u| Avisar::ler(u.trim(), token.map(|t| t.trim().to_string())))
            .transpose()?;
        let limite = Duration::from_secs(self.alert_after);
        Ok(Aviso::novo(destino, nome, limite))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
    let r = tokio::select! {
        r = correr(Cli::parse().cmd) => r,
        _ = tokio::signal::ctrl_c() => Ok(None),
    };
    match r {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(m)) => {
            eprintln!("heraclitus-delivery: parou: {m}");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("heraclitus-delivery: {e}");
            ExitCode::from(2)
        }
    }
}

async fn entregar<D: Destino>(
    servidor: &Servidor,
    destino: D,
    opcoes: Opcoes,
    provas: bool,
    aviso: Aviso,
) -> Result<Option<String>, String> {
    if provas && opcoes.filtro.kinds.iter().any(|k| k == registo::CONSULTA) {
        return Err("com --evidence não se entregam registos AuditQuery".into());
    }
    if opcoes.from != "now" && opcoes.from.parse::<u64>().is_err() {
        return Err("--from tem de ser um LSN ou `now`".into());
    }
    let mut e = Entrega {
        servidor,
        destino,
        opcoes,
        provas,
        aviso,
    };
    Ok(Some(e.correr().await))
}

/// `Some` é ter parado por precisar de alguém.
async fn correr(cmd: Cmd) -> Result<Option<String>, String> {
    match cmd {
        Cmd::PostgresSql => print!("{}", pg::SQL),
        Cmd::NewSecret => println!("{}", webhook::Segredo::novo()),
        Cmd::Status { state } => match pasta::ler(&state)? {
            None => println!("ainda não se entregou nada"),
            Some(m) => println!(
                "entregue até ao LSN {} ({}) da base {}",
                m.lsn, m.event_id, m.database
            ),
        },
        Cmd::Webhook {
            servidor,
            to,
            secret_file,
            bearer_file,
            to_ca,
            timeout,
            state,
            evidence,
            opcoes,
            avisos,
        } => {
            let endereco = Endereco::ler(to.trim())?;
            let segredo = secret_file
                .as_ref()
                .map(|f| webhook::Segredo::ler(&ler(f)?))
                .transpose()?;
            if segredo.is_none() && !endereco.local() {
                return Err(format!(
                    "{endereco} é outra máquina: assine o que lhe manda, com --secret-file"
                ));
            }
            let bearer = bearer_file.as_ref().map(ler).transpose()?;
            let ca = to_ca.as_ref().map(ler).transpose()?;
            let nome = endereco.to_string();
            let destino = webhook::Webhook {
                cliente: Cliente::novo(endereco, ca.as_deref().map(str::as_bytes))?
                    .com_prazo(Duration::from_secs(timeout)),
                segredo,
                autorizacao: bearer.map(|t| format!("Bearer {}", t.trim())),
                pasta: pasta::Pasta::abrir(&state)?,
            };
            return entregar(&servidor, destino, opcoes, evidence, avisos.abrir(nome)?).await;
        }
        Cmd::Postgres {
            servidor,
            dsn_file,
            pg_ca,
            name,
            opcoes,
            avisos,
        } => {
            let dsn = match &dsn_file {
                Some(f) => ler(f)?,
                None => std::env::var("HERACLITUS_PG_DSN")
                    .map_err(|_| "falta a ligação: use --dsn-file ou HERACLITUS_PG_DSN")?,
            };
            let ca = pg_ca.as_ref().map(ler).transpose()?;
            let ca = ca.as_ref().map(String::as_bytes);
            let endereco = heraclitus_pg::Endereco::ler(&dsn, "heraclitus-delivery", ca)?;
            let aviso = avisos.abrir(format!("PostgreSQL, entrega {name}"))?;
            let destino = pg::Tabela::nova(endereco, name);
            return entregar(&servidor, destino, opcoes, false, aviso).await;
        }
    }
    Ok(None)
}
