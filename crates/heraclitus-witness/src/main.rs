//! `heraclitus-witness`: assinar o estado de uma base alheia, ou recolher essas
//! assinaturas para a nossa.

use clap::{Args, Parser, Subcommand};
use heraclitus_client::Client;
use heraclitus_http::aviso::Destino;
use heraclitus_proof::registo::data_ms;
use heraclitus_proof::ChavePublica;
use heraclitus_witness::coleta::{ler_lista, recolher, Longe, Memoria, Recolha, Resultado};
use heraclitus_witness::{agora, http, Testemunha};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Testemunhas do histórico de uma base HeraclitusDB.
///
/// Do lado de quem testemunha: `init`, `trust` e `serve`. Vê quantos registos há e
/// um resumo deles, nunca o que dizem.
///
/// Do lado da base: `collect`, que leva o estado às testemunhas e entrega as
/// assinaturas ao servidor.
///
/// Código de saída: 0 certo, 1 uma testemunha diz que o histórico mudou, 2
/// configuração inválida, 3 não houve assinaturas que chegassem.
#[derive(Parser)]
#[command(name = "heraclitus-witness", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cria a chave desta testemunha e mostra a parte pública.
    Init {
        #[command(flatten)]
        pasta: Pasta,
        /// O nome por que as outras partes a conhecem, sem espaços, como
        /// orgao.exemplo/testemunha.
        #[arg(long)]
        name: String,
    },
    /// Passa a testemunhar uma base.
    Trust {
        #[command(flatten)]
        pasta: Pasta,
        /// A chave pública da base, ou @ficheiro com ela. Peça-a ao dono da base por
        /// um canal em que confie.
        #[arg(long)]
        key: String,
    },
    /// Responde aos pedidos das bases.
    Serve {
        #[command(flatten)]
        pasta: Pasta,
        /// Onde atender. Para fora deste computador, ponha um proxy com HTTPS à
        /// frente.
        #[arg(long, default_value = "127.0.0.1:7480")]
        listen: SocketAddr,
    },
    /// Mostra a chave desta testemunha e as bases que testemunha.
    Status {
        #[command(flatten)]
        pasta: Pasta,
    },
    /// Do lado da base: recolhe as assinaturas e entrega-as ao servidor.
    Collect(Box<Recolher>),
}

#[derive(Args)]
struct Pasta {
    /// Onde ficam a chave e o último estado visto de cada base. Nunca a reponha de
    /// uma cópia antiga: a testemunha esquecia-se do que já viu.
    #[arg(long, default_value = "heraclitus-witness")]
    dir: PathBuf,
}

#[derive(Args)]
struct Recolher {
    /// O servidor, como http://127.0.0.1:7474.
    #[arg(long)]
    server: String,
    /// A chave pública da base, ou @ficheiro com ela.
    #[arg(long)]
    key: String,
    /// Ficheiro com o token de acesso, de papel Auditor. Também pode vir em
    /// HERACLITUS_TOKEN.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Autoridade que assinou o certificado do servidor, em PEM.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// O nome no certificado, se não for o do endereço.
    #[arg(long)]
    tls_name: Option<String>,
    /// Ficheiro com as testemunhas: um endereço e uma chave por linha.
    #[arg(long)]
    witnesses: PathBuf,
    /// Autoridade que assinou os certificados das testemunhas, se não for uma das do
    /// sistema.
    #[arg(long)]
    witnesses_ca: Option<PathBuf>,
    /// Quantas têm de assinar. Sem isto, todas.
    #[arg(long)]
    need: Option<usize>,
    /// Segundos entre recolhas.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    interval: u64,
    /// Uma recolha só, para correr a partir de um agendador.
    #[arg(long)]
    once: bool,
    /// Guarda também aqui o último estado assinado.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Avisa se não houver assinaturas que cheguem durante tantos segundos.
    #[arg(long, default_value_t = 600)]
    silence: u64,
    /// Endereço que recebe os avisos, por POST em JSON.
    #[arg(long, env = "HERACLITUS_WITNESS_WEBHOOK", hide_env_values = true)]
    webhook: Option<String>,
    /// Ficheiro com o token Bearer do webhook.
    #[arg(long)]
    webhook_token_file: Option<PathBuf>,
}

fn ler(p: impl AsRef<Path>) -> Result<String, String> {
    let p = p.as_ref();
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn ler_chave(s: &str) -> Result<ChavePublica, String> {
    let texto = match s.strip_prefix('@') {
        Some(f) => ler(f)?,
        None => s.into(),
    };
    ChavePublica::ler(&texto).map_err(|e| e.to_string())
}

const CERTO: u8 = 0;
const CONTRADIZ: u8 = 1;
const CONFIGURACAO: u8 = 2;
const SEM_ASSINATURAS: u8 = 3;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
    match correr(Cli::parse()).await {
        Ok(codigo) => ExitCode::from(codigo),
        Err(e) => {
            eprintln!("heraclitus-witness: {e}");
            ExitCode::from(CONFIGURACAO)
        }
    }
}

async fn correr(cli: Cli) -> Result<u8, String> {
    let texto = |e: std::io::Error| e.to_string();
    match cli.cmd {
        Cmd::Init { pasta, name } => {
            let t = Testemunha::criar(&pasta.dir, &name).map_err(texto)?;
            println!("{}", t.publica());
        }
        Cmd::Trust { pasta, key } => {
            let chave = ler_chave(&key)?;
            let t = Testemunha::abrir(&pasta.dir).map_err(texto)?;
            t.confiar(&chave).map_err(texto)?;
            println!("a testemunhar {}", chave.nome);
        }
        Cmd::Status { pasta } => {
            let t = Testemunha::abrir(&pasta.dir).map_err(texto)?;
            println!("{}", t.publica());
            for b in t.bases().map_err(|e| e.to_string())? {
                match b.ultimo {
                    Some((n, hora)) => println!(
                        "{}: {n} registos, vistos em {}",
                        b.origem,
                        data_ms(hora * 1000)
                    ),
                    None => println!("{}: ainda não mandou nenhum estado", b.origem),
                }
            }
        }
        Cmd::Serve { pasta, listen } => {
            let t = Arc::new(Testemunha::servir(&pasta.dir).map_err(texto)?);
            let l = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| format!("{listen}: {e}"))?;
            let bases = t.bases().map_err(|e| e.to_string())?.len();
            tracing::info!(
                endereco = %l.local_addr().map_err(texto)?, chave = %t.publica(), bases,
                "a testemunhar"
            );
            axum::serve(l, http::rotas(t))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .map_err(texto)?;
        }
        Cmd::Collect(r) => return coletar(*r).await,
    }
    Ok(CERTO)
}

fn dizer(r: &Recolha) {
    for (nome, r) in &r.por_testemunha {
        match r {
            Resultado::Assinou(t) => println!("{nome}: assinou em {}", data_ms(t.hora * 1000)),
            Resultado::Contradiz(m) => println!("{nome}: ALARME, o histórico não confere: {m}"),
            Resultado::Falhou(m) => println!("{nome}: não assinou: {m}"),
        }
    }
    match &r.motivo {
        None => println!("PRONTO: {} registos, com testemunhas", r.tamanho),
        Some(m) => println!("SEM TESTEMUNHAS: {m}"),
    }
}

impl Recolher {
    async fn ligar(&self) -> Result<Client, String> {
        let token = match &self.token_file {
            Some(f) => Some(ler(f)?),
            None => std::env::var("HERACLITUS_TOKEN").ok(),
        };
        let ca = self.ca.as_ref().map(ler).transpose()?;
        Client::open(
            &self.server,
            ca.map(String::into_bytes),
            self.tls_name.as_deref(),
            token.as_deref(),
        )
        .await
    }

    async fn uma(
        &self,
        chave: &ChavePublica,
        testemunhas: &[Arc<Longe>],
        minimo: usize,
        memoria: &mut Memoria,
    ) -> Result<Recolha, String> {
        let mut base = self.ligar().await?;
        let r = recolher(&mut base, chave, testemunhas, minimo, memoria).await?;
        if let (Some(f), Some(nota)) = (&self.out, &r.nota) {
            heraclitus_core::ficheiros::trocar(f, nota.as_bytes())
                .map_err(|e| format!("{}: {e}", f.display()))?;
        }
        Ok(r)
    }
}

async fn coletar(r: Recolher) -> Result<u8, String> {
    let chave = ler_chave(&r.key)?;
    let ca = r.witnesses_ca.as_ref().map(ler).transpose()?;
    let testemunhas = ler_lista(&ler(&r.witnesses)?, ca.as_deref().map(str::as_bytes))
        .map_err(|e| format!("{}: {e}", r.witnesses.display()))?;
    let minimo = r.need.unwrap_or(testemunhas.len());
    if minimo == 0 || minimo > testemunhas.len() {
        return Err(format!(
            "--need tem de estar entre 1 e {}",
            testemunhas.len()
        ));
    }
    let token = r.webhook_token_file.as_ref().map(ler).transpose()?;
    let destino = r
        .webhook
        .as_ref()
        .map(|u| Destino::ler(u.trim(), token.map(|t| t.trim().to_string())))
        .transpose()?;
    let mut memoria = Memoria::default();
    if r.once {
        let recolha = match r.uma(&chave, &testemunhas, minimo, &mut memoria).await {
            Ok(x) => x,
            Err(e) => {
                println!("SEM RESPOSTA da base: {e}");
                return Ok(SEM_ASSINATURAS);
            }
        };
        dizer(&recolha);
        return Ok(if recolha.contradicoes().next().is_some() {
            CONTRADIZ
        } else if recolha.nota.is_none() {
            SEM_ASSINATURAS
        } else {
            CERTO
        });
    }
    tokio::select! {
        () = sempre(&r, &chave, &testemunhas, minimo, memoria, destino) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(CERTO)
}

async fn sempre(
    r: &Recolher,
    chave: &ChavePublica,
    testemunhas: &[Arc<Longe>],
    minimo: usize,
    mut memoria: Memoria,
    destino: Option<Destino>,
) {
    let avisar = |evento: &'static str, motivo: String| {
        let corpo = serde_json::json!({
            "event": evento,
            "severity": if evento == "recovered" { "info" } else { "critical" },
            "server": r.server,
            "text": format!("HeraclitusDB {}: {motivo}", r.server),
            "at": agora(),
        });
        let destino = destino.clone();
        async move {
            if let Some(d) = destino {
                if let Err(e) = d.enviar(&corpo).await {
                    tracing::error!(error = %e, evento, "o aviso não foi entregue");
                }
            }
        }
    };
    let mut sem_desde = Instant::now();
    let (mut avisei_falta, mut avisadas) = (false, std::collections::HashSet::new());
    loop {
        let motivo = match r.uma(chave, testemunhas, minimo, &mut memoria).await {
            Ok(recolha) => {
                for (nome, resultado) in &recolha.por_testemunha {
                    match resultado {
                        Resultado::Assinou(_) => {
                            avisadas.remove(nome);
                        }
                        Resultado::Contradiz(m) => {
                            tracing::error!(testemunha = nome, motivo = %m, "ALARME: o histórico não confere");
                            if avisadas.insert(nome.clone()) {
                                avisar("witness_disagrees", format!("{nome}: {m}")).await;
                            }
                        }
                        Resultado::Falhou(m) => {
                            tracing::warn!(testemunha = nome, motivo = %m, "não assinou");
                        }
                    }
                }
                if recolha.nota.is_some() {
                    tracing::info!(
                        registos = recolha.tamanho,
                        testemunhas = recolha.assinaram(),
                        "estado com testemunhas"
                    );
                }
                recolha.motivo
            }
            Err(e) => Some(e),
        };
        match motivo {
            None => {
                sem_desde = Instant::now();
                if std::mem::take(&mut avisei_falta) {
                    avisar("recovered", "voltou a ter testemunhas".into()).await;
                }
            }
            Some(m) => {
                tracing::warn!(motivo = %m, "sem estado com testemunhas nesta volta");
                if !avisei_falta && sem_desde.elapsed() >= Duration::from_secs(r.silence) {
                    avisei_falta = true;
                    let s = sem_desde.elapsed().as_secs();
                    avisar(
                        "unwitnessed",
                        format!("sem testemunhas há {s} segundos ({m})"),
                    )
                    .await;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(r.interval)).await;
    }
}
