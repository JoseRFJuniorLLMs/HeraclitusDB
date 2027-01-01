//! `heraclitus-auditor`: vigia de fora o histórico de uma base.

use clap::{Args, Parser, Subcommand};
use heraclitus_auditor::aviso::Destino;
use heraclitus_auditor::{agora, comparar, Caderno, Volta};
use heraclitus_client::Client;
use heraclitus_proof::{nota::ler_testemunhas, ChavePublica, Testemunhas};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Vigia de fora o histórico de uma base HeraclitusDB.
///
/// Guarda o último estado assinado em que confiou e, a cada volta, exige a prova
/// de que o novo o continua. Corra-o noutra máquina, com outro dono.
///
/// Código de saída: 0 certo, 1 o histórico não confere, 2 configuração inválida,
/// 3 o servidor não respondeu.
#[derive(Parser)]
#[command(name = "heraclitus-auditor", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Confere de tantos em tantos segundos, até encontrar um problema.
    Watch {
        #[command(flatten)]
        ligacao: Ligacao,
        #[command(flatten)]
        exigidas: Exigidas,
        /// Onde guardar o último estado confiado.
        #[arg(long, default_value = "heraclitus-auditor.json")]
        state: PathBuf,
        /// Segundos entre voltas.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
        interval: u64,
        /// Avisa se o servidor não responder durante tantos segundos.
        #[arg(long, default_value_t = 600)]
        silence: u64,
        /// Idade máxima (s) da hora assinada do estado; mais velha é replay.
        #[arg(long, default_value_t = heraclitus_auditor::IDADE_MAXIMA_OMISSAO_SECS)]
        max_state_age: u64,
        /// Endereço que recebe os avisos, por POST em JSON.
        #[arg(long, env = "HERACLITUS_AUDITOR_WEBHOOK", hide_env_values = true)]
        webhook: Option<String>,
        /// Arquivo com o token Bearer do webhook.
        #[arg(long)]
        webhook_token_file: Option<PathBuf>,
    },
    /// Uma volta só, para correr a partir de um agendador.
    Check {
        #[command(flatten)]
        ligacao: Ligacao,
        #[command(flatten)]
        exigidas: Exigidas,
        /// Onde guardar o último estado confiado.
        #[arg(long, default_value = "heraclitus-auditor.json")]
        state: PathBuf,
        /// Idade máxima (s) da hora assinada do estado; mais velha é replay.
        #[arg(long, default_value_t = heraclitus_auditor::IDADE_MAXIMA_OMISSAO_SECS)]
        max_state_age: u64,
    },
    /// Confere que um estado que outra pessoa recebeu está neste histórico.
    ///
    /// Se não estiver, o servidor mostrou histórias diferentes a cada um.
    Compare {
        #[command(flatten)]
        ligacao: Ligacao,
        /// O estado assinado que a outra pessoa tem.
        note: PathBuf,
    },
}

#[derive(Args)]
struct Exigidas {
    /// Só aceita estados que estas testemunhas tenham assinado: um arquivo com uma
    /// chave por linha, das que elas entregaram.
    #[arg(long)]
    witnesses: Option<PathBuf>,
    /// Quantas delas bastam. Sem isto, todas.
    #[arg(long, requires = "witnesses")]
    need: Option<usize>,
    /// Segundos que pode ter o último estado com testemunhas.
    #[arg(long, default_value_t = 600)]
    max_age: u64,
}

impl Exigidas {
    fn aplicar(&self, caderno: &mut Caderno) -> Result<(), String> {
        let Some(f) = &self.witnesses else {
            return Ok(());
        };
        let no_ficheiro = |e| format!("{}: {e}", f.display());
        let lista = ler_testemunhas(&ler(f)?).map_err(no_ficheiro)?;
        let chaves = lista.into_iter().map(|(_, k)| k).collect();
        let quem = Testemunhas::novas(chaves, self.need).map_err(no_ficheiro)?;
        caderno.exigir(quem, self.max_age);
        Ok(())
    }
}

#[derive(Args)]
struct Ligacao {
    /// O servidor, como http://127.0.0.1:7474 ou https://base.exemplo:7474.
    #[arg(long)]
    server: String,
    /// A chave pública da base, ou @arquivo com ela. Peça-a ao dono da base por
    /// outro canal, e não ao servidor.
    #[arg(long)]
    key: String,
    /// Arquivo com o token de acesso. Também pode vir em HERACLITUS_TOKEN.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Autoridade que assinou o certificado do servidor, em PEM.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// O nome no certificado, se não for o do endereço.
    #[arg(long)]
    tls_name: Option<String>,
    /// O banco, se não for o da credencial.
    #[arg(long)]
    database: Option<String>,
}

fn ler(p: &PathBuf) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

impl Ligacao {
    fn chave(&self) -> Result<ChavePublica, String> {
        let texto = match self.key.strip_prefix('@') {
            Some(f) => ler(&f.into())?,
            None => self.key.clone(),
        };
        ChavePublica::ler(&texto).map_err(|e| e.to_string())
    }

    async fn ligar(&self) -> Result<Client, String> {
        let token = match &self.token_file {
            Some(f) => Some(ler(f)?),
            None => std::env::var("HERACLITUS_TOKEN").ok(),
        };
        let ca = self.ca.as_ref().map(ler).transpose()?;
        let c = Client::open(
            &self.server,
            ca.map(String::into_bytes),
            self.tls_name.as_deref(),
            token.as_deref(),
        )
        .await?;
        match &self.database {
            Some(b) => c.with_database(b).map_err(|e| e.to_string()),
            None => Ok(c),
        }
    }
}

const CERTO: u8 = 0;
const NAO_CONFERE: u8 = 1;
const CONFIGURACAO: u8 = 2;
const SEM_RESPOSTA: u8 = 3;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();
    match correr(Cli::parse()).await {
        Ok(codigo) => ExitCode::from(codigo),
        Err(e) => {
            eprintln!("heraclitus-auditor: {e}");
            ExitCode::from(CONFIGURACAO)
        }
    }
}

fn dizer(v: &Volta) -> u8 {
    match v {
        Volta::Primeira { tamanho } => {
            println!("PRIMEIRO ESTADO guardado, com {tamanho} registros");
            CERTO
        }
        Volta::Certo { de, para } => {
            println!("CERTO: os {de} registros conhecidos continuam iguais; agora são {para}");
            CERTO
        }
        Volta::Alarme(a) => {
            println!("ALARME ({}): {}", a.tipo, a.motivo);
            if let Some(p) = &a.prova {
                println!("A prova ficou em {}", p.display());
            }
            NAO_CONFERE
        }
        Volta::SemResposta(m) => {
            println!("SEM RESPOSTA: {m}");
            SEM_RESPOSTA
        }
    }
}

async fn correr(cli: Cli) -> Result<u8, String> {
    match cli.cmd {
        Cmd::Compare { ligacao, note } => {
            let (nota, chave) = (ler(&note)?, ligacao.chave()?);
            let v = match ligacao.ligar().await {
                Ok(mut c) => comparar(&mut c, &nota, &chave).await?,
                Err(e) => Volta::SemResposta(e),
            };
            Ok(dizer(&v))
        }
        Cmd::Check {
            ligacao,
            exigidas,
            state,
            max_state_age,
        } => {
            let mut caderno =
                Caderno::abrir(&state, ligacao.chave()?)?.com_idade_maxima(max_state_age);
            exigidas.aplicar(&mut caderno)?;
            let v = match ligacao.ligar().await {
                Ok(mut c) => caderno.volta(&mut c).await,
                Err(e) => Volta::SemResposta(e),
            };
            Ok(dizer(&v))
        }
        Cmd::Watch {
            ligacao,
            exigidas,
            state,
            interval,
            silence,
            max_state_age,
            webhook,
            webhook_token_file,
        } => {
            let token = webhook_token_file.as_ref().map(ler).transpose()?;
            let destino = webhook
                .map(|u| Destino::ler(u.trim(), token.map(|t| t.trim().to_string())))
                .transpose()?;
            let mut caderno =
                Caderno::abrir(&state, ligacao.chave()?)?.com_idade_maxima(max_state_age);
            exigidas.aplicar(&mut caderno)?;
            let ronda = vigiar(
                ligacao,
                caderno,
                Duration::from_secs(interval),
                Duration::from_secs(silence),
                destino,
            );
            tokio::select! {
                codigo = ronda => Ok(codigo),
                _ = tokio::signal::ctrl_c() => Ok(CERTO),
            }
        }
    }
}

async fn vigiar(
    ligacao: Ligacao,
    mut caderno: Caderno,
    intervalo: Duration,
    silencio: Duration,
    destino: Option<Destino>,
) -> u8 {
    let avisar = |evento: &'static str, motivo: String, tamanho: Option<u64>| {
        let corpo = serde_json::json!({
            "event": evento,
            "severity": if evento == "recovered" { "info" } else { "critical" },
            "server": ligacao.server,
            "trusted_size": tamanho,
            "text": format!("HeraclitusDB {}: {motivo}", ligacao.server),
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
    let mut cliente = None;
    let mut calado_desde = Instant::now();
    let mut avisei_silencio = false;
    loop {
        if cliente.is_none() {
            cliente = match ligacao.ligar().await {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!(error = %e, "não foi possível ligar ao servidor");
                    None
                }
            };
        }
        let volta = match &mut cliente {
            Some(c) => caderno.volta(c).await,
            None => Volta::SemResposta("sem ligação".into()),
        };
        let tamanho = caderno.confiado().map(|c| c.estado.tamanho);
        match volta {
            Volta::Alarme(a) => {
                let prova = a.prova.as_ref().map(|p| p.display().to_string());
                tracing::error!(tipo = a.tipo, motivo = %a.motivo, prova, "ALARME: o histórico não confere");
                avisar(a.tipo, a.motivo, tamanho).await;
                return NAO_CONFERE;
            }
            Volta::SemResposta(m) => {
                tracing::warn!(motivo = %m, "não foi possível conferir nesta volta");
                cliente = None;
                if !avisei_silencio && calado_desde.elapsed() >= silencio {
                    avisei_silencio = true;
                    let s = calado_desde.elapsed().as_secs();
                    tracing::error!(segundos = s, "ninguém confere o histórico");
                    let m = format!("sem conferir há {s} segundos ({m})");
                    avisar("unreachable", m, tamanho).await;
                }
            }
            certa => {
                if let Volta::Primeira { tamanho } = certa {
                    tracing::info!(tamanho, "primeiro estado guardado");
                } else {
                    tracing::info!(tamanho, "o histórico continua o mesmo");
                }
                calado_desde = Instant::now();
                if std::mem::take(&mut avisei_silencio) {
                    avisar("recovered", "voltou a conferir".into(), tamanho).await;
                }
            }
        }
        tokio::time::sleep(intervalo).await;
    }
}
