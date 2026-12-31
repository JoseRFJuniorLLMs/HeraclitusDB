//! `heraclitus-author`: a chave de quem envia registos, e assinar com ela.

use clap::{Args, Parser, Subcommand};
use heraclitus_author::{
    abrir_chave, agora_ms, assinar, criar_chave, data, nome_da_base, Acto, Declaracao,
};
use heraclitus_client::Client;
use heraclitus_crypto::assinatura::{base64, ChaveComNome, Papel, Publica};
use heraclitus_proto::json::{ler_eventos, Autor, Evento};
use heraclitus_proto::v1::{AppendBatchRequest, AppendRequest};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// A chave de quem envia registos ao HeraclitusDB.
///
/// O autor cria a chave (`new-key`), pede que a inscrevam (`enroll`) e assina o que
/// envia (`send`, ou `sign` para enviar por outro meio). Quem inscreve confere quem fez
/// o pedido e aprova-o (`approve`).
///
/// Código de saída: 0 certo, 1 o servidor recusou, 2 pedido inválido.
#[derive(Parser)]
#[command(name = "heraclitus-author", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cria uma chave, de autor ou de quem inscreve, e mostra a parte pública.
    NewKey {
        /// Onde guardar a parte privada. Não a copie para mais lado nenhum.
        file: PathBuf,
        /// Letras sem acentos, algarismos ou . _ - @ / :. Fica para sempre no
        /// histórico: prefira a matrícula.
        #[arg(long)]
        name: String,
    },
    /// O autor pede que inscrevam a chave dele. Escreve o pedido na saída.
    Enroll {
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        servidor: Servidor,
    },
    /// Quem inscreve aprova um pedido, depois de confirmar com a pessoa.
    Approve {
        /// O ficheiro com o pedido.
        request: PathBuf,
        /// A chave de quem inscreve.
        #[arg(long)]
        key: PathBuf,
        /// Os oito caracteres que a pessoa leu no computador dela.
        #[arg(long)]
        id: String,
        #[command(flatten)]
        servidor: Servidor,
    },
    /// O autor troca a chave dele por uma nova.
    Rotate {
        #[arg(long)]
        key: PathBuf,
        /// Onde fica a chave nova. Cria-se, se não existir.
        #[arg(long)]
        new_key: PathBuf,
        #[command(flatten)]
        servidor: Servidor,
    },
    /// Cancela a chave ativa de um autor.
    Revoke {
        name: String,
        /// A chave de quem inscreve, ou a do próprio autor.
        #[arg(long)]
        key: PathBuf,
        /// Desde quando se desconfia dela, como 2027-03-01T00:00-03:00. O que foi
        /// assinado desde aí passa a aparecer como duvidoso.
        #[arg(long)]
        since: Option<String>,
        #[command(flatten)]
        servidor: Servidor,
    },
    /// Mostra as chaves que um autor já teve, e de quando a quando.
    Keys {
        name: String,
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        servidor: Servidor,
    },
    /// Assina eventos, sem rede, e escreve-os prontos para POST /v1/events.
    Sign {
        #[command(flatten)]
        assinar: Assinar,
    },
    /// Assina eventos e envia-os.
    Send {
        #[command(flatten)]
        assinar: Assinar,
        #[command(flatten)]
        servidor: Servidor,
    },
}

#[derive(Args)]
struct Assinar {
    /// Um evento em JSON, ou {"events": [...]}. - lê da entrada.
    file: PathBuf,
    #[arg(long)]
    key: PathBuf,
    /// A chave pública da base, @ficheiro com ela, ou só o nome. Não a peça ao
    /// próprio servidor: uma assinatura feita para outra base serve lá.
    #[arg(long)]
    database: String,
}

#[derive(Args)]
struct Servidor {
    /// Como http://127.0.0.1:7474.
    #[arg(long)]
    server: String,
    /// Ficheiro com o token de acesso. Também pode vir em HERACLITUS_TOKEN.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Autoridade que assinou o certificado do servidor, em PEM.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// O nome no certificado, se não for o do endereço.
    #[arg(long)]
    tls_name: Option<String>,
}

enum Erro {
    Pedido(String),
    Servidor(String),
}

impl From<String> for Erro {
    fn from(m: String) -> Self {
        Self::Pedido(m)
    }
}

impl From<heraclitus_client::tonic::Status> for Erro {
    fn from(s: heraclitus_client::tonic::Status) -> Self {
        Self::Servidor(s.message().to_string())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match correr(Cli::parse().cmd).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Erro::Servidor(m)) => {
            eprintln!("heraclitus-author: o servidor recusou: {m}");
            ExitCode::from(1)
        }
        Err(Erro::Pedido(m)) => {
            eprintln!("heraclitus-author: {m}");
            ExitCode::from(2)
        }
    }
}

fn ler(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

impl Servidor {
    async fn ligar(&self) -> Result<Client, String> {
        let token = match &self.token_file {
            Some(f) => Some(ler(f)?),
            None => std::env::var("HERACLITUS_TOKEN").ok(),
        };
        let ca = self.ca.as_deref().map(ler).transpose()?;
        Client::open(
            &self.server,
            ca.map(String::into_bytes),
            self.tls_name.as_deref(),
            token.as_deref(),
        )
        .await
    }
}

/// O que o servidor sabe de um autor.
struct Situacao {
    base: String,
    ultima: Option<u64>,
    activa: Option<Publica>,
}

async fn situacao(c: &mut Client, autor: &str) -> Result<Situacao, Erro> {
    let j: serde_json::Value = serde_json::from_str(&c.author_keys(autor).await?)
        .map_err(|e| format!("resposta do servidor: {e}"))?;
    let base = j["database"]
        .as_str()
        .ok_or_else(|| "o servidor não disse que base é".to_string())?;
    let activa = j["keys"]
        .as_array()
        .and_then(|v| v.last())
        .filter(|k| k["to_lsn"].is_null())
        .and_then(|k| k["key"].as_str())
        .map(|k| Publica::ler(k, Papel::Nota).map_err(|e| e.to_string()))
        .transpose()?;
    Ok(Situacao {
        base: base.into(),
        ultima: j["last_lsn"].as_u64(),
        activa,
    })
}

async fn entregar(c: &mut Client, nota: &str) -> Result<u64, Erro> {
    Ok(c.submit_author_key(nota).await?.lsn)
}

fn declaracao(s: &Situacao, acto: Acto, chave: Publica) -> Declaracao {
    Declaracao {
        base: s.base.clone(),
        acto,
        depois: s.ultima,
        chave,
        hora: agora_ms(),
    }
}

async fn correr(cmd: Cmd) -> Result<(), Erro> {
    let texto = |e: std::io::Error| e.to_string();
    match cmd {
        Cmd::NewKey { file, name } => {
            println!("{}", criar_chave(&file, &name)?.publica());
        }
        Cmd::Enroll { key, servidor } => {
            let k = abrir_chave(&key)?;
            let s = situacao(&mut servidor.ligar().await?, k.publica().nome()).await?;
            let d = declaracao(&s, Acto::Inscrever, k.publica().clone());
            print!("{}", d.assinar(&[&k]).map_err(texto)?);
            eprintln!(
                "Entregue o pedido a quem inscreve e diga-lhe, por outro canal, que a chave de {} \
                 é a {}.",
                k.publica().nome(),
                k.publica().identificacao()
            );
        }
        Cmd::Approve {
            request,
            key,
            id,
            servidor,
        } => {
            let k = abrir_chave(&key)?;
            let pedido = ler(&request)?;
            let (d, _) = Declaracao::ler(&pedido).map_err(texto)?;
            let que = d.chave.identificacao();
            if d.acto != Acto::Inscrever {
                return Err(Erro::Pedido("não é um pedido de inscrição".into()));
            }
            if !que.eq_ignore_ascii_case(id.trim()) {
                return Err(Erro::Pedido(format!(
                    "a chave deste pedido, de {}, é a {que}, e não a {id}",
                    d.autor()
                )));
            }
            let nota = Declaracao::co_assinar(&pedido, &k).map_err(texto)?;
            let lsn = entregar(&mut servidor.ligar().await?, &nota).await?;
            println!("{} inscrito com a chave {que}, no LSN {lsn}", d.autor());
        }
        Cmd::Rotate {
            key,
            new_key,
            servidor,
        } => {
            let antiga = abrir_chave(&key)?;
            let nome = antiga.publica().nome();
            let nova = match new_key.exists() {
                true => abrir_chave(&new_key)?,
                false => criar_chave(&new_key, nome)?,
            };
            let mut c = servidor.ligar().await?;
            let s = situacao(&mut c, nome).await?;
            let acto = Acto::Trocar {
                antiga: antiga.publica().clone(),
            };
            let d = declaracao(&s, acto, nova.publica().clone());
            let nota = d.assinar(&[&antiga, &nova]).map_err(texto)?;
            let lsn = entregar(&mut c, &nota).await?;
            println!(
                "{nome} passou para a chave {}, no LSN {lsn}; a de {} já não serve",
                nova.publica().identificacao(),
                key.display()
            );
        }
        Cmd::Revoke {
            name,
            key,
            since,
            servidor,
        } => {
            let k = abrir_chave(&key)?;
            let desde = data("--since", since.as_deref().unwrap_or_default())?;
            let mut c = servidor.ligar().await?;
            let s = situacao(&mut c, &name).await?;
            let Some(activa) = s.activa.clone() else {
                return Err(Erro::Pedido(format!("{name} não tem nenhuma chave ativa")));
            };
            let id = activa.identificacao();
            let d = declaracao(&s, Acto::Cancelar { desde }, activa);
            let lsn = entregar(&mut c, &d.assinar(&[&k]).map_err(texto)?).await?;
            println!("a chave {id} de {name} foi cancelada, no LSN {lsn}");
        }
        Cmd::Keys {
            name,
            json,
            servidor,
        } => {
            let r = servidor.ligar().await?.author_keys(&name).await?;
            if json {
                println!("{r}");
            } else {
                mostrar(&name, &r)?;
            }
        }
        Cmd::Sign { assinar } => {
            let (eventos, um, atomico) = assinar.eventos()?;
            let eventos: Vec<Evento> = eventos
                .into_iter()
                .map(|(e, r)| em_evento(e, r))
                .collect::<Result<_, _>>()?;
            let j = match (um, &eventos[..]) {
                (true, [e]) => serde_json::json!(e),
                _ => serde_json::json!({"events": eventos, "atomic": atomico}),
            };
            println!("{j}");
        }
        Cmd::Send { assinar, servidor } => {
            let (eventos, um, atomic) = assinar.eventos()?;
            let mut items: Vec<_> = eventos.into_iter().map(|(_, r)| r).collect();
            let mut c = servidor.ligar().await?;
            if um {
                let r = c.append_request(items.remove(0)).await?;
                println!("LSN {}{}", r.lsn, repetido(r.deduplicated));
                if let Some(c) = r.receipt {
                    println!("{c}");
                }
            } else {
                let lote = AppendBatchRequest {
                    items,
                    atomic,
                    receipt: false,
                };
                for r in c.append_batch(lote).await?.results {
                    println!("LSN {}{}", r.lsn, repetido(r.deduplicated));
                }
            }
        }
    }
    Ok(())
}

fn repetido(r: bool) -> &'static str {
    if r {
        ", que já lá estava"
    } else {
        ""
    }
}

impl Assinar {
    /// Os eventos assinados, se vieram sozinhos, e se entram todos ou nenhum.
    #[allow(clippy::type_complexity)]
    fn eventos(&self) -> Result<(Vec<(Evento, AppendRequest)>, bool, bool), String> {
        let chave: ChaveComNome = abrir_chave(&self.key)?;
        let base = nome_da_base(&match self.database.strip_prefix('@') {
            Some(f) => ler(Path::new(f))?,
            None => self.database.clone(),
        })?;
        let texto = match self.file.as_os_str() == "-" {
            true => std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?,
            false => ler(&self.file)?,
        };
        let corpo: serde_json::Value =
            serde_json::from_str(&texto).map_err(|e| format!("{}: {e}", self.file.display()))?;
        let um = corpo.is_object() && corpo.get("events").is_none();
        let (eventos, atomico) = ler_eventos(corpo)?;
        let assinados = eventos
            .into_iter()
            .map(|e| {
                let mut r = e.clone().pedido()?;
                assinar(&mut r, &chave, &base, agora_ms())?;
                Ok((e, r))
            })
            .collect::<Result<Vec<_>, String>>()?;
        if assinados.is_empty() {
            return Err("não há nenhum evento".into());
        }
        Ok((assinados, um, atomico))
    }
}

/// O evento como veio, com o que assinar lhe acrescentou.
fn em_evento(mut e: Evento, r: AppendRequest) -> Result<Evento, String> {
    let ms = |t: &str| t.parse::<u64>().ok().map(serde_json::Value::from);
    e.valid_from = ms(&r.valid_from);
    e.valid_to = ms(&r.valid_to);
    e.idempotency_key = r.idempotency_key;
    e.author = r.author.map(|a| Autor {
        name: a.name,
        signed_at_ms: a.signed_at_ms,
        signature: base64(&a.signature),
    });
    Ok(e)
}

fn mostrar(nome: &str, resposta: &str) -> Result<(), String> {
    let j: serde_json::Value =
        serde_json::from_str(resposta).map_err(|e| format!("resposta do servidor: {e}"))?;
    let chaves = j["keys"].as_array().cloned().unwrap_or_default();
    if chaves.is_empty() {
        println!("{nome} nunca teve nenhuma chave nesta base");
        return Ok(());
    }
    let t = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    for k in chaves {
        let id = Publica::ler(&t(&k["key"]), Papel::Nota)
            .map_err(|e| e.to_string())?
            .identificacao();
        let fim = match k["ended"].as_str() {
            None => "ativa".into(),
            Some("rotated") => format!("até {}, trocada", t(&k["to"])),
            Some(_) => format!("até {}, cancelada", t(&k["to"])),
        };
        println!("{id}  desde {}  {fim}", t(&k["from"]));
        if let Some(d) = k["doubtful_since"].as_str() {
            println!("          DUVIDOSO o que assinou desde {d}");
        }
    }
    Ok(())
}
