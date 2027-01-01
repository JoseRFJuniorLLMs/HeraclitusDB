//! `heraclitus-private`: grava cifrado e procura sem o servidor ver o conteúdo.

use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Args, Parser, Subcommand};
use heraclitus_client::{AppendOptions, Servidor};
use heraclitus_core::data::iso_ms_utc;
use heraclitus_private::procura::{procurar, Achado, Pedido, Registo};
use heraclitus_private::{Chaveiro, Indice, Privado};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Cifra o que envia ao HeraclitusDB e procura-o, sem o servidor ver o conteúdo.
///
/// Quem perder o chaveiro perde o que cifrou com ele: não há outra maneira de abrir.
///
/// Código de saída: 0 correu bem, 1 algum registro não abre ou não é o que a marca diz,
/// 2 não se conseguiu fazer.
#[derive(Parser)]
#[command(name = "heraclitus-private", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cria um chaveiro com uma chave nova.
    NewKey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Junta ao chaveiro uma chave nova, que passa a cifrar. As antigas continuam a
    /// abrir e a procurar.
    Rotate {
        #[arg(long)]
        key: PathBuf,
    },
    /// Grava um registro com o conteúdo cifrado, e mostra o LSN.
    Append(Box<Gravar>),
    /// Procura e mostra os registros abertos, um por linha, em JSON.
    Search {
        #[command(flatten)]
        servidor: Servidor,
        #[arg(long)]
        key: PathBuf,
        /// Um atributo privado com este valor, como cpf=12345678901. Pode repetir-se.
        #[arg(long = "field", value_parser = par)]
        fields: Vec<(String, String)>,
        /// Palavras que o conteúdo tem de ter, todas. Pode repetir-se.
        #[arg(long = "words", required_unless_present = "fields")]
        words: Vec<String>,
        /// Só registros deste tipo.
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Mostra as marcas de um valor, para usar numa consulta, num HISTORY ou no alcance
    /// de uma credencial. Uma por chave do chaveiro.
    Tag {
        #[arg(long)]
        key: PathBuf,
        #[arg(value_parser = par)]
        field: (String, String),
    },
    /// Abre registros em JSON, um por linha, lidos da entrada: os de uma consulta ou os
    /// que o heraclitus-delivery entregou.
    Open {
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Args)]
struct Gravar {
    #[command(flatten)]
    servidor: Servidor,
    #[arg(long)]
    key: PathBuf,
    /// De quem é o registro. Fica à vista: use um pseudónimo.
    #[arg(long)]
    agent: String,
    /// O tipo. Fica à vista.
    #[arg(long, default_value = "Observation")]
    kind: String,
    #[arg(long, default_value = "")]
    session: String,
    /// O conteúdo, ou @arquivo. Sem isto, lê-se da entrada.
    #[arg(long)]
    content: Option<String>,
    /// Um atributo privado, como cpf=12345678901. Pode repetir-se.
    #[arg(long = "attr", value_parser = par)]
    attrs: Vec<(String, String)>,
    /// Um atributo à vista do servidor, como orgao=saude. Pode repetir-se.
    #[arg(long = "public-attr", value_parser = par)]
    public: Vec<(String, String)>,
    /// O nome de um atributo privado por que se vai poder procurar. Pode repetir-se.
    #[arg(long = "index")]
    index: Vec<String>,
    /// Poder procurar também pelas palavras do conteúdo.
    #[arg(long)]
    words: bool,
}

fn par(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.into(), v.into())),
        _ => Err("use nome=valor".into()),
    }
}

fn em(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

fn abrir_chaveiro(p: &Path) -> Result<Chaveiro, String> {
    let texto = std::fs::read_to_string(p).map_err(|e| em(p, e))?;
    Chaveiro::ler(&texto).map_err(|e| em(p, e))
}

/// Só legível por quem corre o programa, e nunca por cima de outro.
fn criar(p: &Path, texto: &str) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(p).map_err(|e| em(p, e))?;
    f.write_all(texto.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| em(p, e))
}

fn mostrar(a: &Achado) -> serde_json::Value {
    let (r, p) = (&a.registo, &a.privado);
    let mut attrs = r.attrs.clone();
    // As marcas dizem pouco a quem já tem o valor.
    attrs.retain(|k, _| !heraclitus_private::e_marca_de_palavra(k) && !k.starts_with("__"));
    attrs.extend(p.attrs.clone());
    let mut v = serde_json::json!({
        "lsn": r.lsn, "event_id": r.id, "agent_id": r.agent_id, "kind": r.kind, "attrs": attrs,
    });
    if r.ts_hlc > 0 {
        v["recorded_at"] = iso_ms_utc((r.ts_hlc >> 16) as i64).into();
    }
    if !r.session_id.is_empty() {
        v["session_id"] = r.session_id.clone().into();
    }
    match std::str::from_utf8(&p.content) {
        Ok(t) => v["content"] = t.into(),
        Err(_) => v["content_base64"] = STANDARD.encode(&p.content).into(),
    }
    v
}

#[tokio::main]
async fn main() -> ExitCode {
    match correr(Cli::parse().cmd).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("heraclitus-private: {e}");
            ExitCode::from(2)
        }
    }
}

async fn correr(cmd: Cmd) -> Result<bool, String> {
    match cmd {
        Cmd::NewKey { key } => {
            criar(&key, &format!("{}\n", Chaveiro::nova_chave()?))?;
            eprintln!(
                "{}: guarde uma cópia noutro sítio. Sem este arquivo, o que ele cifrar não se \
                 volta a ler.",
                key.display()
            );
        }
        Cmd::Rotate { key } => {
            abrir_chaveiro(&key)?;
            let antigas = std::fs::read_to_string(&key).map_err(|e| em(&key, e))?;
            let novo = key.with_extension("novo");
            criar(&novo, &format!("{}\n{antigas}", Chaveiro::nova_chave()?))?;
            heraclitus_core::ficheiros::substituir(&novo, &key).map_err(|e| em(&key, e))?;
        }
        Cmd::Append(g) => println!("{}", gravar(*g).await?),
        Cmd::Search {
            servidor,
            key,
            fields,
            words,
            kind,
            limit,
        } => {
            let k = abrir_chaveiro(&key)?;
            let pedido = Pedido {
                campos: fields,
                palavras: words,
                kind,
                limite: limit,
            };
            let r = procurar(&mut servidor.ligar().await?, &k, &pedido).await?;
            for a in &r.achados {
                println!("{}", mostrar(a));
            }
            for s in &r.suspeitos {
                eprintln!("{s}");
            }
            return Ok(r.suspeitos.is_empty());
        }
        Cmd::Tag { key, field } => {
            for m in abrir_chaveiro(&key)?.marcas(&field.0, &field.1)? {
                println!("{m}");
            }
        }
        Cmd::Open { key } => {
            let k = abrir_chaveiro(&key)?;
            let mut certos = true;
            for linha in std::io::stdin().lock().lines() {
                let linha = linha.map_err(|e| e.to_string())?;
                if linha.trim().is_empty() {
                    continue;
                }
                let registo: Registo = serde_json::from_str(&linha).map_err(|e| e.to_string())?;
                match k.abrir(&registo.agent_id, &registo.content) {
                    Ok(Some(privado)) => println!("{}", mostrar(&Achado { registo, privado })),
                    // Não é privado: passa como veio.
                    Ok(None) => println!("{linha}"),
                    Err(e) => {
                        certos = false;
                        eprintln!("LSN {}: {e}", registo.lsn);
                    }
                }
            }
            return Ok(certos);
        }
    }
    Ok(true)
}

async fn gravar(g: Gravar) -> Result<u64, String> {
    let k = abrir_chaveiro(&g.key)?;
    let content = match &g.content {
        Some(t) => match t.strip_prefix('@') {
            Some(f) => std::fs::read(f).map_err(|e| format!("{f}: {e}"))?,
            None => t.clone().into_bytes(),
        },
        None => {
            let mut b = Vec::new();
            std::io::stdin()
                .read_to_end(&mut b)
                .map_err(|e| e.to_string())?;
            b
        }
    };
    let p = Privado {
        content,
        attrs: g.attrs.into_iter().collect(),
    };
    let i = Indice {
        campos: g.index,
        palavras: g.words,
    };
    let f = k.fechar(&g.agent, &p, &i)?;
    let mut attrs = std::collections::HashMap::new();
    attrs.extend(f.attrs);
    for (nome, valor) in g.public {
        if p.attrs.contains_key(&nome) || attrs.insert(nome.clone(), valor).is_some() {
            return Err(format!("{nome}: ou é privado ou está à vista"));
        }
    }
    let o = AppendOptions {
        kind: g.kind,
        session_id: g.session,
        attrs,
        ..Default::default()
    };
    let r = g
        .servidor
        .ligar()
        .await?
        .append_with_result(&g.agent, f.content.as_bytes(), o)
        .await
        .map_err(|s| s.message().to_string())?;
    Ok(r.lsn)
}
