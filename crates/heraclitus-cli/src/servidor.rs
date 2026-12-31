//! `heraclitus database`, `user` e `retention`: administrar um servidor ligado.

use clap::{Args, Subcommand};
use heraclitus_client::Client;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

type Res<T> = Result<T, String>;

/// Como chegar ao servidor.
#[derive(Args)]
pub struct Ligacao {
    /// Server address, like http://127.0.0.1:7474.
    #[arg(
        long,
        env = "HERACLITUS_SERVER",
        default_value = "http://127.0.0.1:7474"
    )]
    server: String,
    /// File with the access token. It can also come in HERACLITUS_TOKEN.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Authority that signed the server certificate, in PEM.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Name in the certificate, when it is not the one in the address.
    #[arg(long)]
    tls_name: Option<String>,
}

/// Os bancos de um servidor.
#[derive(Subcommand)]
pub enum Bancos {
    /// List the databases this credential may enter.
    List,
    /// Create an empty database.
    Create { name: String },
    /// Take a database offline. Nothing is deleted.
    Suspend { name: String },
    /// Bring a suspended database back.
    Resume { name: String },
}

/// Quem pode entrar.
#[derive(Subcommand)]
pub enum Utilizadores {
    /// List the users created on the running server.
    List,
    /// Create a user. The token is written once, to `--token-to`; the server
    /// keeps only its hash.
    Create {
        name: String,
        /// reader, writer, auditor, sealer or admin. Repeatable.
        #[arg(long = "role", required = true)]
        roles: Vec<String>,
        /// Database the user may enter; `*` is all of them. Repeatable. Without
        /// it, only the main one.
        #[arg(long = "in")]
        databases: Vec<String>,
        /// Only records with this attribute and value, as attr=value. Repeatable.
        #[arg(long = "only")]
        only: Vec<String>,
        /// New file that receives the token.
        #[arg(long)]
        token_to: PathBuf,
    },
    /// Refuse the user from now on, open subscriptions included.
    Block { name: String },
    /// Let a blocked user in again, with the same token.
    Unblock { name: String },
    /// Remove the user.
    Remove { name: String },
    /// Give the user a new token; the old one stops working.
    Token {
        name: String,
        /// New file that receives the token.
        #[arg(long)]
        token_to: PathBuf,
    },
}

/// Por quanto tempo se guarda o conteúdo.
#[derive(Subcommand)]
pub enum Retencao {
    /// List the rules and how many records were discarded so far.
    List,
    /// Create or replace a rule. Content older than `--days` is erased; the
    /// proofs of what was there stay valid.
    Set {
        name: String,
        #[arg(long)]
        days: u32,
        /// Only records of this kind.
        #[arg(long)]
        kind: Option<String>,
        /// Only records with this attribute and value, as attr=value.
        #[arg(long)]
        only: Option<String>,
    },
    /// Remove a rule. What it already discarded does not come back.
    Remove { name: String },
    /// Show what the rules would discard now, without discarding.
    Preview,
    /// Apply the rules now instead of waiting for the next round.
    Run,
}

/// Ficheiros grandes, enviados em partes.
#[derive(Subcommand)]
pub enum Ficheiros {
    /// Send a file and append its record. After an interruption, run it again and
    /// it goes on from where it stopped.
    Send {
        file: PathBuf,
        /// Whose file it is: the person, the system or the data subject.
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "File")]
        kind: String,
        /// Attribute of the record, as attr=value. Repeatable.
        #[arg(long = "attr")]
        attrs: Vec<String>,
        #[arg(long, default_value = "application/octet-stream")]
        media_type: String,
        /// Write the signed receipt to this new file.
        #[arg(long)]
        receipt_to: Option<PathBuf>,
    },
    /// Download the file of a record and check its SHA-256.
    Get {
        lsn: u64,
        /// New file that receives the content.
        #[arg(long)]
        to: PathBuf,
    },
}

fn ler(p: &Path) -> Res<String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn par(s: &str) -> Res<(String, String)> {
    s.split_once('=')
        .filter(|(a, _)| !a.is_empty())
        .map(|(a, v)| (a.into(), v.into()))
        .ok_or_else(|| format!("'{s}': escreva atributo=valor"))
}

fn correr<T>(f: impl std::future::Future<Output = Res<T>>) -> Res<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(f)
}

fn recusa(s: heraclitus_client::tonic::Status) -> String {
    format!("o servidor recusou ({:?}): {}", s.code(), s.message())
}

impl Ligacao {
    async fn ligar(&self, banco: Option<&str>) -> Res<Client> {
        let token = match &self.token_file {
            Some(f) => Some(ler(f)?),
            None => std::env::var("HERACLITUS_TOKEN").ok(),
        };
        let ca = self.ca.as_deref().map(ler).transpose()?;
        let c = Client::open(
            &self.server,
            ca.map(String::into_bytes),
            self.tls_name.as_deref(),
            token.as_deref(),
        )
        .await?;
        match banco {
            Some(b) => c.with_database(b).map_err(|e| e.to_string()),
            None => Ok(c),
        }
    }
}

/// Um pedido ao servidor, com a resposta já lida.
fn pedir(l: &Ligacao, banco: Option<&str>, op: &str, arg: &str) -> Res<Value> {
    correr(async {
        let mut c = l.ligar(banco).await?;
        let (ok, texto) = c.admin(op, arg).await.map_err(recusa)?;
        if !ok {
            return Err(texto);
        }
        serde_json::from_str(&texto).map_err(|e| format!("resposta ilegível: {e}"))
    })
}

fn tabela(titulos: &[&str], linhas: Vec<Vec<String>>) -> String {
    let largura = |i: usize| {
        let celulas = linhas.iter().map(|l| l[i].chars().count());
        celulas.chain([titulos[i].len()]).max().unwrap_or(0)
    };
    let larguras: Vec<_> = (0..titulos.len()).map(largura).collect();
    let linha = |l: &[String]| {
        let celulas = l.iter().zip(&larguras).map(|(c, n)| format!("{c:<n$}"));
        celulas
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let titulos: Vec<_> = titulos.iter().map(|t| t.to_string()).collect();
    std::iter::once(linha(&titulos))
        .chain(linhas.iter().map(|l| linha(l)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn texto(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(texto).collect::<Vec<_>>().join(","),
        v => v.to_string(),
    }
}

fn lista(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

pub fn bancos(l: &Ligacao, cmd: Bancos) -> Res<String> {
    let (op, nome, feito) = match cmd {
        Bancos::List => {
            let v = pedir(l, None, "databases", "")?;
            let linha = |b: &Value| {
                let estado = match (b["suspended"] == true, b["open"] == true) {
                    (true, _) => "suspended".into(),
                    (_, true) => "open".into(),
                    _ => format!("closed: {}", texto(&b["error"])),
                };
                vec![texto(&b["name"]), texto(&b["records"]), estado]
            };
            let linhas = lista(&v).iter().map(linha).collect();
            return Ok(tabela(&["DATABASE", "RECORDS", "STATE"], linhas));
        }
        Bancos::Create { name } => ("database-create", name, "criado"),
        Bancos::Suspend { name } => ("database-suspend", name, "suspenso"),
        Bancos::Resume { name } => ("database-resume", name, "de novo no ar"),
    };
    pedir(l, None, op, &nome)?;
    Ok(format!("banco '{nome}' {feito}"))
}

/// Guarda o token num ficheiro novo, que só o dono lê.
struct Destino(std::fs::File, PathBuf);

impl Destino {
    /// Antes de pedir: um token que não se pudesse guardar perdia-se.
    fn novo(p: PathBuf) -> Res<Self> {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let f = o.open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(Self(f, p))
    }

    fn guardar(mut self, resposta: Res<Value>) -> Res<String> {
        use std::io::Write;
        let gravar = |f: &mut std::fs::File, v: Value| {
            let t = v["token"].as_str().ok_or("o servidor não deu um token")?;
            f.write_all(t.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|e| e.to_string())
        };
        match resposta.and_then(|v| gravar(&mut self.0, v)) {
            Ok(()) => Ok(format!(
                "o token está em {}. O servidor não o guarda: entregue-o por um canal seguro",
                self.1.display()
            )),
            Err(e) => {
                let _ = std::fs::remove_file(&self.1);
                Err(e)
            }
        }
    }
}

pub fn utilizadores(l: &Ligacao, cmd: Utilizadores) -> Res<String> {
    let (op, nome, feito) = match cmd {
        Utilizadores::List => {
            let v = pedir(l, None, "users", "")?;
            let linha = |u: &Value| {
                let estado = if u["blocked"] == true {
                    "blocked"
                } else {
                    "active"
                };
                let bancos = match &u["databases"] {
                    Value::Null => "principal".into(),
                    b => texto(b),
                };
                vec![
                    texto(&u["principal"]),
                    texto(&u["roles"]),
                    bancos,
                    estado.into(),
                ]
            };
            let linhas = lista(&v).iter().map(linha).collect();
            return Ok(tabela(&["USER", "ROLES", "DATABASES", "STATE"], linhas));
        }
        Utilizadores::Create {
            name,
            roles,
            databases,
            only,
            token_to,
        } => {
            let mut atributos = serde_json::Map::new();
            for s in &only {
                let (a, v) = par(s)?;
                let valores = atributos.entry(a).or_insert_with(|| json!([]));
                valores.as_array_mut().expect("é uma lista").push(json!(v));
            }
            let mut pedido = json!({ "principal": name, "roles": roles });
            if !databases.is_empty() {
                pedido["databases"] = json!(databases);
            }
            if !atributos.is_empty() {
                pedido["scopes"] = json!([atributos]);
            }
            let destino = Destino::novo(token_to)?;
            let r = destino.guardar(pedir(l, None, "user-create", &pedido.to_string()))?;
            return Ok(format!("utilizador '{name}' criado; {r}"));
        }
        Utilizadores::Token { name, token_to } => {
            let destino = Destino::novo(token_to)?;
            let r = destino.guardar(pedir(l, None, "user-token", &name))?;
            return Ok(format!("o token anterior de '{name}' deixou de valer; {r}"));
        }
        Utilizadores::Block { name } => ("user-block", name, "bloqueado"),
        Utilizadores::Unblock { name } => ("user-unblock", name, "desbloqueado"),
        Utilizadores::Remove { name } => ("user-remove", name, "removido"),
    };
    pedir(l, None, op, &nome)?;
    Ok(format!("utilizador '{nome}' {feito}"))
}

pub fn retencao(l: &Ligacao, banco: Option<&str>, cmd: Retencao) -> Res<String> {
    let apanhados = |v: &Value| {
        let linha = |r: &Value| ["rule", "records", "kept"].map(|c| texto(&r[c])).to_vec();
        let linhas = lista(&v["rules"]).iter().map(linha).collect();
        tabela(&["RULE", "DISCARD", "KEPT ON HOLD"], linhas)
    };
    Ok(match cmd {
        Retencao::List => {
            let v = pedir(l, banco, "retention", "")?;
            let linha = |r: &Value| {
                let so = match &r["attr"] {
                    Value::Null => "-".into(),
                    a => format!("{}={}", texto(&a[0]), texto(&a[1])),
                };
                vec![texto(&r["name"]), texto(&r["days"]), texto(&r["kind"]), so]
            };
            let linhas = lista(&v["rules"]).iter().map(linha).collect();
            format!(
                "{}\n\nregistos descartados até agora: {}",
                tabela(&["RULE", "DAYS", "KIND", "ONLY"], linhas),
                texto(&v["discarded"])
            )
        }
        Retencao::Set {
            name,
            days,
            kind,
            only,
        } => {
            let mut r = json!({ "name": name, "days": days });
            if let Some(k) = kind {
                r["kind"] = json!(k);
            }
            if let Some(o) = only {
                r["attr"] = json!(par(&o)?);
            }
            pedir(l, banco, "retention-set", &r.to_string())?;
            format!("regra '{name}' em vigor; veja o que ela apanha com `retention preview`")
        }
        Retencao::Remove { name } => {
            pedir(l, banco, "retention-remove", &name)?;
            format!("regra '{name}' tirada")
        }
        Retencao::Preview => apanhados(&pedir(l, banco, "retention-preview", "")?),
        Retencao::Run => {
            let v = pedir(l, banco, "retention-run", "")?;
            let e = &v["erased"];
            format!(
                "{}\n\napagados do disco: {} registos, {} bytes; segmentos em suspensão legal: {}; \
                 no arquivo frio: {}",
                apanhados(&v),
                texto(&e["records"]),
                texto(&e["bytes"]),
                texto(&e["on_hold"]),
                texto(&e["cold"])
            )
        }
    })
}

/// Um ficheiro novo, que não se escreve por cima de nada.
fn novo(p: &Path) -> Res<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    o.open(p).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn ficheiros(l: &Ligacao, banco: Option<&str>, cmd: Ficheiros) -> Res<String> {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    match cmd {
        Ficheiros::Send {
            file,
            agent,
            kind,
            attrs,
            media_type,
            receipt_to,
        } => {
            let em = |e: std::io::Error| format!("{}: {e}", file.display());
            let aberto = std::fs::File::open(&file).map_err(em)?;
            let m = aberto.metadata().map_err(em)?;
            // O mesmo ficheiro, no mesmo sítio e sem ter mudado, é o mesmo envio: é
            // assim que o comando repetido continua o que ficou a meio.
            let mudou = m.modified().map_err(em)?;
            let ms = mudou
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let sitio = file.canonicalize().map_err(em)?;
            let id = format!("{agent}\0{kind}\0{}\0{ms}\0{}", m.len(), sitio.display());
            let nome = file.file_name().unwrap_or_default().to_string_lossy();
            let opcoes = heraclitus_client::FileOptions {
                upload_id: format!("cli-{}", blake3::hash(id.as_bytes()).to_hex()),
                name: nome.into_owned(),
                media_type,
                record: heraclitus_client::AppendOptions {
                    kind,
                    attrs: attrs.iter().map(|a| par(a)).collect::<Res<_>>()?,
                    receipt: receipt_to.is_some(),
                    ..Default::default()
                },
            };
            let mut recibo = receipt_to.as_deref().map(novo).transpose()?;
            let r = correr(async {
                let mut c = l.ligar(banco).await?;
                c.put_file(&agent, aberto, opcoes).await.map_err(recusa)
            });
            if let (Err(_), Some(p)) = (&r, &receipt_to) {
                let _ = std::fs::remove_file(p);
            }
            let r = r?;
            if let (Some(f), Some(t)) = (&mut recibo, &r.receipt) {
                f.write_all(t.as_bytes()).map_err(|e| {
                    format!(
                        "gravado no LSN {}, mas o recibo não se escreveu: {e}",
                        r.lsn
                    )
                })?;
            }
            let antes = if r.deduplicated {
                "já estava"
            } else {
                "gravado"
            };
            Ok(format!("{antes} no LSN {}", r.lsn))
        }
        Ficheiros::Get { lsn, to } => {
            let mut destino = novo(&to)?;
            let r = correr(async {
                let mut c = l.ligar(banco).await?;
                let mut f = c.read_file(lsn, 0, 0).await.map_err(recusa)?;
                let mut resumo = Sha256::new();
                while let Some(b) = f.chunk().await.map_err(recusa)? {
                    resumo.update(&b);
                    destino.write_all(&b).map_err(|e| e.to_string())?;
                }
                destino.sync_all().map_err(|e| e.to_string())?;
                let sha: String = resumo
                    .finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if sha != f.info.sha256 {
                    return Err(format!(
                        "o que chegou tem o SHA-256 {sha}, e não {}",
                        f.info.sha256
                    ));
                }
                Ok(f.info)
            });
            match r {
                Ok(i) => Ok(format!(
                    "{}: {} bytes, SHA-256 {}",
                    i.name, i.size, i.sha256
                )),
                Err(e) => {
                    let _ = std::fs::remove_file(&to);
                    Err(e)
                }
            }
        }
    }
}
