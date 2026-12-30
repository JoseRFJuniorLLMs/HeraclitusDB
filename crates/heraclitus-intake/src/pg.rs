//! Captura a partir do PostgreSQL, por uma tabela de saída.
//!
//! Um trigger escreve cada alteração em `heraclitus.outbox` na mesma transação.
//! Aqui lê-se essa tabela por ordem, grava-se na base, e só depois se apaga. Não há
//! um "último número lido": uma transação que confirme tarde aparece na volta
//! seguinte, por mais baixo que seja o número dela.

use crate::envio::{Falha, Grupo, Origem, MAX_LOTE};
use heraclitus_proto::json::Evento;
use serde::Serialize;
use serde_json::{value::RawValue, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::{Client, Config};

/// Impede dois processos de lerem a mesma tabela de saída.
const TRANCA: i64 = 0x4845_5241_434c_4954; // "HERACLIT"

/// O SQL que o administrador corre para capturar `tabelas`. Cada uma é
/// `esquema.tabela:chave[,chave...]`.
pub fn sql(tabelas: &[String]) -> Result<String, String> {
    let mut s = String::from(include_str!("captura.sql"));
    for t in tabelas {
        let (tabela, chaves) = t
            .split_once(':')
            .ok_or_else(|| format!("{t}: use esquema.tabela:coluna_chave"))?;
        let (esquema, nome) = tabela.split_once('.').unwrap_or(("public", tabela));
        let chaves: Vec<_> = chaves.split(',').map(str::trim).collect();
        let vazio = |s: &str| s.is_empty() || s.contains('\0');
        if vazio(esquema) || vazio(nome) || chaves.iter().any(|c| vazio(c)) {
            return Err(format!("{t}: use esquema.tabela:coluna_chave"));
        }
        let rel = format!("{}.{}", identificador(esquema), identificador(nome));
        let args: Vec<_> = chaves.iter().map(|c| texto(c)).collect();
        let args = args.join(", ");
        s += &format!(
            "\ndrop trigger if exists heraclitus_capture on {rel};\n\
             create trigger heraclitus_capture\n    \
             after insert or update or delete on {rel}\n    \
             for each row execute function heraclitus.capture({args});\n\
             drop trigger if exists heraclitus_truncate on {rel};\n\
             create trigger heraclitus_truncate\n    \
             after truncate on {rel}\n    \
             for each statement execute function heraclitus.capture();\n"
        );
    }
    s += "\n-- O programa só precisa disto (troque `heraclitus_intake` pelo utilizador dele):\n\
          --   grant usage on schema heraclitus to heraclitus_intake;\n\
          --   grant select, delete, update (error) on heraclitus.outbox to heraclitus_intake;\n";
    Ok(s)
}

fn identificador(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn texto(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Como uma linha vira evento.
#[derive(Debug, Clone, clap::Args)]
pub struct Mapa {
    /// Quem aparece como autor dos eventos.
    #[arg(long, default_value = "postgres")]
    pub agent: String,
    /// Usa o valor desta coluna como autor, quando a linha a tiver. É por autor que
    /// se cifra e se apaga: aponte para quem é o titular dos dados.
    #[arg(long)]
    pub agent_column: Option<String>,
    /// Copia uma coluna para um atributo, como orgao=cod_orgao. Repetível.
    #[arg(long, value_parser = par)]
    pub attr: Vec<(String, String)>,
    /// Coluna com a data em que o facto passa a valer.
    #[arg(long)]
    pub valid_from_column: Option<String>,
    /// Coluna com a data em que deixa de valer.
    #[arg(long)]
    pub valid_to_column: Option<String>,
    #[arg(skip)]
    pub pseudonimos: Option<crate::envio::Pseudonimos>,
}

fn par(s: &str) -> Result<(String, String), String> {
    let (a, c) = s.split_once('=').ok_or("use atributo=coluna")?;
    if a.is_empty() || c.is_empty() {
        return Err("use atributo=coluna".into());
    }
    Ok((a.into(), c.into()))
}

#[derive(Debug)]
struct Linha {
    id: i64,
    tx: i64,
    uid: String,
    em: String,
    quem: String,
    rel: String,
    op: String,
    chave: Option<String>,
    /// O JSON tal como o PostgreSQL o escreveu: um `numeric` não cabe num
    /// número de vírgula flutuante, e o que se grava tem de ser o que lá estava.
    novo: Option<Box<RawValue>>,
    velho: Option<Box<RawValue>>,
}

#[derive(Serialize)]
struct Conteudo<'a> {
    table: &'a str,
    operation: &'a str,
    key: Option<&'a str>,
    at: &'a str,
    by: &'a str,
    new: Option<&'a RawValue>,
    old: Option<&'a RawValue>,
}

impl Mapa {
    fn evento(&self, l: Linha) -> Evento {
        let linha = l.novo.as_deref().or(l.velho.as_deref());
        let colunas: BTreeMap<String, &RawValue> = linha
            .and_then(|r| serde_json::from_str(r.get()).ok())
            .unwrap_or_default();
        // Texto sem aspas; o resto, exactamente como veio.
        let coluna = |nome: &str| {
            let cru = colunas.get(nome)?.get();
            match serde_json::from_str::<String>(cru) {
                Ok(s) => Some(s),
                Err(_) if cru == "null" => None,
                Err(_) => Some(cru.to_string()),
            }
        };
        let da_coluna = |c: &Option<String>| c.as_deref().and_then(coluna);
        let data = |c: &Option<String>| da_coluna(c).map(|d| Value::String(iso(d)));
        let mut attrs: BTreeMap<String, Value> = [
            ("source", "postgres".to_string()),
            ("table", l.rel.clone()),
            ("operation", l.op.clone()),
            ("pg_tx", l.tx.to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), Value::String(v)))
        .collect();
        if let Some(c) = &l.chave {
            attrs.insert("doc_id".into(), format!("{}:{c}", l.rel).into());
        }
        for (a, c) in &self.attr {
            if let Some(v) = coluna(c) {
                attrs.insert(a.clone(), v.into());
            }
        }
        let conteudo = Conteudo {
            table: &l.rel,
            operation: &l.op,
            key: l.chave.as_deref(),
            at: &l.em,
            by: &l.quem,
            new: l.novo.as_deref(),
            old: l.velho.as_deref(),
        };
        Evento {
            agent_id: da_coluna(&self.agent_column)
                .filter(|a| !a.is_empty())
                .map(|a| self.pseudonimos.as_ref().map_or(a.clone(), |p| p.de(&a)))
                .unwrap_or_else(|| self.agent.clone()),
            kind: "TableChange".into(),
            idempotency_key: format!("pg:{}", l.uid),
            valid_from: data(&self.valid_from_column),
            valid_to: data(&self.valid_to_column),
            // Não falha: são textos e JSON que já se leu.
            content: serde_json::to_string(&conteudo).ok().map(Value::String),
            attrs,
            ..Default::default()
        }
    }
}

/// O PostgreSQL escreve `infinity` onde aqui não há limite.
fn iso(d: String) -> String {
    if matches!(d.as_str(), "infinity" | "-infinity") {
        String::new()
    } else {
        d
    }
}

pub struct Saida {
    config: Config,
    ca: Option<Vec<u8>>,
    mapa: Mapa,
    intervalo: Duration,
    ligada: Option<Client>,
}

impl Saida {
    pub fn nova(
        dsn: &str,
        ca: Option<Vec<u8>>,
        mapa: Mapa,
        intervalo: Duration,
    ) -> Result<Self, String> {
        let mut config: Config = dsn.parse().map_err(|_| {
            // A mensagem do analisador podia repetir a palavra-passe.
            "a ligação ao PostgreSQL não é válida: use postgresql://utilizador@servidor/base"
                .to_string()
        })?;
        config
            .application_name("heraclitus-intake")
            .connect_timeout(Duration::from_secs(10))
            .keepalives_idle(Duration::from_secs(30));
        Ok(Self {
            config,
            ca,
            mapa,
            intervalo,
            ligada: None,
        })
    }

    async fn ligar(&self) -> Result<Client, Falha> {
        let passa = |e: tokio_postgres::Error| Falha::Passageira(porque(&e));
        let mut raizes = rustls::RootCertStore::empty();
        match &self.ca {
            Some(pem) => {
                use rustls::pki_types::{pem::PemObject, CertificateDer};
                for c in CertificateDer::pem_slice_iter(pem) {
                    let c = c.map_err(|e| Falha::Fatal(format!("--pg-ca: {e:?}")))?;
                    raizes
                        .add(c)
                        .map_err(|e| Falha::Fatal(format!("--pg-ca: {e}")))?;
                }
            }
            None => {
                raizes.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            }
        }
        let provedor = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provedor)
            .with_safe_default_protocol_versions()
            .map_err(|e| Falha::Fatal(e.to_string()))?
            .with_root_certificates(raizes)
            .with_no_client_auth();
        let (c, ligacao) = self
            .config
            .connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls))
            .await
            .map_err(passa)?;
        tokio::spawn(async move {
            if let Err(e) = ligacao.await {
                tracing::warn!(motivo = %porque(&e), "a ligação ao PostgreSQL caiu");
            }
        });
        let tranca = c
            .query_one("select pg_try_advisory_lock($1)", &[&TRANCA])
            .await
            .map_err(passa)?;
        if !tranca.get::<_, bool>(0) {
            return Err(Falha::Passageira(
                "outro heraclitus-intake já lê esta base; este fica à espera".into(),
            ));
        }
        c.query("select id, error from heraclitus.outbox limit 0", &[])
            .await
            .map_err(|e| {
                if e.code().is_some() {
                    Falha::Fatal(format!(
                        "não se consegue ler heraclitus.outbox ({}). Corra o SQL de \
                         `heraclitus-intake postgres-sql`",
                        porque(&e)
                    ))
                } else {
                    passa(e)
                }
            })?;
        tracing::info!("a ler heraclitus.outbox");
        Ok(c)
    }

    async fn cliente(&mut self) -> Result<&Client, Falha> {
        if self.ligada.as_ref().is_none_or(|c| c.is_closed()) {
            self.ligada = Some(self.ligar().await?);
        }
        self.ligada
            .as_ref()
            .ok_or_else(|| Falha::Passageira("sem ligação".into()))
    }

    /// Uma transação inteira, por ordem; as mais antigas primeiro.
    async fn ler(&mut self) -> Result<Vec<Linha>, Falha> {
        let c = self.cliente().await?;
        // `bigint` e não `limit` na de fora: uma transação nunca sai cortada.
        let linhas = c
            .query(
                "select id, tx, uid::text, \
                        to_char(at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), \
                        who, rel, op, key, new::text, old::text \
                 from heraclitus.outbox \
                 where error is null and tx in ( \
                     select tx from heraclitus.outbox where error is null order by id limit $1) \
                 order by id",
                &[&(MAX_LOTE as i64)],
            )
            .await
            .map_err(|e| Falha::Passageira(porque(&e)))?;
        Ok(linhas
            .iter()
            .map(|l| Linha {
                id: l.get(0),
                tx: l.get(1),
                uid: l.get(2),
                em: l.get(3),
                quem: l.get(4),
                rel: l.get(5),
                op: l.get(6),
                chave: l.get(7),
                novo: cru(l.get(8)),
                velho: cru(l.get(9)),
            })
            .collect())
    }
}

fn cru(s: Option<String>) -> Option<Box<RawValue>> {
    s.and_then(|s| RawValue::from_string(s).ok())
}

fn porque(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("{}: {}", d.code().code(), d.message()),
        None => {
            let causa = std::error::Error::source(e).map(|c| format!(": {c}"));
            format!("{e}{}", causa.unwrap_or_default())
        }
    }
}

impl Origem for Saida {
    type Marca = Vec<i64>;

    async fn proximos(&mut self) -> Result<Vec<Grupo<Vec<i64>>>, Falha> {
        let linhas = loop {
            let v = self.ler().await?;
            if !v.is_empty() {
                break v;
            }
            tokio::time::sleep(self.intervalo).await;
        };
        Ok(agrupar(linhas, |l| self.mapa.evento(l)))
    }

    async fn confirmar(&mut self, marcas: Vec<Vec<i64>>) -> Result<(), Falha> {
        let ids = marcas.concat();
        self.cliente()
            .await?
            .execute("delete from heraclitus.outbox where id = any($1)", &[&ids])
            .await
            .map(|_| ())
            .map_err(|e| Falha::Passageira(porque(&e)))
    }

    async fn rejeitar(&mut self, g: Grupo<Vec<i64>>, motivo: &str) -> Result<(), Falha> {
        self.cliente()
            .await?
            .execute(
                "update heraclitus.outbox set error = $2 where id = any($1)",
                &[&g.marca, &motivo],
            )
            .await
            .map(|_| ())
            .map_err(|e| Falha::Passageira(porque(&e)))
    }
}

/// Uma transação do PostgreSQL entra inteira ou não entra. As que passam do
/// tamanho de um lote entram aos pedaços, por ordem; `pg_tx` continua a juntá-las.
fn agrupar(linhas: Vec<Linha>, evento: impl Fn(Linha) -> Evento) -> Vec<Grupo<Vec<i64>>> {
    let mut quantas = std::collections::HashMap::new();
    for l in &linhas {
        *quantas.entry(l.tx).or_insert(0usize) += 1;
    }
    let mut grupos: Vec<(i64, Grupo<Vec<i64>>)> = Vec::new();
    let mut de_tx = std::collections::HashMap::new();
    for l in linhas {
        let (id, tx) = (l.id, l.tx);
        let e = evento(l);
        let atomico = (2..=MAX_LOTE).contains(&quantas[&tx]);
        let i = *de_tx.entry(tx).or_insert_with(|| {
            grupos.push((
                tx,
                Grupo {
                    marca: vec![],
                    eventos: vec![],
                    atomico,
                },
            ));
            grupos.len() - 1
        });
        if atomico || grupos[i].1.eventos.is_empty() {
            grupos[i].1.marca.push(id);
            grupos[i].1.eventos.push(e);
        } else {
            grupos.push((
                tx,
                Grupo {
                    marca: vec![id],
                    eventos: vec![e],
                    atomico: false,
                },
            ));
        }
    }
    grupos.into_iter().map(|(_, g)| g).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linha(id: i64, tx: i64) -> Linha {
        Linha {
            id,
            tx,
            uid: format!("u{id}"),
            em: String::new(),
            quem: "app".into(),
            rel: "public.notas".into(),
            op: "UPDATE".into(),
            chave: Some("7".into()),
            novo: cru(Some(
                r#"{"id": 7, "orgao": "saude", "titular": 42, "desde": "2026-03-01",
                    "valor": 12345678901234567890.12, "ate": "infinity", "nada": null}"#
                    .into(),
            )),
            velho: cru(Some(r#"{"id": 7}"#.into())),
        }
    }

    #[test]
    fn uma_transacao_fica_junta_e_por_ordem() {
        let e = |l: Linha| Evento {
            agent_id: l.id.to_string(),
            ..Default::default()
        };
        let v = agrupar(
            vec![linha(1, 10), linha(2, 11), linha(3, 10), linha(4, 12)],
            e,
        );
        let formas: Vec<_> = v.iter().map(|g| (g.marca.clone(), g.atomico)).collect();
        assert_eq!(
            formas,
            [(vec![1, 3], true), (vec![2], false), (vec![4], false)]
        );
        let muitas = (0..MAX_LOTE as i64 + 1).map(|i| linha(i, 5)).collect();
        let v = agrupar(muitas, e);
        assert_eq!(v.len(), MAX_LOTE + 1);
        assert!(v.iter().enumerate().all(|(i, g)| g.marca == [i as i64]));
    }

    #[test]
    fn a_linha_vira_evento() {
        let m = Mapa {
            agent: "pg".into(),
            agent_column: Some("titular".into()),
            attr: vec![
                ("orgao".into(), "orgao".into()),
                ("x".into(), "nao_ha".into()),
                ("y".into(), "nada".into()),
                ("valor".into(), "valor".into()),
            ],
            valid_from_column: Some("desde".into()),
            valid_to_column: Some("ate".into()),
            pseudonimos: None,
        };
        let r = m.evento(linha(1, 2)).pedido().unwrap();
        assert_eq!(
            (&*r.agent_id, &*r.valid_from, &*r.valid_to),
            ("42", "2026-03-01", "")
        );
        assert_eq!(r.attrs["doc_id"], "public.notas:7");
        assert_eq!(r.attrs["orgao"], "saude");
        assert!(!r.attrs.contains_key("x") && !r.attrs.contains_key("y"));
        let com = Mapa {
            pseudonimos: Some(crate::envio::Pseudonimos::novo(&"k".repeat(32)).unwrap()),
            ..m.clone()
        };
        assert_ne!(com.evento(linha(1, 2)).agent_id, "42");
        assert_eq!(
            com.pseudonimos.as_ref().unwrap().de("12345678901"),
            "t-7fa4e912e60765169c9bf9e30e66ffe6"
        );
        // Nem um dígito a menos.
        assert_eq!(r.attrs["valor"], "12345678901234567890.12");
        let texto = String::from_utf8(r.content).unwrap();
        assert!(texto.contains("12345678901234567890.12"), "{texto}");
        assert_eq!(r.idempotency_key, "pg:u1");
    }

    #[test]
    fn o_sql_escapa_nomes() {
        let s = sql(&["Vendas.\"x:id,ano".into()]).unwrap();
        assert!(s.contains(r#"on "Vendas"."""x";"#), "{s}");
        assert!(s.contains("heraclitus.capture('id', 'ano')"));
        assert!(sql(&["a.b".into()]).is_err());
        assert!(sql(&["a.b:".into()]).is_err());
    }
}
