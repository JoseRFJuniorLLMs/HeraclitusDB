//! Captura a partir do PostgreSQL, por uma tabela de saída.
//!
//! Um trigger escreve cada alteração em `heraclitus.outbox` na mesma transação.
//! Aqui lê-se essa tabela por ordem, grava-se na base, e só depois se apaga. Não há
//! um "último número lido": uma transação que confirme tarde aparece na volta
//! seguinte, por mais baixo que seja o número dela.
//!
//! As transações saem pela ordem da **última** linha de cada uma, e não da primeira.
//! Quem muda uma linha que outra transação mudou só o consegue depois de ela
//! confirmar, e por isso recebe um número acima de todos os dela: por esta ordem, as
//! versões de cada linha entram na base como aconteceram.

use crate::envio::{Falha, Grupo, Origem, MAX_BYTES, MAX_LOTE};
use heraclitus_proto::json::Evento;
use serde::Serialize;
use serde_json::{value::RawValue, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::{Client, Config};

/// Impede dois processos de lerem a mesma tabela de saída.
const TRANCA: i64 = 0x4845_5241_434c_4954; // "HERACLIT"

/// Quantas linhas se olham de cada vez para escolher as transações que se seguem.
const JANELA: i64 = 10_000;

/// Acima disto uma transação não cabe num pedido, que o servidor limita a 64 MiB, e
/// entra aos pedaços.
const MAX_ATOMICO: usize = 48 << 20;

/// As transações que acabam dentro da janela, pela ordem da última linha. Uma que
/// continue para lá dela espera: à frente pode haver outras que têm de ir primeiro.
const PLANO: &str = "\
    with janela as materialized ( \
        select id, tx, coalesce(pg_column_size(new), 0) + coalesce(pg_column_size(old), 0) as peso \
        from heraclitus.outbox where error is null order by id limit $1), \
    fim as (select max(id) as id, count(*) as linhas from janela) \
    select j.tx, count(*), sum(j.peso)::bigint, f.linhas, \
        exists (select 1 from heraclitus.outbox o where o.tx = j.tx and o.error is not null), \
        exists (select 1 from heraclitus.outbox o \
                where o.tx = j.tx and o.id > f.id and o.error is null) \
    from janela j cross join fim f group by j.tx, f.id, f.linhas order by max(j.id)";

const COLUNAS: &str = "id, tx, uid::text, \
    to_char(at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') as em, \
    who, rel, op, key, new::text as novo, old::text as velho";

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

/// Uma transação confirmada no PostgreSQL e por levar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transacao {
    tx: i64,
    linhas: usize,
    /// Bytes no PostgreSQL, comprimidos: menos do que o que se vai ler.
    peso: usize,
    /// Tem linhas postas de lado: o resto já não é a transação inteira.
    partida: bool,
}

impl Transacao {
    /// Não cabe num lote: vai por páginas, e só se apaga quando a última entrou. A
    /// meio, o que sobrasse na tabela parecia uma transação pequena, e depois de um
    /// reinício ia num lote que a base recusa, por já ter parte dele.
    fn grande(&self) -> bool {
        self.linhas > MAX_LOTE || self.peso > MAX_ATOMICO || self.partida
    }
}

/// Uma transação grande a caminho, e o que a base já tem dela.
#[derive(Debug, Clone, Copy)]
struct Grande {
    tx: i64,
    ate: i64,
}

pub struct Saida {
    config: Config,
    ca: Option<Vec<u8>>,
    mapa: Mapa,
    intervalo: Duration,
    ligada: Option<Client>,
    /// As próximas transações, por ordem.
    plano: VecDeque<Transacao>,
    grande: Option<Grande>,
    /// Grupos entregues que ainda não voltaram. Se sobra algum, a volta falhou a
    /// meio e o plano já não serve.
    fora: usize,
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
        // O default do tokio-postgres é SslMode::Prefer: um servidor que
        // recuse TLS (ou um atacante no caminho a fazê-lo parecer) deitava
        // a ligação para texto claro sem aviso, com a palavra-passe e a
        // outbox. Fora de loopback, Prefer passa a Require; só um
        // sslmode=disable explícito na DSN, escolha do operador, desliga o
        // TLS. Em loopback/socket Unix não há caminho para atacar e um
        // PostgreSQL local sem TLS continua a funcionar.
        let so_local = config.get_hosts().iter().all(|h| match h {
            tokio_postgres::config::Host::Tcp(nome) => {
                nome == "localhost"
                    || nome
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            }
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(_) => true,
        }) && config.get_hostaddrs().iter().all(|ip| ip.is_loopback());
        if !so_local && config.get_ssl_mode() == tokio_postgres::config::SslMode::Prefer {
            config.ssl_mode(tokio_postgres::config::SslMode::Require);
        }
        config
            .application_name("heraclitus-carontes")
            .connect_timeout(Duration::from_secs(10))
            .keepalives_idle(Duration::from_secs(30));
        Ok(Self {
            config,
            ca,
            mapa,
            intervalo,
            ligada: None,
            plano: VecDeque::new(),
            grande: None,
            fora: 0,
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
                "outro heraclitus-carontes já lê esta base; este fica à espera".into(),
            ));
        }
        // As estatísticas de uma fila que ora está vazia ora enorme enganam o
        // planeador, e aqui há sempre um índice que serve.
        c.batch_execute("set enable_seqscan = off")
            .await
            .map_err(passa)?;
        c.query("select id, error from heraclitus.outbox limit 0", &[])
            .await
            .map_err(|e| {
                if e.code().is_some() {
                    Falha::Fatal(format!(
                        "não se consegue ler heraclitus.outbox ({}). Corra o SQL de \
                         `heraclitus-carontes postgres-sql`",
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

    async fn perguntar(
        &mut self,
        sql: &str,
        com: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Vec<tokio_postgres::Row>, Falha> {
        let r = match self.cliente().await {
            Ok(c) => c
                .query(sql, com)
                .await
                .map_err(|e| Falha::Passageira(porque(&e))),
            Err(e) => Err(e),
        };
        if r.is_err() {
            // O que esta leitura já tinha tirado do plano voltava só no plano
            // seguinte, e as transações de trás passavam-lhe à frente.
            self.plano.clear();
        }
        r
    }

    /// Escolhe as próximas transações. Vazio se não há nada por levar.
    async fn planear(&mut self) -> Result<(), Falha> {
        let mut janela = JANELA;
        loop {
            let v = self.perguntar(PLANO, &[&janela]).await?;
            let cheia = v.first().is_some_and(|l| l.get::<_, i64>(3) == janela);
            self.plano = v
                .iter()
                .filter(|l| !l.get::<_, bool>(5))
                .map(|l| Transacao {
                    tx: l.get(0),
                    linhas: l.get::<_, i64>(1) as usize,
                    peso: l.get::<_, i64>(2) as usize,
                    partida: l.get(4),
                })
                .collect();
            if !self.plano.is_empty() || !cheia {
                return Ok(());
            }
            // Nenhuma acaba aqui: há uma maior do que a janela.
            janela *= 2;
        }
    }

    /// A página seguinte da transação grande. No fim, apaga-a.
    async fn pagina(&mut self, g: Grande) -> Result<Vec<Linha>, Falha> {
        let sql = format!(
            "select {COLUNAS} from ( \
                 select *, sum(peso) over (order by id) - peso as antes from ( \
                     select *, coalesce(pg_column_size(new), 0) \
                             + coalesce(pg_column_size(old), 0) as peso \
                     from heraclitus.outbox \
                     where tx = $1 and id > $2 and error is null order by id limit $3) p) q \
             where antes < $4::bigint order by id"
        );
        let v = self
            .perguntar(
                &sql,
                &[&g.tx, &g.ate, &(MAX_LOTE as i64), &(MAX_BYTES as i64)],
            )
            .await?;
        if v.is_empty() {
            self.perguntar(
                "delete from heraclitus.outbox where tx = $1 and id <= $2 and error is null",
                &[&g.tx, &g.ate],
            )
            .await?;
            self.grande = None;
        }
        Ok(v.iter().map(linha).collect())
    }

    /// As próximas transações pequenas, até encher um lote.
    async fn pequenas(&mut self) -> Result<Vec<Grupo<Vec<i64>>>, Falha> {
        let (mut txs, mut linhas, mut peso) = (Vec::new(), 0, 0);
        while let Some(t) = self.plano.front().filter(|t| !t.grande()) {
            linhas += t.linhas;
            peso += t.peso;
            if !txs.is_empty() && (linhas > MAX_LOTE || peso > MAX_BYTES) {
                break;
            }
            txs.push(t.tx);
            self.plano.pop_front();
        }
        let sql = format!(
            "select {COLUNAS} from heraclitus.outbox \
             where tx = any($1) and error is null order by id"
        );
        let v = self.perguntar(&sql, &[&txs]).await?;
        let mut grupos = agrupar(&txs, v.iter().map(linha).collect(), |l| self.mapa.evento(l));
        // Só depois de a ler se sabe quanto pesa. O que vem antes dela vai já.
        if let Some(i) = grupos.iter().position(|(_, g)| peso_de(g) > MAX_ATOMICO) {
            if i == 0 {
                self.grande = Some(Grande {
                    tx: grupos[0].0,
                    ate: 0,
                });
            }
            // As de trás voltam no plano seguinte.
            self.plano.clear();
            grupos.truncate(i);
        }
        Ok(grupos.into_iter().map(|(_, g)| g).collect())
    }
}

fn linha(l: &tokio_postgres::Row) -> Linha {
    Linha {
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
    }
}

fn peso_de(g: &Grupo<Vec<i64>>) -> usize {
    let conteudo = |e: &Evento| {
        e.content
            .as_ref()
            .and_then(Value::as_str)
            .map_or(0, str::len)
    };
    g.eventos.iter().map(|e| conteudo(e) + 1024).sum()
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
        if std::mem::take(&mut self.fora) > 0 {
            self.plano.clear();
        }
        let grupos = loop {
            if let Some(g) = self.grande {
                let v = self.pagina(g).await?;
                if v.is_empty() {
                    continue;
                }
                break v
                    .into_iter()
                    .map(|l| Grupo {
                        marca: vec![l.id],
                        eventos: vec![self.mapa.evento(l)],
                        atomico: false,
                    })
                    .collect();
            }
            match self.plano.front().copied() {
                Some(t) if t.grande() => {
                    self.plano.pop_front();
                    self.grande = Some(Grande { tx: t.tx, ate: 0 });
                }
                Some(_) => {
                    let v = self.pequenas().await?;
                    if !v.is_empty() {
                        break v;
                    }
                }
                None => {
                    self.planear().await?;
                    if self.plano.is_empty() {
                        tokio::time::sleep(self.intervalo).await;
                    }
                }
            }
        };
        self.fora = grupos.len();
        Ok(grupos)
    }

    async fn confirmar(&mut self, marcas: Vec<Vec<i64>>) -> Result<(), Falha> {
        let ids = marcas.concat();
        if let Some(g) = &mut self.grande {
            // Fica na tabela até a transação acabar; basta lembrar onde se vai.
            g.ate = ids.iter().copied().fold(g.ate, i64::max);
        } else {
            self.perguntar("delete from heraclitus.outbox where id = any($1)", &[&ids])
                .await?;
        }
        self.fora -= marcas.len();
        Ok(())
    }

    async fn rejeitar(&mut self, g: Grupo<Vec<i64>>, motivo: &str) -> Result<(), Falha> {
        self.perguntar(
            "update heraclitus.outbox set error = $2 where id = any($1)",
            &[&g.marca, &motivo],
        )
        .await?;
        self.fora -= 1;
        Ok(())
    }
}

/// Uma transação do PostgreSQL entra inteira ou não entra. As linhas vêm por `id`; as
/// transações saem pela ordem de `txs`.
fn agrupar(
    txs: &[i64],
    linhas: Vec<Linha>,
    evento: impl Fn(Linha) -> Evento,
) -> Vec<(i64, Grupo<Vec<i64>>)> {
    let mut de_tx: HashMap<i64, Grupo<Vec<i64>>> = HashMap::new();
    for l in linhas {
        let g = de_tx.entry(l.tx).or_insert_with(|| Grupo {
            marca: vec![],
            eventos: vec![],
            atomico: false,
        });
        g.marca.push(l.id);
        g.eventos.push(evento(l));
        g.atomico = g.eventos.len() > 1;
    }
    txs.iter()
        .filter_map(|tx| Some((*tx, de_tx.remove(tx)?)))
        .collect()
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
        // A 10 acabou depois da 11: o que ela fez por último é mais novo.
        let v = agrupar(
            &[11, 10, 12],
            vec![linha(1, 10), linha(2, 11), linha(3, 10), linha(4, 12)],
            e,
        );
        let formas: Vec<_> = v
            .iter()
            .map(|(tx, g)| (*tx, g.marca.clone(), g.atomico))
            .collect();
        assert_eq!(
            formas,
            [
                (11, vec![2], false),
                (10, vec![1, 3], true),
                (12, vec![4], false)
            ]
        );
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

    #[test]
    fn tls_do_postgres_e_exigido_e_nao_preferido() {
        // Auditoria 2027-01-01: o default do tokio-postgres é
        // SslMode::Prefer — um servidor (ou um atacante no caminho) que
        // recuse TLS fazia a ligação cair para texto claro sem aviso, com a
        // palavra-passe e os dados da outbox. Prefer passa a Require; só um
        // sslmode=disable explícito na DSN desliga o TLS.
        let mapa = Mapa {
            agent: "pg".into(),
            agent_column: None,
            attr: vec![],
            valid_from_column: None,
            valid_to_column: None,
            pseudonimos: None,
        };
        let modo = |dsn: &str| {
            Saida::nova(dsn, None, mapa.clone(), Duration::from_secs(1))
                .unwrap()
                .config
                .get_ssl_mode()
        };
        use tokio_postgres::config::SslMode;
        assert_eq!(
            modo("postgresql://u@servidor/base"),
            SslMode::Require,
            "sem sslmode na DSN o TLS tem de ser exigido"
        );
        assert_eq!(
            modo("postgresql://u@servidor/base?sslmode=prefer"),
            SslMode::Require
        );
        assert_eq!(
            modo("postgresql://u@servidor/base?sslmode=disable"),
            SslMode::Disable,
            "disable explícito é escolha do operador"
        );
        assert_eq!(
            modo("postgresql://u@127.0.0.1/base"),
            SslMode::Prefer,
            "loopback sem TLS continua a funcionar: não há caminho para atacar"
        );
    }
}
