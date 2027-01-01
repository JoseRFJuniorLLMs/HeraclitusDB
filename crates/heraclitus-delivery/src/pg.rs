//! Entrega numa tabela do PostgreSQL. Os registos e a posição entram na mesma
//! transação: cada registo fica lá uma vez, caia o que cair.

use crate::levar::{passa, Destino, Falha, Lote};
use crate::registo::{Marca, Registo};
use base64::{engine::general_purpose::STANDARD, Engine};
use heraclitus_pg::tokio_postgres::error::{DbError, SqlState};
use heraclitus_pg::tokio_postgres::{Client, Error, Transaction};
use heraclitus_pg::{porque, Endereco};
use std::borrow::Cow;

/// O que prepara a base de destino. Pode correr-se outra vez.
pub const SQL: &str = r#"-- heraclitus-delivery: o que recebe os registros. Pode correr-se outra vez.
create schema if not exists heraclitus;

create table if not exists heraclitus.records (
  delivery text not null,        -- o --name da entrega
  lsn bigint not null,           -- a posição no log de origem
  event_id text not null,
  recorded_at timestamptz not null,
  recorded_by text,              -- a credencial que gravou
  author text,                   -- quem assinou, se assinou
  agent_id text not null,
  session_id text not null,
  kind text not null,
  content text,                  -- texto, ou
  content_bytes bytea,           -- o que não é texto
  attrs jsonb not null,
  parents text[] not null,
  valid_from timestamptz,
  valid_to timestamptz,
  erased boolean not null,       -- o titular foi apagado na origem
  primary key (delivery, lsn)
);

-- Até onde cada entrega já chegou.
create table if not exists heraclitus.delivery (
  name text primary key,
  database text not null,
  lsn bigint not null,
  event_id text not null,
  updated_at timestamptz not null default now()
);

-- O que não coube em records, com o motivo. Só com --park-after.
create table if not exists heraclitus.refused (
  delivery text not null,
  lsn bigint not null,
  reason text not null,
  record text not null,
  at timestamptz not null default now(),
  primary key (delivery, lsn)
);

-- A conta que o heraclitus-delivery usa só precisa disto:
--   grant usage on schema heraclitus to CONTA;
--   grant select, insert on heraclitus.records, heraclitus.refused to CONTA;
--   grant select, insert, update on heraclitus.delivery to CONTA;
"#;

/// Um número que só esta família de programas usa.
const TRANCA: i32 = 0x4865_7261;

pub struct Tabela {
    endereco: Endereco,
    nome: String,
    ligada: Option<Client>,
}

impl Tabela {
    pub fn nova(endereco: Endereco, nome: String) -> Self {
        Self {
            endereco,
            nome,
            ligada: None,
        }
    }

    async fn ligar(&self) -> Result<Client, Falha> {
        let c = self.endereco.ligar().await.map_err(|e| passa(porque(&e)))?;
        let tranca: bool = c
            .query_one(
                "select pg_try_advisory_lock($1, hashtext($2))",
                &[&TRANCA, &self.nome],
            )
            .await
            .map_err(|e| passa(porque(&e)))?
            .get(0);
        if !tranca {
            return Err(passa(format!(
                "outro heraclitus-delivery já faz a entrega {}; este fica à espera",
                self.nome
            )));
        }
        c.query("select lsn from heraclitus.records limit 0", &[])
            .await
            .map_err(|e| match e.code() {
                Some(_) => Falha::Fatal(format!(
                    "não se consegue usar heraclitus.records ({}). Corra o SQL de \
                     `heraclitus-delivery postgres-sql`",
                    porque(&e)
                )),
                None => passa(porque(&e)),
            })?;
        Ok(c)
    }

    async fn cliente(&mut self) -> Result<&mut Client, Falha> {
        if self.ligada.as_ref().is_none_or(|c| c.is_closed()) {
            self.ligada = Some(self.ligar().await?);
        }
        self.ligada.as_mut().ok_or_else(|| passa("sem ligação"))
    }
}

/// Um valor que o PostgreSQL não aceita é daquele registo; o resto passa ou é da
/// configuração.
fn falha(e: Error) -> Falha {
    let do_registo = |d: &DbError| {
        let c = d.code().code();
        // 22: dados. 23: restrições, das que alguém tenha posto na tabela.
        c.starts_with("22") || c.starts_with("23") || *d.code() == SqlState::PROGRAM_LIMIT_EXCEEDED
    };
    match e.as_db_error().is_some_and(do_registo) {
        true => Falha::Recusado(porque(&e)),
        false => passa(porque(&e)),
    }
}

/// Avança a posição. `false` é já lá estar: a transação anterior entrou e a resposta
/// perdeu-se.
async fn avancar(t: &Transaction<'_>, nome: &str, ate: &Marca) -> Result<bool, Falha> {
    let lsn = i64::try_from(ate.lsn).map_err(|e| Falha::Fatal(e.to_string()))?;
    let n = t
        .execute(
            "insert into heraclitus.delivery (name, database, lsn, event_id) values ($1, $2, $3, $4) \
             on conflict (name) do update \
             set lsn = excluded.lsn, event_id = excluded.event_id, updated_at = now() \
             where delivery.database = excluded.database and delivery.lsn < excluded.lsn",
            &[&nome, &ate.database, &lsn, &ate.event_id],
        )
        .await
        .map_err(|e| passa(porque(&e)))?;
    if n == 1 {
        return Ok(true);
    }
    let igual = t
        .query_opt(
            "select 1 from heraclitus.delivery \
             where name = $1 and database = $2 and lsn = $3 and event_id = $4",
            &[&nome, &ate.database, &lsn, &ate.event_id],
        )
        .await
        .map_err(|e| passa(porque(&e)))?;
    match igual {
        Some(_) => Ok(false),
        None => Err(Falha::Fatal(format!(
            "a posição da entrega {nome} mudou por fora: alguém mais escreve em heraclitus.delivery"
        ))),
    }
}

/// Um texto do PostgreSQL não leva U+0000. Esses vão como bytes.
fn sem_nulos(registos: &[Registo]) -> Cow<'_, [Registo]> {
    let tem = |r: &Registo| r.content.as_ref().is_some_and(|c| c.contains('\0'));
    if !registos.iter().any(tem) {
        return Cow::Borrowed(registos);
    }
    let mut v = registos.to_vec();
    for r in v.iter_mut().filter(|r| tem(r)) {
        r.content_base64 = r.content.take().map(|c| STANDARD.encode(c));
    }
    Cow::Owned(v)
}

impl Destino for Tabela {
    async fn ultima(&mut self) -> Result<Option<Marca>, Falha> {
        let nome = self.nome.clone();
        let l = self
            .cliente()
            .await?
            .query_opt(
                "select database, lsn, event_id from heraclitus.delivery where name = $1",
                &[&nome],
            )
            .await
            .map_err(|e| passa(porque(&e)))?;
        Ok(l.map(|l| Marca {
            database: l.get(0),
            lsn: l.get::<_, i64>(1) as u64,
            event_id: l.get(2),
        }))
    }

    async fn entregar(&mut self, lote: &Lote<'_>, ate: &Marca) -> Result<(), Falha> {
        let nome = self.nome.clone();
        let t = self.cliente().await?.transaction().await.map_err(falha)?;
        if !avancar(&t, &nome, ate).await? {
            return Ok(());
        }
        if !lote.records.is_empty() {
            // Uma ida só: o PostgreSQL desdobra o JSON.
            let json = serde_json::to_string(&sem_nulos(lote.records))
                .map_err(|e| passa(e.to_string()))?;
            t.execute(
                "insert into heraclitus.records \
                   (delivery, lsn, event_id, recorded_at, recorded_by, author, agent_id, session_id, \
                    kind, content, content_bytes, attrs, parents, valid_from, valid_to, erased) \
                 select $1, r.lsn, r.event_id, r.recorded_at, r.recorded_by, r.author, r.agent_id, \
                        coalesce(r.session_id, ''), r.kind, r.content, \
                        decode(r.content_base64, 'base64'), r.attrs, coalesce(r.parents, '{}'), \
                        r.valid_from, r.valid_to, coalesce(r.erased, false) \
                 from json_to_recordset($2::text::json) as r( \
                   lsn bigint, event_id text, recorded_at timestamptz, recorded_by text, author text, \
                   agent_id text, session_id text, kind text, content text, content_base64 text, \
                   attrs jsonb, parents text[], valid_from timestamptz, valid_to timestamptz, \
                   erased boolean)",
                &[&nome, &json],
            )
            .await
            .map_err(falha)?;
        }
        t.commit().await.map_err(|e| passa(porque(&e)))
    }

    async fn recusar(&mut self, r: &Registo, motivo: &str, ate: &Marca) -> Result<(), Falha> {
        let nome = self.nome.clone();
        let json = serde_json::to_string(r).map_err(|e| passa(e.to_string()))?;
        let t = self.cliente().await?.transaction().await.map_err(falha)?;
        if !avancar(&t, &nome, ate).await? {
            return Ok(());
        }
        let lsn = i64::try_from(r.lsn).map_err(|e| Falha::Fatal(e.to_string()))?;
        t.execute(
            "insert into heraclitus.refused (delivery, lsn, reason, record) values ($1, $2, $3, $4)",
            &[&nome, &lsn, &motivo, &json],
        )
        .await
        .map_err(|e| passa(porque(&e)))?;
        t.commit().await.map_err(|e| passa(porque(&e)))
    }
}
