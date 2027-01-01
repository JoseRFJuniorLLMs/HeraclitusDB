-- Captura de alterações para o HeraclitusDB.
--
-- Leia antes de correr. Isto cria, no esquema `heraclitus`, uma tabela de saída e
-- uma função de trigger. Cada linha alterada nas tabelas escolhidas entra na tabela
-- de saída dentro da mesma transação: se ela for desfeita, não sai nada. O
-- heraclitus-carontes lê essa tabela, grava no HeraclitusDB e só então apaga a linha.

create schema if not exists heraclitus;

create table if not exists heraclitus.outbox (
    id   bigint generated always as identity primary key,
    -- Identifica a alteração para sempre, também se esta tabela for refeita.
    uid  uuid        not null default gen_random_uuid(),
    tx   bigint      not null default txid_current(),
    at   timestamptz not null default clock_timestamp(),
    who  text        not null default session_user,
    rel  text        not null,
    op   text        not null,
    key  text,
    new  jsonb,
    old  jsonb,
    -- Preenchido quando o HeraclitusDB recusou a linha. Corrija a causa e ponha a
    -- nulo para voltar a tentar.
    error text
);

-- Para juntar as linhas de cada transação sem varrer a tabela, por maior que ela
-- esteja depois de uma paragem.
create index if not exists outbox_tx on heraclitus.outbox (tx, id);

create or replace function heraclitus.capture() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
declare
    n jsonb;
    o jsonb;
    k text;
begin
    if tg_op in ('INSERT', 'UPDATE') then n := to_jsonb(new); end if;
    if tg_op in ('UPDATE', 'DELETE') then o := to_jsonb(old); end if;
    select string_agg(coalesce(coalesce(n, o) ->> c, ''), ':' order by i)
      into k from unnest(tg_argv) with ordinality as a(c, i);
    insert into heraclitus.outbox (rel, op, key, new, old)
    values (tg_table_schema || '.' || tg_table_name, tg_op, k, n, o);
    return null;
end
$$;
