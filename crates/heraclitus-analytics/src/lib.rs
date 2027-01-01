//! heraclitus-analytics — SQL analítico (DataFusion) sobre o log imutável.
//!
//! O log é *append-only* e a verdade; esta camada é **read-only** e derivada:
//! materializa os episódios num `RecordBatch` colunar (Apache Arrow — o mesmo
//! schema do espelho Parquet do `heraclitus-tier`) e regista-o como a tabela
//! `events` numa `SessionContext` do DataFusion. SQL OLAP (`SELECT ... GROUP
//! BY ...`) corre sobre isso sem descodificar bincode à mão e **sem tocar no
//! core**. Um snapshot `AS OF LSN n` limita a materialização a `lsn < n`.
//!
//! ```no_run
//! # async fn demo(log: &dyn heraclitus_log::EpisodeLog) -> Result<(), heraclitus_analytics::AnalyticsError> {
//! let a = heraclitus_analytics::LogAnalytics::from_log(log, None)?;
//! let rows = a.sql("SELECT agent_id, COUNT(*) AS n FROM events GROUP BY agent_id ORDER BY n DESC").await?;
//! # Ok(()) }
//! ```

pub use datafusion;
pub mod flight; // SPEC-016: data plane Flight (Arrow IPC) sobre o log
pub mod planner; // SPEC-024: Planner (query string → LogicalPlan) — front-end do Compiler 1
pub mod vectorized; // SPEC-012/013: motor de execução vetorizada Arrow

use datafusion::arrow::array::{ArrayRef, RecordBatch, StringArray, UInt64Array};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::datasource::MemTable;
use datafusion::prelude::SessionContext;
use heraclitus_core::{Episode, EventKind, HeraclitusError, Lsn};
use heraclitus_log::EpisodeLog;
use std::sync::Arc;

#[derive(Debug)]
pub enum AnalyticsError {
    Log(HeraclitusError),
    Arrow(String),
    Sql(String),
    /// A materialização excedeu o orçamento de linhas/bytes desta chamada.
    Budget {
        limit: String,
        rows: usize,
        bytes: usize,
    },
    /// A consulta passou do orçamento de TEMPO desta chamada e foi cancelada.
    /// Ao contrário de um `spawn_blocking`, o futuro de `collect()` é mesmo
    /// cancelado ao ser largado, portanto o trabalho PARA (CPU volta a zero).
    Timeout {
        secs: u64,
    },
}

impl std::fmt::Display for AnalyticsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnalyticsError::Log(e) => write!(f, "log: {e}"),
            AnalyticsError::Arrow(e) => write!(f, "arrow: {e}"),
            AnalyticsError::Sql(e) => write!(f, "sql: {e}"),
            AnalyticsError::Budget { limit, rows, bytes } => write!(
                f,
                "orçamento de materialização excedido ({limit}): {rows} linhas, \
                 ~{bytes} bytes — restrinja com `as_of` (AS OF LSN) para limitar \
                 a janela do log materializada"
            ),
            AnalyticsError::Timeout { secs } => write!(
                f,
                "a consulta passou do orçamento de {secs}s e foi cancelada; \
                 reduza o trabalho (LIMIT, WHERE, AS OF) ou suba HERACLITUS_SQL_TIMEOUT_SECS"
            ),
        }
    }
}
impl std::error::Error for AnalyticsError {}
impl From<HeraclitusError> for AnalyticsError {
    fn from(e: HeraclitusError) -> Self {
        AnalyticsError::Log(e)
    }
}

pub(crate) fn kind_label(k: &EventKind) -> String {
    match k {
        EventKind::Custom(s) => s.clone(),
        other => format!("{other:?}"),
    }
}

/// Tecto por omissão de linhas materializadas numa sessão de analytics.
pub const DEFAULT_MAX_ROWS: usize = 5_000_000;
/// Tecto por omissão (aproximado) de bytes residentes numa sessão de analytics.
pub const DEFAULT_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Orçamento de TEMPO por omissão de uma consulta `/sql`. Uma table function
/// como `generate_series(1, 10^12)` não lê o log (os tetos de linhas/bytes não
/// a travam) e é limitada por CPU: o único corte que funciona para essa classe
/// é um limite de tempo COM cancelamento. Configurável por
/// `HERACLITUS_SQL_TIMEOUT_SECS` na superfície REST.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 30;

struct BoundedJson(Vec<u8>);
impl std::io::Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) > 32 << 20 {
            return Err(std::io::Error::other("SQL output exceeds 32MiB"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sessão de analytics com a tabela `events` materializada do log.
pub struct LogAnalytics {
    ctx: SessionContext,
    _admission: tokio::sync::OwnedSemaphorePermit,
}

impl LogAnalytics {
    /// A sessão DataFusion por baixo, **só para leitura**.
    ///
    /// Existe porque [`Self::sql`] funde parse + planeamento + execução numa só
    /// medição, e a SPEC-0042 §17.2 exige separá-las: no desenho aprovado o
    /// DataFusion continua a ser o front-end semântico, logo o custo de parse
    /// é pago de qualquer forma e **não** é ganho atribuível ao HUME. Quem
    /// mede precisa de `ctx().sql(..)` (plano) e `.collect()` (execução) em
    /// separado.
    ///
    /// Não contorna as `SQLOptions` de [`Self::sql`]: quem usa este acessor
    /// perde a proibição de DDL/DML, portanto **não** o use na superfície
    /// pública — só em benchmarks e diagnóstico.
    pub fn ctx(&self) -> &SessionContext {
        &self.ctx
    }

    /// Materializa `events` a partir do log com o orçamento por omissão
    /// ([`DEFAULT_MAX_ROWS`] / [`DEFAULT_MAX_BYTES`]). Ver [`Self::from_log_capped`].
    pub fn from_log<L: EpisodeLog + ?Sized>(
        log: &L,
        as_of: Option<Lsn>,
    ) -> Result<Self, AnalyticsError> {
        Self::from_log_capped(log, as_of, DEFAULT_MAX_ROWS, DEFAULT_MAX_BYTES)
    }

    /// Materializa `events` a partir do log. `as_of = Some(n)` limita a
    /// `lsn < n` (snapshot temporal); `None` = tudo até ao head.
    ///
    /// **Orçamento (admission control).** O scan é janelado, mas as colunas
    /// ACUMULAM ao longo das janelas — o pico de RAM era, portanto, o log
    /// INTEIRO, e a janela não limitava nada disso. Um `POST /sql` autorizado
    /// sobre um log grande derrubava o servidor por OOM. `max_rows`/`max_bytes`
    /// cortam a materialização a meio e devolvem [`AnalyticsError::Budget`],
    /// para o pedido falhar depressa e barato em vez de matar o processo.
    ///
    /// O corte é verificado POR JANELA (não só no fim): o custo máximo excedido
    /// é de uma janela de `scan_capped`, não do log todo.
    pub fn from_log_capped<L: EpisodeLog + ?Sized>(
        log: &L,
        as_of: Option<Lsn>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<Self, AnalyticsError> {
        Self::from_log_visible(log, as_of, max_rows, max_bytes, &|_, _| true)
    }

    /// Como [`Self::from_log_capped`], só com as linhas que `ve` aceita.
    pub fn from_log_visible<L: EpisodeLog + ?Sized>(
        log: &L,
        as_of: Option<Lsn>,
        max_rows: usize,
        max_bytes: usize,
        ve: &dyn Fn(Lsn, &Episode) -> bool,
    ) -> Result<Self, AnalyticsError> {
        static ADMISSION: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
            std::sync::OnceLock::new();
        let admission = ADMISSION
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| AnalyticsError::Sql("analytics busy (two resident sessions)".into()))?;
        let head = log.head();
        let to = as_of.unwrap_or(head).min(head);
        let mut approx_bytes: usize = 0;

        let mut lsns: Vec<u64> = Vec::new();
        let mut ids: Vec<String> = Vec::new();
        let mut agents: Vec<String> = Vec::new();
        let mut sessions: Vec<String> = Vec::new();
        let mut ts: Vec<u64> = Vec::new();
        let mut kinds: Vec<String> = Vec::new();
        let mut contents: Vec<String> = Vec::new();
        let mut attrs_json: Vec<String> = Vec::new();
        let mut parents_json: Vec<String> = Vec::new();
        let mut valid_from: Vec<Option<u64>> = Vec::new();
        let mut valid_to: Vec<Option<u64>> = Vec::new();
        let mut embeddings_json: Vec<Option<String>> = Vec::new();

        let mut cur = 0u64;
        while cur < to {
            let batch = log.scan_leve(cur, to, 16)?;
            let Some(&(last, _)) = batch.last() else {
                break;
            };
            for (lsn, e) in batch.iter().filter(|(l, e)| ve(*l, e)) {
                let content = String::from_utf8_lossy(&e.content).into_owned();
                let attrs = serde_json::to_string(&e.attrs).unwrap_or_else(|_| "{}".into());
                // As MESMAS codificações do Parquet do cold tier
                // (heraclitus-tier `segment_to_parquet`), para o mesmo SQL dar o
                // mesmo resultado sobre o log quente e sobre o arquivo frio.
                let parents = serde_json::to_string(
                    &e.parents.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                )
                .unwrap_or_else(|_| "[]".into());
                let embedding = e
                    .embedding
                    .as_ref()
                    .map(|p| serde_json::to_string(p).unwrap_or_else(|_| "null".into()));
                // Custo residente aproximado desta linha: as colunas variáveis
                // dominam; os 5 campos fixos (u64) somam 40 bytes.
                approx_bytes = approx_bytes.saturating_add(
                    content.len()
                        + attrs.len()
                        + parents.len()
                        + embedding.as_ref().map_or(0, String::len)
                        + e.agent_id.len()
                        + e.session_id.len()
                        + 40 + 6 * std::mem::size_of::<String>()
                        + 26 // ULID em texto
                        + 16, // rótulo de kind (estimativa)
                );
                if lsns.len() >= max_rows || approx_bytes > max_bytes {
                    return Err(AnalyticsError::Budget {
                        limit: if lsns.len() >= max_rows {
                            format!("max_rows={max_rows}")
                        } else {
                            format!("max_bytes={max_bytes}")
                        },
                        rows: lsns.len() + 1,
                        bytes: approx_bytes,
                    });
                }
                lsns.push(*lsn);
                ids.push(e.id.to_string());
                agents.push(e.agent_id.clone());
                sessions.push(e.session_id.clone());
                ts.push(e.ts_hlc);
                kinds.push(kind_label(&e.kind));
                contents.push(content);
                attrs_json.push(attrs);
                valid_from.push(e.valid_from);
                valid_to.push(e.valid_to);
                parents_json.push(parents);
                embeddings_json.push(embedding);
            }

            if lsns.len() > max_rows {
                return Err(AnalyticsError::Budget {
                    limit: format!("max_rows={max_rows}"),
                    rows: lsns.len(),
                    bytes: approx_bytes,
                });
            }
            if approx_bytes > max_bytes {
                return Err(AnalyticsError::Budget {
                    limit: format!("max_bytes={max_bytes}"),
                    rows: lsns.len(),
                    bytes: approx_bytes,
                });
            }
            cur = last + 1;
        }

        let schema = Arc::new(Schema::new(vec![
            Field::new("lsn", DataType::UInt64, false),
            Field::new("id", DataType::Utf8, false),
            Field::new("agent_id", DataType::Utf8, false),
            Field::new("session_id", DataType::Utf8, false),
            Field::new("ts_hlc", DataType::UInt64, false),
            Field::new("kind", DataType::Utf8, false),
            Field::new("content", DataType::Utf8, false),
            Field::new("attrs_json", DataType::Utf8, false),
            Field::new("parents_json", DataType::Utf8, false),
            // Bi-temporalidade: NULL = aberto, como no Parquet do cold tier.
            // Era `0` não-nulo, e 0 é um instante real — o mesmo SQL dava
            // resultados diferentes sobre o log quente e sobre o arquivo frio
            // (falta_fazer.md:241-244). `valid_from > 0` continua a filtrar os
            // abertos (NULL > 0 não é verdadeiro).
            Field::new("valid_from", DataType::UInt64, true),
            Field::new("valid_to", DataType::UInt64, true),
            Field::new("embedding_json", DataType::Utf8, true),
        ]));

        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(UInt64Array::from(lsns)) as ArrayRef,
                Arc::new(StringArray::from(ids)),
                Arc::new(StringArray::from(agents)),
                Arc::new(StringArray::from(sessions)),
                Arc::new(UInt64Array::from(ts)),
                Arc::new(StringArray::from(kinds)),
                Arc::new(StringArray::from(contents)),
                Arc::new(StringArray::from(attrs_json)),
                Arc::new(StringArray::from(parents_json)),
                Arc::new(UInt64Array::from(valid_from)),
                Arc::new(UInt64Array::from(valid_to)),
                Arc::new(StringArray::from(embeddings_json)),
            ],
        )
        .map_err(|e| AnalyticsError::Arrow(e.to_string()))?;

        use datafusion::execution::{
            memory_pool::GreedyMemoryPool, runtime_env::RuntimeEnvBuilder,
        };
        static POOL: std::sync::OnceLock<Arc<GreedyMemoryPool>> = std::sync::OnceLock::new();
        let pool = POOL
            .get_or_init(|| Arc::new(GreedyMemoryPool::new(256 << 20)))
            .clone();
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_pool(pool)
            .build_arc()
            .map_err(|e| AnalyticsError::Sql(e.to_string()))?;
        let config = datafusion::prelude::SessionConfig::new()
            .with_batch_size(1024)
            .with_target_partitions(2);
        let ctx = SessionContext::new_with_config_rt(config, runtime);
        let table = MemTable::try_new(schema, vec![vec![batch]])
            .map_err(|e| AnalyticsError::Arrow(e.to_string()))?;
        ctx.register_table("events", Arc::new(table))
            .map_err(|e| AnalyticsError::Arrow(e.to_string()))?;
        Ok(Self {
            ctx,
            _admission: admission,
        })
    }

    /// Executa SQL sobre `events` e devolve as linhas como `Vec` de objetos
    /// JSON (uma chave por coluna). A fonte é imutável — isto é read-only.
    pub async fn sql(&self, query: &str) -> Result<Vec<serde_json::Value>, AnalyticsError> {
        self.sql_within(
            query,
            std::time::Duration::from_secs(DEFAULT_QUERY_TIMEOUT_SECS),
        )
        .await
    }

    /// Como [`Self::sql`], mas com um orçamento de TEMPO explícito por consulta.
    /// O `collect()` corre dentro de um `tokio::time::timeout`: ao estourar, o
    /// futuro é largado e o DataFusion PARA de executar (stream cancelado), em
    /// vez de continuar a queimar um núcleo em segundo plano.
    pub async fn sql_within(
        &self,
        query: &str,
        budget: std::time::Duration,
    ) -> Result<Vec<serde_json::Value>, AnalyticsError> {
        // SÓ leitura, imposto (não só documentado): sem SQLOptions, o `sql()`
        // do DataFusion aceita DDL/DML/statements — p.ex. `CREATE EXTERNAL
        // TABLE ... LOCATION '/qualquer/ficheiro'` lia ficheiros arbitrários do
        // servidor através de um endpoint "read-only".
        let opts = datafusion::execution::context::SQLOptions::new()
            .with_allow_ddl(false)
            .with_allow_dml(false)
            .with_allow_statements(false);
        let df = self
            .ctx
            .sql_with_options(query, opts)
            .await
            .map_err(|e| AnalyticsError::Sql(e.to_string()))?;
        // Push the output bound into the plan before execution/collection.
        let planned = df
            .limit(0, Some(10_001))
            .map_err(|e| AnalyticsError::Sql(e.to_string()))?;
        let batches = match tokio::time::timeout(budget, planned.collect()).await {
            Ok(r) => r.map_err(|e| AnalyticsError::Sql(e.to_string()))?,
            // Largar o futuro aqui cancela mesmo a execução do DataFusion.
            Err(_) => {
                return Err(AnalyticsError::Timeout {
                    secs: budget.as_secs(),
                })
            }
        };
        if batches.iter().map(|b| b.num_rows()).sum::<usize>() > 10_000 {
            return Err(AnalyticsError::Budget {
                limit: "output rows=10000; add LIMIT".into(),
                rows: 10_001,
                bytes: 0,
            });
        }
        let buf = BoundedJson(Vec::new());
        let mut writer = datafusion::arrow::json::ArrayWriter::new(buf);
        for b in &batches {
            writer
                .write(b)
                .map_err(|e| AnalyticsError::Arrow(e.to_string()))?;
        }
        writer
            .finish()
            .map_err(|e| AnalyticsError::Arrow(e.to_string()))?;
        let bytes = writer.into_inner().0;
        if bytes.len() > 32 << 20 {
            return Err(AnalyticsError::Budget {
                limit: "output bytes=32MiB".into(),
                rows: 0,
                bytes: bytes.len(),
            });
        }
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        // Descodifica directamente para o Vec (sem `Value` intermédio clonado):
        // a saída deixava de estar em memória três vezes (bytes, `Value`,
        // clone do array) para estar duas, e os bytes caem logo a seguir.
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&bytes).map_err(|e| AnalyticsError::Arrow(e.to_string()))?;
        drop(bytes);
        Ok(rows)
    }
}

/// Os testes que abrem sessões partilham o semáforo GLOBAL de admissão (duas
/// sessões residentes). Em paralelo, três testes com uma sessão cada faziam um
/// deles falhar com "analytics busy" ao acaso; este lock serializa-os.
#[cfg(test)]
pub(crate) static SESSOES_DE_TESTE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::{Episode, FsyncPolicy};
    use heraclitus_log::Log;

    #[tokio::test]
    async fn sql_group_by_over_the_log() {
        let _sessoes = SESSOES_DE_TESTE.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let log = Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..12 {
            let mut e = Episode::new(
                if i % 3 == 0 { "alice" } else { "bob" },
                EventKind::Observation,
                format!("evento {i}").into_bytes(),
            );
            e.attrs.insert("topic".into(), "rios".into());
            log.append(e).unwrap();
        }

        let a = LogAnalytics::from_log(&log, None).unwrap();
        let rows = a
            .sql("SELECT agent_id, COUNT(*) AS n FROM events GROUP BY agent_id ORDER BY agent_id")
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["agent_id"], "alice");
        assert_eq!(rows[0]["n"], 4);
        assert_eq!(rows[1]["agent_id"], "bob");
        assert_eq!(rows[1]["n"], 8);

        // Snapshot AS OF: só lsn < 6.
        let a6 = LogAnalytics::from_log(&log, Some(6)).unwrap();
        let total = a6.sql("SELECT COUNT(*) AS n FROM events").await.unwrap();
        assert_eq!(total[0]["n"], 6);

        // Colunas de valid time expostas ao SQL.
        let cols = a
            .sql("SELECT lsn, kind, valid_from FROM events WHERE lsn = 0")
            .await
            .unwrap();
        assert_eq!(cols[0]["kind"], "Observation");
        // Ausente = NULL (como no Parquet do cold tier), não o instante 0.
        assert!(cols[0]["valid_from"].is_null(), "{:?}", cols[0]);
        let abertos = a
            .sql("SELECT COUNT(*) AS n FROM events WHERE valid_from IS NULL")
            .await
            .unwrap();
        assert_eq!(abertos[0]["n"], 12);
        let pais = a
            .sql("SELECT parents_json FROM events WHERE lsn = 0")
            .await
            .unwrap();
        assert_eq!(pais[0]["parents_json"], "[]");
    }

    /// Orçamento de TEMPO: uma table function cara (`generate_series`) é
    /// CPU-bound e não lê o log, por isso os tetos de linhas/bytes não a
    /// travam. Só um limite de tempo COM cancelamento a corta. Sem o
    /// `sql_within` a consulta corria até ao limite externo de 30s (um núcleo
    /// queimado por pedido); agora um orçamento curto corta-a depressa, o
    /// trabalho é cancelado e a sessão continua utilizável.
    #[tokio::test]
    async fn consulta_cara_respeita_o_orcamento_de_tempo_e_e_cancelada() {
        let _sessoes = SESSOES_DE_TESTE.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let log = Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        log.append(Episode::new("a", EventKind::Observation, b"x".to_vec()))
            .unwrap();
        let a = LogAnalytics::from_log(&log, None).unwrap();

        let inicio = std::time::Instant::now();
        let r = a
            .sql_within(
                "SELECT COUNT(*) FROM generate_series(1, 1000000000000) AS t(v)",
                std::time::Duration::from_secs(1),
            )
            .await;
        let decorrido = inicio.elapsed();
        assert!(
            matches!(r, Err(AnalyticsError::Timeout { .. })),
            "esperava Timeout, veio {r:?}"
        );
        assert!(
            decorrido < std::time::Duration::from_secs(5),
            "o corte demorou {decorrido:?}; o orçamento de tempo não foi respeitado"
        );

        // A sessão não ficou presa: uma consulta normal ainda responde.
        let ok = a.sql("SELECT COUNT(*) AS n FROM events").await.unwrap();
        assert_eq!(ok[0]["n"], 1);
    }

    /// ADMISSION CONTROL: o scan era janelado mas as colunas ACUMULAM ao longo
    /// das janelas, por isso o pico de RAM era o log INTEIRO — um `POST /sql`
    /// autorizado sobre um log grande derrubava o servidor por OOM, e o
    /// `tokio::time::timeout` à volta do `spawn_blocking` não protegia nada
    /// (não cancela a tarefa bloqueante). O corte tem de ser DENTRO do trabalho.
    #[test]
    fn materializacao_respeita_o_orcamento() {
        let _sessoes = SESSOES_DE_TESTE.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let log = Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        for i in 0..40 {
            log.append(Episode::new(
                "a",
                EventKind::Observation,
                format!("evento {i} {}", "x".repeat(200)).into_bytes(),
            ))
            .unwrap();
        }

        // Teto de linhas: corta e identifica o limite que estourou.
        match LogAnalytics::from_log_capped(&log, None, 10, usize::MAX) {
            Err(AnalyticsError::Budget { limit, rows, .. }) => {
                assert!(limit.contains("max_rows"), "limite reportado: {limit}");
                assert!(rows > 10, "reporta as linhas efetivamente materializadas");
            }
            Err(e) => panic!("erro errado: {e}"),
            Ok(_) => panic!("materializou 40 linhas com teto de 10"),
        }

        // Teto de bytes: idem, pela via do custo residente.
        match LogAnalytics::from_log_capped(&log, None, usize::MAX, 1024) {
            Err(AnalyticsError::Budget { limit, bytes, .. }) => {
                assert!(limit.contains("max_bytes"), "limite reportado: {limit}");
                assert!(bytes > 1024);
            }
            Err(e) => panic!("erro errado: {e}"),
            Ok(_) => panic!("materializou ~8KB com teto de 1KB"),
        }

        // Dentro do orçamento continua a funcionar normalmente.
        assert!(LogAnalytics::from_log_capped(&log, None, 10_000, 10 << 20).is_ok());
        // E o `as_of` é a saída documentada para caber no orçamento.
        assert!(LogAnalytics::from_log_capped(&log, Some(5), 10, usize::MAX).is_ok());
    }

    #[tokio::test]
    async fn sql_refuses_ddl_dml_and_statements() {
        let _sessoes = SESSOES_DE_TESTE.lock().await;
        // O endpoint é read-only IMPOSTO: sem isto, `CREATE EXTERNAL TABLE ...
        // LOCATION` lia ficheiros arbitrários do servidor via /sql.
        let dir = tempfile::tempdir().unwrap();
        let log = Log::open(dir.path(), 1 << 20, FsyncPolicy::Always).unwrap();
        log.append(Episode::new("a", EventKind::Observation, b"x".to_vec()))
            .unwrap();
        let a = LogAnalytics::from_log(&log, None).unwrap();

        for bad in [
            "CREATE EXTERNAL TABLE pwn STORED AS CSV LOCATION '/etc/passwd'",
            "CREATE TABLE t AS SELECT * FROM events",
            "INSERT INTO events VALUES (1)",
            "SET datafusion.execution.batch_size = 1",
        ] {
            assert!(a.sql(bad).await.is_err(), "devia recusar: {bad}");
        }
        // E o SELECT legítimo continua a funcionar.
        assert!(a.sql("SELECT COUNT(*) AS n FROM events").await.is_ok());
    }
}

#[cfg(test)]
mod audit_budget_tests {
    use super::*;
    #[tokio::test]
    async fn output_limit_is_applied_before_collecting_large_results() {
        let _sessoes = SESSOES_DE_TESTE.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let log =
            heraclitus_log::Log::open(dir.path(), 1 << 20, heraclitus_core::FsyncPolicy::Always)
                .unwrap();
        let analytics = LogAnalytics::from_log(&log, None).unwrap();
        let error = analytics
            .sql("SELECT value FROM generate_series(1, 100000) AS t(value)")
            .await
            .unwrap_err();
        assert!(matches!(error, AnalyticsError::Budget { .. }), "{error}");
        assert_eq!(
            analytics
                .sql("SELECT value FROM generate_series(1, 100000) AS t(value) LIMIT 3")
                .await
                .unwrap()
                .len(),
            3
        );
    }
    #[test]
    fn json_budget_refuses_growth_before_allocation() {
        use std::io::Write;
        let mut output = BoundedJson(vec![0; (32 << 20) - 1]);
        assert!(output.write_all(&[1, 2]).is_err());
        assert_eq!(output.0.len(), (32 << 20) - 1);
    }
}
