//! heraclitus-client — Rust SDK over the gRPC surface.

use heraclitus_proto::v1 as pb;
use heraclitus_proto::v1::heraclitus_client::HeraclitusClient as Grpc;
use std::time::{Duration, Instant};
use tonic::metadata::errors::InvalidMetadataValue;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

/// Teto para ESTABELECER a ligação. Sem isto, um servidor em baixo ou com os
/// pacotes engolidos (blackhole) prendia o chamador indefinidamente — o
/// `connect` do SO só desiste ao fim de minutos, ou nunca.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Teto por CHAMADA unária. Generoso porque uma query analítica legítima pode
/// demorar; ajustável com [`Client::with_request_timeout`].
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// O que chega numa subscrição.
pub use heraclitus_proto::v1::EventMessage;
/// Re-exporta o `tonic` com que este cliente foi construído.
///
/// Toda a API pública devolve `Result<_, tonic::Status>`, portanto qualquer
/// consumidor que queira distinguir um erro transitório (`Unavailable`,
/// `DeadlineExceeded`) de um permanente precisa do `tonic::Code` — e tem de
/// ser a MESMA versão do crate, senão os tipos não unificam. Re-exportar aqui
/// evita que cada consumidor declare a sua própria dependência e arrisque
/// divergir de versão.
pub use tonic;

/// `Clone` é barato e é o que torna a ingestão concorrente possível: o
/// `Channel` do tonic já é um handle partilhado (multiplexa HTTP/2 sobre a
/// mesma ligação), portanto clonar o `Client` dá mais um emissor sem abrir mais
/// uma ligação TCP. Sem isto, um carregador ETL só consegue ter UM append em
/// voo de cada vez — e com `fsync = group_commit` cada append espera a sua
/// própria janela de fsync, o que trava o débito em ~90 eventos/s
/// independentemente do hardware (medido em 2026-08-19 na carga governamental).
#[derive(Clone)]
pub struct Client {
    inner: Grpc<Channel>,
    /// Aplicado a cada RPC unário (via cabeçalho grpc-timeout). NÃO é aplicado
    /// ao canal: um timeout de canal abortaria o `subscribe`, que é um stream
    /// de vida longa e legitimamente silencioso entre eventos.
    request_timeout: Duration,
    authorization: Option<MetadataValue<Ascii>>,
    database: Option<MetadataValue<Ascii>>,
}

/// Os argumentos com que um programa de linha de comando diz a que servidor se liga.
#[cfg(feature = "clap")]
#[derive(Debug, Clone, clap::Args)]
pub struct Servidor {
    /// O servidor, como http://127.0.0.1:7474 ou https://base.exemplo:7474.
    #[arg(long)]
    pub server: String,
    /// Ficheiro com o token de acesso. Também pode vir em HERACLITUS_TOKEN.
    #[arg(long)]
    pub token_file: Option<std::path::PathBuf>,
    /// Autoridade que assinou o certificado do servidor, em PEM.
    #[arg(long)]
    pub ca: Option<std::path::PathBuf>,
    /// O nome no certificado, se não for o do endereço.
    #[arg(long)]
    pub tls_name: Option<String>,
    /// O banco do servidor, se não for o da credencial.
    #[arg(long)]
    pub database: Option<String>,
}

#[cfg(feature = "clap")]
impl Servidor {
    /// Relê os ficheiros de cada vez: trocar o token não obriga a reiniciar.
    pub async fn ligar(&self) -> Result<Client, String> {
        let ler = |p: &std::path::PathBuf| {
            std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
        };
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendResult {
    pub lsn: u64,
    pub deduplicated: bool,
    pub event_id: String,
    /// O comprovante, se foi pedido: guarde-o fora do servidor e confira-o com
    /// `heraclitus-verify`.
    pub receipt: Option<String>,
}

/// "Só grava se a última versão ainda for esta."
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    pub attr: String,
    pub value: String,
    /// `None`: ainda não pode haver nenhuma.
    pub last_lsn: Option<u64>,
}

impl Expect {
    /// A última versão do documento `id` (atributo `doc_id`) é a do LSN dado.
    pub fn document(id: impl Into<String>, last_lsn: Option<u64>) -> Self {
        Self {
            attr: "doc_id".into(),
            value: id.into(),
            last_lsn,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct AppendOptions {
    pub session_id: String,
    pub kind: String,
    pub hyp: Vec<f32>,
    pub attrs: std::collections::HashMap<String, String>,
    pub parents: Vec<String>,
    /// Chave estável para retries exactly-once. Vazio mantém o comportamento legado.
    pub idempotency_key: String,
    /// Pede o comprovante assinado. O registo já está no disco quando ele chega.
    pub receipt: bool,
    pub expect: Option<Expect>,
    /// Desde quando e até quando (exclusive) o facto vale no mundo: ISO 8601 ou
    /// milissegundos desde 1970. Vazio = sem limite desse lado.
    pub valid_from: String,
    pub valid_to: String,
}

impl AppendOptions {
    fn pedido(self, agent_id: &str, content: &[u8]) -> pb::AppendRequest {
        pb::AppendRequest {
            agent_id: agent_id.to_string(),
            session_id: self.session_id,
            kind: self.kind,
            content: content.to_vec(),
            hyp: self.hyp,
            sph: vec![],
            euc: vec![],
            attrs: self.attrs,
            parents: self.parents,
            idempotency_key: self.idempotency_key,
            receipt: self.receipt,
            expect: self.expect.map(|e| pb::Expect {
                attr: e.attr,
                value: e.value,
                last_lsn: e.last_lsn,
            }),
            valid_from: self.valid_from,
            valid_to: self.valid_to,
            author: None,
        }
    }
}

fn resultado(r: pb::AppendResponse) -> AppendResult {
    AppendResult {
        lsn: r.lsn,
        deduplicated: r.deduplicated,
        event_id: r.event_id,
        receipt: (!r.receipt.is_empty()).then_some(r.receipt),
    }
}

/// Quanto esperar antes de repetir, se foi o limite de pedidos a recusar. Só esse
/// diz `retry-after-ms`.
fn quanto_esperar(s: &tonic::Status, tentativa: u32) -> Option<Duration> {
    let ms: u64 = s
        .metadata()
        .get("retry-after-ms")?
        .to_str()
        .ok()?
        .parse()
        .ok()?;
    let ms = ms.max(50 << tentativa.min(4));
    // Entre isto e o dobro, para os clientes não voltarem todos ao mesmo tempo.
    let acaso = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()) / 1_000 % ms);
    Some(Duration::from_millis(ms + acaso))
}

mod ficheiros;
pub use ficheiros::{FileOptions, FileReader, PART_SIZE};

impl Client {
    pub async fn connect(addr: impl Into<String>) -> Result<Self, tonic::transport::Error> {
        Self::connect_with(addr, DEFAULT_CONNECT_TIMEOUT).await
    }

    /// Como [`Client::connect`], com o teto de ligação escolhido pelo chamador.
    pub async fn connect_with(
        addr: impl Into<String>,
        connect_timeout: Duration,
    ) -> Result<Self, tonic::transport::Error> {
        let endpoint = Endpoint::from_shared(addr.into())?.connect_timeout(connect_timeout);
        Self::connect_endpoint(endpoint).await
    }

    /// Liga com validação de CA e, opcionalmente, identidade mTLS do cliente.
    /// O endereço deve usar `https://`; `domain_name` tem de existir no SAN do
    /// certificado do servidor.
    pub async fn connect_tls(
        addr: impl Into<String>,
        ca_pem: impl Into<Vec<u8>>,
        domain_name: impl Into<String>,
        client_identity: Option<(Vec<u8>, Vec<u8>)>,
        connect_timeout: Duration,
    ) -> Result<Self, tonic::transport::Error> {
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca_pem.into()))
            .domain_name(domain_name.into());
        if let Some((certificate, private_key)) = client_identity {
            tls = tls.identity(Identity::from_pem(certificate, private_key));
        }
        let endpoint = Endpoint::from_shared(addr.into())?
            .connect_timeout(connect_timeout)
            .tls_config(tls)?;
        Self::connect_endpoint(endpoint).await
    }

    async fn connect_endpoint(endpoint: Endpoint) -> Result<Self, tonic::transport::Error> {
        // Janelas de varredura podem devolver dezenas de MB (200k nós densos ≈
        // 56MB). O default do tonic é 4MB → sobe-se para 256MB nos dois sentidos.
        const MAX_MSG: usize = 256 * 1024 * 1024;
        let channel = endpoint
            // Keepalive TCP: deteta um par morto num `subscribe` parado, sem o
            // matar quando está apenas silencioso (o log pode não ter eventos).
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .connect()
            .await?;
        let inner = Grpc::new(channel)
            .max_decoding_message_size(MAX_MSG)
            .max_encoding_message_size(MAX_MSG);
        Ok(Self {
            inner,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            authorization: None,
            database: None,
        })
    }

    /// Liga como o ligaria um programa de linha de comando: com a CA, o nome no
    /// certificado e o token que lhe derem, e um erro que se pode mostrar.
    pub async fn open(
        server: &str,
        ca_pem: Option<Vec<u8>>,
        tls_name: Option<&str>,
        token: Option<&str>,
    ) -> Result<Self, String> {
        const PRAZO: Duration = Duration::from_secs(10);
        let c = match ca_pem {
            Some(ca) => {
                let sem = server.trim_start_matches("https://").trim_end_matches('/');
                let host = sem.rsplit_once(':').map_or(sem, |(h, _)| h);
                let nome = tls_name.unwrap_or(host).to_string();
                Self::connect_tls(server, ca, nome, None, PRAZO).await
            }
            None => Self::connect_with(server, PRAZO).await,
        }
        .map_err(|e| {
            let causa = std::error::Error::source(&e).map(|c| format!(": {c}"));
            format!("{e}{}", causa.unwrap_or_default())
        })?
        .with_request_timeout(PRAZO * 3);
        match token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => c.with_bearer_token(t).map_err(|e| e.to_string()),
            None => Ok(c),
        }
    }

    /// Aplica `Authorization: Bearer ...` em todas as RPCs, inclusive streams.
    pub fn with_bearer_token(mut self, token: &str) -> Result<Self, InvalidMetadataValue> {
        self.authorization = Some(format!("Bearer {token}").parse()?);
        Ok(self)
    }

    /// Em que banco do servidor trabalhar. Sem isto é o da credencial, se ela só entra
    /// num, ou o principal.
    pub fn with_database(mut self, name: &str) -> Result<Self, InvalidMetadataValue> {
        self.database = Some(name.parse()?);
        Ok(self)
    }

    /// Ajusta o teto por chamada unária (não afeta o `subscribe`).
    pub fn with_request_timeout(mut self, t: Duration) -> Self {
        self.request_timeout = t;
        self
    }

    /// Faz um pedido, e repete-o enquanto o servidor o recusar por passar do limite
    /// de pedidos (`[client_limits]`) e o teto por chamada deixar. É seguro mesmo sem
    /// chave de idempotência: um pedido recusado assim não chegou a correr.
    async fn pedir<M, R, F>(
        &mut self,
        msg: M,
        enviar: impl Fn(Grpc<Channel>, tonic::Request<M>) -> F,
    ) -> Result<R, tonic::Status>
    where
        M: Clone,
        F: std::future::Future<Output = Result<tonic::Response<R>, tonic::Status>>,
    {
        let (inicio, teto) = (Instant::now(), self.request_timeout);
        for tentativa in 0.. {
            let s = match enviar(self.inner.clone(), self.req(msg.clone())).await {
                Ok(r) => return Ok(r.into_inner()),
                Err(s) => s,
            };
            match quanto_esperar(&s, tentativa) {
                Some(d) if inicio.elapsed() + d < teto => tokio::time::sleep(d).await,
                _ => return Err(s),
            }
        }
        unreachable!()
    }

    /// Embrulha a mensagem num `Request` com o teto por chamada.
    fn req<T>(&self, msg: T) -> tonic::Request<T> {
        let mut r = tonic::Request::new(msg);
        r.set_timeout(self.request_timeout);
        self.authorize(&mut r);
        r
    }

    fn authorize<T>(&self, request: &mut tonic::Request<T>) {
        if let Some(value) = &self.authorization {
            request
                .metadata_mut()
                .insert("authorization", value.clone());
        }
        if let Some(value) = &self.database {
            request
                .metadata_mut()
                .insert("heraclitus-database", value.clone());
        }
    }

    pub async fn append(
        &mut self,
        agent_id: &str,
        content: &[u8],
        opts: AppendOptions,
    ) -> Result<u64, tonic::Status> {
        Ok(self.append_with_result(agent_id, content, opts).await?.lsn)
    }

    /// Append com recibo completo para retries exactly-once.
    pub async fn append_with_result(
        &mut self,
        agent_id: &str,
        content: &[u8],
        opts: AppendOptions,
    ) -> Result<AppendResult, tonic::Status> {
        self.append_request(opts.pedido(agent_id, content)).await
    }

    /// Envia um pedido já montado, como os que o `heraclitus-author` assina.
    pub async fn append_request(
        &mut self,
        pedido: pb::AppendRequest,
    ) -> Result<AppendResult, tonic::Status> {
        Ok(resultado(
            self.pedir(pedido, |mut c, p| async move { c.append(p).await })
                .await?,
        ))
    }

    /// Entrega uma mudança assinada na chave de um autor.
    pub async fn submit_author_key(&mut self, note: &str) -> Result<AppendResult, tonic::Status> {
        let pedido = pb::AuthorKeyStatement { note: note.into() };
        let r = self
            .pedir(
                pedido,
                |mut c, p| async move { c.submit_author_key(p).await },
            )
            .await?;
        Ok(resultado(r))
    }

    /// As chaves que um autor já teve, e de quando a quando, em JSON.
    pub async fn author_keys(&mut self, name: &str) -> Result<String, tonic::Status> {
        let pedido = pb::AuthorKeysRequest { name: name.into() };
        Ok(self
            .pedir(pedido, |mut c, p| async move { c.author_keys(p).await })
            .await?
            .json)
    }

    /// Grava todos os itens, seguidos, ou nenhum. Com `receipt`, o segundo valor é
    /// um comprovante do lote inteiro.
    pub async fn append_atomic<'a>(
        &mut self,
        items: impl IntoIterator<Item = (&'a str, &'a [u8], AppendOptions)>,
        receipt: bool,
    ) -> Result<(Vec<AppendResult>, Option<String>), tonic::Status> {
        let pedido = pb::AppendBatchRequest {
            items: items
                .into_iter()
                .map(|(agente, conteudo, o)| o.pedido(agente, conteudo))
                .collect(),
            atomic: true,
            receipt,
        };
        let r = self
            .pedir(pedido, |mut c, p| async move { c.append_batch(p).await })
            .await?;
        Ok((
            r.results.into_iter().map(resultado).collect(),
            (!r.receipt.is_empty()).then_some(r.receipt),
        ))
    }

    /// Envia um lote já montado.
    pub async fn append_batch(
        &mut self,
        lote: pb::AppendBatchRequest,
    ) -> Result<pb::AppendBatchResponse, tonic::Status> {
        self.pedir(lote, |mut c, p| async move { c.append_batch(p).await })
            .await
    }

    /// Um pacote de evidência com estes registos, para o `heraclitus-verify`.
    pub async fn prove(&mut self, lsns: &[u64]) -> Result<String, tonic::Status> {
        self.provar(lsns, false).await
    }

    /// Como [`Client::prove`], contra o último estado que as testemunhas assinaram.
    /// `Unavailable` enquanto elas não virem um destes registos.
    pub async fn prove_witnessed(&mut self, lsns: &[u64]) -> Result<String, tonic::Status> {
        self.provar(lsns, true).await
    }

    async fn provar(&mut self, lsns: &[u64], witnessed: bool) -> Result<String, tonic::Status> {
        let pedido = pb::ProveRequest {
            lsns: lsns.to_vec(),
            witnessed,
        };
        Ok(self
            .pedir(pedido, |mut c, p| async move { c.prove(p).await })
            .await?
            .json)
    }

    /// O estado assinado de agora, com a prova de que continua o que tinha
    /// `known_size` registos (0 = nenhum).
    pub async fn signed_state(&mut self, known_size: u64) -> Result<String, tonic::Status> {
        self.estado(known_size, false).await
    }

    /// Como [`Client::signed_state`], do último estado que as testemunhas assinaram.
    pub async fn witnessed_state(&mut self, known_size: u64) -> Result<String, tonic::Status> {
        self.estado(known_size, true).await
    }

    async fn estado(&mut self, known_size: u64, witnessed: bool) -> Result<String, tonic::Status> {
        let pedido = pb::SignedStateRequest {
            known_size,
            witnessed,
        };
        Ok(self
            .pedir(pedido, |mut c, p| async move { c.signed_state(p).await })
            .await?
            .json)
    }

    /// A prova de que o log com `to_size` registos continua o que tinha `from_size`.
    pub async fn consistency(
        &mut self,
        from_size: u64,
        to_size: u64,
    ) -> Result<Vec<Vec<u8>>, tonic::Status> {
        let pedido = pb::ConsistencyRequest { from_size, to_size };
        Ok(self
            .pedir(pedido, |mut c, p| async move { c.consistency(p).await })
            .await?
            .proof)
    }

    /// Entrega ao servidor um estado dele, já com as assinaturas das testemunhas.
    /// Pede uma credencial de Auditor.
    pub async fn submit_witnessed_state(&mut self, note: &str) -> Result<u64, tonic::Status> {
        let pedido = pb::WitnessedState { note: note.into() };
        let r = self
            .pedir(pedido, |mut c, p| async move {
                c.submit_witnessed_state(p).await
            })
            .await?;
        Ok(r.size)
    }

    /// Execute a GQL statement (supports EXPLAIN / AS OF / RECALL / NEAREST).
    pub async fn query(&mut self, gql: &str) -> Result<serde_json::Value, tonic::Status> {
        let pedido = pb::QueryRequest {
            gql: gql.to_string(),
        };
        let resp = self
            .pedir(pedido, |mut c, p| async move { c.query(p).await })
            .await?;
        serde_json::from_str(&resp.json).map_err(|e| tonic::Status::internal(e.to_string()))
    }

    /// Full two-stage retrieval.
    pub async fn recall(&mut self, text: &str, k: u32) -> Result<serde_json::Value, tonic::Status> {
        let pedido = pb::RecallRequest {
            text: text.to_string(),
            k,
        };
        let resp = self
            .pedir(pedido, |mut c, p| async move { c.recall(p).await })
            .await?;
        serde_json::from_str(&resp.json).map_err(|e| tonic::Status::internal(e.to_string()))
    }

    pub async fn snapshot(&mut self) -> Result<u64, tonic::Status> {
        let pedido = pb::SnapshotRequest {};
        Ok(self
            .pedir(pedido, |mut c, p| async move { c.snapshot(p).await })
            .await?
            .lsn)
    }

    pub async fn admin(&mut self, op: &str, arg: &str) -> Result<(bool, String), tonic::Status> {
        let pedido = pb::AdminRequest {
            op: op.into(),
            arg: arg.into(),
        };
        let r = self
            .pedir(pedido, |mut c, p| async move { c.admin(p).await })
            .await?;
        Ok((r.ok, r.message))
    }

    /// Subscribe to the tail from `from_lsn`; returns the raw stream.
    ///
    /// SEM teto por chamada, de propósito: é um stream de vida longa e o log
    /// pode ficar legitimamente silencioso entre eventos. A deteção de par
    /// morto fica a cargo do keepalive TCP do canal.
    pub async fn subscribe(
        &mut self,
        from_lsn: u64,
    ) -> Result<tonic::Streaming<pb::EventMessage>, tonic::Status> {
        self.subscrever(from_lsn, false).await
    }

    /// Como [`Client::subscribe`], só com registos que já estão no disco: para quem os
    /// copia para outro lado.
    pub async fn subscribe_durable(
        &mut self,
        from_lsn: u64,
    ) -> Result<tonic::Streaming<pb::EventMessage>, tonic::Status> {
        self.subscrever(from_lsn, true).await
    }

    async fn subscrever(
        &mut self,
        from_lsn: u64,
        durable: bool,
    ) -> Result<tonic::Streaming<pb::EventMessage>, tonic::Status> {
        let inicio = Instant::now();
        for tentativa in 0.. {
            let mut request = tonic::Request::new(pb::SubscribeRequest { from_lsn, durable });
            self.authorize(&mut request);
            let s = match self.inner.subscribe(request).await {
                Ok(r) => return Ok(r.into_inner()),
                Err(s) => s,
            };
            match quanto_esperar(&s, tentativa) {
                Some(d) if inicio.elapsed() + d < self.request_timeout => {
                    tokio::time::sleep(d).await
                }
                _ => return Err(s),
            }
        }
        unreachable!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bearer_token_is_attached_to_every_request() {
        let endpoint = Endpoint::from_static("http://127.0.0.1:7474");
        let channel = endpoint.connect_lazy();
        let client = Client {
            inner: Grpc::new(channel),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            authorization: None,
            database: None,
        }
        .with_bearer_token("secret-token")
        .unwrap();
        let request = client.req(pb::SnapshotRequest {});
        assert_eq!(
            request.metadata().get("authorization").unwrap(),
            "Bearer secret-token"
        );
    }

    /// Regressão: ligar a um par que engole os pacotes TEM de desistir no teto,
    /// não ficar preso. `192.0.2.1` é TEST-NET-1 (RFC 5737) — não roteável, os
    /// pacotes morrem em silêncio, que é exatamente o caso do blackhole. Sem
    /// `connect_timeout`, isto só desistia ao fim de minutos (ou nunca).
    #[tokio::test]
    async fn connect_desiste_no_teto_em_vez_de_pendurar() {
        let start = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            Client::connect_with("http://192.0.2.1:50051", Duration::from_millis(300)),
        )
        .await;

        assert!(
            outcome.is_ok(),
            "connect ficou pendurado — o connect_timeout não foi respeitado"
        );
        assert!(
            outcome.unwrap().is_err(),
            "ligar a um endereço blackhole devia falhar, não ter sucesso"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "desistiu, mas demasiado tarde: {:?}",
            start.elapsed()
        );
    }
}
