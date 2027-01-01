//! Vários bancos no mesmo servidor, cada um com o seu motor.
//!
//! Aqui só se escolhe o motor de um pedido. O que está para dentro (autenticação,
//! limites, auditoria, consultas) é o mesmo de quando havia um só, um por banco: uma
//! consulta não tem como chegar aos dados de outro porque o motor não os tem.

use crate::auth::Authenticator;
use crate::boot::Boot;
use crate::engine::registo::Registo;
use crate::tarefas::{self, Tarefas};
use crate::{grpc, medidas, modulos, painel, recusas, rest, Engine};

use heraclitus_core::config::BANCO_PRINCIPAL;
use heraclitus_core::{HeraclitusConfig, HeraclitusError};
use heraclitus_proto::v1::heraclitus_server::HeraclitusServer;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tonic::body::Body;
use tonic::codegen::{http, BoxFuture, Service};
use tonic::Status;

/// O cabeçalho que diz de que banco é o pedido, em gRPC e em HTTP.
pub const CABECALHO: &str = "heraclitus-database";
/// O mesmo, como é costume escrever em HTTP.
pub const CABECALHO_X: &str = "x-heraclitus-database";

/// O que uma resposta gRPC pode medir: um resultado grande de uma consulta. Os pedidos
/// têm um tecto mais baixo ([`grpc::MAX_REQUEST_BYTES`]).
const MAX_MSG: usize = 256 * 1024 * 1024;

type Rpc = dyn Fn(http::Request<Body>) -> BoxFuture<http::Response<Body>, Infallible> + Send + Sync;

/// Um banco aberto.
pub struct Banco {
    pub engine: Arc<Engine>,
    autenticador: Arc<Authenticator>,
    rpc: Arc<Rpc>,
    rest: axum::Router,
    tarefas: Mutex<Option<Tarefas>>,
    #[cfg(feature = "replication")]
    cluster: Mutex<Option<crate::cluster::DoBanco>>,
}

pub struct Bancos {
    medidas: crate::medidas::Medidas,
    config: HeraclitusConfig,
    principal: Arc<Engine>,
    autenticador: Arc<Authenticator>,
    abertos: RwLock<BTreeMap<String, Arc<Banco>>>,
    /// Porque é que um banco activo não está aberto.
    falhas: Mutex<BTreeMap<String, String>>,
    /// Uma reconciliação de cada vez.
    vez: tokio::sync::Mutex<()>,
    /// Este servidor no cluster, se estiver num.
    #[cfg(feature = "replication")]
    no: Option<crate::cluster::No>,
}

/// Porque é que um pedido não chegou a banco nenhum.
#[derive(Debug)]
enum Sem {
    /// Não entra no banco com este nome, se é que ele existe.
    Credencial(String),
    Existe(String),
    Pronto(String),
}

fn trancar<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Bancos {
    /// Só com o principal, que já está aberto.
    pub(crate) fn novos(
        config: &HeraclitusConfig,
        principal: Arc<Engine>,
        autenticador: Arc<Authenticator>,
        sentinel: Option<Arc<modulos::SentinelRuntime>>,
        #[cfg(feature = "replication")] no: Option<crate::cluster::No>,
    ) -> Result<Arc<Self>, HeraclitusError> {
        let b = Arc::new(Self {
            medidas: Default::default(),
            config: config.clone(),
            principal: principal.clone(),
            autenticador,
            abertos: Default::default(),
            falhas: Default::default(),
            vez: Default::default(),
            #[cfg(feature = "replication")]
            no,
        });
        let banco = b.servir(BANCO_PRINCIPAL, principal, sentinel, config)?;
        b.guardar(BANCO_PRINCIPAL, banco);
        Ok(b)
    }

    pub fn principal(&self) -> &Arc<Engine> {
        &self.principal
    }

    pub(crate) fn autenticador(&self) -> &Arc<Authenticator> {
        &self.autenticador
    }

    /// Os bancos abertos agora, por nome.
    pub fn abertos(&self) -> Vec<(String, Arc<Banco>)> {
        self.abertos
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(n, b)| (n.clone(), b.clone()))
            .collect()
    }

    pub fn aberto(&self, nome: &str) -> Option<Arc<Banco>> {
        self.abertos
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(nome)
            .cloned()
    }

    pub fn falha(&self, nome: &str) -> Option<String> {
        trancar(&self.falhas).get(nome).cloned()
    }

    fn guardar(&self, nome: &str, banco: Banco) {
        self.abertos
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(nome.into(), Arc::new(banco));
        trancar(&self.falhas).remove(nome);
    }

    /// As portas de um banco: as rotas gRPC e HTTP que só conhecem o motor dele.
    fn servir(
        self: &Arc<Self>,
        nome: &str,
        engine: Arc<Engine>,
        sentinel: Option<Arc<modulos::SentinelRuntime>>,
        config: &HeraclitusConfig,
    ) -> Result<Banco, HeraclitusError> {
        let autenticador = Arc::new(self.autenticador.do_banco(nome));
        let servico = grpc::Service::new_with_sentinel(engine.clone(), sentinel.clone())
            .com_autenticador(autenticador.clone())
            .com_bancos(Arc::downgrade(self));
        let entrar = autenticador.clone();
        #[allow(clippy::result_large_err)]
        let svc = tonic::service::interceptor::InterceptedService::new(
            HeraclitusServer::new(servico)
                .max_decoding_message_size(grpc::MAX_REQUEST_BYTES)
                .max_encoding_message_size(MAX_MSG),
            move |req| entrar.authenticate(req),
        );
        // Por fora da autenticação: vê tanto a credencial inválida como a que não tem
        // papel para o método.
        let svc = recusas::ComRecusas::new(
            svc,
            engine.clone(),
            autenticador.clone(),
            engine.limites().clone(),
            "gRPC",
        );
        let host_local = config
            .rest_addr
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| a.ip().is_loopback());
        let rotas = rest::router_com_bind(
            engine.clone(),
            sentinel,
            config.rest_basic_auth.clone(),
            config.rest_cors_origins.clone(),
            config.rest_allow_erasure,
            Some(autenticador.clone()),
            host_local,
            Arc::downgrade(self),
        );
        // Por esta ordem: de duas, o axum fica com a resposta às rotas que não existem da
        // segunda, e só a de `rotas` confere a credencial.
        let rotas = painel::documentacao().merge(rotas);
        let rotas = if config.panel {
            painel::rotas(config.fuso()?.0).merge(rotas)
        } else {
            rotas
        };
        // As páginas juntam-se depois do router: também passam pela conferência.
        let rotas = rest::proteger_host_origin(rotas, host_local, &config.rest_cors_origins);
        Ok(Banco {
            engine,
            autenticador,
            // Um serviço do tonic está sempre pronto: não há `poll_ready` a fazer.
            rpc: Arc::new(move |req| svc.clone().call(req)),
            rest: rotas,
            tarefas: Mutex::default(),
            #[cfg(feature = "replication")]
            cluster: Mutex::default(),
        })
    }

    /// O banco de um pedido, pelo cabeçalho ou pela credencial.
    fn escolher(&self, cabecalhos: &http::HeaderMap) -> Result<Arc<Banco>, Sem> {
        let segredo = rest::segredo(cabecalhos);
        let pedido = cabecalhos
            .get(CABECALHO)
            .or_else(|| cabecalhos.get(CABECALHO_X))
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|n| !n.is_empty());
        let nome = match pedido {
            Some(n) => n.to_string(),
            None => self
                .autenticador
                .resolver(segredo.as_deref())
                .map_or(BANCO_PRINCIPAL.into(), |p| p.banco_por_omissao().into()),
        };
        if let Some(b) = self.aberto(&nome) {
            return Ok(b);
        }
        // Quem não pode entrar nele não fica a saber se existe.
        let pode = self
            .autenticador
            .do_banco(&nome)
            .resolver(segredo.as_deref())
            .is_some();
        if !pode {
            return Err(Sem::Credencial(nome));
        }
        let registo = self.principal.registo().unwrap_or_default();
        Err(match registo.bancos.get(&nome) {
            None => Sem::Existe(format!("não há nenhum banco chamado '{nome}'")),
            Some(b) if b.suspended => Sem::Pronto(format!("o banco '{nome}' está suspenso")),
            Some(_) => Sem::Pronto(match self.falha(&nome) {
                Some(f) => format!("o banco '{nome}' não abriu: {f}"),
                None => format!("o banco '{nome}' ainda está a abrir"),
            }),
        })
    }

    /// Põe os bancos abertos e as credenciais como o registo manda.
    pub async fn reconciliar(self: &Arc<Self>) -> Result<(), HeraclitusError> {
        let _vez = self.vez.lock().await;
        let principal = self.principal.clone();
        let registo = tokio::task::spawn_blocking(move || principal.registo())
            .await
            .map_err(|e| HeraclitusError::StorageEngine(e.to_string()))??;
        if let Err(e) = self.autenticador.utilizadores(&registo.credenciais()) {
            tracing::error!(error = %e, "os usuários do registro não entraram em vigor");
        }
        let activo = |nome: &str| registo.bancos.get(nome).is_some_and(|b| !b.suspended);
        for (nome, _) in self.abertos() {
            if nome != BANCO_PRINCIPAL && !activo(&nome) {
                self.fechar(&nome).await;
            }
        }
        trancar(&self.falhas).retain(|nome, _| activo(nome));
        self.abrir_os_que_faltam(&registo).await;
        Ok(())
    }

    async fn abrir_os_que_faltam(self: &Arc<Self>, registo: &Registo) {
        // Cada arranque relê a cauda de um log: uns poucos ao mesmo tempo.
        let vagas = Arc::new(tokio::sync::Semaphore::new(4));
        let mut a_abrir = tokio::task::JoinSet::new();
        for b in registo.bancos.values().filter(|b| !b.suspended) {
            if self.aberto(&b.name).is_some() {
                continue;
            }
            let (bancos, vagas, nome) = (self.clone(), vagas.clone(), b.name.clone());
            a_abrir.spawn(async move {
                let _vaga = vagas.acquire().await;
                match bancos.abrir(&nome).await {
                    Ok(banco) => {
                        tracing::info!(banco = %nome, "banco aberto");
                        bancos.guardar(&nome, banco);
                    }
                    Err(e) => {
                        tracing::error!(banco = %nome, error = %e, "o banco não abriu");
                        trancar(&bancos.falhas).insert(nome, e.to_string());
                    }
                }
            });
        }
        while a_abrir.join_next().await.is_some() {}
    }

    async fn abrir(self: &Arc<Self>, nome: &str) -> Result<Banco, HeraclitusError> {
        let config = self.config.do_banco(nome);
        let cfg = config.clone();
        let engine = tokio::task::spawn_blocking(move || Engine::open(&cfg))
            .await
            .map_err(|e| HeraclitusError::StorageEngine(e.to_string()))??;
        let engine = Arc::new(engine);
        #[cfg(feature = "replication")]
        let cluster = match &self.no {
            Some(no) => {
                let (handle, grupo) = no.entrar(nome, &engine, &config.data_dir).await?;
                engine.set_replication(handle);
                Some(grupo)
            }
            None => None,
        };
        let tarefas = tarefas::lancar(&engine, &config, None, &Boot::silent()).await?;
        let banco = self.servir(nome, engine, None, &config)?;
        *trancar(&banco.tarefas) = Some(tarefas);
        #[cfg(feature = "replication")]
        {
            *trancar(&banco.cluster) = cluster;
        }
        Ok(banco)
    }

    /// Tira o banco do ar. Os pedidos que já lá estão acabam; o motor fecha com o
    /// último.
    async fn fechar(&self, nome: &str) {
        let banco = self
            .abertos
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(nome);
        let Some(banco) = banco else { return };
        banco.autenticador.fechar();
        let tarefas = trancar(&banco.tarefas).take();
        if let Some(t) = tarefas {
            t.parar().await;
        }
        #[cfg(feature = "replication")]
        {
            let grupo = trancar(&banco.cluster).take();
            if let Some(g) = grupo {
                g.sair().await;
            }
        }
        let engine = banco.engine.clone();
        drop(banco);
        let _ = tokio::task::spawn_blocking(move || {
            if let Err(e) = engine.checkpoint_views() {
                tracing::warn!(error = %e, "checkpoint das views ao fechar o banco falhou");
            }
        })
        .await;
        tracing::info!(banco = %nome, "banco fechado");
    }

    /// O servidor vai parar: as subscrições acabam, ou a paragem ficava à espera de
    /// quem as tem abertas.
    pub(crate) fn despedir(&self) {
        for (_, b) in self.abertos() {
            b.autenticador.fechar();
        }
    }

    /// Fecha todos menos o principal, que é de quem o abriu.
    pub async fn fechar_todos(&self) {
        let _vez = self.vez.lock().await;
        for (nome, _) in self.abertos() {
            if nome != BANCO_PRINCIPAL {
                self.fechar(&nome).await;
            }
        }
    }

    /// Segue o registo enquanto o servidor correr. Um banco que não abriu volta a
    /// tentar-se: pode estar só à espera de que o último pedido o largue.
    pub(crate) fn seguir_o_registo(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let bancos = Arc::downgrade(self);
        let mut mudou = self.principal.registo_mudou();
        tokio::spawn(async move {
            loop {
                mudou.mark_unchanged();
                let Some(b) = Weak::upgrade(&bancos) else {
                    return;
                };
                if let Err(e) = b.reconciliar().await {
                    tracing::error!(error = %e, "não se conseguiu ler o registro de bancos");
                }
                let falta = !trancar(&b.falhas).is_empty();
                drop(b);
                let esperar = Duration::from_secs(if falta { 2 } else { 60 });
                if let Ok(Err(_)) = tokio::time::timeout(esperar, mudou.changed()).await {
                    return;
                }
            }
        })
    }

    async fn recusar(&self, nome: &str, req: http::Request<Body>) -> http::Response<Body> {
        let metadados = tonic::metadata::MetadataMap::from_headers(req.headers().clone());
        let pedido = tonic::Request::from_parts(metadados, Default::default(), ());
        let status = match self.autenticador.do_banco(nome).authenticate(pedido) {
            Err(s) => s,
            Ok(_) => Status::unavailable(format!("o banco '{nome}' ainda está a abrir")),
        };
        let segredo = rest::segredo(req.headers());
        let recusa = recusas::Recusa {
            superficie: "gRPC",
            operacao: req
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .into(),
            principal: self
                .autenticador
                .resolver(segredo.as_deref())
                .map(|p| p.name),
            origem: recusas::origem(req.extensions()),
            limite: false,
        };
        recusas::registar(&self.principal, recusa).await;
        status.into_http()
    }

    /// As medidas do servidor que `quem` pode ver.
    pub(crate) fn medidas(&self, quem: &crate::auth::Principal) -> String {
        crate::medidas::do_servidor(self, &self.medidas, quem)
    }

    #[cfg(feature = "replication")]
    pub(crate) fn medidas_do_cluster(&self, nome: &str, para: &mut String) {
        if nome == BANCO_PRINCIPAL {
            if let Some(no) = &self.no {
                no.medidas(nome, para);
            }
        } else if let Some(b) = self.aberto(nome) {
            if let Some(c) = trancar(&b.cluster).as_ref() {
                c.medidas(para);
            }
        }
    }

    /// As rotas HTTP de todos os bancos.
    pub(crate) fn rotas(self: &Arc<Self>) -> axum::Router {
        let bancos = self.clone();
        axum::Router::new().fallback(move |req: axum::extract::Request| {
            let bancos = bancos.clone();
            async move {
                let (operacao, desde) = (medidas::http(req.uri().path()), Instant::now());
                let r = bancos.responder(req).await;
                let como = medidas::do_http(r.status());
                bancos.medidas.contar(operacao, desde, como);
                r
            }
        })
    }

    async fn responder(&self, req: axum::extract::Request) -> axum::response::Response {
        use axum::http::StatusCode;
        let (codigo, texto) = match self.escolher(req.headers()) {
            Ok(b) => {
                let Ok(r) = b.rest.clone().call(req).await;
                return r;
            }
            Err(Sem::Credencial(_)) => {
                let recusa = rest::recusa_rest(&req, None);
                recusas::registar(&self.principal, recusa).await;
                return rest::sem_credencial();
            }
            Err(Sem::Existe(m)) => (StatusCode::NOT_FOUND, m),
            Err(Sem::Pronto(m)) => (StatusCode::SERVICE_UNAVAILABLE, m),
        };
        rest::recusado(codigo, &texto)
    }
}

/// O serviço gRPC de todos os bancos.
#[derive(Clone)]
pub struct PorBanco(pub Arc<Bancos>);

impl tonic::server::NamedService for PorBanco {
    const NAME: &'static str =
        <HeraclitusServer<grpc::Service> as tonic::server::NamedService>::NAME;
}

impl Service<http::Request<Body>> for PorBanco {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let bancos = self.0.clone();
        let (operacao, desde) = (medidas::grpc(req.uri().path()), Instant::now());
        let resposta: Self::Future = match bancos.escolher(req.headers()) {
            Ok(b) => (b.rpc)(req),
            // A mesma resposta de um banco que existe e em que não se entra.
            Err(Sem::Credencial(nome)) => {
                let bancos = bancos.clone();
                Box::pin(async move { Ok(bancos.recusar(&nome, req).await) })
            }
            Err(Sem::Existe(m)) => Box::pin(async { Ok(Status::not_found(m).into_http()) }),
            Err(Sem::Pronto(m)) => Box::pin(async { Ok(Status::unavailable(m).into_http()) }),
        };
        Box::pin(async move {
            let r = resposta.await?;
            let como = medidas::do_grpc(&r);
            bancos.medidas.contar(operacao, desde, como);
            Ok(r)
        })
    }
}
