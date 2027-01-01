//! Registo das recusas: quem tentou o quê e foi impedido.
//!
//! Um pedido recusado por falta de credencial ou de papel não deixava rasto
//! nenhum na base, que é o que se procura depois de um incidente. Cada recusa
//! passa a ser um evento `AuditDenied` no log.
//!
//! O log é imutável e qualquer um que alcance o porto consegue ser recusado:
//! registar todas sem limite era deixar um desconhecido encher o disco. Por isso
//! há dois baldes, um para quem apresentou uma credencial válida e outro para
//! quem não apresentou nenhuma, e o que passa do limite é CONTADO e gravado no
//! evento seguinte (`suppressed`), nunca perdido em silêncio.

use crate::auth::Authenticator;
use crate::engine::Engine;
use crate::limites::{ComVaga, Limites};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;
use tonic::body::Body;
use tonic::codegen::{http, BoxFuture, Service};
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};

/// O que se sabe de um pedido recusado. Nunca leva o segredo apresentado.
#[derive(Debug, Clone)]
pub struct Recusa {
    pub superficie: &'static str,
    pub operacao: String,
    /// `None`: a credencial faltava ou não era válida.
    pub principal: Option<String>,
    pub origem: Option<String>,
    /// Foi por passar de um limite, e não por falta de permissão.
    pub limite: bool,
}

const RAJADA: f64 = 50.0;
const POR_SEGUNDO: f64 = 2.0;

#[derive(Debug)]
struct Balde {
    fichas: f64,
    ultimo: Instant,
    suprimidas: u64,
}

impl Balde {
    fn novo() -> Self {
        Self {
            fichas: RAJADA,
            ultimo: Instant::now(),
            suprimidas: 0,
        }
    }

    /// `Some(suprimidas)` se esta recusa se grava.
    fn admitir(&mut self, agora: Instant) -> Option<u64> {
        let decorrido = agora.saturating_duration_since(self.ultimo).as_secs_f64();
        self.ultimo = agora;
        self.fichas = (self.fichas + decorrido * POR_SEGUNDO).min(RAJADA);
        if self.fichas < 1.0 {
            self.suprimidas += 1;
            return None;
        }
        self.fichas -= 1.0;
        Some(std::mem::take(&mut self.suprimidas))
    }
}

#[derive(Debug)]
pub struct LimiteDeRecusas {
    com_credencial: Mutex<Balde>,
    sem_credencial: Mutex<Balde>,
}

impl Default for LimiteDeRecusas {
    fn default() -> Self {
        Self {
            com_credencial: Mutex::new(Balde::novo()),
            sem_credencial: Mutex::new(Balde::novo()),
        }
    }
}

impl LimiteDeRecusas {
    fn balde(&self, r: &Recusa) -> std::sync::MutexGuard<'_, Balde> {
        if r.principal.is_some() {
            &self.com_credencial
        } else {
            &self.sem_credencial
        }
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    }

    pub fn admitir(&self, r: &Recusa) -> Option<u64> {
        self.balde(r).admitir(Instant::now())
    }

    /// Repõe a contagem quando a gravação falhou, para a próxima a levar.
    pub fn devolver(&self, r: &Recusa, suprimidas: u64) {
        self.balde(r).suprimidas += suprimidas + 1;
    }
}

/// Grava a recusa antes de a resposta sair. O append bloqueia (fsync), por isso
/// corre fora do reactor.
pub async fn registar(engine: &Arc<Engine>, recusa: Recusa) {
    let Some(suprimidas) = engine.limite_de_recusas().admitir(&recusa) else {
        return;
    };
    let engine = engine.clone();
    let _ = tokio::task::spawn_blocking(move || engine.audit_denied(&recusa, suprimidas)).await;
}

/// Envolve um serviço gRPC e regista as respostas `PERMISSION_DENIED` e
/// `UNAUTHENTICATED`. Olhar para a resposta, e não para cada verificação, é o
/// que garante que uma rota nova não se esquece de registar.
#[derive(Clone)]
pub struct ComRecusas<S> {
    inner: S,
    engine: Arc<Engine>,
    autenticador: Arc<Authenticator>,
    limites: Arc<Limites>,
    superficie: &'static str,
}

impl<S> ComRecusas<S> {
    pub fn new(
        inner: S,
        engine: Arc<Engine>,
        autenticador: Arc<Authenticator>,
        limites: Arc<Limites>,
        superficie: &'static str,
    ) -> Self {
        Self {
            inner,
            engine,
            autenticador,
            limites,
            superficie,
        }
    }
}

impl<S: tonic::server::NamedService> tonic::server::NamedService for ComRecusas<S> {
    const NAME: &'static str = S::NAME;
}

impl<S, B> Service<http::Request<Body>> for ComRecusas<S>
where
    S: Service<http::Request<Body>, Response = http::Response<B>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: tonic::codegen::Body<Data = tonic::codegen::Bytes, Error = tonic::Status>
        + Unpin
        + Send
        + 'static,
{
    type Response = http::Response<Body>;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let operacao = req
            .uri()
            .path()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let credencial = req.headers().get(http::header::AUTHORIZATION).cloned();
        let origem = origem(req.extensions());
        let engine = self.engine.clone();
        let superficie = self.superficie;
        let principal = credencial
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|_| self.autenticador.is_required())
            .and_then(|t| self.autenticador.resolver(Some(t)))
            .map(|p| p.name);
        let vaga = match self.limites.entrar(&cliente(&principal, &origem)) {
            Ok(vaga) => vaga,
            Err(e) => {
                return Box::pin(async move {
                    let recusa = Recusa {
                        superficie,
                        operacao,
                        principal,
                        origem,
                        limite: true,
                    };
                    registar(&engine, recusa).await;
                    let ms = e.esperar.as_millis();
                    let texto = format!("{}; tente de novo daqui a {ms} ms", e.mensagem);
                    let mut s = tonic::Status::resource_exhausted(texto);
                    if let Ok(v) = ms.to_string().parse() {
                        s.metadata_mut().insert("retry-after-ms", v);
                    }
                    Ok(s.into_http())
                })
            }
        };
        // O serviço só corre depois da vez, e é o que ficou pronto no `poll_ready`.
        let inner = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, inner);
        Box::pin(async move {
            vaga.vez().await;
            let resposta = inner.call(req).await?;
            if recusada(resposta.headers()) {
                registar(
                    &engine,
                    Recusa {
                        superficie,
                        operacao,
                        principal,
                        origem,
                        limite: false,
                    },
                )
                .await;
            }
            Ok(resposta.map(|corpo| Body::new(ComVaga { corpo, _vaga: vaga })))
        })
    }
}

/// Em que conta entra um pedido.
pub fn cliente(principal: &Option<String>, origem: &Option<String>) -> String {
    match (principal, origem) {
        (Some(p), _) => p.clone(),
        (None, Some(ip)) => format!("endereço {ip}"),
        (None, None) => "desconhecido".into(),
    }
}

fn recusada(cabecalhos: &http::HeaderMap) -> bool {
    use tonic::Code;
    matches!(
        cabecalhos
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i32>().ok())
            .map(Code::from),
        Some(Code::PermissionDenied | Code::Unauthenticated)
    )
}

pub(crate) fn origem(ext: &http::Extensions) -> Option<String> {
    ext.get::<TlsConnectInfo<TcpConnectInfo>>()
        .map(TlsConnectInfo::get_ref)
        .or_else(|| ext.get::<TcpConnectInfo>())
        .and_then(TcpConnectInfo::remote_addr)
        .map(|a| a.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn o_que_passa_do_limite_e_contado_e_nao_perdido() {
        let mut b = Balde::novo();
        let t0 = b.ultimo;
        let gravadas = (0..1_000).filter(|_| b.admitir(t0).is_some()).count();
        assert_eq!(gravadas, RAJADA as usize);
        // Um segundo depois volta a gravar, e diz quantas ficaram de fora.
        let suprimidas = b.admitir(t0 + Duration::from_secs(1));
        assert_eq!(suprimidas, Some(1_000 - RAJADA as u64));
        assert_eq!(b.admitir(t0 + Duration::from_secs(1)), Some(0));
    }
}
