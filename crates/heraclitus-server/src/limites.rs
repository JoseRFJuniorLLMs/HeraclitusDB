//! Limites por cliente: ligações, pedidos ao mesmo tempo e pedidos por segundo.
//!
//! Um cliente com um laço mal feito parava os outros todos. Cada credencial tem a
//! sua conta, a mesma no gRPC e no REST; quem não apresenta uma credencial válida
//! é contado pelo endereço. Passar do limite devolve `RESOURCE_EXHAUSTED` (gRPC)
//! ou 429 (REST), diz qual foi e quando tentar de novo, e fica registado no log
//! como as outras recusas.

use heraclitus_core::config::ClientLimits;
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_stream::{Stream, StreamExt};
use tonic::transport::server::{Connected, TcpConnectInfo};

/// Contas de quem se guarda memória. Uma conta parada não diz nada, e deita-se
/// fora quando isto enche.
const MAX_CONTAS: usize = 10_000;

#[derive(Debug)]
struct Conta {
    em_curso: u32,
    fichas: f64,
    ultimo: Instant,
}

#[derive(Debug, Default)]
struct Ligacoes {
    total: u32,
    por_ip: HashMap<IpAddr, u32>,
}

#[derive(Debug)]
pub struct Limites {
    config: ClientLimits,
    contas: Mutex<HashMap<String, Conta>>,
    ligacoes: Mutex<Ligacoes>,
    recusados: AtomicU64,
    ligacoes_recusadas: AtomicU64,
}

/// Porque é que um pedido não entrou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excesso {
    pub mensagem: String,
    pub esperar: Duration,
}

impl Excesso {
    /// Segundos inteiros, para o cabeçalho `Retry-After`.
    pub fn segundos(&self) -> u64 {
        self.esperar.as_secs() + u64::from(self.esperar.subsec_nanos() > 0)
    }
}

/// O lugar de um pedido em curso. Larga-se quando a resposta acaba.
#[derive(Debug)]
pub struct Vaga {
    limites: Arc<Limites>,
    cliente: String,
}

impl Drop for Vaga {
    fn drop(&mut self) {
        let mut contas = self.limites.contas();
        if let Some(c) = contas.get_mut(&self.cliente) {
            c.em_curso = c.em_curso.saturating_sub(1);
        }
    }
}

impl Limites {
    pub fn novos(config: ClientLimits) -> Arc<Self> {
        Arc::new(Self {
            config,
            contas: Default::default(),
            ligacoes: Default::default(),
            recusados: AtomicU64::new(0),
            ligacoes_recusadas: AtomicU64::new(0),
        })
    }

    fn contas(&self) -> std::sync::MutexGuard<'_, HashMap<String, Conta>> {
        self.contas.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Quantos pedidos se podem fazer de seguida antes de o ritmo contar.
    fn rajada(&self) -> f64 {
        match self.config.burst {
            0 => f64::from(self.config.requests_per_second) * 2.0,
            b => f64::from(b),
        }
        .max(1.0)
    }

    /// Entra um pedido de `cliente`, ou diz-se porque não.
    pub fn entrar(self: &Arc<Self>, cliente: &str) -> Result<Vaga, Excesso> {
        self.entrar_em(cliente, Instant::now())
    }

    fn entrar_em(self: &Arc<Self>, cliente: &str, agora: Instant) -> Result<Vaga, Excesso> {
        let (max, ritmo) = (self.config.max_in_flight, self.config.requests_per_second);
        let mut contas = self.contas();
        if contas.len() >= MAX_CONTAS && !contas.contains_key(cliente) {
            // Um minuto parada chega para o balde estar cheio outra vez.
            contas.retain(|_, c| {
                c.em_curso > 0 || agora.saturating_duration_since(c.ultimo).as_secs() < 60
            });
        }
        let c = contas.entry(cliente.to_owned()).or_insert(Conta {
            em_curso: 0,
            fichas: self.rajada(),
            ultimo: agora,
        });
        let excesso = |mensagem, esperar| {
            self.recusados.fetch_add(1, Ordering::Relaxed);
            Err(Excesso { mensagem, esperar })
        };
        if max > 0 && c.em_curso >= max {
            return excesso(
                format!("'{cliente}' já tem {max} pedidos em curso, que é o limite"),
                Duration::from_millis(100),
            );
        }
        if ritmo > 0 {
            let passou = agora.saturating_duration_since(c.ultimo).as_secs_f64();
            c.fichas = (c.fichas + passou * f64::from(ritmo)).min(self.rajada());
            c.ultimo = agora;
            if c.fichas < 1.0 {
                let falta = (1.0 - c.fichas) / f64::from(ritmo);
                return excesso(
                    format!("'{cliente}' passou de {ritmo} pedidos por segundo, que é o limite"),
                    Duration::from_secs_f64(falta),
                );
            }
            c.fichas -= 1.0;
        }
        c.ultimo = agora;
        c.em_curso += 1;
        Ok(Vaga {
            limites: self.clone(),
            cliente: cliente.to_owned(),
        })
    }

    /// Abre-se uma ligação de `ip`, se couber.
    pub fn ligar(self: &Arc<Self>, ip: IpAddr) -> Option<Ligada> {
        // Um IPv4 dentro de um IPv6 é o mesmo cliente.
        let ip = ip.to_canonical();
        let mut l = self.ligacoes.lock().unwrap_or_else(|e| e.into_inner());
        let dele = l.por_ip.get(&ip).copied().unwrap_or(0);
        let cheio = |max: u32, n: u32| max > 0 && n >= max;
        if cheio(self.config.max_connections, l.total)
            || cheio(self.config.max_connections_per_ip, dele)
        {
            self.ligacoes_recusadas.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%ip, total = l.total, dele, "ligação recusada: limite de ligações");
            return None;
        }
        l.total += 1;
        *l.por_ip.entry(ip).or_default() += 1;
        Some(Ligada {
            limites: self.clone(),
            ip,
        })
    }

    pub fn prometheus(&self) -> String {
        let em_curso: u32 = self.contas().values().map(|c| c.em_curso).sum();
        let ligacoes = self
            .ligacoes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total;
        format!(
            "heraclitus_connections {ligacoes}\n\
             heraclitus_connections_rejected_total {}\n\
             heraclitus_requests_in_flight {em_curso}\n\
             heraclitus_requests_limited_total {}\n",
            self.ligacoes_recusadas.load(Ordering::Relaxed),
            self.recusados.load(Ordering::Relaxed),
        )
    }
}

/// Uma ligação aberta. Larga-se quando fecha.
#[derive(Debug)]
pub struct Ligada {
    limites: Arc<Limites>,
    ip: IpAddr,
}

impl Drop for Ligada {
    fn drop(&mut self) {
        let mut l = self
            .limites
            .ligacoes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        l.total = l.total.saturating_sub(1);
        if let Some(n) = l.por_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                l.por_ip.remove(&self.ip);
            }
        }
    }
}

/// O corpo de uma resposta que segura a [`Vaga`] até ao último byte: um
/// `subscribe` aberto conta enquanto estiver aberto.
pub struct ComVaga<B> {
    pub corpo: B,
    pub _vaga: Vaga,
}

impl<B: tonic::codegen::Body + Unpin> tonic::codegen::Body for ComVaga<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<B::Data>, B::Error>>> {
        Pin::new(&mut self.corpo).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.corpo.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.corpo.size_hint()
    }
}

/// Um socket aceite, que conta enquanto estiver aberto.
pub struct Socket {
    tcp: TcpStream,
    _ligada: Ligada,
}

impl Connected for Socket {
    type ConnectInfo = TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.tcp.connect_info()
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// Fecha à entrada as ligações que passam do limite.
pub fn limitar(
    limites: Arc<Limites>,
    entrada: impl Stream<Item = std::io::Result<TcpStream>>,
) -> impl Stream<Item = std::io::Result<Socket>> {
    entrada.filter_map(move |s| match s {
        Err(e) => Some(Err(e)),
        Ok(tcp) => {
            let ip = tcp.peer_addr().ok()?.ip();
            let _ligada = limites.ligar(ip)?;
            Some(Ok(Socket { tcp, _ligada }))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn com(max_in_flight: u32, requests_per_second: u32, burst: u32) -> Arc<Limites> {
        Limites::novos(ClientLimits {
            max_in_flight,
            requests_per_second,
            burst,
            ..Default::default()
        })
    }

    #[test]
    fn em_curso_por_cliente_e_larga_se_ao_acabar() {
        let l = com(2, 0, 0);
        let a = l.entrar("a").unwrap();
        let _b = l.entrar("a").unwrap();
        let e = l.entrar("a").unwrap_err();
        assert!(e.mensagem.contains("2 pedidos em curso"), "{}", e.mensagem);
        // Os outros não pagam por ele.
        let _c = l.entrar("b").unwrap();
        drop(a);
        let _d = l.entrar("a").unwrap();
        assert!(l.entrar("a").is_err());
        assert!(l
            .prometheus()
            .contains("heraclitus_requests_limited_total 2"));
        assert!(l.prometheus().contains("heraclitus_requests_in_flight 3"));
    }

    #[test]
    fn ritmo_com_rajada_e_quanto_esperar() {
        let l = com(0, 10, 5);
        let t0 = Instant::now();
        for _ in 0..5 {
            l.entrar_em("a", t0).unwrap();
        }
        let e = l.entrar_em("a", t0).unwrap_err();
        assert!(e.esperar > Duration::from_millis(90) && e.esperar <= Duration::from_millis(100));
        assert_eq!(e.segundos(), 1);
        l.entrar_em("a", t0 + e.esperar + Duration::from_millis(1))
            .unwrap();
        // A longo prazo passam dez por segundo.
        let n = (0..10_000)
            .filter(|i| {
                l.entrar_em("a", t0 + Duration::from_millis(1000 + i))
                    .is_ok()
            })
            .count();
        assert!((99..=107).contains(&n), "{n}");
    }

    #[test]
    fn ligacoes_no_total_e_por_endereco() {
        let l = Limites::novos(ClientLimits {
            max_connections: 3,
            max_connections_per_ip: 2,
            ..Default::default()
        });
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let a = l.ligar(ip("10.0.0.1")).unwrap();
        let _b = l.ligar(ip("::ffff:10.0.0.1")).unwrap();
        assert!(l.ligar(ip("10.0.0.1")).is_none());
        let _c = l.ligar(ip("10.0.0.2")).unwrap();
        assert!(l.ligar(ip("10.0.0.3")).is_none());
        drop(a);
        assert!(l.ligar(ip("10.0.0.3")).is_some());
        assert!(l.prometheus().contains("connections_rejected_total 2"));
    }

    #[test]
    fn as_contas_nao_crescem_sem_fim() {
        let l = com(1, 0, 0);
        let t0 = Instant::now();
        let _fica = l.entrar_em("fica", t0).unwrap();
        for i in 0..3 * MAX_CONTAS as u64 {
            l.entrar_em(&i.to_string(), t0 + Duration::from_millis(i * 100))
                .unwrap();
        }
        assert!(l.contas().len() <= MAX_CONTAS);
        assert!(l.entrar("fica").is_err());
    }
}
