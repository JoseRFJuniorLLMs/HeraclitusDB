//! As medidas do servidor, no formato do Prometheus: os pedidos, os bancos, o disco e
//! as réplicas. As de cada motor estão no `Engine::prometheus_metrics`.

use crate::auth::Principal;
use crate::bancos::Bancos;
use heraclitus_core::config::{BANCO_PRINCIPAL, TODOS_OS_BANCOS};
use heraclitus_core::AccessRole;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tonic::codegen::http;

/// O que se conta à parte. O resto junta-se em `other`: o nome vem de quem pede, e um
/// nome inventado por pedido enchia a memória do servidor e a do Prometheus.
const GRPC: [&str; 13] = [
    "Append",
    "AppendBatch",
    "Query",
    "Prove",
    "SignedState",
    "Recall",
    "Subscribe",
    "Snapshot",
    "Admin",
    "PutPart",
    "ListParts",
    "CompleteFile",
    "ReadFile",
];
const HTTP: [&str; 6] = [
    "/v1/events",
    "/v1/query",
    "/v1/prove",
    "/v1/state",
    "/v1/files",
    "/v1/admin",
];
const OPERACOES: usize = GRPC.len() + HTTP.len() + 2;
const RESULTADOS: [&str; 3] = ["ok", "refused", "failed"];
/// Os limites dos intervalos, em segundos.
const LIMITES: [f64; 11] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.1, 0.25, 1.0, 5.0, 30.0,
];

#[derive(Default)]
struct Serie {
    resultados: [AtomicU64; RESULTADOS.len()],
    intervalos: [AtomicU64; LIMITES.len()],
    microssegundos: AtomicU64,
}

pub struct Medidas {
    arranque: SystemTime,
    series: [Serie; OPERACOES],
}

impl Default for Medidas {
    fn default() -> Self {
        Self {
            arranque: SystemTime::now(),
            series: std::array::from_fn(|_| Serie::default()),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Resultado {
    Certo,
    /// A culpa é do pedido: credencial, condição, forma.
    Recusado,
    Falhou,
}

/// O índice da operação de um caminho gRPC (`/heraclitus.v1.Heraclitus/Append`).
pub fn grpc(caminho: &str) -> usize {
    let nome = caminho.rsplit('/').next().unwrap_or_default();
    GRPC.iter().position(|o| *o == nome).unwrap_or(GRPC.len())
}

pub fn http(caminho: &str) -> usize {
    let i = HTTP.iter().position(|o| {
        caminho
            .strip_prefix(o)
            .is_some_and(|r| r.is_empty() || r.starts_with('/'))
    });
    GRPC.len() + 1 + i.unwrap_or(HTTP.len())
}

fn nome(i: usize) -> (&'static str, &'static str) {
    if i <= GRPC.len() {
        ("grpc", GRPC.get(i).unwrap_or(&"other"))
    } else {
        ("http", HTTP.get(i - GRPC.len() - 1).unwrap_or(&"other"))
    }
}

pub fn do_http(estado: http::StatusCode) -> Resultado {
    match estado.as_u16() {
        0..=399 => Resultado::Certo,
        400..=499 => Resultado::Recusado,
        _ => Resultado::Falhou,
    }
}

/// O estado gRPC está nos cabeçalhos quando não há corpo, que é sempre o caso de uma recusa.
pub fn do_grpc<T>(r: &http::Response<T>) -> Resultado {
    use tonic::Code::*;
    match tonic::Status::from_header_map(r.headers()).map(|s| s.code()) {
        None | Some(Ok) => Resultado::Certo,
        Some(Unknown | DeadlineExceeded | Internal | Unavailable | DataLoss) => Resultado::Falhou,
        Some(_) => Resultado::Recusado,
    }
}

impl Medidas {
    pub fn contar(&self, operacao: usize, desde: Instant, r: Resultado) {
        let s = &self.series[operacao];
        let demorou = desde.elapsed();
        s.resultados[r as usize].fetch_add(1, Relaxed);
        s.microssegundos
            .fetch_add(demorou.as_micros() as u64, Relaxed);
        let intervalo = LIMITES
            .iter()
            .position(|l| demorou <= Duration::from_secs_f64(*l));
        if let Some(i) = intervalo {
            s.intervalos[i].fetch_add(1, Relaxed);
        }
    }

    fn pedidos(&self, para: &mut String) {
        let em_uso = || {
            self.series
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        nome(i),
                        s,
                        s.resultados.iter().map(|r| r.load(Relaxed)).sum(),
                    )
                })
                .filter(|(_, _, n): &(_, _, u64)| *n > 0)
        };
        *para += "# TYPE heraclitus_requests_total counter\n";
        for ((porta, op), s, _) in em_uso() {
            for (r, n) in RESULTADOS.iter().zip(&s.resultados) {
                let _ = writeln!(
                    para,
                    "heraclitus_requests_total{{port=\"{porta}\",operation=\"{op}\",result=\"{r}\"}} {}",
                    n.load(Relaxed)
                );
            }
        }
        *para += "# TYPE heraclitus_request_duration_seconds histogram\n";
        for ((porta, op), s, total) in em_uso() {
            let de = format!("port=\"{porta}\",operation=\"{op}\"");
            let mut ate = 0;
            for (l, n) in LIMITES.iter().zip(&s.intervalos) {
                ate += n.load(Relaxed);
                let _ = writeln!(
                    para,
                    "heraclitus_request_duration_seconds_bucket{{{de},le=\"{l}\"}} {ate}"
                );
            }
            let _ = write!(
                para,
                "heraclitus_request_duration_seconds_bucket{{{de},le=\"+Inf\"}} {total}\n\
                 heraclitus_request_duration_seconds_sum{{{de}}} {}\n\
                 heraclitus_request_duration_seconds_count{{{de}}} {total}\n",
                s.microssegundos.load(Relaxed) as f64 / 1e6
            );
        }
    }
}

/// Põe `database="..."` em cada linha das medidas de um motor.
fn com_banco(texto: &str, banco: &str, para: &mut String) {
    for linha in texto.lines().filter(|l| !l.starts_with('#')) {
        let Some((serie, valor)) = linha.rsplit_once(' ') else {
            continue;
        };
        let _ = match serie.split_once('{') {
            Some((n, resto)) => {
                writeln!(para, "{n}{{database=\"{banco}\",{resto} {valor}")
            }
            None => writeln!(para, "{serie}{{database=\"{banco}\"}} {valor}"),
        };
    }
}

/// As medidas do servidor e dos bancos. Dos que não são o principal, só quem entra em
/// todos vê alguma coisa.
pub fn do_servidor(bancos: &Bancos, medidas: &Medidas, quem: &Principal) -> String {
    let mut t = String::new();
    let arranque = medidas.arranque.duration_since(UNIX_EPOCH);
    let _ = write!(
        t,
        "# TYPE heraclitus_info gauge\nheraclitus_info{{version=\"{}\"}} 1\n\
         # TYPE heraclitus_start_time_seconds gauge\nheraclitus_start_time_seconds {}\n",
        env!("CARGO_PKG_VERSION"),
        arranque.map_or(0, |d| d.as_secs())
    );
    #[cfg(unix)]
    if let Ok(d) = rustix::fs::statvfs(bancos.principal().log.dir()) {
        let _ = write!(
            t,
            "# TYPE heraclitus_disk_free_bytes gauge\nheraclitus_disk_free_bytes {}\n\
             # TYPE heraclitus_disk_size_bytes gauge\nheraclitus_disk_size_bytes {}\n",
            d.f_bavail * d.f_frsize,
            d.f_blocks * d.f_frsize
        );
    }
    medidas.pedidos(&mut t);
    let todos =
        quem.allows(AccessRole::Admin) || quem.databases.iter().any(|b| b == TODOS_OS_BANCOS);
    let ve = |nome: &str| todos || nome == BANCO_PRINCIPAL;
    let abertos: Vec<_> = bancos
        .abertos()
        .into_iter()
        .filter(|(n, _)| ve(n))
        .collect();
    t += "# TYPE heraclitus_events gauge\n";
    for (nome, b) in &abertos {
        let _ = writeln!(
            t,
            "heraclitus_events{{database=\"{nome}\"}} {}",
            b.engine.log.head()
        );
    }
    #[cfg(feature = "replication")]
    {
        t += "# TYPE heraclitus_raft_leader gauge\n";
        for (nome, _) in &abertos {
            bancos.medidas_do_cluster(nome, &mut t);
        }
    }
    for (nome, b) in &abertos {
        if let Ok(m) = b.engine.prometheus_metrics() {
            com_banco(&m, nome, &mut t);
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cada_pedido_conta_se_uma_vez_e_os_nomes_inventados_juntam_se() {
        let m = Medidas::default();
        let agora = Instant::now();
        m.contar(
            grpc("/heraclitus.v1.Heraclitus/Append"),
            agora,
            Resultado::Certo,
        );
        m.contar(grpc("/x/y1"), agora, Resultado::Recusado);
        m.contar(grpc("/x/y2"), agora, Resultado::Recusado);
        m.contar(http("/v1/files/abc/parts/1"), agora, Resultado::Certo);
        m.contar(http("/v1/filesystem"), agora, Resultado::Falhou);
        let mut t = String::new();
        m.pedidos(&mut t);
        for certo in [
            "{port=\"grpc\",operation=\"Append\",result=\"ok\"} 1",
            "{port=\"grpc\",operation=\"other\",result=\"refused\"} 2",
            "{port=\"http\",operation=\"/v1/files\",result=\"ok\"} 1",
            "{port=\"http\",operation=\"other\",result=\"failed\"} 1",
            "_bucket{port=\"grpc\",operation=\"other\",le=\"+Inf\"} 2",
        ] {
            assert!(t.contains(certo), "{certo}\n{t}");
        }
        assert!(!t.contains("Query") && !t.contains("y1"));
        let mut b = String::new();
        com_banco("a 1\nb{x=\"y\"} 2\n# TYPE c gauge\n", "obras", &mut b);
        assert_eq!(
            b,
            "a{database=\"obras\"} 1\nb{database=\"obras\",x=\"y\"} 2\n"
        );
    }
}
