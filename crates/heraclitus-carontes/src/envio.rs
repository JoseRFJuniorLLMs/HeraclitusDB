//! O laço que leva eventos de uma origem para a base.
//!
//! Cada evento tem uma chave de idempotência que nasce na origem. Enviar outra vez
//! depois de uma falha dá o mesmo registo, por isso basta confirmar na origem só
//! depois de a base responder: nada se perde e nada se duplica.

use heraclitus_client::tonic::{Code, Status};
use heraclitus_client::Client;
use heraclitus_proto::json::Evento;
use heraclitus_proto::v1::{AppendBatchRequest, AppendRequest};
use std::path::PathBuf;
use std::time::Duration;

/// O que o servidor aceita num lote.
pub const MAX_LOTE: usize = 1000;
/// Bytes por lote. O servidor aceita 64 MiB por pedido.
pub const MAX_BYTES: usize = 16 << 20;

/// Eventos que entram juntos.
#[derive(Debug)]
pub struct Grupo<P> {
    /// O que a origem precisa de saber para confirmar o grupo.
    pub marca: P,
    pub eventos: Vec<Evento>,
    /// Entram todos ou nenhum.
    pub atomico: bool,
}

/// De onde vêm os eventos. Só um erro de configuração sai daqui como `Fatal`.
pub trait Origem {
    type Marca: Send;

    /// Os próximos grupos, por ordem. Espera até haver algum.
    fn proximos(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Vec<Grupo<Self::Marca>>, Falha>> + Send;

    /// A base já os tem.
    fn confirmar(
        &mut self,
        marcas: Vec<Self::Marca>,
    ) -> impl std::future::Future<Output = Result<(), Falha>> + Send;

    /// A base nunca os vai aceitar. Ficam guardados com o motivo, e segue-se.
    fn rejeitar(
        &mut self,
        grupo: Grupo<Self::Marca>,
        motivo: &str,
    ) -> impl std::future::Future<Output = Result<(), Falha>> + Send;
}

#[derive(Debug)]
pub enum Falha {
    /// Passa: volta-se a tentar.
    Passageira(String),
    /// Não passa sozinha.
    Fatal(String),
}

/// O que fazer com uma resposta da base.
#[derive(Debug, PartialEq, Eq)]
enum Veredicto {
    Repetir,
    /// Credencial ou configuração: nenhum evento passa até alguém a corrigir.
    Parado,
    /// É deste evento.
    Recusado,
}

fn veredicto(s: &Status) -> Veredicto {
    match s.code() {
        Code::InvalidArgument
        | Code::OutOfRange
        | Code::AlreadyExists
        | Code::FailedPrecondition => Veredicto::Recusado,
        // PermissionDenied é da credencial (ex.: token só de leitura), não
        // do evento: tratá-lo como recusa definitiva punha cada evento de
        // lado e perdia-o. Como Unauthenticated, pára e tenta outra vez —
        // o token é relido em cada ligação, por isso corrigi-lo chega.
        Code::Unauthenticated | Code::Unimplemented | Code::PermissionDenied => Veredicto::Parado,
        _ => Veredicto::Repetir,
    }
}

/// Como ligar à base.
#[derive(Debug, Clone, clap::Args)]
pub struct Base {
    /// O servidor, como http://127.0.0.1:7474 ou https://base.exemplo:7474.
    #[arg(long)]
    pub server: String,
    /// Ficheiro com o token de acesso, de papel Writer. Também pode vir em
    /// HERACLITUS_TOKEN.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Autoridade que assinou o certificado do servidor, em PEM.
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// O nome no certificado, se não for o do endereço.
    #[arg(long)]
    pub tls_name: Option<String>,
    /// O banco, se não for o da credencial.
    #[arg(long)]
    pub database: Option<String>,
    /// Ficheiro com um segredo de 32 ou mais caracteres. O `agent_id` passa a ser um
    /// pseudónimo feito com ele. É a etiqueta da chave de cada titular e fica legível
    /// no disco: sem isto, nunca ponha lá um CPF. Guarde o segredo com as chaves.
    #[arg(long)]
    pub pseudonym_key_file: Option<PathBuf>,
}

/// Dá sempre o mesmo pseudónimo à mesma pessoa, e só quem tem o segredo o refaz.
#[derive(Debug, Clone)]
pub struct Pseudonimos(ring::hmac::Key);

impl Pseudonimos {
    pub fn novo(segredo: &str) -> Result<Self, String> {
        let segredo = segredo.trim().as_bytes();
        if segredo.len() < 32 {
            return Err("o segredo dos pseudónimos tem de ter pelo menos 32 caracteres".into());
        }
        let algoritmo = ring::hmac::HMAC_SHA256;
        Ok(Self(ring::hmac::Key::new(algoritmo, segredo)))
    }

    /// Os 128 primeiros bits do HMAC-SHA256: o mesmo que `heraclitusdb.pseudonym`.
    pub fn de(&self, valor: &str) -> String {
        let h = ring::hmac::sign(&self.0, valor.as_bytes());
        let hex: String = h.as_ref()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("t-{hex}")
    }
}

pub fn ler(p: &PathBuf) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

impl Base {
    pub fn pseudonimos(&self) -> Result<Option<Pseudonimos>, String> {
        self.pseudonym_key_file
            .as_ref()
            .map(|f| Pseudonimos::novo(&ler(f)?))
            .transpose()
    }

    async fn ligar(&self) -> Result<Client, String> {
        // Relido em cada ligação: trocar o token não obriga a reiniciar.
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

/// Espera crescente entre tentativas, até meio minuto.
struct Espera(u32);

impl Espera {
    async fn dormir(&mut self) {
        let s = Duration::from_millis(250 << self.0.min(7));
        self.0 += 1;
        tokio::time::sleep(s.min(Duration::from_secs(30))).await;
    }
}

struct Ligada<'a> {
    base: &'a Base,
    cliente: Option<Client>,
    espera: Espera,
}

impl Ligada<'_> {
    /// Envia até a base responder. `Err` é uma recusa que não muda por repetir.
    async fn enviar(&mut self, lote: &AppendBatchRequest) -> Result<(), Status> {
        loop {
            let resposta = match &mut self.cliente {
                Some(c) => c.append_batch(lote.clone()).await.map(|_| ()),
                None => match self.base.ligar().await {
                    Ok(c) => {
                        self.cliente = Some(c);
                        continue;
                    }
                    Err(e) => Err(Status::unavailable(e)),
                },
            };
            let s = match resposta {
                Ok(()) => {
                    self.espera.0 = 0;
                    return Ok(());
                }
                Err(s) => s,
            };
            match veredicto(&s) {
                Veredicto::Recusado => return Err(s),
                Veredicto::Parado => tracing::error!(
                    codigo = ?s.code(), motivo = s.message(),
                    "a base não aceita esta credencial; nada se perde, mas nada entra"
                ),
                Veredicto::Repetir => tracing::warn!(
                    codigo = ?s.code(), motivo = s.message(),
                    "a base não respondeu; os eventos ficam em fila"
                ),
            }
            self.cliente = None;
            self.espera.dormir().await;
        }
    }
}

type Pronto<P> = (Grupo<P>, Vec<AppendRequest>);

/// Junta grupos seguidos em lotes, por ordem.
fn lotes<P>(grupos: Vec<Pronto<P>>) -> Vec<Vec<Pronto<P>>> {
    let mut v: Vec<Vec<Pronto<P>>> = Vec::new();
    let (mut n, mut bytes) = (0, 0);
    for g in grupos {
        let peso = g.1.iter().map(|r| r.content.len() + 1024).sum::<usize>();
        let cabe = n + g.1.len() <= MAX_LOTE && bytes + peso <= MAX_BYTES;
        match v.last_mut() {
            Some(ultimo) if cabe => {
                n += g.1.len();
                bytes += peso;
                ultimo.push(g);
            }
            _ => {
                (n, bytes) = (g.1.len(), peso);
                v.push(vec![g]);
            }
        }
    }
    v
}

/// Corre até uma falha fatal da origem.
pub async fn levar<O: Origem>(origem: &mut O, base: &Base) -> Result<(), String> {
    let mut ligada = Ligada {
        base,
        cliente: None,
        espera: Espera(0),
    };
    let mut espera = Espera(0);
    loop {
        match uma_volta(origem, &mut ligada).await {
            Ok(()) => espera.0 = 0,
            Err(Falha::Fatal(e)) => return Err(e),
            Err(Falha::Passageira(e)) => {
                tracing::warn!(motivo = %e, "a origem falhou; tenta-se outra vez");
                espera.dormir().await;
            }
        }
    }
}

async fn uma_volta<O: Origem>(origem: &mut O, ligada: &mut Ligada<'_>) -> Result<(), Falha> {
    let mut prontos = Vec::new();
    for g in origem.proximos().await? {
        let pedidos = g.eventos.iter().cloned().map(Evento::pedido).collect();
        match pedidos {
            Ok(p) => prontos.push((g, p)),
            Err(e) => {
                // Por ordem: confirmar um grupo confirma os anteriores.
                enviar_todos(origem, ligada, std::mem::take(&mut prontos)).await?;
                origem.rejeitar(g, &e).await?;
            }
        }
    }
    enviar_todos(origem, ligada, prontos).await
}

async fn enviar_todos<O: Origem>(
    origem: &mut O,
    ligada: &mut Ligada<'_>,
    prontos: Vec<Pronto<O::Marca>>,
) -> Result<(), Falha> {
    for grupos in lotes(prontos) {
        enviar_lote(origem, ligada, grupos).await?;
    }
    Ok(())
}

/// Vários grupos vão num pedido tudo-ou-nada: cada um continua a entrar inteiro, e a
/// base espera pelo disco uma vez por pedido, e não uma vez por registo.
async fn enviar_lote<O: Origem>(
    origem: &mut O,
    ligada: &mut Ligada<'_>,
    grupos: Vec<Pronto<O::Marca>>,
) -> Result<(), Falha> {
    let lote = AppendBatchRequest {
        items: grupos.iter().flat_map(|g| g.1.iter().cloned()).collect(),
        atomic: grupos.len() > 1 || grupos.iter().any(|g| g.0.atomico),
        receipt: false,
    };
    let n = lote.items.len();
    match ligada.enviar(&lote).await {
        Ok(()) => {
            tracing::debug!(eventos = n, "gravados");
            origem
                .confirmar(grupos.into_iter().map(|g| g.0.marca).collect())
                .await
        }
        Err(s) if grupos.len() == 1 => {
            let motivo = format!("{:?}: {}", s.code(), s.message());
            tracing::error!(eventos = n, %motivo, "a base recusou; ficam guardados à parte");
            for (g, _) in grupos {
                origem.rejeitar(g, &motivo).await?;
            }
            Ok(())
        }
        // Um deles é o culpado, ou parte deles já entrou antes de uma queda: um de
        // cada vez. Os que já entraram respondem o mesmo LSN.
        Err(_) => {
            for g in grupos {
                Box::pin(enviar_lote(origem, ligada, vec![g])).await?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junta_grupos_seguidos_sem_partir_nenhum() {
        let g = |n: usize, atomico| {
            let g = Grupo {
                marca: (),
                eventos: vec![],
                atomico,
            };
            (g, vec![AppendRequest::default(); n])
        };
        let v = lotes(vec![
            g(1, false),
            g(3, true),
            g(996, true),
            g(1, false),
            g(1000, true),
        ]);
        let formas: Vec<Vec<_>> = v
            .iter()
            .map(|g| g.iter().map(|g| g.1.len()).collect())
            .collect();
        assert_eq!(formas, [vec![1, 3, 996], vec![1], vec![1000]]);
    }

    #[test]
    fn permission_denied_e_credencial_e_nao_rejeicao_do_evento() {
        // Auditoria 2027-01-01: um token só de leitura (Reader) fazia cada
        // evento ser "recusado para sempre" e posto de lado, perdendo-os.
        // PermissionDenied é da credencial, como Unauthenticated: pára e
        // tenta outra vez (o token é relido em cada ligação), sem rejeitar.
        assert_eq!(
            veredicto(&Status::permission_denied("reader")),
            Veredicto::Parado
        );
        assert_eq!(
            veredicto(&Status::invalid_argument("mau")),
            Veredicto::Recusado
        );
    }
}
