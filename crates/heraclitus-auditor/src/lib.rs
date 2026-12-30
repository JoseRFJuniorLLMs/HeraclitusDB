//! O auditor contínuo.
//!
//! Corre noutra máquina, com outro dono, e guarda o último estado assinado em que
//! confiou. A cada volta pede ao servidor um estado novo e a prova de que ele
//! continua o anterior. Um histórico reescrito, encolhido ou mostrado diferente a
//! outra pessoa não consegue essa prova, tenha quem o mudou o acesso que tiver ao
//! servidor.
//!
//! O estado confiado só avança com prova. Depois de um alarme fica onde estava, e
//! a resposta que o causou fica guardada ao lado, assinada pelo servidor.

pub mod aviso;

use heraclitus_client::{tonic, Client};
use heraclitus_proof::{avancar, ChavePublica, Confiado, Erro, Estado};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMATO: &str = "heraclitusdb/auditor-state/v1";

/// Como correu uma volta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Volta {
    /// O histórico continua o que se conhecia.
    Certo { de: u64, para: u64 },
    /// Primeira vez: há um estado para comparar daqui em diante.
    Primeira { tamanho: u64 },
    /// O histórico não é o que era. Não é uma avaria de rede.
    Alarme(Alarme),
    /// Não se conseguiu saber.
    SemResposta(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarme {
    /// `history_shrunk`, `history_rewritten` ou `invalid_answer`.
    pub tipo: &'static str,
    pub motivo: String,
    /// Onde ficou a resposta do servidor.
    pub prova: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct NoDisco {
    format: String,
    /// A chave em vigor, já com as trocas seguidas.
    key: String,
    /// A chave por onde se começou, que veio por fora.
    first_key: String,
    state: String,
    checked_at: u64,
}

pub fn agora() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH);
    d.map_or(0, |d| d.as_secs())
}

/// O estado confiado, num ficheiro.
pub struct Caderno {
    caminho: PathBuf,
    chave: ChavePublica,
    confiado: Option<Confiado>,
}

impl Caderno {
    /// `chave` é a que o dono da base entregou por fora.
    pub fn abrir(caminho: &Path, chave: ChavePublica) -> Result<Self, String> {
        let confiado = match std::fs::read_to_string(caminho) {
            Ok(s) => Some(Self::ler(&s, &chave).map_err(|e| {
                format!(
                    "{}: {e}. Se a base é outra, use outro ficheiro de estado",
                    caminho.display()
                )
            })?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", caminho.display())),
        };
        Ok(Self {
            caminho: caminho.into(),
            chave,
            confiado,
        })
    }

    fn ler(s: &str, chave: &ChavePublica) -> Result<Confiado, String> {
        let d: NoDisco = serde_json::from_str(s).map_err(|e| e.to_string())?;
        if d.format != FORMATO {
            return Err(format!("formato desconhecido: {}", d.format));
        }
        if d.first_key != chave.texto() {
            return Err("o estado guardado foi começado com outra chave".into());
        }
        let atual = ChavePublica::ler(&d.key).map_err(|e| e.to_string())?;
        Ok(Confiado {
            estado: Estado::abrir(&d.state, &atual).map_err(|e| e.to_string())?,
            chave: atual,
            nota: d.state,
        })
    }

    pub fn confiado(&self) -> Option<&Confiado> {
        self.confiado.as_ref()
    }

    fn tamanho(&self) -> u64 {
        self.confiado.as_ref().map_or(0, |c| c.estado.tamanho)
    }

    /// Grava e só depois passa a confiar: um estado que se perdesse numa queda
    /// deixaria o auditor a aceitar menos do que já viu.
    fn guardar(&mut self, novo: Confiado) -> std::io::Result<()> {
        let d = NoDisco {
            format: FORMATO.into(),
            key: novo.chave.texto(),
            first_key: self.chave.texto(),
            state: novo.nota.clone(),
            checked_at: agora(),
        };
        trocar_ficheiro(&self.caminho, &serde_json::to_vec_pretty(&d)?)?;
        self.confiado = Some(novo);
        Ok(())
    }

    /// Junta a resposta que não conferiu ao estado que ela contradiz: os dois
    /// estão assinados, e chegam para o mostrar a terceiros.
    fn guardar_prova(&self, resposta: &str) -> Option<PathBuf> {
        let mut nome = self.caminho.file_name()?.to_os_string();
        nome.push(format!(".alert-{}.json", agora()));
        let destino = self.caminho.with_file_name(nome);
        let corpo = serde_json::json!({
            "trusted_state": self.confiado.as_ref().map(|c| &c.nota),
            "trusted_key": self.confiado.as_ref().map(|c| c.chave.texto()),
            "server_answer": resposta,
        });
        trocar_ficheiro(&destino, corpo.to_string().as_bytes())
            .map_err(|e| tracing::error!(error = %e, "a prova do alarme não ficou guardada"))
            .ok()
            .map(|()| destino)
    }

    /// Uma volta completa.
    pub async fn volta(&mut self, cliente: &mut Client) -> Volta {
        let de = self.tamanho();
        let resposta = match cliente.signed_state(de).await {
            Ok(r) => r,
            Err(e) => return Volta::SemResposta(recusa(&e)),
        };
        self.receber(&resposta)
    }

    /// O que fazer com uma resposta do servidor.
    pub fn receber(&mut self, resposta: &str) -> Volta {
        let de = self.tamanho();
        match avancar(&self.chave, self.confiado.as_ref(), resposta) {
            Ok(novo) => {
                let para = novo.estado.tamanho;
                let primeira = self.confiado.is_none();
                if let Err(e) = self.guardar(novo) {
                    return Volta::SemResposta(format!(
                        "o estado novo confere, mas não ficou guardado: {e}"
                    ));
                }
                if primeira {
                    Volta::Primeira { tamanho: para }
                } else {
                    Volta::Certo { de, para }
                }
            }
            Err(e) => Volta::Alarme(Alarme {
                tipo: tipo(&e),
                motivo: e.to_string(),
                prova: self.guardar_prova(resposta),
            }),
        }
    }
}

fn tipo(e: &Erro) -> &'static str {
    match e {
        Erro::Encolheu { .. } => "history_shrunk",
        Erro::Reescrito { .. } => "history_rewritten",
        Erro::Formato(_) | Erro::Falso(_) => "invalid_answer",
    }
}

pub fn recusa(e: &tonic::Status) -> String {
    format!("{}: {}", e.code().description(), e.message())
}

/// Confere que um estado que outra pessoa recebeu está no histórico que este
/// servidor mostra. Se não estiver, o servidor mostrou histórias diferentes.
pub async fn comparar(
    cliente: &mut Client,
    nota: &str,
    chave: &ChavePublica,
) -> Result<Volta, String> {
    let deles = Confiado {
        estado: Estado::abrir(nota, chave).map_err(|e| e.to_string())?,
        chave: chave.clone(),
        nota: nota.into(),
    };
    let de = deles.estado.tamanho;
    let resposta = match cliente.signed_state(de).await {
        Ok(r) => r,
        Err(e) => return Ok(Volta::SemResposta(recusa(&e))),
    };
    Ok(match avancar(chave, Some(&deles), &resposta) {
        Ok(c) => Volta::Certo {
            de,
            para: c.estado.tamanho,
        },
        Err(e) => Volta::Alarme(Alarme {
            tipo: tipo(&e),
            motivo: e.to_string(),
            prova: None,
        }),
    })
}

fn trocar_ficheiro(destino: &Path, corpo: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut nome = destino.file_name().unwrap_or_default().to_os_string();
    nome.push(".tmp");
    let tmp = destino.with_file_name(nome);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(corpo)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, destino)?;
    #[cfg(unix)]
    if let Some(d) = destino.parent() {
        let d = if d.as_os_str().is_empty() {
            Path::new(".")
        } else {
            d
        };
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}
