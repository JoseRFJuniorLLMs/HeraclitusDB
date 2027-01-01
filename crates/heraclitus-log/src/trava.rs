//! Exclusão entre processos sobre o directório de um log.
//!
//! O HRKL tem um único escritor por desenho: o `next_lsn` vive em memória e a
//! cauda activa é escrita pelo offset que este processo conhece. Dois processos
//! no mesmo directório atribuem os MESMOS LSNs, escrevem por cima um do outro e
//! os dois devolvem ACK. Reproduzido na 3.0.6: 15 appends confirmados por dois
//! servidores, 10 no disco depois de reabrir, e `verify` a responder `ok`.
//!
//! A trava é do sistema operativo (`flock` em Unix, `LockFileEx` em Windows,
//! via `std::fs::File::try_lock`), não um ficheiro de PID: cai sozinha quando o
//! processo morre, incluindo por SIGKILL ou queda de energia, portanto nunca é
//! preciso apagar nada à mão. O ficheiro fica no disco e não tem conteúdo; a
//! presença dele não significa nada, só a trava sobre ele.

use heraclitus_core::mundo::fs::{File, TryLockError};
use heraclitus_core::mundo::relogio::Instant;
use heraclitus_core::HeraclitusError;
use std::path::Path;
use std::time::Duration;

/// Nome do ficheiro de trava, dentro da raiz do log.
pub const FICHEIRO_DE_TRAVA: &str = ".heraclitus.lock";

/// Tolerância a um dono que ainda está a sair. O Windows liberta as travas de um
/// processo morto "quando houver recursos", não no instante da morte, e um
/// supervisor que reinicia depressa esbarraria nisso.
const ESPERA_MAXIMA: Duration = Duration::from_millis(1_000);
const INTERVALO: Duration = Duration::from_millis(50);

/// Posse exclusiva de um directório de log. Largar este valor liberta-o.
#[derive(Debug)]
pub struct TravaDoLog {
    ficheiro: File,
}

/// Em Windows, fechar o ficheiro liberta a trava só quando o sistema tiver vagar.
impl Drop for TravaDoLog {
    fn drop(&mut self) {
        let _ = self.ficheiro.unlock();
    }
}

impl TravaDoLog {
    /// Adquire a trava, ou recusa com o directório e o que fazer.
    ///
    /// Tem de ser chamada ANTES de qualquer recuperação: o arranque trunca
    /// caudas, renomeia segmentos e varre temporários, e fazê-lo por baixo de
    /// um servidor vivo já é a corrupção que isto existe para impedir.
    pub fn adquirir(dir: &Path) -> Result<Self, HeraclitusError> {
        let caminho = dir.join(FICHEIRO_DE_TRAVA);
        let ficheiro = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&caminho)?;
        let limite = Instant::now() + ESPERA_MAXIMA;
        loop {
            match ficheiro.try_lock() {
                Ok(()) => return Ok(Self { ficheiro }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= limite {
                        return Err(HeraclitusError::StorageEngine(format!(
                            "o log em {} já está aberto por outro processo (servidor ou \
                             ferramenta de linha de comando). Dois escritores no mesmo \
                             directório perdem registros confirmados; pare o outro \
                             processo antes de abrir este",
                            dir.display()
                        )));
                    }
                    std::thread::sleep(INTERVALO);
                }
                // Um sistema de ficheiros sem travas não pode provar a
                // exclusão. Recusar é a única resposta que não reabre o defeito.
                Err(TryLockError::Error(erro)) => {
                    return Err(HeraclitusError::StorageEngine(format!(
                        "não foi possível travar {}: {erro}. O sistema de ficheiros do \
                         directório de dados tem de suportar travas",
                        caminho.display()
                    )));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_segunda_posse_e_recusada_e_a_trava_cai_com_o_dono() {
        let dir = tempfile::tempdir().unwrap();
        let dono = TravaDoLog::adquirir(dir.path()).unwrap();
        let erro = TravaDoLog::adquirir(dir.path()).unwrap_err().to_string();
        assert!(erro.contains("já está aberto por outro processo"), "{erro}");
        drop(dono);
        TravaDoLog::adquirir(dir.path()).expect("libertada com o dono");
    }
}
