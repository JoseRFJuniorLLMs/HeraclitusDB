//! O último estado que as testemunhas assinaram também.
//!
//! O servidor não fala com elas nem as conhece: recebe de volta uma nota que ele
//! próprio assinou, com as assinaturas delas por baixo. Só confere a parte que é
//! dele. Quem confere as testemunhas é quem lê a prova, com as chaves que tem.

use super::*;
use heraclitus_crypto::assinatura::ChaveDeEstado;
use heraclitus_log::v6::EstadoDaArvore;
use std::path::{Path, PathBuf};

const FICHEIRO: &str = "witnessed.note";
/// Um estado e umas dezenas de assinaturas.
const MAX_NOTA: usize = 64 * 1024;

pub(super) struct Testemunhado {
    caminho: PathBuf,
    ultimo: Mutex<Option<(EstadoDaArvore, Arc<str>)>>,
}

fn ler(chave: &ChaveDeEstado, nota: &str) -> Option<EstadoDaArvore> {
    let (tamanho, raiz, base) = chave.ler_nota(nota)?;
    Some(EstadoDaArvore {
        base,
        tamanho,
        raiz,
    })
}

impl Testemunhado {
    /// Uma nota que já não se consegue ler ou que é de uma chave anterior não
    /// serve para provar nada: espera-se pela próxima.
    pub(super) fn abrir(dir: &Path, chave: &ChaveDeEstado) -> Self {
        let caminho = dir.join(FICHEIRO);
        let ultimo = heraclitus_core::mundo::fs::read_to_string(&caminho)
            .ok()
            .and_then(|n| Some((ler(chave, &n)?, n.into())));
        if ultimo.is_none() && caminho.exists() {
            tracing::warn!(
                ficheiro = %caminho.display(),
                "o último estado com testemunhas não é da chave de agora; espera-se por outro"
            );
        }
        Self {
            caminho,
            ultimo: Mutex::new(ultimo),
        }
    }

    fn ultimo(&self) -> Result<(EstadoDaArvore, Arc<str>), HeraclitusError> {
        let u = self.ultimo.lock().unwrap_or_else(|p| p.into_inner());
        u.clone().ok_or_else(|| {
            HeraclitusError::NotReady(
                "nenhuma testemunha assinou ainda um estado desta base; ver \
                 `heraclitus-witness collect`"
                    .into(),
            )
        })
    }
}

impl Engine {
    /// Recebe uma nota desta base com as assinaturas das testemunhas.
    pub fn receber_testemunhado(&self, nota: &str) -> Result<u64, HeraclitusError> {
        let recusa = |m: &str| Err(HeraclitusError::Query(format!("estado recusado: {m}")));
        if nota.len() > MAX_NOTA {
            return recusa("é grande demais");
        }
        let notario = self.notario()?;
        let Some(estado) = ler(&notario.chave, nota) else {
            return recusa("não está assinado pela chave desta base");
        };
        let log = self.log.so_v6()?;
        if log.estado_duravel()?.base != estado.base || log.raiz_com(estado.tamanho)? != estado.raiz
        {
            return recusa("não é um estado deste histórico");
        }
        let t = &notario.testemunhado;
        let mut ultimo = t.ultimo.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((actual, _)) = &*ultimo {
            if actual.tamanho > estado.tamanho {
                return recusa(&format!(
                    "já há um com testemunhas e {} registros",
                    actual.tamanho
                ));
            }
        }
        heraclitus_core::ficheiros::trocar(&t.caminho, nota.as_bytes())?;
        *ultimo = Some((estado, nota.into()));
        Ok(estado.tamanho)
    }

    /// Como [`Engine::evidencia`], contra o último estado com testemunhas.
    pub fn evidencia_testemunhada(&self, lsns: &[Lsn]) -> Result<String, HeraclitusError> {
        let (estado, nota) = self.notario()?.testemunhado.ultimo()?;
        let Some(ultimo) = lsns.iter().max() else {
            return Err(HeraclitusError::Query("nenhum registro pedido".into()));
        };
        let proximo = estado.base + estado.tamanho;
        if *ultimo >= proximo && *ultimo < self.log.head() {
            return Err(HeraclitusError::NotReady(format!(
                "as testemunhas ainda só viram os registros até ao LSN {}, e o {ultimo} é \
                 posterior",
                proximo.saturating_sub(1)
            )));
        }
        self.pacote(&self.com_declaracoes(lsns, proximo)?, &estado, &nota)
    }

    /// Como [`Engine::estado_assinado`], do último estado com testemunhas.
    pub fn estado_testemunhado(&self, conhecido: Lsn) -> Result<String, HeraclitusError> {
        let (estado, nota) = self.notario()?.testemunhado.ultimo()?;
        self.continuacao(conhecido, &estado, &nota)
    }

    /// A prova de que o log com `para` registos continua o que tinha `de`.
    pub fn consistencia(&self, de: u64, para: u64) -> Result<Vec<[u8; 32]>, HeraclitusError> {
        self.log.so_v6()?.prova_de_consistencia(de, para)
    }
}
