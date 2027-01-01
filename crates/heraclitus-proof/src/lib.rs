//! Conferidor independente das provas do HeraclitusDB.
//!
//! Não abre a base, não usa a rede e não partilha código com o servidor: lê um
//! pacote JSON e a chave pública, e refaz as contas. O formato está em
//! `docs/md/FORMATO_DAS_PROVAS.md`.

pub mod arvore;
pub mod autoria;
pub mod nota;
pub mod prova;
pub mod registo;

pub use autoria::{conferir_autoria, Autoria};
pub use nota::{ChaveDeTestemunha, ChavePublica, Estado, Testemunhas, Testemunho};
pub use prova::{avancar, conferir, Conferido, Confiado, Consistencia, Conteudo, Evidencia};

/// Porque é que algo não foi aceite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Erro {
    /// Não se consegue ler: não prova nada, nem a favor nem contra.
    Formato(String),
    /// Lê-se bem e não confere.
    Falso(String),
    /// O log tem menos registos do que já teve.
    Encolheu { de: u64, para: u64 },
    /// O histórico até `tamanho` não é o que já se tinha visto.
    Reescrito { tamanho: u64 },
}

impl std::fmt::Display for Erro {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Formato(m) => write!(f, "ilegível: {m}"),
            Self::Falso(m) => f.write_str(m),
            Self::Encolheu { de, para } => {
                write!(
                    f,
                    "o histórico encolheu: tinha {de} registros e agora tem {para}"
                )
            }
            Self::Reescrito { tamanho } => write!(
                f,
                "o histórico foi reescrito: os primeiros {tamanho} registros já não são os mesmos"
            ),
        }
    }
}

impl std::error::Error for Erro {}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut v = [0u8; N];
    for (i, x) in v.iter_mut().enumerate() {
        *x = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(v)
}
