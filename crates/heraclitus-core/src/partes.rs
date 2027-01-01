//! Ficheiros grandes: um registo que os descreve, e o conteúdo repartido por outros.
//!
//! Uma parte é um registo como os outros (cifrado com a chave do titular, provado,
//! replicado), mas não é uma coisa que alguém tenha dito ao banco: não aparece em
//! consultas nem em subscrições, e lê-se através do registo do ficheiro.

use crate::{Episode, EventKind, Lsn};
use serde::{Deserialize, Serialize};

pub const PARTE_KIND: &str = "FilePart";
/// Numa parte, o envio a que ela pertence.
pub const PARTE_ATTR: &str = "__heraclitus_part_of";
/// No registo de um ficheiro, o envio de que ele se fez.
pub const FICHEIRO_ATTR: &str = "__heraclitus_file";

/// `true` se `e` é uma parte de um ficheiro.
pub fn parte(e: &Episode) -> bool {
    matches!(&e.kind, EventKind::Custom(k) if k == PARTE_KIND)
}

/// O que só o servidor escreve: quem o pudesse escrever punha um ficheiro a apontar
/// para registos que não são dele.
pub fn reservado(e: &Episode) -> bool {
    parte(e) || e.attrs.contains_key(PARTE_ATTR) || e.attrs.contains_key(FICHEIRO_ATTR)
}

/// O conteúdo do registo de um ficheiro. O registo tem prova, e com ela têm-na o
/// tamanho e o SHA-256 do ficheiro inteiro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ficheiro {
    pub name: String,
    pub media_type: String,
    pub size: u64,
    /// Do ficheiro inteiro, em hexadecimal.
    pub sha256: String,
    /// O LSN e o tamanho de cada parte, por ordem.
    pub parts: Vec<(Lsn, u64)>,
}

impl Ficheiro {
    /// O ficheiro que `e` descreve. `None` se não é o registo de um ficheiro, ou se o
    /// conteúdo dele já não se lê.
    pub fn ler(e: &Episode) -> Option<Self> {
        e.attrs.get(FICHEIRO_ATTR)?;
        serde_json::from_slice(&e.content).ok()
    }
}
