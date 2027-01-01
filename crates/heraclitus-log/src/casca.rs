//! A casca: o que fica de um registo cujo conteúdo foi descartado.
//!
//! A árvore de histórico, a raiz do segmento e as provas só precisam do hash
//! canónico de cada registo. Uma casca é um payload que traz esse hash já feito,
//! no lugar do conteúdo de onde ele saiu: tudo o que recalcula raízes passa por
//! [`crate::canonical_hash_storage_payload_v6`], que o devolve tal e qual, e por
//! isso nenhuma prova muda.
//!
//! O mesmo facto tem um lado mau: quem escreva no disco troca um registo por uma
//! casca sem mexer em raiz nenhuma. Quem confere que cada casca foi mandada fazer é
//! o servidor, contra os registos que mandam descartar, que estão no log.

use crate::hex_encode;
use heraclitus_core::retencao::DESCARTADO_KIND;
pub use heraclitus_core::retencao::{descartado, Intervalos, DESCARTADO_ATTR};
use heraclitus_core::{Episode, EventId, EventKind, HeraclitusError};

/// Um payload normal começa pelos 16 bytes do identificador do episódio. Este é o
/// maior ULID que existe, que o gerador nunca dá, seguido de um nome: não há
/// payload normal que comece assim.
const MAGIC: [u8; 21] =
    *b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xffHDSC\x01";
const TAMANHO: usize = MAGIC.len() + 16 + 8 + 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Casca {
    pub id: EventId,
    pub ts_hlc: u64,
    /// O hash canónico do registo que aqui esteve.
    pub folha: [u8; 32],
}

impl Casca {
    /// `None` se o payload é o de um registo com conteúdo.
    pub fn ler(payload: &[u8]) -> Option<Self> {
        let resto = payload.strip_prefix(&MAGIC)?;
        if payload.len() != TAMANHO {
            return None;
        }
        Some(Self {
            id: EventId(ulid::Ulid::from_bytes(resto[..16].try_into().ok()?)),
            ts_hlc: u64::from_le_bytes(resto[16..24].try_into().ok()?),
            folha: resto[24..].try_into().ok()?,
        })
    }

    pub fn payload(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(TAMANHO);
        b.extend_from_slice(&MAGIC);
        b.extend_from_slice(&self.id.0.to_bytes());
        b.extend_from_slice(&self.ts_hlc.to_le_bytes());
        b.extend_from_slice(&self.folha);
        b
    }

    pub fn episodio(&self) -> Episode {
        let mut e = Episode::new("", EventKind::Custom(DESCARTADO_KIND.into()), Vec::new());
        e.id = self.id;
        e.ts_hlc = self.ts_hlc;
        e.attrs
            .insert(DESCARTADO_ATTR.into(), hex_encode(&self.folha));
        e
    }

    /// A casca de um episódio que já se leu como descartado: é assim que ela passa
    /// de um nó para outro.
    pub fn do_episodio(e: &Episode) -> Result<Option<Self>, HeraclitusError> {
        let Some(folha) = e.attrs.get(DESCARTADO_ATTR) else {
            return Ok(None);
        };
        let folha = crate::hex_decode(folha)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                HeraclitusError::Serialization("registro descartado sem o hash que tinha".into())
            })?;
        Ok(Some(Self {
            id: e.id,
            ts_hlc: e.ts_hlc,
            folha,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uma_casca_vai_e_volta_pelo_episodio() {
        let c = Casca {
            id: EventId::new(),
            ts_hlc: 7 << 16,
            folha: [3; 32],
        };
        assert_eq!(Casca::ler(&c.payload()), Some(c));
        assert_eq!(Casca::do_episodio(&c.episodio()).unwrap(), Some(c));
        assert_eq!(
            crate::canonical_hash_storage_payload_v6(1, 2, &c.payload()).unwrap(),
            c.folha
        );
        // Uma casca cortada não é uma casca, nem se lê como outra coisa.
        let b = c.payload();
        assert_eq!(Casca::ler(&b[..b.len() - 1]), None);
        assert!(crate::canonical_hash_storage_payload_v6(1, 2, &b[..b.len() - 1]).is_err());
    }
}
