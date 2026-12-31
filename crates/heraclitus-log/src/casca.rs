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
use heraclitus_core::{Episode, EventId, EventKind, HeraclitusError, Lsn};

/// O hash canónico que o registo tinha, em hexadecimal, no episódio que se lê em
/// vez dele. Um episódio com este atributo volta a gravar-se como casca.
pub const DESCARTADO_ATTR: &str = "__heraclitus_discarded";
/// O tipo com que se lê um registo descartado.
pub const DESCARTADO_KIND: &str = "Discarded";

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
                HeraclitusError::Serialization("registo descartado sem o hash que tinha".into())
            })?;
        Ok(Some(Self {
            id: e.id,
            ts_hlc: e.ts_hlc,
            folha,
        }))
    }
}

/// `true` se `e` é o que se lê no lugar de um registo descartado.
pub fn descartado(e: &Episode) -> bool {
    e.attrs.contains_key(DESCARTADO_ATTR)
}

/// Um conjunto de LSN, em intervalos `[de, ate)` por ordem e sem se tocarem.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "Vec<(Lsn, Lsn)>", into = "Vec<(Lsn, Lsn)>")]
pub struct Intervalos(Vec<(Lsn, Lsn)>);

impl Intervalos {
    /// Junta um LSN maior do que todos os que já cá estão.
    pub fn acrescentar(&mut self, lsn: Lsn) {
        match self.0.last_mut() {
            Some((_, ate)) if *ate == lsn => *ate += 1,
            ultimo => {
                debug_assert!(ultimo.is_none_or(|u| u.1 < lsn));
                self.0.push((lsn, lsn + 1));
            }
        }
    }

    /// Junta os de `outros`, que podem sobrepor-se a estes.
    pub fn unir(&mut self, outros: &Self) {
        let mut todos = std::mem::take(&mut self.0);
        todos.extend_from_slice(&outros.0);
        todos.sort_unstable();
        for (de, ate) in todos {
            match self.0.last_mut() {
                Some(u) if de <= u.1 => u.1 = u.1.max(ate),
                _ => self.0.push((de, ate)),
            }
        }
    }

    pub fn contem(&self, lsn: Lsn) -> bool {
        let i = self.0.partition_point(|(_, ate)| *ate <= lsn);
        self.0.get(i).is_some_and(|(de, _)| *de <= lsn)
    }

    /// `true` se algum LSN de `[de, ate)` está cá.
    pub fn toca(&self, de: Lsn, ate: Lsn) -> bool {
        let i = self.0.partition_point(|(_, a)| *a <= de);
        self.0.get(i).is_some_and(|(d, _)| *d < ate)
    }

    pub fn quantos(&self) -> u64 {
        self.0.iter().map(|(de, ate)| ate - de).sum()
    }

    /// O primeiro LSN a seguir ao último que cá está.
    pub fn fim(&self) -> Lsn {
        self.0.last().map_or(0, |(_, ate)| *ate)
    }

    pub fn vazio(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (Lsn, Lsn)> + '_ {
        self.0.iter().copied()
    }
}

impl From<Intervalos> for Vec<(Lsn, Lsn)> {
    fn from(i: Intervalos) -> Self {
        i.0
    }
}

impl TryFrom<Vec<(Lsn, Lsn)>> for Intervalos {
    type Error = String;

    fn try_from(v: Vec<(Lsn, Lsn)>) -> Result<Self, String> {
        let em_ordem = v.windows(2).all(|p| p[0].1 < p[1].0) && v.iter().all(|(de, ate)| de < ate);
        em_ordem
            .then_some(Self(v))
            .ok_or_else(|| "intervalos de LSN fora de ordem ou vazios".into())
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

    #[test]
    fn intervalos() {
        let mut i = Intervalos::default();
        [1, 2, 3, 7, 9, 10]
            .into_iter()
            .for_each(|l| i.acrescentar(l));
        assert_eq!(i.quantos(), 6);
        let dentro: Vec<_> = (0..12).filter(|l| i.contem(*l)).collect();
        assert_eq!(dentro, [1, 2, 3, 7, 9, 10]);
        assert!(i.toca(4, 8) && !i.toca(4, 7) && !i.toca(11, 99) && i.toca(0, 2));
        let mut j = Intervalos::try_from(vec![(3, 8), (20, 21)]).unwrap();
        j.unir(&i);
        assert_eq!(Vec::from(j), [(1, 8), (9, 11), (20, 21)]);
        assert!(Intervalos::try_from(vec![(3, 8), (8, 9)]).is_err());
        assert!(serde_json::from_str::<Intervalos>("[[5,5]]").is_err());
    }
}
