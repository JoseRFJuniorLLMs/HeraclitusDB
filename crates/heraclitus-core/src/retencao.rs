//! O que o resto do banco precisa de saber sobre registos descartados.
//!
//! Uma passagem da retenção é um episódio no log, a [`Ordem`]: diz que LSN saem e
//! porquê. É ela que vale, e não o que está no disco: os índices esquecem o que saiu
//! quando a aplicam, e cada nó de um cluster apaga o mesmo porque aplica a mesma.

use crate::{Episode, EventKind, Lsn};

/// O hash canónico que o registo tinha, em hexadecimal, no episódio que se lê em
/// vez dele. Um episódio com este atributo volta a gravar-se como casca.
pub const DESCARTADO_ATTR: &str = "__heraclitus_discarded";
/// O tipo com que se lê um registo descartado.
pub const DESCARTADO_KIND: &str = "Discarded";

pub const ORDEM_KIND: &str = "RetentionApplied";
pub const ORDEM_AGENTE: &str = "heraclitus-retention";
const ORDEM_ATTR: &str = "__heraclitus_retention";
/// A forma como o conteúdo da ordem está escrito.
const ORDEM_FORMATO: &str = "lsn-ranges-v1";

/// `true` se `e` é o que se lê no lugar de um registo descartado.
pub fn descartado(e: &Episode) -> bool {
    e.attrs.contains_key(DESCARTADO_ATTR)
}

/// O que só o servidor escreve: quem o pudesse escrever descartava o que quisesse.
pub fn reservado(e: &Episode) -> bool {
    e.agent_id == ORDEM_AGENTE
        || e.attrs.contains_key(DESCARTADO_ATTR)
        || e.attrs.contains_key(ORDEM_ATTR)
        || matches!(&e.kind, EventKind::Custom(k) if k == ORDEM_KIND || k == DESCARTADO_KIND)
}

/// Uma passagem da retenção.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ordem {
    /// O nome da regra que a mandou fazer.
    pub regra: String,
    /// Saíram os que a regra apanha gravados antes deste instante, em milissegundos.
    pub antes_de_ms: u64,
    pub saem: Intervalos,
}

impl Ordem {
    pub fn episodio(&self) -> Episode {
        let mut e = Episode::new(
            ORDEM_AGENTE,
            EventKind::Custom(ORDEM_KIND.into()),
            self.saem.para_bytes(),
        );
        let (de, ate) = (self.saem.iter().next().map_or(0, |i| i.0), self.saem.fim());
        e.attrs.extend(
            [
                (ORDEM_ATTR, ORDEM_FORMATO.to_string()),
                ("retention.rule", self.regra.clone()),
                ("retention.before_ms", self.antes_de_ms.to_string()),
                ("retention.records", self.saem.quantos().to_string()),
                ("retention.first_lsn", de.to_string()),
                ("retention.last_lsn", ate.saturating_sub(1).to_string()),
            ]
            .map(|(k, v)| (k.to_string(), v)),
        );
        e
    }

    /// A ordem que está em `e`, se é uma. Os LSN têm de ser anteriores ao dela.
    pub fn ler(lsn: Lsn, e: &Episode) -> Option<Self> {
        if e.agent_id != ORDEM_AGENTE || e.attrs.get(ORDEM_ATTR)? != ORDEM_FORMATO {
            return None;
        }
        let saem = Intervalos::de_bytes(&e.content)?;
        (saem.fim() <= lsn).then(|| Self {
            regra: e.attrs.get("retention.rule").cloned().unwrap_or_default(),
            antes_de_ms: e
                .attrs
                .get("retention.before_ms")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            saem,
        })
    }
}

/// O que mandaram sair as passagens gravadas de `desde` em diante.
pub fn posteriores(ordens: &[(Lsn, Intervalos)], desde: Lsn) -> Intervalos {
    let mut v = Intervalos::default();
    for (_, saem) in ordens.iter().filter(|(lsn, _)| *lsn >= desde) {
        v.unir(saem);
    }
    v
}

/// Um conjunto de LSN, em intervalos `[de, ate)` por ordem e sem se tocarem.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

    /// Quantos intervalos são.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// O primeiro LSN a seguir ao último que cá está.
    pub fn fim(&self) -> Lsn {
        self.0.last().map_or(0, |(_, ate)| *ate)
    }

    pub fn iter(&self) -> impl Iterator<Item = (Lsn, Lsn)> + '_ {
        self.0.iter().copied()
    }

    /// Cada intervalo são dois números LEB128: a distância ao fim do anterior e o
    /// tamanho.
    pub fn para_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let mut por = |mut n: u64| {
            while n >= 0x80 {
                b.push(n as u8 | 0x80);
                n >>= 7;
            }
            b.push(n as u8);
        };
        let mut fim = 0;
        for (de, ate) in &self.0 {
            por(de - fim);
            por(ate - de);
            fim = *ate;
        }
        b
    }

    /// `None` se não são intervalos por ordem, separados e com alguma coisa dentro.
    pub fn de_bytes(mut b: &[u8]) -> Option<Self> {
        fn tirar(b: &mut &[u8]) -> Option<u64> {
            let mut n = 0u64;
            for i in 0..10u32 {
                let (byte, resto) = b.split_first()?;
                *b = resto;
                let parte = u64::from(byte & 0x7f);
                n |= parte.checked_shl(7 * i).filter(|v| v >> (7 * i) == parte)?;
                if byte & 0x80 == 0 {
                    return Some(n);
                }
            }
            None
        }
        let mut v: Vec<(Lsn, Lsn)> = Vec::new();
        while !b.is_empty() {
            let fim = v.last().map(|i| i.1);
            let (salto, tamanho) = (tirar(&mut b)?, tirar(&mut b)?);
            if tamanho == 0 || (fim.is_some() && salto == 0) {
                return None;
            }
            let de = fim.unwrap_or(0).checked_add(salto)?;
            v.push((de, de.checked_add(tamanho)?));
        }
        Some(Self(v))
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
        assert_eq!(j.iter().collect::<Vec<_>>(), [(1, 8), (9, 11), (20, 21)]);
        assert!(Intervalos::try_from(vec![(3, 8), (8, 9)]).is_err());
    }

    #[test]
    fn intervalos_em_bytes() {
        for v in [
            vec![],
            vec![(0, 1)],
            vec![(0, 300), (301, 302), (1 << 40, (1 << 40) + 7)],
            vec![(u64::MAX - 1, u64::MAX)],
        ] {
            let i = Intervalos::try_from(v).unwrap();
            assert_eq!(Intervalos::de_bytes(&i.para_bytes()), Some(i));
        }
        // Vazio, colado ao anterior, cortado, e a passar do fim.
        for mau in [
            &[3u8, 0][..],
            &[0, 1, 0, 1],
            &[1],
            &[0x80],
            &[
                1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            ],
            &[
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 1,
            ],
        ] {
            assert_eq!(Intervalos::de_bytes(mau), None, "{mau:?}");
        }
    }

    #[test]
    fn uma_ordem_vai_e_volta_e_nao_se_forja() {
        let o = Ordem {
            regra: "sessoes".into(),
            antes_de_ms: 5,
            saem: Intervalos::try_from(vec![(3, 8)]).unwrap(),
        };
        let e = o.episodio();
        assert!(reservado(&e));
        assert_eq!(Ordem::ler(8, &e), Some(o));
        // Uma ordem não manda no futuro.
        assert_eq!(Ordem::ler(7, &e), None);
        let mut falsa = e;
        falsa.agent_id = "cliente".into();
        assert_eq!(Ordem::ler(8, &falsa), None);
        assert!(reservado(&falsa));
    }
}
