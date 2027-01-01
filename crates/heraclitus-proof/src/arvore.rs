//! RFC 6962 / RFC 9162: resumos e conferência de provas.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// `SHA-256(0x00 || dado)`.
pub fn folha(dado: &[u8]) -> Hash {
    Sha256::new()
        .chain_update([0u8])
        .chain_update(dado)
        .finalize()
        .into()
}

/// `SHA-256(0x01 || esquerda || direita)`.
pub fn no(esquerda: &Hash, direita: &Hash) -> Hash {
    Sha256::new()
        .chain_update([1u8])
        .chain_update(esquerda)
        .chain_update(direita)
        .finalize()
        .into()
}

/// A raiz da árvore vazia, `SHA-256("")`.
pub fn raiz_vazia() -> Hash {
    Sha256::digest([]).into()
}

/// Confere uma prova de inclusão (RFC 9162, 2.1.3.2).
pub fn verificar_inclusao(dado: &Hash, m: u64, n: u64, prova: &[Hash], raiz: &Hash) -> bool {
    if m >= n {
        return false;
    }
    let (mut f, mut s) = (m, n - 1);
    let mut r = folha(dado);
    for p in prova {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = no(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = no(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *raiz
}

/// Confere uma prova de consistência (RFC 9162, 2.1.4.2).
pub fn verificar_consistencia(
    m: u64,
    n: u64,
    raiz_m: &Hash,
    raiz_n: &Hash,
    prova: &[Hash],
) -> bool {
    if m > n {
        return false;
    }
    if m == n {
        return prova.is_empty() && raiz_m == raiz_n;
    }
    if m == 0 {
        return prova.is_empty() && *raiz_m == raiz_vazia();
    }
    // Se `m` é potência de dois, a raiz antiga é o primeiro nó do caminho.
    let mut caminho = Vec::with_capacity(prova.len() + 1);
    if m.is_power_of_two() {
        caminho.push(*raiz_m);
    }
    caminho.extend_from_slice(prova);
    let Some((primeiro, resto)) = caminho.split_first() else {
        return false;
    };
    let (mut f, mut s) = (m - 1, n - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (*primeiro, *primeiro);
    for c in resto {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = no(c, &fr);
            sr = no(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = no(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && fr == *raiz_m && sr == *raiz_n
}
