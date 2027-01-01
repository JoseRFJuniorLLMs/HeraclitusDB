//! As marcas por que se procura.

use crate::mac;
use ring::hmac;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

/// Palavras diferentes que um registo pode ter marcadas.
pub const MAX_PALAVRAS: usize = 1500;
/// Uma palavra mais curta diz pouco, e repete-se tanto que se adivinha.
const MIN_LETRAS: usize = 3;
/// Nomes de atributo por onde se espalham as marcas das palavras: um registo tem muitas,
/// e um atributo só tem um valor. `p000` a `p7ff`.
const LUGARES: u16 = 2048;
/// Em quantos lugares pode estar a mesma palavra.
const OPCOES: usize = 4;

/// Minúsculas, sem acentos.
fn dobrar(texto: &str) -> impl Iterator<Item = char> + '_ {
    texto
        .nfkd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
}

/// A forma por que se comparam dois valores: só letras e algarismos, em minúsculas e
/// sem acentos. `123.456.789-01` e `12345678901` são o mesmo.
pub fn simplificar(valor: &str) -> String {
    dobrar(valor).filter(|c| c.is_alphanumeric()).collect()
}

/// As palavras de um texto que se podem procurar.
pub fn palavras(texto: &str) -> BTreeSet<String> {
    let t: String = dobrar(texto).collect();
    t.split(|c: char| !c.is_alphanumeric())
        .filter(|p| p.chars().count() >= MIN_LETRAS)
        .map(str::to_string)
        .collect()
}

/// `x` e base32 em minúsculas. Nunca se confunde com um número.
fn escrever(b: &[u8]) -> String {
    const LETRAS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut r = String::from("x");
    let (mut acumulado, mut bits) = (0u32, 0);
    for b in b {
        acumulado = acumulado << 8 | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            r.push(LETRAS[(acumulado >> bits) as usize & 31].into());
        }
    }
    if bits > 0 {
        r.push(LETRAS[(acumulado << (5 - bits)) as usize & 31].into());
    }
    r
}

pub fn e_lugar(campo: &str) -> bool {
    let b = campo.as_bytes();
    b.len() == 4 && b[0] == b'p' && b[1..].iter().all(u8::is_ascii_hexdigit)
}

/// Um nome que se possa escrever numa consulta.
fn consultavel(campo: &str) -> bool {
    campo.starts_with(char::is_alphabetic)
        && campo
            .chars()
            .all(|c| c.is_alphabetic() || c.is_ascii_digit() || c == '_')
}

/// A marca de um valor num campo.
pub fn campo(k: &hmac::Key, campo: &str, valor: &str) -> Result<String, String> {
    if e_lugar(campo) {
        return Err(format!("{campo}: esse nome é usado para marcar palavras"));
    }
    if !consultavel(campo) {
        return Err(format!(
            "{campo:?}: para se procurar por ele, o nome só pode ter letras, algarismos e _"
        ));
    }
    let v = simplificar(valor);
    if v.is_empty() {
        return Err(format!("{campo}: não há nada para marcar em {valor:?}"));
    }
    let m = mac(k, &[b"field", campo.as_bytes(), v.as_bytes()]);
    Ok(escrever(&m[..16]))
}

/// A marca de uma palavra e os atributos onde pode estar, a começar pelo preferido.
pub fn palavra(k: &hmac::Key, palavra: &str) -> (String, [String; OPCOES]) {
    let (marca, lugares) = palavra_lugares(k, palavra);
    (marca, lugares.map(nome))
}

fn nome(lugar: u16) -> String {
    format!("p{lugar:03x}")
}

fn palavra_lugares(k: &hmac::Key, palavra: &str) -> (String, [u16; OPCOES]) {
    let m = mac(k, &[b"word", palavra.as_bytes()]);
    let lugares =
        std::array::from_fn(|i| u16::from_be_bytes([m[16 + 2 * i], m[17 + 2 * i]]) % LUGARES);
    (escrever(&m[..8]), lugares)
}

/// Um lugar para cada palavra. Quem chega pode fazer mudar quem lá está.
fn arrumar(
    i: usize,
    opcoes: &[[u16; OPCOES]],
    ocupados: &mut HashMap<u16, usize>,
    vistos: &mut HashSet<u16>,
) -> bool {
    if let Some(l) = opcoes[i].iter().find(|l| !ocupados.contains_key(l)) {
        ocupados.insert(*l, i);
        return true;
    }
    for l in opcoes[i] {
        if vistos.insert(l) && arrumar(ocupados[&l], opcoes, ocupados, vistos) {
            ocupados.insert(l, i);
            return true;
        }
    }
    false
}

/// As marcas das palavras de um texto, cada uma no seu atributo.
pub fn do_texto(k: &hmac::Key, texto: &str) -> Result<BTreeMap<String, String>, String> {
    let p = palavras(texto);
    if p.len() > MAX_PALAVRAS {
        return Err(format!(
            "o texto tem {} palavras diferentes, e marcam-se no máximo {MAX_PALAVRAS} por registro: \
             divida-o",
            p.len()
        ));
    }
    let (marcas, opcoes): (Vec<_>, Vec<_>) = p.iter().map(|p| palavra_lugares(k, p)).unzip();
    let mut ocupados = HashMap::new();
    for i in 0..opcoes.len() {
        if !arrumar(i, &opcoes, &mut ocupados, &mut HashSet::new()) {
            return Err("não houve lugar para marcar todas as palavras: divida o texto".into());
        }
    }
    Ok(ocupados
        .into_iter()
        .map(|(l, i)| (nome(l), marcas[i].clone()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k() -> hmac::Key {
        crate::chave_hmac(&[1; 32])
    }

    #[test]
    fn o_que_e_a_mesma_coisa() {
        assert_eq!(simplificar(" José d'Ávila "), "josedavila");
        assert_eq!(simplificar("123.456.789-01"), "12345678901");
        // Escrito com o acento junto ou à parte.
        assert_eq!(simplificar("a\u{301}"), simplificar("á"));
        let p = palavras("A licitação nº 12/2026, da Saúde: a LICITACAO.");
        let e = ["2026", "licitacao", "saude"];
        assert_eq!(p.into_iter().collect::<Vec<_>>(), e);
        assert!(campo(&k(), "cpf", " -- ").is_err());
        assert!(campo(&k(), "p1f3", "x").is_err());
        assert!(campo(&k(), "nome completo", "x").is_err());
        assert_eq!(escrever(b"foobar"), "xmzxw6ytboi");
    }

    /// Todas cabem até ao máximo, e cada uma está num dos lugares onde se procura.
    #[test]
    fn todas_as_palavras_tem_lugar() {
        for n in [1, 40, MAX_PALAVRAS] {
            for volta in 0..20 {
                let v: Vec<String> = (0..n).map(|i| format!("palavra{volta}x{i}")).collect();
                let m = do_texto(&k(), &v.join(" ")).unwrap();
                assert_eq!(m.len(), n);
                for p in &v {
                    let (marca, onde) = palavra(&k(), p);
                    assert!(onde.iter().any(|l| m.get(l) == Some(&marca)));
                }
            }
        }
        let v: Vec<String> = (0..=MAX_PALAVRAS).map(|i| format!("p{i}aa")).collect();
        assert!(do_texto(&k(), &v.join(" ")).unwrap_err().contains("divida"));
    }
}
