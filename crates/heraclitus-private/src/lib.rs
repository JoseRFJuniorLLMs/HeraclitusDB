//! Cifrar do lado de quem envia, e procurar sem o servidor ver o conteúdo.
//!
//! O conteúdo e os atributos privados vão num envelope que só abre quem tem a chave. Um
//! campo por que se queira procurar leva uma marca: um HMAC do valor. O servidor
//! compara marcas como compara qualquer atributo, sem saber o que são, e por isso o
//! histórico de um documento, a gravação condicionada e as provas continuam a servir.
//!
//! O formato, para o fazer noutra linguagem, está em `docs/md/DADOS_PRIVADOS.md`.

mod marcas;
pub mod procura;

pub use marcas::{e_lugar as e_marca_de_palavra, palavras, simplificar, MAX_PALAVRAS};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, hmac};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PREFIXO_CHAVE: &str = "hdbpriv1_";
const PREFIXO: &str = "hdbp1.";
const SAL: usize = 32;

/// Um segredo e o que dele se deriva.
struct Chave {
    id: String,
    conteudo: hmac::Key,
    marcas: hmac::Key,
}

/// As chaves de quem envia. A primeira cifra; todas abrem e procuram.
pub struct Chaveiro(Vec<Chave>);

/// O que o servidor não vê.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Privado {
    pub content: Vec<u8>,
    pub attrs: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct EmJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_base64: Option<String>,
    attrs: BTreeMap<String, String>,
}

/// O que se grava no lugar do que é privado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fechado {
    pub content: String,
    /// As marcas, para juntar aos atributos à vista.
    pub attrs: BTreeMap<String, String>,
}

/// Por onde se vai poder procurar.
#[derive(Debug, Clone, Default)]
pub struct Indice {
    /// Atributos privados que levam marca.
    pub campos: Vec<String>,
    /// Marcar também as palavras do conteúdo.
    pub palavras: bool,
}

fn mac(k: &hmac::Key, partes: &[&[u8]]) -> [u8; 32] {
    let mut c = hmac::Context::with_key(k);
    for p in partes {
        c.update(&(p.len() as u64).to_be_bytes());
        c.update(p);
    }
    let mut r = [0; 32];
    r.copy_from_slice(c.sign().as_ref());
    r
}

fn chave_hmac(b: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, b)
}

impl Chave {
    fn ler(linha: &str) -> Result<Self, String> {
        let k = linha
            .strip_prefix(PREFIXO_CHAVE)
            .and_then(|b| URL_SAFE_NO_PAD.decode(b).ok())
            .filter(|b| b.len() == 32)
            .ok_or("o ficheiro não é um chaveiro: cada linha tem de ser hdbpriv1_...")?;
        let k = chave_hmac(&k);
        let derivar =
            |para: &str| hmac::sign(&k, format!("heraclitusdb private v1 {para}").as_bytes());
        let id = derivar("id").as_ref()[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Self {
            id,
            conteudo: chave_hmac(derivar("content").as_ref()),
            marcas: chave_hmac(derivar("tags").as_ref()),
        })
    }

    /// Cada envelope tem a sua chave, e por isso o nonce pode ser sempre zero.
    fn cifra(&self, sal: &[u8]) -> Result<aead::LessSafeKey, String> {
        let k = mac(&self.conteudo, &[sal]);
        aead::UnboundKey::new(&aead::AES_256_GCM, &k)
            .map(aead::LessSafeKey::new)
            .map_err(|_| "a chave não serve".into())
    }
}

/// Um envelope não abre no registo de outro titular.
fn contexto(agente: &str) -> aead::Aad<Vec<u8>> {
    aead::Aad::from([b"heraclitusdb private v1\n", agente.as_bytes()].concat())
}

fn sem_nonce() -> aead::Nonce {
    aead::Nonce::assume_unique_for_key([0; 12])
}

/// O tamanho a que se arredonda: deixa ver só a ordem de grandeza, e cresce 12% no
/// máximo (Padmé).
fn arredondar(n: usize) -> usize {
    if n < 256 {
        return 256;
    }
    let e = n.ilog2();
    let livres = e - (e.ilog2() + 1);
    let resto = (1usize << livres) - 1;
    (n + resto) & !resto
}

impl Chaveiro {
    /// Uma chave por linha.
    pub fn ler(texto: &str) -> Result<Self, String> {
        let chaves = texto
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(Chave::ler)
            .collect::<Result<Vec<_>, _>>()?;
        match chaves.is_empty() {
            true => Err("o chaveiro está vazio".into()),
            false => Ok(Self(chaves)),
        }
    }

    /// Uma linha nova para o chaveiro.
    pub fn nova_chave() -> Result<String, String> {
        let mut k = [0; 32];
        SystemRandom::new()
            .fill(&mut k)
            .map_err(|_| "o sistema não deu números aleatórios")?;
        Ok(format!("{PREFIXO_CHAVE}{}", URL_SAFE_NO_PAD.encode(k)))
    }

    /// Fecha o que é privado de um registo do titular `agente`.
    ///
    /// Duas vezes o mesmo dá envelopes diferentes. Para repetir um envio que ficou sem
    /// resposta, repita o que já fechou.
    pub fn fechar(&self, agente: &str, p: &Privado, indice: &Indice) -> Result<Fechado, String> {
        let mut sal = [0; SAL];
        SystemRandom::new()
            .fill(&mut sal)
            .map_err(|_| "o sistema não deu números aleatórios")?;
        self.fechar_com(&sal, agente, p, indice)
    }

    fn fechar_com(
        &self,
        sal: &[u8; SAL],
        agente: &str,
        p: &Privado,
        indice: &Indice,
    ) -> Result<Fechado, String> {
        let chave = &self.0[0];
        let mut attrs = BTreeMap::new();
        for campo in &indice.campos {
            let valor = p
                .attrs
                .get(campo)
                .ok_or_else(|| format!("{campo}: não é um dos atributos privados"))?;
            attrs.insert(campo.clone(), marcas::campo(&chave.marcas, campo, valor)?);
        }
        if indice.palavras {
            let texto = std::str::from_utf8(&p.content)
                .map_err(|_| "o conteúdo não é texto: não tem palavras para marcar")?;
            attrs.extend(marcas::do_texto(&chave.marcas, texto)?);
        }
        let texto = std::str::from_utf8(&p.content).ok().map(str::to_string);
        let mut claro = serde_json::to_vec(&EmJson {
            content_base64: texto.is_none().then(|| STANDARD.encode(&p.content)),
            content: texto,
            attrs: p.attrs.clone(),
        })
        .map_err(|e| e.to_string())?;
        // Espaços no fim continuam a ser JSON.
        claro.resize(arredondar(claro.len()), b' ');
        chave
            .cifra(sal)?
            .seal_in_place_append_tag(sem_nonce(), contexto(agente), &mut claro)
            .map_err(|_| "não se conseguiu cifrar")?;
        let content = format!(
            "{PREFIXO}{}.{}",
            chave.id,
            URL_SAFE_NO_PAD.encode([&sal[..], &claro].concat())
        );
        Ok(Fechado { content, attrs })
    }

    /// `None` se o conteúdo não é um envelope.
    pub fn abrir(&self, agente: &str, content: &str) -> Result<Option<Privado>, String> {
        let Some((id, corpo)) = content
            .strip_prefix(PREFIXO)
            .and_then(|r| r.split_once('.'))
        else {
            return Ok(None);
        };
        let chave = self
            .0
            .iter()
            .find(|k| k.id == id)
            .ok_or_else(|| format!("falta no chaveiro a chave {id}"))?;
        let corpo = URL_SAFE_NO_PAD
            .decode(corpo)
            .ok()
            .filter(|c| c.len() > SAL)
            .ok_or("o envelope está estragado")?;
        let (sal, cifrado) = corpo.split_at(SAL);
        let mut cifrado = cifrado.to_vec();
        let claro = chave
            .cifra(sal)?
            .open_in_place(sem_nonce(), contexto(agente), &mut cifrado)
            .map_err(|_| "o envelope não abre: foi alterado, ou é do registo de outro titular")?;
        let j: EmJson = serde_json::from_slice(claro).map_err(|e| e.to_string())?;
        let content = match (j.content, j.content_base64) {
            (Some(t), None) => t.into_bytes(),
            (None, Some(b)) => STANDARD.decode(b).map_err(|e| e.to_string())?,
            _ => return Err("o envelope tem de ter um conteúdo".into()),
        };
        Ok(Some(Privado {
            content,
            attrs: j.attrs,
        }))
    }

    /// As marcas que este valor pode ter neste campo, uma por chave. É o que se põe
    /// numa consulta, num `HISTORY` ou no alcance de uma credencial.
    pub fn marcas(&self, campo: &str, valor: &str) -> Result<Vec<String>, String> {
        self.0
            .iter()
            .map(|k| marcas::campo(&k.marcas, campo, valor))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chaveiro() -> Chaveiro {
        let um = URL_SAFE_NO_PAD.encode([7; 32]);
        let dois = URL_SAFE_NO_PAD.encode([9; 32]);
        Chaveiro::ler(&format!("# atual\nhdbpriv1_{um}\n\nhdbpriv1_{dois}\n")).unwrap()
    }

    fn privado(texto: &str) -> Privado {
        Privado {
            content: texto.into(),
            attrs: [("cpf".to_string(), "123.456.789-01".to_string())].into(),
        }
    }

    #[test]
    fn fecha_e_abre() {
        let c = chaveiro();
        let i = Indice {
            campos: vec!["cpf".into()],
            palavras: true,
        };
        for texto in ["", "olá", &"palavra ".repeat(1000)] {
            let p = privado(texto);
            let f = c.fechar("t-1", &p, &i).unwrap();
            assert_eq!(c.abrir("t-1", &f.content).unwrap(), Some(p.clone()));
            assert_ne!(c.fechar("t-1", &p, &i).unwrap().content, f.content);
            let tudo = format!("{f:?}");
            assert!(!tudo.contains("456.789") && !tudo.contains("palavra"));
            // De outro titular, alterado ou com outra chave não abre.
            assert!(c.abrir("t-2", &f.content).is_err());
            let mut mau = f.content.clone().into_bytes();
            let n = mau.len() / 2;
            mau[n] = if mau[n] == b'A' { b'B' } else { b'A' };
            assert!(c.abrir("t-1", std::str::from_utf8(&mau).unwrap()).is_err());
            let outra = Chaveiro::ler(&Chaveiro::nova_chave().unwrap()).unwrap();
            let e = outra.abrir("t-1", &f.content).unwrap_err();
            assert!(e.contains("falta no chaveiro"), "{e}");
        }
        let binario = Privado {
            content: vec![0xff, 0],
            ..Default::default()
        };
        let f = c.fechar("a", &binario, &Indice::default()).unwrap();
        assert_eq!(c.abrir("a", &f.content).unwrap(), Some(binario));
        assert_eq!(c.abrir("a", "texto à vista").unwrap(), None);
    }

    #[test]
    fn uma_chave_antiga_continua_a_abrir_e_a_procurar() {
        let c = chaveiro();
        let so_antiga =
            Chaveiro::ler(&format!("hdbpriv1_{}", URL_SAFE_NO_PAD.encode([9; 32]))).unwrap();
        let i = Indice {
            campos: vec!["cpf".into()],
            palavras: false,
        };
        let f = so_antiga.fechar("a", &privado("x"), &i).unwrap();
        assert!(c.abrir("a", &f.content).unwrap().is_some());
        // Escrito de outra maneira, é o mesmo valor.
        let m = c.marcas("cpf", "12345678901").unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m[1], f.attrs["cpf"]);
        // Noutro campo, o mesmo valor tem outra marca.
        assert_ne!(c.marcas("outro", "12345678901").unwrap()[1], m[1]);
    }

    /// O tamanho do envelope só mostra a ordem de grandeza.
    #[test]
    fn o_tamanho_arredonda_se() {
        assert_eq!(arredondar(0), 256);
        assert_eq!(arredondar(256), 256);
        assert_eq!(arredondar(257), 272);
        for n in (256..200_000).step_by(37) {
            let a = arredondar(n);
            assert!(a >= n && a as f64 <= n as f64 * 1.12, "{n} -> {a}");
            assert_eq!(arredondar(a), a);
        }
        let c = chaveiro();
        let t = |s: &str| {
            let f = c.fechar("a", &privado(s), &Indice::default()).unwrap();
            f.content.len()
        };
        assert_eq!(t("sim"), t("não, de maneira nenhuma"));
    }

    /// O que está em `docs/md/DADOS_PRIVADOS.md`, para quem o fizer noutra linguagem.
    #[test]
    fn os_vetores_do_documento() {
        let doc = include_str!("../../../docs/md/DADOS_PRIVADOS.md");
        let bloco = doc.split("```json\n").nth(1).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(bloco.split("```").next().unwrap()).unwrap();
        let t = |k: &str| v[k].as_str().unwrap();
        let c = Chaveiro::ler(t("key")).unwrap();
        let p = Privado {
            content: t("content").into(),
            attrs: serde_json::from_value(v["attrs"].clone()).unwrap(),
        };
        let i = Indice {
            campos: vec!["cpf".into()],
            palavras: true,
        };
        let sal: [u8; 32] = URL_SAFE_NO_PAD
            .decode(t("salt"))
            .unwrap()
            .try_into()
            .unwrap();
        let f = c.fechar_com(&sal, t("agent_id"), &p, &i).unwrap();
        assert_eq!(serde_json::json!(f.content), v["stored"]["content"]);
        assert_eq!(serde_json::json!(f.attrs), v["stored"]["attrs"]);
    }
}
