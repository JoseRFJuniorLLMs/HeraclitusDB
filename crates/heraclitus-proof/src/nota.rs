//! O estado assinado: a nota de `tlog-checkpoint` sobre `signed-note` (C2SP),
//! com Ed25519.
//!
//! ```text
//! heraclitusdb/<identificador da base>
//! <número de registos>
//! <raiz em base64>
//! base-lsn <LSN do primeiro registo>
//! time <data ISO 8601>
//!
//! — <nome da chave> <base64(4 bytes de identificação || assinatura)>
//! ```
//!
//! Uma testemunha junta a sua linha à mesma nota, com a hora a que viu o estado.

use crate::Erro;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const ED25519: u8 = 1;
const COSSINATURA: u8 = 4;

/// Uma chave pública `nome+hash+base64(0x01 || chave)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChavePublica {
    pub nome: String,
    chave: VerifyingKey,
    /// Entra na identificação: a mesma chave noutro papel é outra chave.
    papel: u8,
}

impl ChavePublica {
    pub fn ler(texto: &str) -> Result<Self, Erro> {
        Self::ler_de(ED25519, texto)
    }

    fn ler_de(papel: u8, texto: &str) -> Result<Self, Erro> {
        let mau = |m: &str| Erro::Formato(format!("chave pública inválida: {m}"));
        let mut p = texto.trim().splitn(3, '+');
        let (Some(nome), Some(id), Some(dados)) = (p.next(), p.next(), p.next()) else {
            return Err(mau("esperava nome+identificação+chave"));
        };
        let dados = STANDARD.decode(dados).map_err(|_| mau("base64"))?;
        let chave = match dados.split_first() {
            Some((p, chave)) if *p == papel => chave,
            Some((&COSSINATURA, _)) => return Err(mau("é de uma testemunha, e não de uma base")),
            Some((&ED25519, _)) => return Err(mau("é de uma base, e não de uma testemunha")),
            _ => return Err(mau("só Ed25519 é aceite")),
        };
        let bytes: [u8; 32] = chave.try_into().map_err(|_| mau("tamanho"))?;
        let k = Self {
            nome: nome.into(),
            chave: VerifyingKey::from_bytes(&bytes).map_err(|_| mau("ponto da curva"))?,
            papel,
        };
        if nome.is_empty() || nome.contains(|c: char| c.is_whitespace()) || k.id_hex() != id {
            return Err(mau("a identificação não corresponde"));
        }
        Ok(k)
    }

    fn id(&self) -> [u8; 4] {
        let h = Sha256::new()
            .chain_update(self.nome.as_bytes())
            .chain_update([b'\n', self.papel])
            .chain_update(self.chave.as_bytes())
            .finalize();
        [h[0], h[1], h[2], h[3]]
    }

    pub fn id_hex(&self) -> String {
        crate::hex(&self.id())
    }

    pub fn texto(&self) -> String {
        let mut d = vec![self.papel];
        d.extend_from_slice(self.chave.as_bytes());
        format!("{}+{}+{}", self.nome, self.id_hex(), STANDARD.encode(d))
    }
}

/// Separa o texto assinado das linhas de assinatura.
fn separar(nota: &str) -> Result<(&str, &str), Erro> {
    if nota.chars().any(|c| c < ' ' && c != '\n') || !nota.ends_with('\n') {
        return Err(Erro::Formato("nota com caracteres inesperados".into()));
    }
    let corte = nota
        .rfind("\n\n")
        .ok_or_else(|| Erro::Formato("nota sem assinaturas".into()))?;
    Ok((&nota[..corte + 1], &nota[corte + 2..]))
}

/// O que `chave` pôs nestas linhas, se lá estiver. Assinaturas de outras chaves
/// são ignoradas, como manda o formato.
fn assinatura_de(linhas: &str, chave: &ChavePublica) -> Result<Option<Vec<u8>>, Erro> {
    for linha in linhas.lines() {
        let Some((nome, dados)) = linha.strip_prefix("— ").and_then(|l| l.split_once(' ')) else {
            return Err(Erro::Formato("linha de assinatura inválida".into()));
        };
        let Ok(dados) = STANDARD.decode(dados) else {
            return Err(Erro::Formato("assinatura que não é base64".into()));
        };
        let Some((id, assinatura)) = dados.split_first_chunk::<4>() else {
            return Err(Erro::Formato("assinatura curta".into()));
        };
        if nome == chave.nome && *id == chave.id() {
            return Ok(Some(assinatura.to_vec()));
        }
    }
    Ok(None)
}

pub(crate) fn conferir_ed25519(
    chave: &ChavePublica,
    texto: &[u8],
    assinatura: &[u8],
) -> Result<bool, Erro> {
    let s = Signature::from_slice(assinatura)
        .map_err(|_| Erro::Formato("assinatura com tamanho errado".into()))?;
    Ok(chave.chave.verify_strict(texto, &s).is_ok())
}

/// Se uma destas linhas é a assinatura de `chave` sobre `texto`.
pub(crate) fn assinou(chave: &ChavePublica, texto: &str, linhas: &str) -> Result<bool, Erro> {
    match assinatura_de(linhas, chave)? {
        Some(a) => conferir_ed25519(chave, texto.as_bytes(), &a),
        None => Ok(false),
    }
}

/// Confere a assinatura de `nota` por `chave` e devolve o texto assinado.
pub fn abrir<'a>(nota: &'a str, chave: &ChavePublica) -> Result<&'a str, Erro> {
    let (texto, linhas) = separar(nota)?;
    let Some(assinatura) = assinatura_de(linhas, chave)? else {
        return Err(Erro::Falso(format!(
            "o estado não está assinado pela chave {}",
            chave.nome
        )));
    };
    if !conferir_ed25519(chave, texto.as_bytes(), &assinatura)? {
        return Err(Erro::Falso("a assinatura do estado não confere".into()));
    }
    Ok(texto)
}

/// A chave pública de uma testemunha: `nome+hash+base64(0x04 || chave)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaveDeTestemunha(ChavePublica);

/// Uma testemunha viu este estado, e ele continuava tudo o que já tinha visto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Testemunho {
    pub nome: String,
    /// Segundos desde 1970, no relógio da testemunha.
    pub hora: u64,
}

impl ChaveDeTestemunha {
    pub fn ler(texto: &str) -> Result<Self, Erro> {
        ChavePublica::ler_de(COSSINATURA, texto).map(Self)
    }

    pub fn nome(&self) -> &str {
        &self.0.nome
    }

    pub fn texto(&self) -> String {
        self.0.texto()
    }

    /// O testemunho desta chave sobre `texto`, procurado em `linhas`. `None` se
    /// não está lá; erro se está e é falso.
    pub fn procurar(&self, texto: &str, linhas: &str) -> Result<Option<Testemunho>, Erro> {
        let Some(dados) = assinatura_de(linhas, &self.0)? else {
            return Ok(None);
        };
        let Some((hora, assinatura)) = dados.split_first_chunk::<8>() else {
            return Err(Erro::Formato("testemunho curto".into()));
        };
        let hora = u64::from_be_bytes(*hora);
        if !conferir_ed25519(
            &self.0,
            texto_testemunhado(texto, hora).as_bytes(),
            assinatura,
        )? {
            return Err(Erro::Falso(format!(
                "o testemunho de {} não confere",
                self.0.nome
            )));
        }
        Ok(Some(Testemunho {
            nome: self.0.nome.clone(),
            hora,
        }))
    }
}

/// A nota só com a assinatura de `chave`.
pub fn so_de(nota: &str, chave: &ChavePublica) -> Result<String, Erro> {
    let texto = abrir(nota, chave)?;
    let assinatura = assinatura_de(separar(nota)?.1, chave)?.unwrap_or_default();
    let dados = [&chave.id()[..], &assinatura].concat();
    Ok(format!(
        "{texto}\n— {} {}\n",
        chave.nome,
        STANDARD.encode(dados)
    ))
}

/// Uma lista de testemunhas, uma por linha: a chave, com o endereço antes se o
/// houver. As linhas vazias e as que começam por `#` ignoram-se.
pub fn ler_testemunhas(texto: &str) -> Result<Vec<(Option<String>, ChaveDeTestemunha)>, Erro> {
    texto
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(i, l)| {
            let na_linha = |m: &str| Erro::Formato(format!("testemunhas, linha {i}: {m}"));
            let campos: Vec<&str> = l.split_whitespace().collect();
            let (endereco, chave) = match campos[..] {
                [chave] => (None, chave),
                [endereco, chave] => (Some(endereco.to_string()), chave),
                _ => return Err(na_linha("esperava um endereço e uma chave")),
            };
            let chave = ChaveDeTestemunha::ler(chave).map_err(|e| na_linha(&e.to_string()))?;
            Ok((endereco, chave))
        })
        .collect()
}

/// O que uma testemunha assina: a hora e o texto do estado
/// ([tlog-cosignature](https://c2sp.org/tlog-cosignature)).
pub fn texto_testemunhado(texto: &str, hora: u64) -> String {
    format!("cosignature/v1\ntime {hora}\n{texto}")
}

/// De quem se exige que tenha visto um estado, e quantos bastam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Testemunhas {
    chaves: Vec<ChaveDeTestemunha>,
    minimo: usize,
}

impl Testemunhas {
    /// `minimo` a `None` exige todas.
    pub fn novas(chaves: Vec<ChaveDeTestemunha>, minimo: Option<usize>) -> Result<Self, Erro> {
        // O que se assina não diz o nome: a mesma chave com dois nomes daria dois
        // testemunhos de uma só testemunha.
        for (i, k) in chaves.iter().enumerate() {
            if let Some(outra) = chaves[..i].iter().find(|o| o.0.chave == k.0.chave) {
                return Err(Erro::Formato(format!(
                    "{} e {} são a mesma testemunha",
                    outra.nome(),
                    k.nome()
                )));
            }
        }
        let minimo = minimo.unwrap_or(chaves.len());
        if minimo == 0 || minimo > chaves.len() {
            return Err(Erro::Formato(format!(
                "não é possível exigir {minimo} de {} testemunhas",
                chaves.len()
            )));
        }
        Ok(Self { chaves, minimo })
    }

    pub fn minimo(&self) -> usize {
        self.minimo
    }

    /// Os testemunhos que esta nota traz, se chegam. A assinatura da base
    /// confere-se à parte.
    pub fn conferir(&self, nota: &str) -> Result<Vec<Testemunho>, Erro> {
        let (texto, linhas) = separar(nota)?;
        let mut v = Vec::new();
        for k in &self.chaves {
            v.extend(k.procurar(texto, linhas)?);
        }
        if v.len() < self.minimo {
            return Err(Erro::Falso(format!(
                "o estado foi visto por {} das {} testemunhas exigidas",
                v.len(),
                self.minimo
            )));
        }
        Ok(v)
    }
}

/// Um estado do log: quantos registos tem e a raiz deles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Estado {
    pub origem: String,
    pub tamanho: u64,
    pub raiz: [u8; 32],
    /// LSN da primeira folha.
    pub base_lsn: u64,
    /// O relógio do servidor quando assinou.
    pub hora: String,
}

impl Estado {
    /// Lê o texto de uma nota já aberta.
    pub fn ler(texto: &str) -> Result<Self, Erro> {
        let mau = |m: &str| Erro::Formato(format!("estado inválido: {m}"));
        let mut l = texto.lines();
        let origem = l
            .next()
            .filter(|o| !o.is_empty())
            .ok_or_else(|| mau("sem origem"))?;
        let numero = l.next().ok_or_else(|| mau("sem tamanho"))?;
        let tamanho: u64 = numero.parse().map_err(|_| mau("tamanho"))?;
        if tamanho.to_string() != numero {
            return Err(mau("tamanho"));
        }
        let raiz = l
            .next()
            .and_then(|r| STANDARD.decode(r).ok())
            .and_then(|r| r.try_into().ok())
            .ok_or_else(|| mau("raiz"))?;
        let (mut base_lsn, mut hora) = (None, String::new());
        for ext in l {
            match ext.split_once(' ') {
                Some(("base-lsn", v)) => base_lsn = v.parse().ok(),
                Some(("time", v)) => hora = v.into(),
                _ => {}
            }
        }
        Ok(Self {
            origem: origem.into(),
            tamanho,
            raiz,
            base_lsn: base_lsn.ok_or_else(|| mau("sem base-lsn"))?,
            hora,
        })
    }

    /// Confere a assinatura e lê o estado, que tem de ser da base da chave.
    pub fn abrir(nota: &str, chave: &ChavePublica) -> Result<Self, Erro> {
        let e = Self::ler(abrir(nota, chave)?)?;
        if e.origem != chave.nome {
            return Err(Erro::Falso(format!(
                "o estado é da base {}, e a chave é de {}",
                e.origem, chave.nome
            )));
        }
        Ok(e)
    }
}

const TROCA: &str = "heraclitusdb key rotation v1";

/// Segue uma troca de chave: a nota tem de estar assinada pela chave que já se
/// conhece e pela nova.
pub fn seguir_troca(nota: &str, atual: &ChavePublica) -> Result<ChavePublica, Erro> {
    let texto = abrir(nota, atual)?;
    let mut l = texto.lines();
    if l.next() != Some(TROCA) || l.next() != Some(&atual.texto()) {
        return Err(Erro::Formato("troca de chave inválida".into()));
    }
    let nova = ChavePublica::ler(l.next().unwrap_or_default())?;
    if nova.nome != atual.nome {
        return Err(Erro::Falso("a chave nova é de outra base".into()));
    }
    abrir(nota, &nova)?;
    Ok(nova)
}
