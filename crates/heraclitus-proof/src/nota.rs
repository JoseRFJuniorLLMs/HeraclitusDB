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

use crate::Erro;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const ED25519: u8 = 1;

/// Uma chave pública `nome+hash+base64(0x01 || chave)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChavePublica {
    pub nome: String,
    chave: VerifyingKey,
}

impl ChavePublica {
    pub fn ler(texto: &str) -> Result<Self, Erro> {
        let mau = |m: &str| Erro::Formato(format!("chave pública inválida: {m}"));
        let mut p = texto.trim().splitn(3, '+');
        let (Some(nome), Some(id), Some(dados)) = (p.next(), p.next(), p.next()) else {
            return Err(mau("esperava nome+identificação+chave"));
        };
        let dados = STANDARD.decode(dados).map_err(|_| mau("base64"))?;
        let Some((&ED25519, chave)) = dados.split_first() else {
            return Err(mau("só Ed25519 é aceite"));
        };
        let bytes: [u8; 32] = chave.try_into().map_err(|_| mau("tamanho"))?;
        let k = Self {
            nome: nome.into(),
            chave: VerifyingKey::from_bytes(&bytes).map_err(|_| mau("ponto da curva"))?,
        };
        if nome.is_empty() || nome.contains(|c: char| c.is_whitespace()) || k.id_hex() != id {
            return Err(mau("a identificação não corresponde"));
        }
        Ok(k)
    }

    fn id(&self) -> [u8; 4] {
        let h = Sha256::new()
            .chain_update(self.nome.as_bytes())
            .chain_update([b'\n', ED25519])
            .chain_update(self.chave.as_bytes())
            .finalize();
        [h[0], h[1], h[2], h[3]]
    }

    fn id_hex(&self) -> String {
        crate::hex(&self.id())
    }

    pub fn texto(&self) -> String {
        let mut d = vec![ED25519];
        d.extend_from_slice(self.chave.as_bytes());
        format!("{}+{}+{}", self.nome, self.id_hex(), STANDARD.encode(d))
    }
}

/// Confere a assinatura de `nota` por `chave` e devolve o texto assinado.
pub fn abrir<'a>(nota: &'a str, chave: &ChavePublica) -> Result<&'a str, Erro> {
    if nota.chars().any(|c| c < ' ' && c != '\n') || !nota.ends_with('\n') {
        return Err(Erro::Formato("nota com caracteres inesperados".into()));
    }
    let corte = nota
        .rfind("\n\n")
        .ok_or_else(|| Erro::Formato("nota sem assinaturas".into()))?;
    let (texto, assinaturas) = (&nota[..corte + 1], &nota[corte + 2..]);
    for linha in assinaturas.lines() {
        let Some((nome, dados)) = linha.strip_prefix("— ").and_then(|l| l.split_once(' ')) else {
            return Err(Erro::Formato("linha de assinatura inválida".into()));
        };
        let Ok(dados) = STANDARD.decode(dados) else {
            return Err(Erro::Formato("assinatura que não é base64".into()));
        };
        let Some((id, assinatura)) = dados.split_first_chunk::<4>() else {
            return Err(Erro::Formato("assinatura curta".into()));
        };
        // Assinaturas de outras chaves são ignoradas, como manda o formato.
        if nome != chave.nome || *id != chave.id() {
            continue;
        }
        let s = Signature::from_slice(assinatura)
            .map_err(|_| Erro::Formato("assinatura com tamanho errado".into()))?;
        return chave
            .chave
            .verify_strict(texto.as_bytes(), &s)
            .map(|()| texto)
            .map_err(|_| Erro::Falso("a assinatura do estado não confere".into()));
    }
    Err(Erro::Falso(format!(
        "o estado não está assinado pela chave {}",
        chave.nome
    )))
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
