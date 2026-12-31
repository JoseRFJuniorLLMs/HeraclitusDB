//! O pacote de evidência (um registo ou muitos) e a continuidade entre estados.

use crate::arvore::{verificar_consistencia, verificar_inclusao};
use crate::nota::{seguir_troca, ChavePublica, Estado};
use crate::registo::{self, Registo, ATRIBUTO_CIFRADO, ATRIBUTO_COMPROMISSO};
use crate::{hex, unhex, Erro};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

pub const FORMATO_EVIDENCIA: &str = "heraclitusdb/evidence/v1";
pub const FORMATO_CONSISTENCIA: &str = "heraclitusdb/consistency/v1";

/// Um pacote de evidência. O comprovante de uma gravação é um pacote com um só
/// registo.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidencia {
    pub format: String,
    /// O estado assinado contra o qual todos os registos se provam.
    pub state: String,
    pub records: Vec<ProvaDeRegisto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvaDeRegisto {
    /// Os bytes canónicos do registo tal como está no log, em base64. Falta quando
    /// o conteúdo foi descartado pela retenção.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// O que ficou de um registo descartado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discarded: Option<Descartado>,
    /// Os nós do caminho até à raiz, em hexadecimal.
    pub path: Vec<String>,
    /// Só em registos cifrados: o que abre o compromisso.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<Abertura>,
}

/// Prova-se que naquele LSN esteve um registo com este resumo. Quem tenha uma cópia
/// do registo calcula-lhe o resumo e vê se é o mesmo.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descartado {
    pub lsn: u64,
    pub record_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Abertura {
    pub salt: String,
    /// O registo em claro, nos mesmos bytes canónicos, com o LSN a zero.
    pub record: String,
}

/// A prova de que um estado continua outro.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consistencia {
    pub format: String,
    pub from_size: u64,
    pub state: String,
    pub proof: Vec<String>,
    /// As trocas de chave do servidor, por ordem.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Conteudo {
    /// O registo não está cifrado: `registo` é o conteúdo.
    EmClaro,
    /// Cifrado, e o pacote abre o compromisso: aqui está em claro.
    Aberto(Box<Registo>),
    /// Cifrado e sem abertura: prova-se que existe, não o que diz.
    Fechado,
    /// O servidor já não tem o conteúdo: de `registo` só o LSN é certo.
    Descartado,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Conferido {
    pub registo: Registo,
    pub resumo: [u8; 32],
    pub conteudo: Conteudo,
}

impl Conferido {
    /// O registo legível, se o pacote o traz.
    pub fn legivel(&self) -> Option<&Registo> {
        match &self.conteudo {
            Conteudo::EmClaro => Some(&self.registo),
            Conteudo::Aberto(r) => Some(r),
            Conteudo::Fechado | Conteudo::Descartado => None,
        }
    }
}

fn nos(lista: &[String]) -> Result<Vec<[u8; 32]>, Erro> {
    lista
        .iter()
        .map(|h| unhex(h).ok_or_else(|| Erro::Formato("nó de prova inválido".into())))
        .collect()
}

fn b64(s: &str) -> Result<Vec<u8>, Erro> {
    STANDARD
        .decode(s)
        .map_err(|_| Erro::Formato("base64 inválido".into()))
}

/// Confere um pacote de evidência inteiro contra a chave pública da base. Um
/// registo que falhe reprova o pacote.
pub fn conferir(pacote: &str, chave: &ChavePublica) -> Result<(Estado, Vec<Conferido>), Erro> {
    let p: Evidencia =
        serde_json::from_str(pacote).map_err(|e| Erro::Formato(format!("pacote: {e}")))?;
    if p.format != FORMATO_EVIDENCIA {
        return Err(Erro::Formato(format!("formato desconhecido: {}", p.format)));
    }
    let estado = Estado::abrir(&p.state, chave)?;
    if p.records.is_empty() {
        return Err(Erro::Falso("o pacote não tem nenhum registro".into()));
    }
    let mut vistos = std::collections::BTreeSet::new();
    let registos = p
        .records
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let c = conferir_registo(r, &estado).map_err(|e| match e {
                Erro::Falso(m) => Erro::Falso(format!("registro {}: {m}", i + 1)),
                Erro::Formato(m) => Erro::Formato(format!("registro {}: {m}", i + 1)),
                e => e,
            })?;
            if !vistos.insert(c.registo.lsn) {
                return Err(Erro::Falso(format!(
                    "o LSN {} vem duas vezes",
                    c.registo.lsn
                )));
            }
            Ok(c)
        })
        .collect::<Result<_, _>>()?;
    Ok((estado, registos))
}

fn conferir_registo(p: &ProvaDeRegisto, estado: &Estado) -> Result<Conferido, Erro> {
    let (registo, resumo) = match (&p.record, &p.discarded) {
        (Some(r), None) => {
            let canonico = b64(r)?;
            (registo::ler(&canonico)?, registo::resumo(&canonico))
        }
        (None, Some(d)) => {
            let resumo = unhex(&d.record_hash)
                .ok_or_else(|| Erro::Formato("resumo do registro inválido".into()))?;
            (Registo::so_o_lsn(d.lsn), resumo)
        }
        _ => {
            return Err(Erro::Formato(
                "um registro traz o conteúdo ou diz que foi descartado, e só uma das coisas".into(),
            ))
        }
    };
    // A posição sai do próprio registo: o LSN faz parte do que se prova.
    let indice = registo
        .lsn
        .checked_sub(estado.base_lsn)
        .ok_or_else(|| Erro::Falso("LSN anterior ao início da árvore".into()))?;
    if !verificar_inclusao(
        &resumo,
        indice,
        estado.tamanho,
        &nos(&p.path)?,
        &estado.raiz,
    ) {
        return Err(Erro::Falso(format!(
            "o LSN {} não está no estado assinado com este conteúdo",
            registo.lsn
        )));
    }
    if p.discarded.is_some() {
        if p.opening.is_some() {
            return Err(Erro::Falso("abertura num registro descartado".into()));
        }
        return Ok(Conferido {
            registo,
            resumo,
            conteudo: Conteudo::Descartado,
        });
    }
    let cifrado = registo.atributos.contains_key(ATRIBUTO_CIFRADO);
    let conteudo = match (&p.opening, cifrado) {
        (None, false) => Conteudo::EmClaro,
        (None, true) => Conteudo::Fechado,
        (Some(_), false) => {
            return Err(Erro::Falso(
                "abertura num registro que não está cifrado".into(),
            ))
        }
        (Some(a), true) => {
            let sal = unhex(&a.salt).ok_or_else(|| Erro::Formato("sal inválido".into()))?;
            let claro = b64(&a.record)?;
            let esperado = registo
                .atributos
                .get(ATRIBUTO_COMPROMISSO)
                .ok_or_else(|| Erro::Falso("o registro provado não tem compromisso".into()))?;
            if hex(&registo::compromisso(&sal, &claro)) != *esperado {
                return Err(Erro::Falso(
                    "o conteúdo em claro não é o que foi gravado".into(),
                ));
            }
            let claro = registo::ler(&claro)?;
            if (claro.id, &claro.agente, &claro.sessao)
                != (registo.id, &registo.agente, &registo.sessao)
            {
                return Err(Erro::Falso("a abertura é de outro registro".into()));
            }
            Conteudo::Aberto(Box::new(claro))
        }
    };
    Ok(Conferido {
        registo,
        resumo,
        conteudo,
    })
}

/// O que um auditor guarda entre duas conferências.
#[derive(Debug, Clone, PartialEq)]
pub struct Confiado {
    pub chave: ChavePublica,
    pub estado: Estado,
    pub nota: String,
}

/// Parte do estado em que já se confia e aceita o novo só se o continuar.
/// `anterior` a `None` é a primeira vez: aceita-se o estado assinado e é a
/// partir dele que se passa a vigiar.
pub fn avancar(
    chave: &ChavePublica,
    anterior: Option<&Confiado>,
    resposta: &str,
) -> Result<Confiado, Erro> {
    let r: Consistencia =
        serde_json::from_str(resposta).map_err(|e| Erro::Formato(format!("resposta: {e}")))?;
    if r.format != FORMATO_CONSISTENCIA {
        return Err(Erro::Formato(format!("formato desconhecido: {}", r.format)));
    }
    let mut chave = anterior.map_or(chave, |a| &a.chave).clone();
    for troca in &r.key_rotations {
        // As trocas anteriores à chave que já se conhece não dizem nada.
        match seguir_troca(troca, &chave) {
            Ok(nova) => chave = nova,
            Err(_) => continue,
        }
    }
    let estado = Estado::abrir(&r.state, &chave)?;
    if let Some(a) = anterior {
        let (de, para) = (a.estado.tamanho, estado.tamanho);
        if para < de {
            return Err(Erro::Encolheu { de, para });
        }
        if estado.base_lsn != a.estado.base_lsn {
            return Err(Erro::Reescrito { tamanho: de });
        }
        if r.from_size != de {
            return Err(Erro::Formato(format!(
                "a prova parte de {} registros e não de {de}",
                r.from_size
            )));
        }
        if !verificar_consistencia(de, para, &a.estado.raiz, &estado.raiz, &nos(&r.proof)?) {
            return Err(Erro::Reescrito { tamanho: de });
        }
    }
    Ok(Confiado {
        chave,
        estado,
        nota: r.state,
    })
}
