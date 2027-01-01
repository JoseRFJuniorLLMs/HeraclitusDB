//! Quem assinou cada registo, e de quem era a chave nessa altura
//! (`FORMATO_DAS_PROVAS.md`, secção 7).
//!
//! As declarações das chaves vêm no pacote como registos do log, provados como os
//! outros. A ordem delas diz de quem era cada chave. O que o pacote não pode dizer é
//! se ficou de fora uma mais recente.

use crate::nota::{assinou, ChavePublica};
use crate::prova::Conferido;
use crate::registo::Registo;
use crate::Erro;
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

const AUTOR: &str = "__heraclitus_author";
const PROVA: &str = "__heraclitus_author_proof";
const RESERVADO: &str = "__heraclitus_";
const AGENTE: &str = "heraclitus-authors";
const TIPO: &str = "AuthorKey";

/// Quem assinou um registo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Autoria {
    pub autor: String,
    pub chave: ChavePublica,
    /// Milissegundos desde 1970, no relógio do autor.
    pub assinado_em: u64,
    /// Quem disse que a chave é do autor. `None` se não se deram chaves para o
    /// confirmar.
    pub inscrita_por: Option<String>,
    /// A chave foi cancelada depois, por desconfiança desde esta data, que é
    /// anterior ao registo.
    pub duvidosa_desde: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acto {
    Inscrever,
    Trocar { antiga: Box<ChavePublica> },
    Cancelar { desde: Option<u64> },
}

/// Uma mudança na chave de um autor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaracao {
    pub lsn: u64,
    base: String,
    pub acto: Acto,
    depois: Option<u64>,
    pub chave: ChavePublica,
    texto: String,
    linhas: String,
}

/// `SHA-256("HRKL6:SUBMISSION:V1" || ...)`: tudo o que o autor enviou.
pub fn resumo_do_envio(r: &Registo) -> [u8; 32] {
    fn varint(h: &mut Sha256, mut v: usize) {
        while v > 0x7f {
            h.update([(v & 0x7f) as u8 | 0x80]);
            v >>= 7;
        }
        h.update([v as u8]);
    }
    fn blob(h: &mut Sha256, b: &[u8]) {
        varint(h, b.len());
        h.update(b);
    }
    let mut h = Sha256::new();
    h.update(b"HRKL6:SUBMISSION:V1");
    for b in [r.agente.as_bytes(), r.sessao.as_bytes(), r.tipo.as_bytes()] {
        blob(&mut h, b);
    }
    blob(&mut h, &r.conteudo);
    h.update([r.vetor.is_some() as u8]);
    for parte in r.vetor.iter().flatten() {
        varint(&mut h, parte.len());
        parte.iter().for_each(|x| h.update(x.to_le_bytes()));
    }
    let do_autor = || {
        r.atributos
            .iter()
            .filter(|(k, _)| !k.starts_with(RESERVADO))
    };
    varint(&mut h, do_autor().count());
    for (k, v) in do_autor() {
        blob(&mut h, k.as_bytes());
        blob(&mut h, v.as_bytes());
    }
    varint(&mut h, r.pais.len());
    r.pais.iter().for_each(|p| h.update(p));
    for data in [r.valido_de, r.valido_ate] {
        h.update([data.is_some() as u8]);
        if let Some(d) = data {
            h.update(d.to_le_bytes());
        }
    }
    h.finalize().into()
}

impl Declaracao {
    /// `None` se o registo não é uma declaração.
    pub fn de(lsn: u64, r: &Registo) -> Result<Option<Self>, Erro> {
        if r.agente != AGENTE || r.tipo != TIPO {
            return Ok(None);
        }
        let mau = || Erro::Falso(format!("a declaração do LSN {lsn} está mal escrita"));
        let nota = std::str::from_utf8(&r.conteudo).map_err(|_| mau())?;
        let (corpo, linhas) = nota.rsplit_once("\n\n").ok_or_else(mau)?;
        let campos: Vec<(&str, &str)> = corpo
            .lines()
            .skip(3)
            .map(|l| l.split_once(' ').ok_or_else(mau))
            .collect::<Result<_, _>>()?;
        let numero = |s: &str| match s.parse::<u64>() {
            Ok(n) if n.to_string() == s => Ok(n),
            _ => Err(mau()),
        };
        let [titulo, base, acto] = corpo.lines().take(3).collect::<Vec<_>>()[..] else {
            return Err(mau());
        };
        let (acto, depois, chave) = match (acto, &campos[..]) {
            ("enroll", [("after", d), ("key", k), ("time", t)]) => {
                numero(t)?;
                (Acto::Inscrever, d, k)
            }
            ("rotate", [("after", d), ("old", o), ("key", k), ("time", t)]) => {
                numero(t)?;
                let antiga = Box::new(ChavePublica::ler(o)?);
                (Acto::Trocar { antiga }, d, k)
            }
            ("revoke", [("after", d), ("key", k), ("time", t)]) => {
                numero(t)?;
                (Acto::Cancelar { desde: None }, d, k)
            }
            ("revoke", [("after", d), ("key", k), ("since", s), ("time", t)]) => {
                numero(t)?;
                let desde = Some(numero(s)?);
                (Acto::Cancelar { desde }, d, k)
            }
            _ => return Err(mau()),
        };
        if titulo != "heraclitusdb author key v1" || corpo.contains('\r') {
            return Err(mau());
        }
        Ok(Some(Self {
            lsn,
            base: base.into(),
            acto,
            depois: match *depois {
                "none" => None,
                n => Some(numero(n)?),
            },
            chave: ChavePublica::ler(chave)?,
            texto: format!("{corpo}\n"),
            linhas: linhas.into(),
        }))
    }

    pub fn autor(&self) -> &str {
        &self.chave.nome
    }

    fn assinada_por(&self, k: &ChavePublica) -> Result<bool, Erro> {
        assinou(k, &self.texto, &self.linhas)
    }

    /// Quem inscreve não é a própria chave: ninguém se inscreve a si próprio.
    fn assinada_por_algum(&self, v: &[ChavePublica]) -> Result<Option<String>, Erro> {
        for k in v.iter().filter(|k| **k != self.chave) {
            if self.assinada_por(k)? {
                return Ok(Some(k.nome.clone()));
            }
        }
        Ok(None)
    }

    fn da_chave_a(&self, autor: &str) -> bool {
        self.autor() == autor && !matches!(self.acto, Acto::Cancelar { .. })
    }
}

/// Confere as assinaturas de autoria de um pacote já conferido. Por cada registo,
/// quem o assinou, ou `None` se não está assinado ou não se pode ler.
///
/// `base` é o nome da base para que os autores assinaram: o da chave dela ou, num
/// cluster, o que lá estiver configurado. Sem `registadores` confere-se a assinatura,
/// e fica por confirmar de quem é a chave.
pub fn conferir_autoria(
    registos: &[Conferido],
    base: &str,
    registadores: &[ChavePublica],
) -> Result<Vec<Option<Autoria>>, Erro> {
    let mut declaracoes = Vec::new();
    for c in registos {
        if let Some(r) = c.legivel() {
            declaracoes.extend(Declaracao::de(c.registo.lsn, r)?);
        }
    }
    declaracoes.sort_by_key(|d| d.lsn);
    registos
        .iter()
        .map(|c| match c.legivel() {
            Some(r) if r.atributos.contains_key(AUTOR) || r.atributos.contains_key(PROVA) => {
                let (lsn, gravado) = (c.registo.lsn, c.registo.hlc >> 16);
                conferir(r, gravado, lsn, &declaracoes, base, registadores)
                    .map(Some)
                    .map_err(|e| match e {
                        Erro::Falso(m) => Erro::Falso(format!("autoria do LSN {lsn}: {m}")),
                        e => e,
                    })
            }
            _ => Ok(None),
        })
        .collect()
}

fn conferir(
    r: &Registo,
    gravado: u64,
    lsn: u64,
    declaracoes: &[Declaracao],
    base: &str,
    registadores: &[ChavePublica],
) -> Result<Autoria, Erro> {
    let falso = |m: String| Err(Erro::Falso(m));
    let (Some(autor), Some(prova)) = (r.atributos.get(AUTOR), r.atributos.get(PROVA)) else {
        return falso("o registro diz-se assinado e não traz a assinatura".into());
    };
    let partes: Vec<&str> = prova.split(' ').collect();
    let [envio, hora, da_chave, assinatura] = partes[..] else {
        return falso("a assinatura está mal escrita".into());
    };
    let (Ok(hora), Ok(da_chave), Ok(assinatura)) = (
        hora.parse::<u64>(),
        da_chave.parse::<u64>(),
        STANDARD.decode(assinatura),
    ) else {
        return falso("a assinatura está mal escrita".into());
    };

    let em = |l: u64| declaracoes.iter().find(|d| d.lsn == l);
    let falta = |l: u64| {
        Erro::Falso(format!(
            "falta no pacote a declaração do LSN {l}, da chave de {autor}"
        ))
    };
    let origem = em(da_chave).ok_or_else(|| falta(da_chave))?;
    if da_chave >= lsn || !origem.da_chave_a(autor) {
        return falso(format!(
            "a declaração do LSN {da_chave} não dá nenhuma chave a {autor}"
        ));
    }
    if let Some(d) = declaracoes
        .iter()
        .find(|d| d.autor() == autor && d.lsn > da_chave && d.lsn < lsn)
    {
        return falso(format!(
            "a chave que assinou já não era a de {autor}: mudou no LSN {}",
            d.lsn
        ));
    }

    // Da chave até à inscrição de que ela descende.
    let mut d = origem;
    let inscrita_por = loop {
        if d.base != base {
            return falso(format!(
                "a chave de {autor} é para a base {}, e esta é a {base}",
                d.base
            ));
        }
        if !d.assinada_por(&d.chave)? {
            return falso(format!("a chave do LSN {} não assinou a declaração", d.lsn));
        }
        let Acto::Trocar { antiga } = &d.acto else {
            let por = d.assinada_por_algum(registadores)?;
            if por.is_none() && !registadores.is_empty() {
                return falso(format!(
                    "a chave de {autor} não foi inscrita por ninguém em quem confie"
                ));
            }
            break por;
        };
        if !d.assinada_por(antiga)? {
            return falso(format!(
                "a chave antiga não assinou a troca do LSN {}",
                d.lsn
            ));
        }
        let Some(antes) = d.depois.filter(|l| *l < d.lsn) else {
            return falso(format!("a troca do LSN {} não vem depois de nada", d.lsn));
        };
        let anterior = em(antes).ok_or_else(|| falta(antes))?;
        if !anterior.da_chave_a(autor) || anterior.chave != **antiga {
            return falso(format!(
                "a chave antiga da troca do LSN {} não era a de {autor}",
                d.lsn
            ));
        }
        d = anterior;
    };

    let texto = format!(
        "heraclitusdb authorship v1\n{base}\nauthor {autor}\nsubmission {envio}\nsha256 {}\ntime {hora}\n",
        STANDARD.encode(resumo_do_envio(r))
    );
    if !crate::nota::conferir_ed25519(&origem.chave, texto.as_bytes(), &assinatura)? {
        return falso(format!("a assinatura não é da chave de {autor}"));
    }

    let mut duvidosa_desde: Option<u64> = None;
    for d in declaracoes
        .iter()
        .filter(|d| d.autor() == autor && d.lsn > lsn)
    {
        if let Acto::Cancelar { desde: Some(desde) } = d.acto {
            let valida = d.base == base
                && (d.assinada_por(&d.chave)?
                    || registadores.is_empty()
                    || d.assinada_por_algum(registadores)?.is_some());
            if valida && desde <= gravado {
                duvidosa_desde = Some(duvidosa_desde.map_or(desde, |x| x.min(desde)));
            }
        }
    }
    Ok(Autoria {
        autor: autor.clone(),
        chave: origem.chave.clone(),
        assinado_em: hora,
        inscrita_por,
        duvidosa_desde,
    })
}
