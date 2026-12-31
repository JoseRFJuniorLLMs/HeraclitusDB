//! Procurar por marcas, abrir o que vem e conferir que é o que se pediu.

use crate::{marcas, simplificar, Chaveiro, Privado};
use heraclitus_client::Client;
use serde::Deserialize;
use std::collections::BTreeMap;

/// Registos por pedido ao servidor.
const PAGINA: usize = 200;

/// O que se procura. Tem de bater tudo.
#[derive(Debug, Clone, Default)]
pub struct Pedido {
    pub campos: Vec<(String, String)>,
    pub palavras: Vec<String>,
    pub kind: Option<String>,
    /// Quantos registos, no máximo, dos mais antigos para os mais novos.
    pub limite: usize,
}

/// Um registo como o servidor o mostra.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Registo {
    pub lsn: u64,
    #[serde(alias = "event_id")]
    pub id: String,
    pub agent_id: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub ts_hlc: u64,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

/// Um registo já aberto.
#[derive(Debug, Clone, PartialEq)]
pub struct Achado {
    /// Como estava no servidor.
    pub registo: Registo,
    pub privado: Privado,
}

#[derive(Debug, Default)]
pub struct Resultado {
    pub achados: Vec<Achado>,
    /// Registos que vieram e não abrem, ou que não têm o que se pediu. O servidor não
    /// os inventa: alguém mexeu neles, ou falta uma chave.
    pub suspeitos: Vec<String>,
}

impl Pedido {
    /// A palavra por que se pergunta ao servidor quando não há campos. A mais comprida
    /// costuma ser a mais rara; as outras conferem-se cá.
    fn maior(&self) -> Option<&String> {
        self.palavras.iter().max_by_key(|p| p.len())
    }

    /// `None`: não tem o que as marcas por que veio dizem que tem.
    fn bate(&self, p: &Privado) -> Option<bool> {
        let campos = self.campos.iter().all(|(k, v)| {
            p.attrs
                .get(k)
                .is_some_and(|t| simplificar(t) == simplificar(v))
        });
        let tem = match self.palavras.is_empty() {
            true => Default::default(),
            false => marcas::palavras(&String::from_utf8_lossy(&p.content)),
        };
        let prometido = match self.campos.is_empty() {
            true => self.maior().is_some_and(|p| tem.contains(p)),
            false => campos,
        };
        prometido.then(|| self.palavras.iter().all(|p| tem.contains(p)))
    }
}

/// As condições a pedir ao servidor. Cada uma usa o índice de atributos, e a resposta é
/// a reunião de todas.
fn condicoes(k: &Chaveiro, p: &Pedido) -> Result<Vec<String>, String> {
    let mut r = Vec::new();
    for chave in &k.0 {
        let campos = p
            .campos
            .iter()
            .map(|(c, v)| {
                let m = marcas::campo(&chave.marcas, c, v)?;
                Ok(format!("n.{c} = \"{m}\""))
            })
            .collect::<Result<Vec<_>, String>>()?;
        if !campos.is_empty() {
            r.push(campos.join(" AND "));
            continue;
        }
        let maior = p.maior().ok_or("diga o que procura")?;
        let (marca, onde) = marcas::palavra(&chave.marcas, maior);
        r.extend(onde.iter().map(|l| format!("n.{l} = \"{marca}\"")));
    }
    Ok(r)
}

pub async fn procurar(c: &mut Client, k: &Chaveiro, p: &Pedido) -> Result<Resultado, String> {
    let mut pedido = Pedido {
        palavras: Vec::new(),
        ..p.clone()
    };
    for texto in &p.palavras {
        let palavras = marcas::palavras(texto);
        if palavras.is_empty() {
            return Err(format!(
                "{texto:?}: só se procuram palavras de três letras ou mais"
            ));
        }
        pedido.palavras.extend(palavras);
    }
    let no = match &pedido.kind {
        Some(k) => format!("(n:{k})"),
        None => "(n)".into(),
    };
    let mut achados = BTreeMap::new();
    let mut suspeitos = BTreeMap::new();
    for condicao in condicoes(k, &pedido)? {
        let (mut desde, mut certos) = (0, 0);
        while certos < pedido.limite {
            let q = format!(
                "MATCH {no} WHERE {condicao} AND n.lsn >= {desde} RETURN n ORDER BY n.lsn LIMIT {PAGINA}"
            );
            let v = c.query(&q).await.map_err(|s| s.message().to_string())?;
            let pagina: Vec<Registo> = serde_json::from_value(v).map_err(|e| e.to_string())?;
            let cheia = pagina.len() == PAGINA;
            for registo in pagina {
                desde = registo.lsn + 1;
                let lsn = registo.lsn;
                match k.abrir(&registo.agent_id, &registo.content) {
                    Ok(privado) => match privado.map(|p| (pedido.bate(&p), p)) {
                        Some((Some(true), privado)) => {
                            certos += 1;
                            achados.insert(lsn, Achado { registo, privado });
                        }
                        Some((Some(false), _)) => {}
                        None | Some((None, _)) => {
                            suspeitos.insert(lsn, "não tem o que a marca diz que tem".to_string());
                        }
                    },
                    Err(e) => {
                        suspeitos.insert(lsn, e);
                    }
                }
            }
            if !cheia {
                break;
            }
        }
    }
    Ok(Resultado {
        achados: achados.into_values().take(pedido.limite).collect(),
        suspeitos: suspeitos
            .into_iter()
            .map(|(lsn, e)| format!("LSN {lsn}: {e}"))
            .collect(),
    })
}
