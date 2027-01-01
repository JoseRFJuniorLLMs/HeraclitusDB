//! O lado da base: leva o estado às testemunhas e traz as assinaturas de volta.
//!
//! O servidor nunca fala com elas. Este programa corre junto dele, e as provas que
//! traz conferem-se com as chaves das testemunhas, por isso não é preciso confiar
//! nele.

use crate::escrever_pedido;
use heraclitus_client::{tonic, Client};
use heraclitus_http::{Cliente, Endereco, Method, Resposta};
use heraclitus_proof::nota::{ler_testemunhas, so_de};
use heraclitus_proof::prova::Consistencia;
use heraclitus_proof::{avancar, ChaveDeTestemunha, ChavePublica, Estado, Testemunho};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::task::JoinSet;

/// Uma testemunha a quem se pede.
pub struct Longe {
    chave: ChaveDeTestemunha,
    pedir: Cliente,
    trocas: Cliente,
}

impl Longe {
    pub fn nome(&self) -> &str {
        self.chave.nome()
    }
}

/// Lê a lista: um endereço e uma chave por linha.
pub fn ler_lista(texto: &str, ca: Option<&[u8]>) -> Result<Vec<Arc<Longe>>, String> {
    let lista = ler_testemunhas(texto).map_err(|e| e.to_string())?;
    // Recusa duas linhas da mesma testemunha.
    let chaves = lista.iter().map(|(_, k)| k.clone()).collect();
    heraclitus_proof::Testemunhas::novas(chaves, None).map_err(|e| e.to_string())?;
    lista
        .into_iter()
        .map(|(endereco, chave)| {
            let url = endereco.ok_or_else(|| format!("falta o endereço de {}", chave.nome()))?;
            let base = Endereco::ler(&url).map_err(|e| format!("{}: {e}", chave.nome()))?;
            let cliente = |e| Cliente::novo(e, ca).map(|c| c.com_prazo(crate::coleta::PRAZO));
            Ok(Arc::new(Longe {
                pedir: cliente(base.junto("add-checkpoint"))?,
                trocas: cliente(base.junto("heraclitusdb/add-rotation"))?,
                chave,
            }))
        })
        .collect()
}

const PRAZO: std::time::Duration = std::time::Duration::from_secs(15);

/// O que uma testemunha respondeu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resultado {
    Assinou(Testemunho),
    /// Diz que o histórico não continua o que ela viu. Não é uma avaria.
    Contradiz(String),
    /// Não assinou por outra razão.
    Falhou(String),
}

/// Como correu uma recolha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recolha {
    pub tamanho: u64,
    pub por_testemunha: Vec<(String, Resultado)>,
    /// A nota com as assinaturas, se chegaram as pedidas e o servidor a aceitou.
    pub nota: Option<String>,
    pub motivo: Option<String>,
}

impl Recolha {
    pub fn assinaram(&self) -> usize {
        let v = self.por_testemunha.iter();
        v.filter(|(_, r)| matches!(r, Resultado::Assinou(_)))
            .count()
    }

    pub fn contradicoes(&self) -> impl Iterator<Item = (&str, &str)> {
        self.por_testemunha.iter().filter_map(|(n, r)| match r {
            Resultado::Contradiz(m) => Some((n.as_str(), m.as_str())),
            _ => None,
        })
    }
}

struct Agora {
    /// Só com a assinatura da base.
    nota: String,
    estado: Estado,
    trocas: Vec<String>,
}

fn recusa(e: &tonic::Status) -> String {
    match e.code() {
        tonic::Code::Unimplemented => {
            "este servidor é anterior à versão 6 e não trabalha com testemunhas".into()
        }
        c => format!("{}: {}", c.description(), e.message()),
    }
}

async fn estado_de_agora(base: &mut Client, chave: &ChavePublica) -> Result<Agora, String> {
    let resposta = base.signed_state(0).await.map_err(|e| recusa(&e))?;
    let c = avancar(chave, None, &resposta).map_err(|e| e.to_string())?;
    let r: Consistencia = serde_json::from_str(&resposta).map_err(|e| e.to_string())?;
    Ok(Agora {
        nota: so_de(&c.nota, &c.chave).map_err(|e| e.to_string())?,
        estado: c.estado,
        trocas: r.key_rotations,
    })
}

/// O que cada testemunha tinha da última vez, para não perguntar sempre.
#[derive(Default)]
pub struct Memoria(HashMap<String, u64>);

/// Uma recolha completa. `Err` é não se ter conseguido falar com a base.
pub async fn recolher(
    base: &mut Client,
    chave: &ChavePublica,
    testemunhas: &[Arc<Longe>],
    minimo: usize,
    memoria: &mut Memoria,
) -> Result<Recolha, String> {
    let agora = Arc::new(estado_de_agora(base, chave).await?);
    let mut tarefas = JoinSet::new();
    for (i, t) in testemunhas.iter().enumerate() {
        let (t, agora, mut base) = (t.clone(), agora.clone(), base.clone());
        let sabido = memoria.0.get(t.nome()).copied().unwrap_or(0);
        tarefas.spawn(async move { (i, uma(&t, &agora, &mut base, sabido).await) });
    }
    let mut respostas = vec![None; testemunhas.len()];
    while let Some(r) = tarefas.join_next().await {
        let (i, r) = r.map_err(|e| e.to_string())?;
        respostas[i] = Some(r);
    }
    let mut nota = agora.nota.clone();
    let mut por_testemunha = Vec::new();
    for (t, r) in testemunhas.iter().zip(respostas.into_iter().flatten()) {
        let r = match r {
            Ok((linha, testemunho)) => {
                memoria.0.insert(t.nome().into(), agora.estado.tamanho);
                nota.push_str(&linha);
                Resultado::Assinou(testemunho)
            }
            Err(r) => {
                memoria.0.remove(t.nome());
                r
            }
        };
        por_testemunha.push((t.nome().to_string(), r));
    }
    let mut recolha = Recolha {
        tamanho: agora.estado.tamanho,
        por_testemunha,
        nota: None,
        motivo: None,
    };
    if recolha.assinaram() < minimo {
        recolha.motivo = Some(format!(
            "assinaram {} testemunhas e eram precisas {minimo}",
            recolha.assinaram()
        ));
        return Ok(recolha);
    }
    match base.submit_witnessed_state(&nota).await {
        Ok(_) => recolha.nota = Some(nota),
        Err(e) => recolha.motivo = Some(format!("o servidor não ficou com ela: {}", recusa(&e))),
    }
    Ok(recolha)
}

async fn uma(
    t: &Longe,
    agora: &Agora,
    base: &mut Client,
    mut sabido: u64,
) -> Result<(String, Testemunho), Resultado> {
    let falhou = Resultado::Falhou;
    let alvo = agora.estado.tamanho;
    let mut ja_trocou = false;
    // O tamanho que ela tem, a chave que ela tem, e o pedido: não há quarta volta.
    for _ in 0..4 {
        let prova = if sabido == 0 || sabido == alvo {
            Vec::new()
        } else {
            base.consistency(sabido, alvo)
                .await
                .map_err(|e| falhou(recusa(&e)))?
        };
        let corpo = escrever_pedido(sabido, &prova, &agora.nota).into_bytes();
        let r = post(&t.pedir, corpo).await.map_err(falhou)?;
        match r.estado {
            200 => return ler_assinatura(t, agora, &r),
            409 => {
                let visto = std::str::from_utf8(&r.corpo).ok();
                let Some(visto) = visto.and_then(|s| s.trim().parse::<u64>().ok()) else {
                    return Err(falhou("respondeu 409 sem dizer que tamanho tem".into()));
                };
                if visto > alvo {
                    // Só se a base não tiver crescido entretanto.
                    let de_agora = base.signed_state(0).await.map_err(|e| falhou(recusa(&e)))?;
                    return Err(if tamanho_de(&de_agora) < Some(visto) {
                        Resultado::Contradiz(format!(
                            "já viu {visto} registros, e a base só mostra {alvo}"
                        ))
                    } else {
                        falhou("já viu um estado mais recente; fica para a próxima".into())
                    });
                }
                if visto == sabido {
                    return Err(falhou("recusa o tamanho que ela própria indicou".into()));
                }
                sabido = visto;
            }
            403 if !ja_trocou && !agora.trocas.is_empty() => {
                ja_trocou = true;
                for nota in &agora.trocas {
                    // As que ela já seguiu recusa-as, e não faz mal.
                    let _ = post(&t.trocas, nota.clone().into_bytes()).await;
                }
            }
            422 => return Err(Resultado::Contradiz(r.resumo())),
            404 => return Err(falhou("não conhece esta base; peça-lhe que a junte".into())),
            _ => return Err(falhou(format!("respondeu {}", r.resumo()))),
        }
    }
    Err(falhou("não se conseguiu acertar com ela".into()))
}

fn tamanho_de(resposta: &str) -> Option<u64> {
    let r: Consistencia = serde_json::from_str(resposta).ok()?;
    r.state.lines().nth(1)?.parse().ok()
}

async fn post(c: &Cliente, corpo: Vec<u8>) -> Result<Resposta, String> {
    let tipo = [("content-type", "text/plain; charset=utf-8")];
    c.pedir(Method::POST, &tipo, corpo).await
}

/// Fica só com a linha desta testemunha, e só se conferir.
fn ler_assinatura(
    t: &Longe,
    agora: &Agora,
    r: &Resposta,
) -> Result<(String, Testemunho), Resultado> {
    let falhou = |m: String| Resultado::Falhou(m);
    let linhas = std::str::from_utf8(&r.corpo).map_err(|e| falhou(e.to_string()))?;
    let texto = &agora.nota[..agora.nota.rfind("\n\n").map_or(0, |i| i + 1)];
    let inicio = format!("— {} ", t.nome());
    for linha in linhas.lines().filter(|l| l.starts_with(&inicio)) {
        let testemunho = t
            .chave
            .procurar(texto, linha)
            .map_err(|e| falhou(e.to_string()))?;
        if let Some(testemunho) = testemunho {
            return Ok((format!("{linha}\n"), testemunho));
        }
    }
    Err(falhou("respondeu sem a assinatura da chave dela".into()))
}
