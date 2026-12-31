//! `heraclitus-verify`: confere um pacote de evidência sem a base e sem rede.

use heraclitus_proof::nota::ler_testemunhas;
use heraclitus_proof::prova::Evidencia;
use heraclitus_proof::registo::{data_do_hlc, data_ms, ulid, Registo};
use heraclitus_proof::{
    avancar, conferir, ChavePublica, Conteudo, Erro, Estado, Testemunhas, Testemunho,
};
use std::process::ExitCode;

const USO: &str = "\
heraclitus-verify: confere provas do HeraclitusDB, sem a base e sem rede

USO
  heraclitus-verify <pacote.json> --key <chave>
      Confere um comprovante ou um pacote de evidências e mostra o que ficou provado.
  heraclitus-verify continues <estado-antigo.txt> <resposta.json> --key <chave>
      Confere que o estado novo continua o antigo, sem nada reescrito.

OPÇÕES
  --key <chave>   A chave pública da base, ou @ficheiro com ela. Obtenha-a por um
                  canal que não seja o próprio servidor.
  --witness <chave>
                  Exige que esta testemunha tenha assinado o estado. Pode repetir-se,
                  ou ser @ficheiro com uma por linha.
  --need <n>      Quantas das testemunhas bastam. Sem isto, todas.
  --json          Resultado em JSON.

CÓDIGO DE SAÍDA
  0 confere, 1 não confere, 2 não foi possível ler
";

fn main() -> ExitCode {
    match correr() {
        Ok(texto) => {
            println!("{texto}");
            ExitCode::SUCCESS
        }
        Err(Erro::Formato(m)) => {
            eprintln!("NÃO FOI POSSÍVEL CONFERIR: {m}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("NÃO CONFERE: {e}");
            ExitCode::from(1)
        }
    }
}

fn ler(caminho: &str) -> Result<String, Erro> {
    std::fs::read_to_string(caminho).map_err(|e| Erro::Formato(format!("{caminho}: {e}")))
}

fn correr() -> Result<String, Erro> {
    let uso = || Erro::Formato(format!("argumentos inválidos\n\n{USO}"));
    let (mut livres, mut chave, mut json) = (Vec::new(), None, false);
    let (mut testemunhas, mut minimo) = (Vec::new(), None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--key" => chave = Some(args.next().ok_or_else(uso)?),
            "--witness" => {
                let a = args.next().ok_or_else(uso)?;
                let texto = match a.strip_prefix('@') {
                    Some(f) => ler(f)?,
                    None => a,
                };
                let lista = ler_testemunhas(&texto)?;
                if lista.is_empty() {
                    return Err(Erro::Formato("a lista de testemunhas está vazia".into()));
                }
                testemunhas.extend(lista.into_iter().map(|(_, k)| k));
            }
            "--need" => {
                let n = args.next().and_then(|n| n.parse().ok());
                minimo = Some(n.ok_or_else(uso)?);
            }
            "--json" => json = true,
            "-h" | "--help" => return Ok(USO.into()),
            "-V" | "--version" => {
                return Ok(format!("heraclitus-verify {}", env!("CARGO_PKG_VERSION")))
            }
            a if a.starts_with('-') => return Err(uso()),
            _ => livres.push(a),
        }
    }
    if livres.is_empty() {
        return Err(uso());
    }
    let chave = chave.ok_or_else(uso)?;
    let chave = ChavePublica::ler(&match chave.strip_prefix('@') {
        Some(f) => ler(f)?,
        None => chave,
    })?;
    if testemunhas.is_empty() && minimo.is_some() {
        return Err(uso());
    }
    let exigidas = (!testemunhas.is_empty())
        .then(|| Testemunhas::novas(testemunhas, minimo))
        .transpose()?;
    let quem_viu = |nota: &str| match &exigidas {
        Some(t) => t.conferir(nota),
        None => Ok(Vec::new()),
    };
    match livres.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["continues", antigo, novo] => {
            let nota = ler(antigo)?;
            let anterior = heraclitus_proof::Confiado {
                estado: Estado::abrir(&nota, &chave)?,
                chave: chave.clone(),
                nota,
            };
            let agora = avancar(&chave, Some(&anterior), &ler(novo)?)?;
            let viram = quem_viu(&agora.nota)?;
            Ok(if json {
                serde_json::json!({
                    "ok": true,
                    "from_size": anterior.estado.tamanho,
                    "size": agora.estado.tamanho,
                    "key": agora.chave.texto(),
                    "witnesses": em_json_testemunhos(&viram),
                })
                .to_string()
            } else {
                format!(
                    "CONFERE\nOs {} registos do estado antigo continuam iguais; agora são {}.\n{}",
                    anterior.estado.tamanho,
                    agora.estado.tamanho,
                    em_texto_testemunhos(&viram)
                )
                .trim_end()
                .into()
            })
        }
        [pacote] => {
            let pacote = ler(pacote)?;
            let (estado, registos) = conferir(&pacote, &chave)?;
            // Já se leu uma vez: aqui só pode correr bem.
            let nota = serde_json::from_str::<Evidencia>(&pacote)
                .map_err(|e| Erro::Formato(e.to_string()))?
                .state;
            let viram = quem_viu(&nota)?;
            if json {
                let r: Vec<_> = registos
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "lsn": c.registo.lsn,
                            "event_id": ulid(&c.registo.id),
                            "record_hash": heraclitus_proof::hex(&c.resumo),
                            "content": match &c.conteudo {
                                Conteudo::EmClaro => "plain",
                                Conteudo::Aberto(_) => "opened",
                                Conteudo::Fechado => "sealed",
                            },
                            "record": c.legivel().map(em_json),
                        })
                    })
                    .collect();
                return Ok(serde_json::json!({
                    "ok": true,
                    "database": estado.origem,
                    "size": estado.tamanho,
                    "signed_at": estado.hora,
                    "witnesses": em_json_testemunhos(&viram),
                    "records": r,
                })
                .to_string());
            }
            let mut s = format!(
                "CONFERE\nBase {}\nEstado assinado em {} com {} registos\n",
                estado.origem, estado.hora, estado.tamanho
            );
            s.push_str(&em_texto_testemunhos(&viram));
            for c in &registos {
                s.push_str(&format!(
                    "\nRegisto {} ({})\n  gravado em   {}\n",
                    c.registo.lsn,
                    ulid(&c.registo.id),
                    data_do_hlc(c.registo.hlc),
                ));
                match c.legivel() {
                    Some(r) => mostrar(&mut s, r),
                    None => {
                        s.push_str("  conteúdo     cifrado; prova-se que existe, não o que diz\n")
                    }
                }
            }
            Ok(s.trim_end().into())
        }
        _ => Err(uso()),
    }
}

fn em_texto_testemunhos(v: &[Testemunho]) -> String {
    v.iter()
        .map(|t| {
            format!(
                "Visto por {} em {}\n",
                t.nome,
                data_ms(t.hora.saturating_mul(1000))
            )
        })
        .collect()
}

fn em_json_testemunhos(v: &[Testemunho]) -> serde_json::Value {
    v.iter()
        .map(|t| {
            let hora = data_ms(t.hora.saturating_mul(1000));
            serde_json::json!({"name": t.nome, "seen_at": hora})
        })
        .collect()
}

/// Um registo vem de fora: nada nele pode mexer no terminal de quem confere.
fn limpo(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\t' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

fn mostrar(s: &mut String, r: &Registo) {
    let mut linha = |nome: &str, valor: &str| {
        s.push_str(&format!("  {nome:<12} {}\n", limpo(valor)));
    };
    linha("agente", &r.agente);
    if !r.sessao.is_empty() {
        linha("sessão", &r.sessao);
    }
    linha("tipo", &r.tipo);
    match std::str::from_utf8(&r.conteudo) {
        Ok(t) => linha("conteúdo", t),
        Err(_) => linha(
            "conteúdo",
            &format!("{} bytes que não são texto", r.conteudo.len()),
        ),
    }
    if let Some(v) = r.valido_de {
        linha("válido desde", &data_ms(v));
    }
    if let Some(v) = r.valido_ate {
        linha("válido até", &data_ms(v));
    }
    for (k, v) in publicos(r) {
        linha(k, v);
    }
}

fn publicos(r: &Registo) -> impl Iterator<Item = (&String, &String)> {
    r.atributos
        .iter()
        .filter(|(k, _)| !k.starts_with("__heraclitus_"))
}

fn em_json(r: &Registo) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    serde_json::json!({
        "agent_id": r.agente,
        "session_id": r.sessao,
        "kind": r.tipo,
        "content": std::str::from_utf8(&r.conteudo).ok(),
        "content_base64": STANDARD.encode(&r.conteudo),
        "attrs": publicos(r).collect::<std::collections::BTreeMap<_, _>>(),
        "parents": r.pais.iter().map(ulid).collect::<Vec<_>>(),
        "valid_from": r.valido_de.map(data_ms),
        "valid_to": r.valido_ate.map(data_ms),
    })
}
