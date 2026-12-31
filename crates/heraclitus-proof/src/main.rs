//! `heraclitus-verify`: confere um pacote de evidência sem a base e sem rede.

use heraclitus_proof::registo::{data_do_hlc, data_ms, ulid, Registo};
use heraclitus_proof::{avancar, conferir, ChavePublica, Conteudo, Erro, Estado};
use std::process::ExitCode;

const USO: &str = "\
heraclitus-verify: confere provas do HeraclitusDB, sem a base e sem rede

USO
  heraclitus-verify <pacote.json> --key <chave>
      Confere um comprovante ou um pacote de evidências e mostra o que ficou provado.
  heraclitus-verify <pacote.json> --key <chave> --file <arquivo>
      Confere também que o arquivo é, byte por byte, o que o registro descreve.
  heraclitus-verify continues <estado-antigo.txt> <resposta.json> --key <chave>
      Confere que o estado novo continua o antigo, sem nada reescrito.

OPÇÕES
  --key <chave>   A chave pública da base, ou @arquivo com ela. Obtenha-a por um
                  canal que não seja o próprio servidor.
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
    let mut ficheiro = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--key" => chave = Some(args.next().ok_or_else(uso)?),
            "--file" => ficheiro = Some(args.next().ok_or_else(uso)?),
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
    match livres.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["continues", antigo, novo] => {
            let nota = ler(antigo)?;
            let anterior = heraclitus_proof::Confiado {
                estado: Estado::abrir(&nota, &chave)?,
                chave: chave.clone(),
                nota,
            };
            let agora = avancar(&chave, Some(&anterior), &ler(novo)?)?;
            Ok(if json {
                serde_json::json!({
                    "ok": true,
                    "from_size": anterior.estado.tamanho,
                    "size": agora.estado.tamanho,
                    "key": agora.chave.texto(),
                })
                .to_string()
            } else {
                format!(
                    "CONFERE\nOs {} registros do estado antigo continuam iguais; agora são {}.",
                    anterior.estado.tamanho, agora.estado.tamanho
                )
            })
        }
        [pacote] => {
            let (estado, registos) = conferir(&ler(pacote)?, &chave)?;
            let do_ficheiro = ficheiro
                .as_deref()
                .map(|f| conferir_ficheiro(f, registos.iter().filter_map(|c| c.legivel())))
                .transpose()?;
            if json {
                let r: Vec<_> = registos
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "lsn": c.registo.lsn,
                            "event_id": (c.conteudo != Conteudo::Descartado)
                                .then(|| ulid(&c.registo.id)),
                            "record_hash": heraclitus_proof::hex(&c.resumo),
                            "content": match &c.conteudo {
                                Conteudo::EmClaro => "plain",
                                Conteudo::Aberto(_) => "opened",
                                Conteudo::Fechado => "sealed",
                                Conteudo::Descartado => "discarded",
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
                    "file_lsn": do_ficheiro,
                    "records": r,
                })
                .to_string());
            }
            let mut s = format!(
                "CONFERE\nBase {}\nEstado assinado em {} com {} registros\n",
                estado.origem, estado.hora, estado.tamanho
            );
            if let (Some(f), Some(lsn)) = (&ficheiro, do_ficheiro) {
                s.push_str(&format!("{} é o arquivo do registro {lsn}\n", limpo(f)));
            }
            for c in &registos {
                if c.conteudo == Conteudo::Descartado {
                    s.push_str(&format!(
                        "\nRegisto {}\n  conteúdo     descartado pela retenção; prova-se que \
                         existiu\n  resumo       {}\n",
                        c.registo.lsn,
                        heraclitus_proof::hex(&c.resumo),
                    ));
                    continue;
                }
                s.push_str(&format!(
                    "\nRegistro {} ({})\n  gravado em   {}\n",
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

/// O registo de um ficheiro, tal como o servidor o escreve.
#[derive(serde::Deserialize)]
struct Descrito {
    size: u64,
    sha256: String,
}

/// O LSN do registo que descreve o ficheiro em `caminho`.
fn conferir_ficheiro<'a>(
    caminho: &str,
    registos: impl Iterator<Item = &'a Registo>,
) -> Result<u64, Erro> {
    use sha2::{Digest, Sha256};
    let falha = |e: std::io::Error| Erro::Formato(format!("{caminho}: {e}"));
    let mut resumo = Sha256::new();
    let mut f = std::fs::File::open(caminho).map_err(falha)?;
    let tamanho = std::io::copy(&mut f, &mut resumo).map_err(falha)?;
    let sha = heraclitus_proof::hex(&resumo.finalize());
    let mut ha = false;
    for r in registos {
        // Só o servidor escreve este atributo: sem ele, é um texto qualquer.
        if !r.atributos.iter().any(|(k, _)| k == "__heraclitus_file") {
            continue;
        }
        ha = true;
        let d: Descrito = serde_json::from_slice(&r.conteudo)
            .map_err(|e| Erro::Formato(format!("registro {}: {e}", r.lsn)))?;
        if d.size == tamanho && d.sha256 == sha {
            return Ok(r.lsn);
        }
    }
    Err(if ha {
        Erro::Falso(format!("{caminho} não é o arquivo que o registro descreve"))
    } else {
        Erro::Formato("nenhum registro deste pacote descreve um arquivo".into())
    })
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
