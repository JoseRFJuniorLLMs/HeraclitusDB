//! `heraclitus-verify`: confere um pacote de evidência sem a base e sem rede.

use heraclitus_proof::autoria::{Acto, Declaracao};
use heraclitus_proof::nota::ler_testemunhas;
use heraclitus_proof::prova::Evidencia;
use heraclitus_proof::registo::{data_do_hlc, data_ms, ulid, Registo};
use heraclitus_proof::{
    avancar, conferir, conferir_autoria, Autoria, ChavePublica, Conteudo, Erro, Estado,
    Testemunhas, Testemunho,
};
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
  --witness <chave>
                  Exige que esta testemunha tenha assinado o estado. Pode repetir-se,
                  ou ser @arquivo com uma por linha.
  --need <n>      Quantas das testemunhas bastam. Sem isto, todas.
  --registrar <chave>
                  A chave de quem inscreve autores: confirma de quem é a chave que
                  assinou cada registro. Pode repetir-se, ou ser @arquivo com uma por
                  linha.
  --author-database <nome>
                  O nome da base que os autores assinam, se não for o da chave dela.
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
    let (mut registadores, mut base_dos_autores) = (Vec::new(), None);
    let mut ficheiro = None;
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
            "--registrar" => {
                let a = args.next().ok_or_else(uso)?;
                let texto = match a.strip_prefix('@') {
                    Some(f) => ler(f)?,
                    None => a,
                };
                let antes = registadores.len();
                for l in texto.lines().map(str::trim) {
                    if !l.is_empty() && !l.starts_with('#') {
                        registadores.push(ChavePublica::ler(l)?);
                    }
                }
                if registadores.len() == antes {
                    return Err(Erro::Formato(
                        "a lista de quem inscreve autores está vazia".into(),
                    ));
                }
            }
            "--author-database" => base_dos_autores = Some(args.next().ok_or_else(uso)?),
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
                    "CONFERE\nOs {} registros do estado antigo continuam iguais; agora são {}.\n{}",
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
            let base = base_dos_autores.as_deref().unwrap_or(&estado.origem);
            let autores = conferir_autoria(&registos, base, &registadores)?;
            let do_ficheiro = ficheiro
                .as_deref()
                .map(|f| conferir_ficheiro(f, registos.iter().filter_map(|c| c.legivel())))
                .transpose()?;
            if json {
                let r: Vec<_> = registos
                    .iter()
                    .zip(&autores)
                    .map(|(c, autor)| {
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
                            "author": autor.as_ref().map(em_json_autor),
                        })
                    })
                    .collect();
                return Ok(serde_json::json!({
                    "ok": true,
                    "database": estado.origem,
                    "size": estado.tamanho,
                    "signed_at": estado.hora,
                    "witnesses": em_json_testemunhos(&viram),
                    "file_lsn": do_ficheiro,
                    "records": r,
                })
                .to_string());
            }
            let mut s = format!(
                "CONFERE\nBase {}\nEstado assinado em {} com {} registros\n",
                estado.origem, estado.hora, estado.tamanho
            );
            s.push_str(&em_texto_testemunhos(&viram));
            if let (Some(f), Some(lsn)) = (&ficheiro, do_ficheiro) {
                s.push_str(&format!("{} é o arquivo do registro {lsn}\n", limpo(f)));
            }
            for (c, autor) in registos.iter().zip(&autores) {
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
                    Some(r) => match Declaracao::de(c.registo.lsn, r)? {
                        Some(d) => mostrar_declaracao(&mut s, &d),
                        None => {
                            mostrar(&mut s, r);
                            mostrar_autor(&mut s, autor.as_ref(), !registadores.is_empty());
                        }
                    },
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

/// O registro de um arquivo, tal como o servidor o escreve.
#[derive(serde::Deserialize)]
struct Descrito {
    size: u64,
    sha256: String,
}

/// O LSN do registro que descreve o arquivo em `caminho`.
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

/// Um registro vem de fora: nada nele pode mexer no terminal de quem confere.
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

fn mostrar_autor(s: &mut String, autor: Option<&Autoria>, exigido: bool) {
    let Some(a) = autor else {
        if exigido {
            s.push_str("  assinado por ninguém\n");
        }
        return;
    };
    let id = a.chave.id_hex();
    s.push_str(&format!(
        "  assinado por {} em {}, com a chave {id}\n",
        limpo(&a.autor),
        data_ms(a.assinado_em)
    ));
    s.push_str(&match &a.inscrita_por {
        Some(q) => format!("               a chave foi inscrita por {q}\n"),
        None => "               ninguém confirmou de quem é a chave; use --registrar\n".into(),
    });
    if let Some(d) = a.duvidosa_desde {
        s.push_str(&format!(
            "  DUVIDOSO     a chave foi cancelada depois, por desconfiança desde {}\n",
            data_ms(d)
        ));
    }
}

fn em_json_autor(a: &Autoria) -> serde_json::Value {
    serde_json::json!({
        "name": a.autor,
        "key": a.chave.texto(),
        "signed_at": data_ms(a.assinado_em),
        "enrolled_by": a.inscrita_por,
        "doubtful_since": a.duvidosa_desde.map(data_ms),
    })
}

fn mostrar_declaracao(s: &mut String, d: &Declaracao) {
    let id = d.chave.id_hex();
    let que = match &d.acto {
        Acto::Inscrever => format!("passa a ter a chave {id}"),
        Acto::Trocar { antiga } => format!("troca a chave {} pela {id}", antiga.id_hex()),
        Acto::Cancelar { desde: None } => format!("deixa de ter a chave {id}"),
        Acto::Cancelar { desde: Some(d) } => {
            let desde = data_ms(*d);
            format!("deixa de ter a chave {id}, por desconfiança desde {desde}")
        }
    };
    s.push_str(&format!("  autor        {} {que}\n", limpo(d.autor())));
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
