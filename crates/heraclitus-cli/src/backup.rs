//! `heraclitus backup` — cópia, conferência e restauro do directório de dados.
//!
//! Só existia em PowerShell. O formato é o mesmo (`heraclitus-backup/2`): uma
//! cópia feita num lado confere-se e restaura-se no outro.
//!
//! A cópia segura a trava do log do princípio ao fim. Com um servidor a correr é
//! recusada, em vez de produzir uma cópia que parece boa.
//!
//! # O que fica de fora, de propósito
//!
//! - `keys`: o apagamento deste banco é destruir a chave. Uma cópia que as
//!   levasse desfazia-o. Guardam-se à parte, em custódia própria.
//! - `views`: estado derivado; reconstrói-se do log.

use heraclitus_log::trava::{TravaDoLog, FICHEIRO_DE_TRAVA};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const FORMATO: &str = "heraclitus-backup/2";
const FORA: [&str; 2] = ["keys", "views"];

type Res<T> = Result<T, String>;

fn em<T, E: std::fmt::Display>(p: &Path, r: Result<T, E>) -> Res<T> {
    r.map_err(|e| format!("{}: {e}", p.display()))
}

fn agora_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// `backup create <dados> --to <pasta>`.
pub fn criar(dados: &Path, destino: &Path) -> Res<String> {
    let dados = em(dados, dados.canonicalize())?;
    let log = dados.join("log");
    if !log.is_dir() {
        return Err(format!(
            "{} não é um directório de dados do HeraclitusDB (não tem `log`)",
            dados.display()
        ));
    }
    em(destino, std::fs::create_dir_all(destino))?;
    let destino = em(destino, destino.canonicalize())?;
    if destino.starts_with(&dados) || dados.starts_with(&destino) {
        return Err("a origem e o destino não podem conter um ao outro".into());
    }
    let trava = TravaDoLog::adquirir(&log).map_err(|e| e.to_string())?;

    let copia = destino.join(format!("heraclitus-backup-{}", carimbo()));
    if copia.exists() {
        return Err(format!("já existe: {}", copia.display()));
    }
    let payload = copia.join("data");
    em(&payload, std::fs::create_dir_all(&payload))?;
    let mut ficheiros = BTreeMap::new();
    for nome in nomes(&dados)? {
        if !FORA.contains(&nome.as_str()) {
            copiar(&dados, &payload, Path::new(&nome), &mut ficheiros)?;
        }
    }
    drop(trava);

    let lista: Vec<Value> = ficheiros
        .iter()
        .map(|(p, (n, h))| json!({"path": p, "length": n, "sha256": h}))
        .collect();
    let manifesto = json!({
        "format": FORMATO,
        "created_utc": heraclitus_core::data::rfc3339_utc(
            agora_nanos()
        ),
        "source": dados.display().to_string(),
        "excluded": FORA,
        "keystore_included": false,
        "files": lista,
    });
    // O manifesto por último e por renomeação: uma cópia interrompida fica sem
    // ele e nunca passa na conferência.
    let caminho = copia.join("manifest.json");
    let tmp = copia.join("manifest.json.tmp");
    let texto = serde_json::to_vec_pretty(&manifesto).map_err(|e| e.to_string())?;
    em(&tmp, escrever(&tmp, &texto))?;
    em(&caminho, std::fs::rename(&tmp, &caminho))?;
    em(&copia, sincronizar_pasta(&copia))?;

    let conferencia = conferir(&copia)?;
    let chaves = if dados.join("keys").is_dir() {
        "\nATENÇÃO: a pasta `keys` NÃO vai na cópia. Sem ela o conteúdo cifrado não se lê: \
         guarde-a à parte, em lugar próprio.\n"
    } else {
        ""
    };
    Ok(format!("cópia: {}\n{conferencia}{chaves}", copia.display()))
}

/// `backup verify <cópia>`: cada ficheiro contra o manifesto, e depois o log.
pub fn conferir(copia: &Path) -> Res<String> {
    let caminho = copia.join("manifest.json");
    let bruto = em(&caminho, std::fs::read(&caminho))?;
    // O `Set-Content -Encoding utf8` do PowerShell 5.1 escreve um BOM.
    let bruto = bruto.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bruto);
    let m: Value = em(&caminho, serde_json::from_slice(bruto))?;
    if m["format"] != FORMATO {
        return Err(format!("formato de cópia desconhecido: {}", m["format"]));
    }
    let mut esperados = BTreeMap::new();
    for f in m["files"].as_array().ok_or("manifesto sem `files`")? {
        let (Some(p), Some(n), Some(h)) = (
            f["path"].as_str(),
            f["length"].as_u64(),
            f["sha256"].as_str(),
        ) else {
            return Err("entrada ilegível no manifesto da cópia".into());
        };
        esperados.insert(p.to_owned(), (n, h.to_ascii_lowercase()));
    }
    let payload = copia.join("data");
    let mut actuais = BTreeMap::new();
    percorrer(&payload, Path::new(""), &mut |rel| {
        let p = payload.join(rel);
        actuais.insert(barras(rel), em(&p, resumo(&p))?);
        Ok(())
    })?;
    for (p, v) in &esperados {
        match actuais.get(p) {
            None => return Err(format!("falta na cópia: {p}")),
            Some(a) if a != v => return Err(format!("alterado na cópia: {p}")),
            Some(_) => {}
        }
    }
    if let Some(p) = actuais.keys().find(|p| !esperados.contains_key(*p)) {
        return Err(format!("a mais na cópia: {p}"));
    }
    let log = crate::verify(&payload).map_err(|e| format!("log da cópia: {e}"))?;
    Ok(format!(
        "{} ficheiros conferem com o manifesto\n{log}\n",
        actuais.len()
    ))
}

/// `backup restore <cópia> --to <destino>`. O destino não pode existir: um
/// restauro nunca escreve por cima de uma base.
pub fn restaurar(copia: &Path, destino: &Path) -> Res<String> {
    if destino.exists() {
        return Err(format!(
            "{} já existe; o restauro nunca escreve por cima",
            destino.display()
        ));
    }
    conferir(copia)?;
    let payload = copia.join("data");
    // Para uma pasta provisória e só depois para o nome final, para um restauro
    // interrompido não parecer uma base pronta.
    let mut nome = destino.as_os_str().to_owned();
    nome.push(".restauro");
    let tmp = PathBuf::from(nome);
    em(
        &tmp,
        std::fs::create_dir_all(tmp.parent().unwrap_or(Path::new("."))),
    )?;
    em(&tmp, std::fs::create_dir(&tmp))?;
    let mut ficheiros = BTreeMap::new();
    for nome in nomes(&payload)? {
        copiar(&payload, &tmp, Path::new(&nome), &mut ficheiros)?;
    }
    em(destino, std::fs::rename(&tmp, destino))?;
    let log = crate::verify(destino).map_err(|e| format!("log restaurado: {e}"))?;
    Ok(format!(
        "restaurado em {} ({} ficheiros)\n{log}\n\nSe a base de origem cifrava, reponha a pasta \
         `keys` a partir da sua custódia antes de arrancar. As chaves de titulares apagados não \
         se repõem: o apagamento tem de sobreviver ao restauro.\n",
        destino.display(),
        ficheiros.len()
    ))
}

type Ficheiros = BTreeMap<String, (u64, String)>;

fn copiar(de: &Path, para: &Path, rel: &Path, feitos: &mut Ficheiros) -> Res<()> {
    let mut um = |rel: &Path| -> Res<()> {
        if rel.file_name().is_some_and(|n| n == FICHEIRO_DE_TRAVA) {
            return Ok(());
        }
        let (origem, alvo) = (de.join(rel), para.join(rel));
        if let Some(pai) = alvo.parent() {
            em(pai, std::fs::create_dir_all(pai))?;
        }
        let mut entrada = em(&origem, std::fs::File::open(&origem))?;
        let mut saida = em(&alvo, std::fs::File::create(&alvo))?;
        let r = em(&origem, passar(&mut entrada, &mut saida))?;
        em(&alvo, saida.sync_all())?;
        feitos.insert(barras(rel), r);
        Ok(())
    };
    if de.join(rel).is_dir() {
        percorrer(de, rel, &mut um)?;
        em(&para.join(rel), std::fs::create_dir_all(para.join(rel)))?;
        em(&para.join(rel), sincronizar_pasta(&para.join(rel)))
    } else {
        um(rel)
    }
}

/// Chama `f` com o caminho relativo de cada ficheiro. Uma ligação simbólica é
/// recusada: a cópia seguiria para fora da base, ou levaria um atalho partido.
fn percorrer(raiz: &Path, rel: &Path, f: &mut dyn FnMut(&Path) -> Res<()>) -> Res<()> {
    let aqui = raiz.join(rel);
    for nome in nomes(&aqui)? {
        let rel = rel.join(nome);
        let p = raiz.join(&rel);
        let tipo = em(&p, p.symlink_metadata())?.file_type();
        if tipo.is_symlink() {
            return Err(format!("{} é uma ligação simbólica", p.display()));
        } else if tipo.is_dir() {
            percorrer(raiz, &rel, f)?;
        } else {
            f(&rel)?;
        }
    }
    Ok(())
}

fn nomes(dir: &Path) -> Res<Vec<String>> {
    let mut v = Vec::new();
    for e in em(dir, std::fs::read_dir(dir))? {
        let nome = em(dir, e)?.file_name();
        v.push(
            nome.into_string()
                .map_err(|n| format!("nome de ficheiro ilegível: {n:?}"))?,
        );
    }
    v.sort();
    Ok(v)
}

fn resumo(p: &Path) -> std::io::Result<(u64, String)> {
    passar(&mut std::fs::File::open(p)?, &mut std::io::sink())
}

fn passar(de: &mut impl Read, para: &mut impl Write) -> std::io::Result<(u64, String)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0;
    loop {
        let n = de.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        para.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok((
        total,
        h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
    ))
}

fn escrever(p: &Path, dados: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(p)?;
    f.write_all(dados)?;
    f.sync_all()
}

fn sincronizar_pasta(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn barras(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// `AAAAMMDDThhmmssZ`, como o script do Windows.
fn carimbo() -> String {
    let iso = heraclitus_core::data::rfc3339_utc(agora_nanos());
    let limpo: String = iso
        .chars()
        .filter(|c| !matches!(c, '-' | ':'))
        .take_while(|c| *c != '.' && *c != 'Z')
        .collect();
    format!("{limpo}Z")
}
