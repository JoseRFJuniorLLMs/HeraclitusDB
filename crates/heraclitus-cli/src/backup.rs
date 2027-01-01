//! `heraclitus backup` — cópia, conferência e restauro do directório de dados.
//!
//! O formato é o do script do Windows (`heraclitus-backup/2`): uma cópia feita num
//! lado confere-se e restaura-se no outro.
//!
//! Copia-se com o servidor a gravar: ver [`heraclitus_log::v6::copia`]. Cada cópia
//! é completa por si. Uma cópia incremental partilha com a anterior, por ligação
//! dura, os segmentos que não mudaram: só ocupa a diferença, e apagar a anterior
//! não a estraga.
//!
//! # O que fica de fora, de propósito
//!
//! - `keys` e `signing`: o apagamento deste banco é destruir a chave, e quem tem a
//!   chave de assinatura fala pela base. Vão para outra pasta, com `backup keys`.
//! - `views` e `hvm.hbt`: estado derivado, com texto em claro numa base que não
//!   cifre; reconstrói-se do log.
//! - `raft` e `raft-sm`: a identidade de um nó num cluster. Repor um voto antigo
//!   podia eleger dois líderes; um nó restaurado entra de novo no cluster.
//!
//! # Um servidor com vários bancos
//!
//! Cada banco tem a sua cópia, em `bancos/<nome>` ao lado da do principal, e o
//! manifesto do principal diz quais são: confere-se e restaura-se tudo de uma vez. A de
//! um banco sozinha também serve, para entregar a quem é dono dele.

use heraclitus_crypto::KeyStore;
use heraclitus_log::trava::{TravaDoLog, FICHEIRO_DE_TRAVA};
use heraclitus_log::v6::{self, V6Log};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const FORMATO: &str = "heraclitus-backup/2";
const FORMATO_DAS_CHAVES: &str = "heraclitus-keys/1";
const FORA: [&str; 7] = [
    "keys", "signing", "views", "hvm.hbt", "raft", "raft-sm", "bancos",
];
const PREFIXO: &str = "heraclitus-backup-";
const PREFIXO_DAS_CHAVES: &str = "heraclitus-keys-";
/// Do log v6, o que a restauração refaz.
const DERIVADOS_DO_LOG: [&str; 5] = [
    "segments",
    "manifests",
    v6::duravel::FICHEIRO,
    "tree.hrkt",
    "tree.ckpt",
];

type Res<T> = Result<T, String>;

/// Um lote de registos a partir de um LSN, no formato que for.
type LoteDe = Box<dyn FnMut(u64) -> Res<Vec<(u64, heraclitus_core::Episode)>>>;

fn em<T, E: std::fmt::Display>(p: &Path, r: Result<T, E>) -> Res<T> {
    r.map_err(|e| format!("{}: {e}", p.display()))
}

fn agora_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// Junta o directório de destino a `dados` e recusa que um contenha o outro.
fn destino_a_parte(dados: &Path, destino: &Path) -> Res<(PathBuf, PathBuf)> {
    let dados = em(dados, dados.canonicalize())?;
    if !dados.join("log").is_dir() {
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
    Ok((dados, destino))
}

/// Quem encontrar a cópia e as chaves no mesmo sítio lê a base toda.
fn recusar_mistura(destino: &Path, prefixo: &str) -> Res<()> {
    let ha = |d: &Path| nomes(d).is_ok_and(|v| v.iter().any(|n| n.starts_with(prefixo)));
    if ha(destino) || destino.parent().is_some_and(ha) {
        return Err(format!(
            "{} já guarda a outra metade ({prefixo}*). A cópia dos dados e a das chaves não podem \
             ficar no mesmo sítio: quem o encontrasse lia tudo. Escolha outro lugar, de preferência \
             outro disco com outro dono",
            destino.display()
        ));
    }
    Ok(())
}

/// Os outros bancos que há em `raiz`, um por pasta com `dentro`.
fn bancos_em(raiz: &Path, dentro: &str) -> Res<Vec<String>> {
    let pasta = raiz.join("bancos");
    if !pasta.is_dir() {
        return Ok(Vec::new());
    }
    let mut v = nomes(&pasta)?;
    v.retain(|n| pasta.join(n).join(dentro).is_dir());
    Ok(v)
}

/// Onde está a cópia de cada banco que o manifesto da do principal `copia` refere.
fn copias_dos_bancos(copia: &Path, manifesto: &Value) -> Res<Vec<(String, PathBuf)>> {
    let Some(bancos) = manifesto["databases"].as_object() else {
        return Ok(Vec::new());
    };
    let copia = em(copia, copia.canonicalize())?;
    let ao_lado = copia.parent().unwrap_or(Path::new("/")).join("bancos");
    bancos
        .iter()
        .map(|(n, pasta)| {
            let simples = |s: &str| !s.is_empty() && !s.contains(['/', '\\']) && s != "..";
            let p = pasta.as_str().filter(|p| simples(p) && simples(n));
            let p = p.ok_or_else(|| format!("o manifesto refere mal o banco '{n}'"))?;
            Ok((n.clone(), ao_lado.join(n).join(p)))
        })
        .collect()
}

/// `backup create <dados> --to <pasta> [--incremental]`.
pub fn criar(dados: &Path, destino: &Path, incremental: bool) -> Res<String> {
    // Os outros primeiro: o que o registo do principal diz que há já foi copiado.
    let mut texto = String::new();
    let mut bancos = serde_json::Map::new();
    for n in bancos_em(dados, "log")? {
        let sub = Path::new("bancos").join(&n);
        let (copia, t) = criar_um(
            &dados.join(&sub),
            &destino.join(&sub),
            incremental,
            Default::default(),
        )
        .map_err(|e| format!("banco '{n}': {e}"))?;
        texto += &format!("banco '{n}'\n{t}\n");
        let pasta = copia.file_name().unwrap_or_default().to_string_lossy();
        bancos.insert(n, json!(pasta));
    }
    let (_, t) = criar_um(dados, destino, incremental, bancos)?;
    Ok(texto + &t)
}

fn criar_um(
    dados: &Path,
    destino: &Path,
    incremental: bool,
    bancos: serde_json::Map<String, Value>,
) -> Res<(PathBuf, String)> {
    let (dados, destino) = destino_a_parte(dados, destino)?;
    recusar_mistura(&destino, PREFIXO_DAS_CHAVES)?;
    let log = dados.join("log");
    let e_v6 = matches!(crate::raiz_do_log(&dados), Ok(crate::RaizDoLog::V6(_)));
    // O formato antigo só se copia parado.
    let trava = if e_v6 {
        None
    } else {
        Some(TravaDoLog::adquirir(&log).map_err(|e| e.to_string())?)
    };
    let anterior = if incremental && e_v6 {
        ultima_copia(&destino, &log)?
    } else {
        None
    };

    let copia = destino.join(format!("{PREFIXO}{}", carimbo()));
    if copia.exists() {
        return Err(format!("já existe: {}", copia.display()));
    }
    let payload = copia.join("data");
    em(&payload, std::fs::create_dir_all(&payload))?;
    // O mesmo resguardo que o instalador dá à pasta dos dados.
    em(&copia, so_o_dono(&copia, 0o700))?;
    let mut ficheiros = BTreeMap::new();
    // O log por último: um recibo ou um selo na cópia fala sempre de registos que
    // também lá estão.
    for nome in nomes(&dados)? {
        let e_o_log = e_v6 && nome == "log";
        if !e_o_log && !FORA.contains(&nome.as_str()) {
            copiar(&dados, &payload, Path::new(&nome), &mut ficheiros)?;
        }
    }
    let mut head = None;
    let mut ligados = 0usize;
    if e_v6 {
        for nome in nomes(&log)? {
            if !DERIVADOS_DO_LOG.contains(&nome.as_str()) {
                let rel = Path::new("log").join(nome);
                copiar(&dados, &payload, &rel, &mut ficheiros)?;
            }
        }
        let base = anterior.as_ref().map(|a| a.pasta.join("data/log"));
        let c = v6::copia::copiar(&log, &payload.join("log"), base.as_deref())
            .map_err(|e| e.to_string())?;
        head = Some(c.head);
        ligados = c.ligados.len();
        for rel in &c.ficheiros {
            let rel = format!("log/{rel}");
            // O resumo de um ficheiro ligado já se calculou quando se copiou.
            let conhecido = anterior
                .as_ref()
                .filter(|_| c.ligados.contains(&rel[4..]))
                .and_then(|a| a.ficheiros.get(&rel).cloned());
            let r = match conhecido {
                Some(r) => r,
                None => em(&payload.join(&rel), resumo(&payload.join(&rel)))?,
            };
            ficheiros.insert(rel, r);
        }
    }
    drop(trava);

    let mut manifesto = json!({
        "format": FORMATO,
        "created_utc": heraclitus_core::data::rfc3339_utc(agora_nanos()),
        "source": dados.display().to_string(),
        "excluded": FORA,
        "keystore_included": false,
    });
    manifesto["head_lsn"] = json!(head);
    manifesto["linked_to"] = json!(anterior.as_ref().map(|a| &a.nome));
    if !bancos.is_empty() {
        manifesto["databases"] = Value::Object(bancos);
    }
    gravar_manifesto(&copia, manifesto, &ficheiros)?;

    // Numa incremental, o que se ligou já foi conferido e pode ser enorme.
    let conferencia = match &anterior {
        Some(a) => format!(
            "incremental sobre {}: {ligados} arquivos já lá estavam e {} são novos\n\
             Confira a cópia inteira de vez em quando com `heraclitus backup verify`.\n",
            a.nome,
            ficheiros.len() - ligados
        ),
        None if incremental => format!(
            "não havia cópia anterior desta base; fica completa\n{}",
            conferir_uma(&copia)?
        ),
        None => conferir_uma(&copia)?,
    };
    let mut avisos = String::new();
    if dados.join("keys").is_dir() {
        avisos += "\nATENÇÃO: a pasta `keys` NÃO vai na cópia. Sem ela o conteúdo cifrado não se \
                   lê. Guarde-a à parte com `heraclitus backup keys`.\n";
    }
    let texto = format!("cópia: {}\n{conferencia}{avisos}", copia.display());
    Ok((copia, texto))
}

struct Anterior {
    nome: String,
    pasta: PathBuf,
    ficheiros: Ficheiros,
}

/// A cópia completa mais recente em `destino` que seja da mesma base.
fn ultima_copia(destino: &Path, log: &Path) -> Res<Option<Anterior>> {
    let espaco = |log: &Path| {
        let store = v6::manifest::ManifestStore::open_read_only(log.join("manifests"))?;
        Ok::<_, heraclitus_core::HeraclitusError>(
            store.load()?.map(|m| m.manifest.storage_namespace_id),
        )
    };
    let Some(desta) = espaco(log).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    for nome in nomes(destino)?.into_iter().rev() {
        let pasta = destino.join(&nome);
        if !nome.starts_with(PREFIXO)
            || espaco(&pasta.join("data/log")).ok().flatten() != Some(desta)
        {
            continue;
        }
        // Uma cópia interrompida não tem manifesto.
        if let Ok((_, ficheiros)) = ler_manifesto(&pasta, FORMATO) {
            return Ok(Some(Anterior {
                nome,
                pasta,
                ficheiros,
            }));
        }
    }
    Ok(None)
}

/// O manifesto por último e por renomeação: uma cópia interrompida fica sem ele e
/// nunca passa na conferência.
fn gravar_manifesto(copia: &Path, mut manifesto: Value, ficheiros: &Ficheiros) -> Res<()> {
    manifesto["files"] = ficheiros
        .iter()
        .map(|(p, (n, h))| json!({"path": p, "length": n, "sha256": h}))
        .collect();
    let caminho = copia.join("manifest.json");
    let tmp = copia.join("manifest.json.tmp");
    let texto = serde_json::to_vec_pretty(&manifesto).map_err(|e| e.to_string())?;
    em(&tmp, escrever(&tmp, &texto))?;
    em(
        &caminho,
        heraclitus_core::ficheiros::substituir(&tmp, &caminho),
    )?;
    em(copia, sincronizar_pasta(copia))
}

fn ler_manifesto(copia: &Path, formato: &str) -> Res<(Value, Ficheiros)> {
    let caminho = copia.join("manifest.json");
    let bruto = em(&caminho, std::fs::read(&caminho))?;
    // O `Set-Content -Encoding utf8` do PowerShell 5.1 escreve um BOM.
    let bruto = bruto.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bruto);
    let m: Value = em(&caminho, serde_json::from_slice(bruto))?;
    if m["format"] != formato {
        return Err(format!(
            "{}: o formato é {} e não \"{formato}\"",
            caminho.display(),
            m["format"]
        ));
    }
    let mut ficheiros = BTreeMap::new();
    for f in m["files"].as_array().ok_or("manifesto sem `files`")? {
        let (Some(p), Some(n), Some(h)) = (
            f["path"].as_str(),
            f["length"].as_u64(),
            f["sha256"].as_str(),
        ) else {
            return Err("entrada ilegível no manifesto da cópia".into());
        };
        ficheiros.insert(p.to_owned(), (n, h.to_ascii_lowercase()));
    }
    Ok((m, ficheiros))
}

/// Cada ficheiro de `copia/data` contra o manifesto.
fn conferir_ficheiros(copia: &Path, formato: &str) -> Res<(Value, usize)> {
    let (m, esperados) = ler_manifesto(copia, formato)?;
    let payload = copia.join("data");
    let mut actuais = BTreeMap::new();
    percorrer(&payload, Path::new(""), &mut |rel| {
        // A trava do log legado nasce ao abrir a cópia para a verificar
        // (inclusive no `conferir` do próprio `criar`): não é conteúdo da
        // cópia e não pode fazê-la deixar de conferir. Sem isto, uma cópia
        // legada ficava irrestaurável logo depois de criada.
        if barras(rel) == format!("log/{FICHEIRO_DE_TRAVA}") {
            return Ok(());
        }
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
    Ok((m, actuais.len()))
}

/// `backup verify <cópia>`: cada ficheiro contra o manifesto, e depois o log; o mesmo
/// para cada um dos outros bancos.
///
/// O `head_lsn` do manifesto é confrontado com o log, sempre: antes,
/// `head_lsn=0` saltava a verificação do log inteiro, e um head inventado
/// nunca era comparado — bastava editar o manifesto (que não é assinado)
/// para uma cópia com registos, ou com outro histórico, "conferir".
pub fn conferir(copia: &Path) -> Res<String> {
    let mut texto = conferir_uma(copia)?;
    let (m, _) = ler_manifesto(copia, FORMATO)?;
    for (n, pasta) in copias_dos_bancos(copia, &m)? {
        let t = conferir_uma(&pasta).map_err(|e| format!("banco '{n}': {e}"))?;
        texto += &format!("\nbanco '{n}'\n{t}");
    }
    Ok(texto)
}

fn conferir_uma(copia: &Path) -> Res<String> {
    let (m, n) = conferir_ficheiros(copia, FORMATO)?;
    let payload = copia.join("data");
    let head_manifesto = m["head_lsn"].as_u64();
    let confrontar = |actual: u64| -> Res<()> {
        match head_manifesto {
            Some(h) if h != actual => Err(format!(
                "head_lsn do manifesto é {h} mas o log da cópia tem {actual} registros: \
                 o manifesto não descreve este log"
            )),
            _ => Ok(()),
        }
    };
    let log = match crate::raiz_do_log(&payload) {
        Ok(crate::RaizDoLog::V6(raiz)) => {
            let a = v6::auditar_raiz(&raiz).map_err(|e| format!("log da cópia: {e}"))?;
            confrontar(a.registos())?;
            if a.registos() == 0 {
                "a base ainda não tinha registros".into()
            } else {
                crate::verify(&payload).map_err(|e| format!("log da cópia: {e}"))?
            }
        }
        Ok(crate::RaizDoLog::Legado(raiz)) => {
            let log =
                heraclitus_log::Log::open(&raiz, 64 << 20, heraclitus_core::FsyncPolicy::Always)
                    .map_err(|e| format!("log da cópia: {e}"))?;
            confrontar(log.head())?;
            drop(log);
            crate::verify(&payload).map_err(|e| format!("log da cópia: {e}"))?
        }
        Err(e) => return Err(format!("log da cópia: {e}")),
    };
    Ok(format!(
        "{n} arquivos conferem com o manifesto\n{log}\n\
         Nota: o manifesto não é assinado; isto prova coerência interna, não \
         autenticidade. Para ancorar a cópia a um estado conhecido, restaure \
         com --state.\n"
    ))
}

/// `backup keys <dados> --to <pasta>`: as chaves, para outro lugar.
pub fn chaves(dados: &Path, destino: &Path) -> Res<String> {
    let mut bancos = serde_json::Map::new();
    let com_chaves = bancos_em(dados, "keys")?;
    for n in com_chaves.into_iter().chain(bancos_em(dados, "signing")?) {
        if bancos.contains_key(&n) {
            continue;
        }
        let sub = Path::new("bancos").join(&n);
        let (copia, _) = chaves_de_um(&dados.join(&sub), &destino.join(&sub), Default::default())
            .map_err(|e| format!("banco '{n}': {e}"))?;
        let pasta = copia.file_name().unwrap_or_default().to_string_lossy();
        bancos.insert(n, json!(pasta));
    }
    let com = if bancos.is_empty() {
        String::new()
    } else {
        let nomes: Vec<_> = bancos.keys().map(String::as_str).collect();
        format!("Com as dos bancos {}, em `bancos`.\n", nomes.join(", "))
    };
    let (_, t) = chaves_de_um(dados, destino, bancos)?;
    Ok(t + &com)
}

fn chaves_de_um(
    dados: &Path,
    destino: &Path,
    bancos: serde_json::Map<String, Value>,
) -> Res<(PathBuf, String)> {
    let (dados, destino) = destino_a_parte(dados, destino)?;
    recusar_mistura(&destino, PREFIXO)?;
    let pastas: Vec<_> = ["keys", "signing"]
        .into_iter()
        .filter(|p| dados.join(p).is_dir())
        .collect();
    if pastas.is_empty() {
        return Err("esta base não tem chaves próprias: nem cifra, nem assina".into());
    }
    let copia = destino.join(format!("{PREFIXO_DAS_CHAVES}{}", carimbo()));
    let payload = copia.join("data");
    em(&copia, std::fs::create_dir(&copia))?;
    em(&copia, so_o_dono(&copia, 0o700))?;
    em(&payload, std::fs::create_dir(&payload))?;
    // Com o servidor a correr, uma chave pode nascer ou ser destruída a meio.
    // Repete-se até duas leituras seguidas serem iguais.
    let mut antes = None;
    let ficheiros = loop {
        let mut agora = BTreeMap::new();
        for p in &pastas {
            if payload.join(p).exists() {
                em(&payload.join(p), std::fs::remove_dir_all(payload.join(p)))?;
            }
            match copiar(&dados, &payload, Path::new(p), &mut agora) {
                // Um ficheiro que desapareceu entre a lista e a leitura.
                Err(_) if antes.is_some() => continue,
                r => r?,
            }
        }
        if antes.as_ref() == Some(&agora) {
            break agora;
        }
        antes = Some(agora);
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    percorrer(&payload, Path::new(""), &mut |rel| {
        let p = payload.join(rel);
        em(&p, so_o_dono(&p, 0o600))
    })?;
    let n = ficheiros.len();
    let mut manifesto = json!({
        "format": FORMATO_DAS_CHAVES,
        "created_utc": heraclitus_core::data::rfc3339_utc(agora_nanos()),
        "source": dados.display().to_string(),
    });
    if !bancos.is_empty() {
        manifesto["databases"] = Value::Object(bancos);
    }
    gravar_manifesto(&copia, manifesto, &ficheiros)?;
    let texto = format!(
        "chaves: {} ({n} arquivos)\n\nQuem tiver esta pasta lê o conteúdo cifrado e assina em \
         nome da base. Guarde-a longe da cópia dos dados.\n\nRepita depois de cada apagamento de \
         titular e destrua as anteriores: uma cópia antiga ainda tem a chave dele.\n",
        copia.display()
    );
    Ok((copia, texto))
}

/// O que se faz às chaves num restauro.
#[derive(Debug, Default)]
pub struct Chaves {
    /// A pasta feita por `backup keys`.
    pub copia: Option<PathBuf>,
    /// Pastas `keys` (ou cópias de chaves) mais recentes, com os apagamentos.
    pub apagamentos: Vec<PathBuf>,
    /// Aceita que apagamentos posteriores à cópia se percam.
    pub aceitar_antigas: bool,
}

impl Chaves {
    /// As do banco `nome`, a partir das que se indicaram para o servidor todo.
    fn do_banco(&self, nome: &str) -> Res<Self> {
        let nas_copias = |c: &Path| -> Res<Option<PathBuf>> {
            let (m, _) = ler_manifesto(c, FORMATO_DAS_CHAVES)?;
            let todas = copias_dos_bancos(c, &m)?;
            Ok(todas.into_iter().find(|(n, _)| n == nome).map(|(_, p)| p))
        };
        let copia = self.copia.as_deref().map(nas_copias).transpose()?.flatten();
        let mut apagamentos = Vec::new();
        for p in &self.apagamentos {
            if p.join("manifest.json").is_file() {
                apagamentos.extend(nas_copias(p)?);
                continue;
            }
            // Um directório de dados, ou a pasta `keys` dele.
            let p = em(p, p.canonicalize())?;
            let raiz = if p.join("keys").is_dir() {
                &p
            } else {
                p.parent().unwrap_or(&p)
            };
            let chaves = raiz.join("bancos").join(nome).join("keys");
            apagamentos.extend(chaves.is_dir().then_some(chaves));
        }
        Ok(Self {
            copia,
            apagamentos,
            aceitar_antigas: self.aceitar_antigas,
        })
    }
}

/// `backup restore <cópia> --to <destino>`. O destino não pode existir: um
/// restauro nunca escreve por cima de uma base.
pub fn restaurar(
    copia: &Path,
    destino: &Path,
    chaves: &Chaves,
    estado: Option<(&Path, &str)>,
) -> Res<String> {
    if destino.exists() {
        return Err(format!(
            "{} já existe; o restauro nunca escreve por cima",
            destino.display()
        ));
    }
    conferir_uma(copia)?;
    let (m, _) = ler_manifesto(copia, FORMATO)?;
    let bancos = copias_dos_bancos(copia, &m)?;
    let quando = m["created_utc"].as_str().unwrap_or("data desconhecida");
    if let Some(c) = &chaves.copia {
        conferir_ficheiros(c, FORMATO_DAS_CHAVES)?;
        // Só com a de assinatura não há titular nenhum que volte a ler-se.
        let cifra = c.join("data/keys").is_dir();
        if cifra && chaves.apagamentos.is_empty() && !chaves.aceitar_antigas {
            return Err(format!(
                "os titulares apagados depois de {quando} voltariam a ler-se nesta base: a cópia \
                 não sabe deles.\nIndique com --erasures-from a pasta `keys` mais recente que \
                 tiver, ou aceite-o com --accept-older-keys e repita depois esses apagamentos"
            ));
        }
    }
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
    if tmp.exists() {
        return Err(format!(
            "{} já existe: é o resto de um restauro interrompido (estado parcial, \
             nunca uma base pronta). Apague-o para repetir o restauro",
            tmp.display()
        ));
    }
    em(&tmp, std::fs::create_dir(&tmp))?;
    em(&tmp, so_o_dono(&tmp, 0o700))?;
    // Daqui em diante, qualquer erro apaga o provisório: deixá-lo fazia a
    // repetição esbarrar nele para sempre, com estado parcial a parecer
    // uma base.
    let resultado = (|| -> Res<(usize, String)> {
        let mut ficheiros = BTreeMap::new();
        for nome in nomes(&payload)? {
            copiar(&payload, &tmp, Path::new(&nome), &mut ficheiros)?;
        }
        let mut nota = String::new();
        if let Some(c) = &chaves.copia {
            let mut postas = BTreeMap::new();
            for p in nomes(&c.join("data"))? {
                copiar(&c.join("data"), &tmp, Path::new(&p), &mut postas)?;
            }
            resguardar_chaves(&tmp)?;
            nota = apagar_outra_vez(&tmp, chaves)?;
        }
        let e_v6 = matches!(crate::raiz_do_log(&tmp), Ok(crate::RaizDoLog::V6(_)));
        if e_v6 {
            // Abrir é a prova de que arranca, e refaz a árvore de histórico.
            let log = V6Log::open(
                tmp.join("log"),
                64 << 20,
                heraclitus_core::FsyncPolicy::Always,
            )
            .map_err(|e| format!("a base restaurada não abre: {e}"))?;
            while log.adiantar_arvore(1_000_000).map_err(|e| e.to_string())? > 0 {}
            if let Some((ficheiro, chave)) = estado {
                nota += &confere_com_o_estado(&log, ficheiro, chave)?;
            }
            drop(log);
        } else if estado.is_some() {
            return Err("--state só se aplica a uma base no formato actual".into());
        }
        for (n, pasta) in &bancos {
            let para = tmp.join("bancos").join(n);
            restaurar(pasta, &para, &chaves.do_banco(n)?, None)
                .map_err(|e| format!("banco '{n}': {e}"))?;
            nota += &format!("banco '{n}' restaurado\n");
        }
        Ok((ficheiros.len(), nota))
    })();
    let (ficheiros_len, nota) = match resultado {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = heraclitus_core::ficheiros::substituir(&tmp, destino) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("{}: {e}", destino.display()));
    }
    let falta = if chaves.copia.is_none() {
        "\nSe a base de origem cifrava, reponha a pasta `keys` a partir da sua custódia antes de \
         arrancar, de preferência com --keys. As chaves de titulares apagados não se repõem: o \
         apagamento tem de sobreviver ao restauro.\n"
    } else {
        ""
    };
    Ok(format!(
        "restaurado em {} ({} arquivos), tal como estava em {quando}\n{nota}{falta}",
        destino.display(),
        ficheiros_len,
    ))
}

/// Destrói na base restaurada as chaves de quem já tinha sido apagado, segundo o
/// próprio log e segundo as pastas de chaves mais recentes.
fn apagar_outra_vez(base: &Path, chaves: &Chaves) -> Res<String> {
    let pasta = base.join("keys");
    if !pasta.is_dir() {
        return Ok(String::new());
    }
    let ks = em(&pasta, KeyStore::open(&pasta))?;
    let mut apagadas = 0u64;
    let mut nota = String::new();
    for p in &chaves.apagamentos {
        // Aceita a pasta `keys`, um directório de dados ou uma cópia de chaves.
        let origem = ["data/keys", "keys", ""]
            .iter()
            .map(|s| p.join(s))
            .find(|d| d.is_dir() && (d.ends_with("keys") || tem_chaves(d)))
            .ok_or_else(|| format!("{} não é uma pasta de chaves", p.display()))?;
        apagadas += em(&origem, ks.herdar_apagamentos(&origem))?;
    }
    // Os recibos do próprio log, no formato actual e no legado: antes só o
    // v6 era varrido, e numa base legada o titular apagado depois da cópia
    // das chaves voltava a ler-se no restauro.
    let mut varrer = |mut lote_de: LoteDe| -> Res<u64> {
        // Recibos de apagamento escritos com uma chave que esta cópia não tem.
        let mut ilegiveis = 0u64;
        let mut de = 0;
        loop {
            let lote = lote_de(de)?;
            let Some((ultimo, _)) = lote.last() else {
                break;
            };
            de = ultimo + 1;
            for (_, e) in &lote {
                ilegiveis += u64::from(
                    e.agent_id == "heraclitus-privacy"
                        && e.content == heraclitus_crypto::KEY_MISSING,
                );
                let recibo = matches!(&e.kind, heraclitus_core::EventKind::Custom(k) if k == "PrivacyErasureReceipt");
                if let Some(h) = e.attrs.get("subject_key_hash").filter(|_| recibo) {
                    apagadas += u64::from(em(&pasta, ks.apagar_por_resumo(h))?);
                }
            }
        }
        Ok(ilegiveis)
    };
    let ilegiveis = match crate::raiz_do_log(base) {
        Ok(crate::RaizDoLog::V6(_)) => {
            let log = V6Log::open_with_keystore(
                base.join("log"),
                64 << 20,
                heraclitus_core::FsyncPolicy::Always,
                Some(ks.clone()),
            )
            .map_err(|e| format!("a base restaurada não abre com estas chaves: {e}"))?;
            varrer(Box::new(move |de| {
                log.scan_capped(de, log.head(), 4096)
                    .map_err(|e| e.to_string())
            }))?
        }
        Ok(crate::RaizDoLog::Legado(raiz)) => {
            let log = heraclitus_log::Log::open_with_keystore(
                &raiz,
                64 << 20,
                heraclitus_core::FsyncPolicy::Always,
                Some(ks.clone()),
            )
            .map_err(|e| format!("a base restaurada não abre com estas chaves: {e}"))?;
            varrer(Box::new(move |de| {
                log.scan_capped(de, log.head(), 4096)
                    .map_err(|e| e.to_string())
            }))?
        }
        Err(_) => 0,
    };
    if ilegiveis > 0 && chaves.apagamentos.is_empty() {
        nota = format!(
            "ATENÇÃO: a base registrou {ilegiveis} apagamentos de titulares que esta cópia das \
             chaves é antiga demais para ler. Esses titulares voltaram a ler-se. Repita os \
             apagamentos ou restaure com --erasures-from\n"
        );
    }
    Ok(format!(
        "{nota}chaves repostas; {apagadas} de titulares já apagados foram destruídas outra vez\n"
    ))
}

fn tem_chaves(d: &Path) -> bool {
    nomes(d).is_ok_and(|v| {
        v.iter()
            .any(|n| n.ends_with(".key") || n.ends_with(".shredded"))
    })
}

/// O estado assinado que alguém guardou tem de estar no histórico restaurado.
fn confere_com_o_estado(log: &V6Log, ficheiro: &Path, chave: &str) -> Res<String> {
    let chave = match chave.strip_prefix('@') {
        Some(f) => em(Path::new(f), std::fs::read_to_string(f))?,
        None => chave.into(),
    };
    let chave = heraclitus_proof::ChavePublica::ler(&chave).map_err(|e| e.to_string())?;
    let nota = em(ficheiro, std::fs::read_to_string(ficheiro))?;
    let e = heraclitus_proof::Estado::abrir(&nota, &chave).map_err(|e| e.to_string())?;
    let aqui = log.estado_duravel().map_err(|e| e.to_string())?;
    if aqui.base != e.base_lsn || aqui.tamanho < e.tamanho {
        return Err(format!(
            "o estado assinado tem {} registros e a cópia só tem {}: é anterior a ele",
            e.tamanho, aqui.tamanho
        ));
    }
    let raiz = log.raiz_com(e.tamanho).map_err(|e| e.to_string())?;
    if raiz != e.raiz {
        return Err("a cópia NÃO confere com o estado assinado: o histórico não é o mesmo".into());
    }
    Ok(format!(
        "confere com o estado assinado de {}: os {} registros dele são estes\n",
        e.hora, e.tamanho
    ))
}

type Ficheiros = BTreeMap<String, (u64, String)>;

fn copiar(de: &Path, para: &Path, rel: &Path, feitos: &mut Ficheiros) -> Res<()> {
    let mut um = |rel: &Path| -> Res<()> {
        // Um `.tmp` ainda está a ser escrito e muda de nome a seguir.
        let e_tmp = rel.extension().is_some_and(|e| e == "tmp");
        if e_tmp || rel.file_name().is_some_and(|n| n == FICHEIRO_DE_TRAVA) {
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
        let tipo = match p.symlink_metadata() {
            Ok(m) => m.file_type(),
            // Com o banco ligado, um `.tmp` já pode ter o nome definitivo.
            Err(_) if p.extension().is_some_and(|e| e == "tmp") => continue,
            Err(e) => return em(&p, Err(e)),
        };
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
                .map_err(|n| format!("nome de arquivo ilegível: {n:?}"))?,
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

/// Só no Unix: no Windows a pasta herda as permissões de onde está.
fn so_o_dono(p: &Path, modo: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(modo))
    }
    #[cfg(not(unix))]
    {
        let _ = (p, modo);
        Ok(())
    }
}

/// Repõe o que o servidor dá às chaves quando as cria: só quem o corre as lê, mesmo
/// que a pasta dos dados venha a abrir-se a outros.
fn resguardar_chaves(base: &Path) -> Res<()> {
    for pasta in ["keys", "signing"] {
        let raiz = base.join(pasta);
        if !raiz.is_dir() {
            continue;
        }
        em(&raiz, so_o_dono(&raiz, 0o700))?;
        percorrer(base, Path::new(pasta), &mut |rel| {
            let p = base.join(rel);
            em(&p, so_o_dono(&p, 0o600))
        })?;
    }
    Ok(())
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
