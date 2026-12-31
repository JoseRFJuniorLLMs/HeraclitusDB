//! Cópia de um log v6 com o servidor a gravar.
//!
//! Não pára ninguém nem adquire a trava. Um segmento selado nunca muda e o
//! catálogo troca-se de uma vez, por isso uma cópia coerente é um catálogo, tudo o
//! que ele nomeia, e o segmento aberto que vem a seguir até ao último registo
//! inteiro. Se entretanto o servidor selar ou recolher ficheiros, algum deles
//! deixa de estar onde o catálogo dizia, e recomeça-se com o catálogo novo; o que
//! já se copiou aproveita-se.

use super::duravel;
use super::engine::{discover, next_lsn_from_manifest, next_segment_id, resolve_location};
use super::error::{corrupt, V6Result};
use super::header::{FileHeaderV6, FILE_HEADER_LEN};
use super::manifest::ManifestStore;
use super::raw::{is_crash_stub, percorrer_raw_segmento, ControloVarredura};
use heraclitus_core::ficheiros::insistir;
use heraclitus_core::mundo::fs::File;
use heraclitus_core::runtime::SegmentDescriptorV2;
use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::time::Duration;

const CTX: &str = "cópia do log v6";
/// Cada volta falhada quer dizer que o servidor publicou um catálogo a meio.
const VOLTAS: u32 = 200;

/// O que a cópia tem. Os caminhos são relativos à raiz do log, com `/`.
#[derive(Debug)]
pub struct Copia {
    pub ficheiros: BTreeSet<String>,
    /// Dos `ficheiros`, os que são os da cópia anterior e não ocupam mais espaço.
    pub ligados: BTreeSet<String>,
    /// O primeiro LSN que não vai na cópia.
    pub head: u64,
}

/// Copia o log em `raiz` para `destino`, uma pasta nova. O que for igual em
/// `anterior`, a raiz do log de outra cópia da mesma base, liga-se em vez de se
/// copiar.
pub fn copiar(raiz: &Path, destino: &Path, anterior: Option<&Path>) -> V6Result<Copia> {
    heraclitus_core::ficheiros::criar_pastas(destino.join("segments"))?;
    heraclitus_core::ficheiros::criar_pastas(destino.join("manifests"))?;
    let mut selados = Selados {
        raiz,
        destino,
        anterior: match anterior {
            Some(a) => Some((a, imutaveis(a)?)),
            None => None,
        },
        copiados: BTreeSet::new(),
        ligados: BTreeSet::new(),
    };
    let mut motivo = "o catálogo não parou de mudar";
    for _ in 0..VOLTAS {
        match uma_volta(raiz, destino, &mut selados)? {
            Ok(mut c) => {
                limpar(destino, &c.ficheiros)?;
                c.ligados = selados
                    .ligados
                    .intersection(&c.ficheiros)
                    .cloned()
                    .collect();
                for pasta in ["segments", "manifests", ""] {
                    sincronizar(&destino.join(pasta))?;
                }
                return Ok(c);
            }
            Err(porque) => motivo = porque,
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(corrupt(CTX, motivo))
}

/// Os ficheiros selados de uma cópia, por nome, tamanho e conteúdo.
type Imutaveis = BTreeSet<(String, u64, [u8; 32])>;

fn imutaveis(raiz: &Path) -> V6Result<Imutaveis> {
    let store = ManifestStore::open_read_only(raiz.join("manifests"))?;
    let segmentos = store.load()?.map(|m| m.manifest.segments_v2);
    Ok(segmentos
        .unwrap_or_default()
        .into_iter()
        .flat_map(|s| s.generations)
        .map(|g| (g.location, g.physical_size, g.physical_digest))
        .collect())
}

struct Selados<'a> {
    raiz: &'a Path,
    destino: &'a Path,
    anterior: Option<(&'a Path, Imutaveis)>,
    copiados: BTreeSet<String>,
    ligados: BTreeSet<String>,
}

impl Selados<'_> {
    /// Traz os ficheiros de `desc` e junta-os a `ficheiros`. `false`: um deles já
    /// não está na origem.
    fn trazer(
        &mut self,
        desc: &SegmentDescriptorV2,
        ficheiros: &mut BTreeSet<String>,
    ) -> V6Result<bool> {
        for g in &desc.generations {
            let feito = self.copiados.contains(&g.location) || self.ligados.contains(&g.location);
            let alvo = resolve_location(self.destino, &g.location)?;
            if !feito {
                let chave = (g.location.clone(), g.physical_size, g.physical_digest);
                let ligado = match &self.anterior {
                    Some((a, iguais)) if iguais.contains(&chave) => {
                        heraclitus_core::mundo::fs::hard_link(
                            resolve_location(a, &g.location)?,
                            &alvo,
                        )
                        .is_ok()
                    }
                    _ => false,
                };
                if ligado {
                    self.ligados.insert(g.location.clone());
                } else if passar(&resolve_location(self.raiz, &g.location)?, &alvo)? {
                    self.copiados.insert(g.location.clone());
                } else if g.is_canonical_authority() {
                    return Ok(false);
                } else {
                    continue;
                }
            }
            ficheiros.insert(g.location.clone());
        }
        // Um índice lateral refaz-se: se faltar, a cópia vale sem ele.
        if let Some(a) = &desc.hrki {
            let origem = resolve_location(self.raiz, &a.location)?;
            if self.copiados.contains(&a.location)
                || passar(&origem, &resolve_location(self.destino, &a.location)?)?
            {
                self.copiados.insert(a.location.clone());
                ficheiros.insert(a.location.clone());
            }
        }
        Ok(true)
    }
}

/// `Err(porquê)` se o servidor mudou o log a meio.
fn uma_volta(
    raiz: &Path,
    destino: &Path,
    selados: &mut Selados<'_>,
) -> V6Result<Result<Copia, &'static str>> {
    // Antes de tudo o resto: o que já estava confirmado tem de vir na cópia.
    let confirmado = duravel::ler(raiz)?;
    let store = ManifestStore::open_read_only(raiz.join("manifests"))?;
    let mut ficheiros = BTreeSet::new();
    let (mut proximo_id, mut head) = (0, 0);
    match insistir(|| heraclitus_core::mundo::fs::read_to_string(store.current_path())) {
        Ok(current) => {
            let nome = current.lines().next().unwrap_or_default().trim();
            let carregado = store.load()?;
            let Some(m) = carregado.filter(|m| m.path.file_name() == Some(nome.as_ref())) else {
                return Ok(Err("o CURRENT da base não aponta para um catálogo válido"));
            };
            for desc in &m.manifest.segments_v2 {
                if !selados.trazer(desc, &mut ficheiros)? {
                    return Ok(Err("faltam ficheiros que o catálogo nomeia"));
                }
            }
            proximo_id = next_segment_id(&m.manifest);
            head = next_lsn_from_manifest(&m.manifest)?;
            // O catálogo, e só depois o `CURRENT` que aponta para ele.
            let rel = format!("manifests/{nome}");
            if !passar(&m.path, &destino.join(&rel))?
                || super::manifest::manifest_digest(&heraclitus_core::mundo::fs::read(
                    destino.join(&rel),
                )?) != m.digest
            {
                return Ok(Err("o catálogo não parou de mudar"));
            }
            escrever(&destino.join("manifests/CURRENT"), current.as_bytes())?;
            ficheiros.extend([rel, "manifests/CURRENT".into()]);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let inventario = discover(&raiz.join("segments"))?;
    if inventario.raw.iter().any(|(id, _)| *id >= proximo_id) {
        return Ok(Err(
            "há um segmento selado por catalogar: o servidor caiu a meio de o selar. Arranque-o \
             uma vez e repita a cópia",
        ));
    }
    if let Some((id, origem)) = inventario.active.first() {
        let nome = origem.file_name().unwrap_or_default().to_string_lossy();
        let rel = format!("segments/{nome}");
        let alvo = destino.join(&rel);
        if !passar(origem, &alvo)? {
            return Ok(Err("o segmento aberto não parou de mudar"));
        }
        if !is_crash_stub(&alvo)? {
            let mut cab = [0u8; FILE_HEADER_LEN];
            File::open(&alvo)?.read_exact(&mut cab)?;
            if FileHeaderV6::decode(&cab)?.first_lsn != head {
                return Ok(Err("o segmento aberto não continua o catálogo"));
            }
            let p = percorrer_raw_segmento(&alvo, |_, _, _| Ok(ControloVarredura::Continuar))?;
            if let Some(l) = confirmado.filter(|l| l.segmento == *id && l.bytes > p.bytes) {
                return Err(corrupt(
                    CTX,
                    format!(
                        "o segmento aberto só se lê até ao byte {} e tinha {} confirmados",
                        p.bytes, l.bytes
                    ),
                ));
            }
            let f = File::options().write(true).open(&alvo)?;
            f.set_len(p.bytes)?;
            f.sync_all()?;
            head += p.registos;
            // Daqui em diante, bytes a menos nesta cópia são uma avaria.
            duravel::Marcador::abrir(destino)?.publicar_segmento_novo(*id, p.bytes)?;
            ficheiros.extend([duravel::FICHEIRO.to_string(), rel]);
        }
    }
    Ok(Ok(Copia {
        ficheiros,
        ligados: BTreeSet::new(),
        head,
    }))
}

/// Tira o que sobrou de voltas anteriores.
fn limpar(destino: &Path, ficheiros: &BTreeSet<String>) -> V6Result<()> {
    for pasta in ["segments", "manifests"] {
        for e in heraclitus_core::mundo::fs::read_dir(destino.join(pasta))? {
            let e = e?;
            if !ficheiros.contains(&format!("{pasta}/{}", e.file_name().to_string_lossy())) {
                heraclitus_core::mundo::fs::remove_file(e.path())?;
            }
        }
    }
    if !ficheiros.contains(duravel::FICHEIRO) {
        let _ = heraclitus_core::mundo::fs::remove_file(destino.join(duravel::FICHEIRO));
    }
    Ok(())
}

/// Copia e sincroniza. `false` se a origem já não existe.
fn passar(de: &Path, para: &Path) -> V6Result<bool> {
    let mut origem = match insistir(|| File::open(de)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut alvo = File::create(para)?;
    std::io::copy(&mut origem, &mut alvo)?;
    alvo.sync_all()?;
    Ok(true)
}

fn escrever(p: &Path, corpo: &[u8]) -> V6Result<()> {
    let mut f = File::create(p)?;
    f.write_all(corpo)?;
    Ok(f.sync_all()?)
}

fn sincronizar(pasta: &Path) -> V6Result<()> {
    #[cfg(unix)]
    File::open(pasta)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = pasta;
    Ok(())
}
