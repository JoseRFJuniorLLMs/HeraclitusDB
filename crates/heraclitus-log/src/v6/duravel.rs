//! Até onde a cauda activa está **confirmada no disco**.
//!
//! O registo de uma cauda `.active` diz se ele próprio está inteiro, mas não diz
//! se alguma vez passou por um `fsync`. Sem isso, o arranque a seguir a um corte
//! de energia não distingue duas coisas opostas:
//!
//! * páginas que nunca foram sincronizadas e voltaram a zeros ou fora de ordem
//!   (`GroupCommit`; ou a única escrita em curso com `Always`): não havia nada
//!   confirmado ali, e recusar o arranque é deixar o banco parado sem motivo;
//! * um bit trocado, ou bytes em falta, em história já confirmada: cortar ali é
//!   perder registos em silêncio e reutilizar os LSN deles.
//!
//! Medido com corte real do dispositivo (ext4, `group_commit`, segmentos de
//! 16 KiB): 1 arranque em cerca de 200 encontrava 4 KiB de zeros depois do
//! cabeçalho e o servidor recusava abrir por "bit rot".
//!
//! Este ficheiro guarda o segmento aberto e o tamanho até ao qual um `fsync`
//! já voltou com êxito. É escrito **depois** desse `fsync`, por isso é sempre um
//! limite inferior: pode estar atrasado, nunca adiantado. Ele próprio é
//! sincronizado no máximo uma vez por segundo, para não duplicar o custo de cada
//! gravação; o processo morrer não o atrasa, só um corte de energia.
//!
//! Dano abaixo do limite é corrupção e o arranque recusa. Dano a partir do
//! limite é cauda não confirmada: os bytes são copiados para
//! `quarentena/`, a cauda é cortada e o servidor abre com um aviso. Um ficheiro
//! mais curto do que o limite perdeu registos confirmados, e também é recusado.

use super::error::{corrupt, V6Result};
use heraclitus_core::mundo::fs::{File, OpenOptions};
use heraclitus_core::mundo::relogio::Instant;
use heraclitus_core::{Lsn, SegmentId};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Nome do ficheiro, na raiz do log.
pub const FICHEIRO: &str = "durable.hrkd";
/// Pasta, na raiz do log, com os bytes não confirmados que o arranque retirou.
pub const QUARENTENA: &str = "quarentena";

const MAGIC: [u8; 8] = *b"HRKDUR01";
const TAMANHO: usize = 48;
/// Duas vagas em sectores distintos: uma escrita rasgada estraga uma só.
const VAGAS: [u64; 2] = [0, 4096];
const INTERVALO_SYNC: Duration = Duration::from_secs(1);

/// O último limite publicado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limite {
    pub segmento: SegmentId,
    pub bytes: u64,
    sequencia: u64,
}

fn codificar(l: &Limite) -> [u8; TAMANHO] {
    let mut b = [0u8; TAMANHO];
    b[..8].copy_from_slice(&MAGIC);
    b[8..16].copy_from_slice(&l.sequencia.to_le_bytes());
    b[16..24].copy_from_slice(&l.segmento.to_le_bytes());
    b[24..32].copy_from_slice(&l.bytes.to_le_bytes());
    let crc = super::crc32c_of(&b[..TAMANHO - 4]);
    b[TAMANHO - 4..].copy_from_slice(&crc.to_le_bytes());
    b
}

fn descodificar(b: &[u8]) -> Option<Limite> {
    let b = b.get(..TAMANHO)?;
    let u64_em = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or_default());
    let crc = u32::from_le_bytes(b[TAMANHO - 4..].try_into().ok()?);
    (b[..8] == MAGIC && crc == super::crc32c_of(&b[..TAMANHO - 4])).then(|| Limite {
        sequencia: u64_em(8),
        segmento: u64_em(16),
        bytes: u64_em(24),
    })
}

/// O limite publicado em `raiz`, ou `None` numa base anterior a este ficheiro
/// (ou com as duas vagas ilegíveis, que vale o mesmo: não se sabe).
pub fn ler(raiz: &Path) -> V6Result<Option<Limite>> {
    let mut conteudo = Vec::new();
    match File::open(raiz.join(FICHEIRO)) {
        Ok(f) => f.take(8192).read_to_end(&mut conteudo)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(VAGAS
        .iter()
        .filter_map(|&v| descodificar(conteudo.get(v as usize..)?))
        .max_by_key(|l| l.sequencia))
}

/// O que se sabe do segmento `id` a partir do limite publicado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmado {
    /// Não há limite para este segmento: valem só as regras do próprio formato.
    Desconhecido,
    /// Os primeiros `n` bytes voltaram de um `fsync`.
    Ate(u64),
}

/// Um limite de outro segmento não diz nada sobre este. O motor publica e
/// sincroniza o limite ao criar cada segmento, antes da primeira gravação; se o
/// ficheiro aponta para outro, quem escreveu este foi uma versão anterior.
pub fn confirmado(raiz: &Path, id: SegmentId) -> V6Result<Confirmado> {
    Ok(match ler(raiz)? {
        Some(l) if l.segmento == id => Confirmado::Ate(l.bytes),
        _ => Confirmado::Desconhecido,
    })
}

/// Publica o limite. Num segmento já conhecido um erro nunca falha a gravação: o
/// limite antigo continua verdadeiro, só fica menos apertado.
#[derive(Debug)]
pub struct Marcador {
    ficheiro: File,
    sequencia: u64,
    ultimo_sync: Option<Instant>,
    avisado: bool,
}

impl Marcador {
    pub fn abrir(raiz: &Path) -> V6Result<Self> {
        let sequencia = ler(raiz)?.map_or(0, |l| l.sequencia);
        let ficheiro = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(raiz.join(FICHEIRO))?;
        // Acabado de criar, o nome dele também tem de sobreviver a um corte.
        heraclitus_core::ficheiros::sincronizar_pasta(raiz)?;
        Ok(Self {
            ficheiro,
            sequencia,
            ultimo_sync: None,
            avisado: false,
        })
    }

    /// O primeiro limite de um segmento, antes de lá se gravar seja o que for. Tem
    /// de ficar no disco.
    pub fn publicar_segmento_novo(&mut self, segmento: SegmentId, bytes: u64) -> V6Result<()> {
        Ok(self.tentar(segmento, bytes, true)?)
    }

    /// Chamar só depois de um `fsync` do segmento ter voltado com êxito.
    pub fn publicar(&mut self, segmento: SegmentId, bytes: u64) {
        if let Err(erro) = self.tentar(segmento, bytes, false) {
            if !std::mem::replace(&mut self.avisado, true) {
                tracing::warn!(%erro, "não foi possível registrar até onde o log está confirmado");
            }
        }
    }

    fn tentar(&mut self, segmento: SegmentId, bytes: u64, ja: bool) -> std::io::Result<()> {
        self.sequencia += 1;
        let imagem = codificar(&Limite {
            segmento,
            bytes,
            sequencia: self.sequencia,
        });
        let vaga = VAGAS[(self.sequencia % 2) as usize];
        self.ficheiro.seek(SeekFrom::Start(vaga))?;
        self.ficheiro.write_all(&imagem)?;
        if ja
            || self
                .ultimo_sync
                .is_none_or(|t| t.elapsed() >= INTERVALO_SYNC)
        {
            self.ficheiro.sync_data()?;
            self.ultimo_sync = Some(Instant::now());
        }
        Ok(())
    }
}

/// Copia `caminho[desde..]` para a quarentena, sincroniza a cópia e só então
/// corta o segmento. Devolve onde ficou a cópia.
pub(super) fn por_em_quarentena(
    raiz: &Path,
    caminho: &Path,
    id: SegmentId,
    desde: u64,
) -> V6Result<PathBuf> {
    let pasta = raiz.join(QUARENTENA);
    heraclitus_core::ficheiros::criar_pastas(&pasta)?;
    let mut origem = File::open(caminho)?;
    let tamanho = origem.metadata()?.len();
    if desde > tamanho {
        return Err(corrupt(
            "hrkl v6 quarentena",
            "corte além do fim do ficheiro",
        ));
    }
    origem.seek(SeekFrom::Start(desde))?;
    let (destino, mut copia) = (0u32..)
        .find_map(|n| {
            let p = pasta.join(format!("{id:020}-{desde}-{n}.bin"));
            match OpenOptions::new().write(true).create_new(true).open(&p) {
                Ok(f) => Some(Ok((p, f))),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(e) => Some(Err(e)),
            }
        })
        .unwrap_or_else(|| Err(std::io::Error::other("quarentena cheia")))?;
    std::io::copy(&mut origem, &mut copia)?;
    copia.sync_all()?;
    #[cfg(unix)]
    {
        File::open(&pasta)?.sync_all()?;
        File::open(raiz)?.sync_all()?;
    }
    let segmento = OpenOptions::new().write(true).open(caminho)?;
    segmento.set_len(desde)?;
    segmento.sync_all()?;
    Ok(destino)
}

/// O que o arranque se recusa a cortar sozinho no fim do log.
#[derive(Debug, Clone)]
pub struct CaudaDanificada {
    pub segmento: SegmentId,
    pub caminho: PathBuf,
    /// Onde acaba a história legível.
    pub offset: u64,
    /// Bytes ilegíveis a partir daí.
    pub bytes: u64,
    /// O primeiro LSN que se perde ao continuar sem eles.
    pub primeiro_lsn_perdido: Lsn,
    pub motivo: String,
}

/// O dano que impede o log em `raiz` de abrir, se for na cauda activa. Só lê.
pub fn analisar_cauda(raiz: &Path) -> V6Result<Option<CaudaDanificada>> {
    let mut activos = Vec::new();
    for entrada in heraclitus_core::mundo::fs::read_dir(raiz.join("segments"))? {
        let caminho = entrada?.path();
        if caminho
            .file_name()
            .is_some_and(|n| n.to_string_lossy().ends_with(".active.hrkl"))
        {
            activos.push(caminho);
        }
    }
    let [caminho] = activos.as_slice() else {
        return if activos.is_empty() {
            Ok(None)
        } else {
            Err(corrupt("hrkl v6 cauda", "há mais de um segmento aberto"))
        };
    };
    if super::raw::is_crash_stub(caminho)? {
        return Ok(None);
    }
    let scan = super::raw::scan_raw_segment(caminho)?;
    let Some(motivo) = super::raw::rasgo_corrompido(caminho, &scan)? else {
        return Ok(None);
    };
    let tamanho = heraclitus_core::mundo::fs::metadata(caminho)?.len();
    let offset = scan.torn_at.unwrap_or(tamanho);
    Ok(Some(CaudaDanificada {
        segmento: scan.header.segment_id,
        caminho: caminho.clone(),
        offset,
        bytes: tamanho.saturating_sub(offset),
        primeiro_lsn_perdido: scan
            .records
            .last()
            .map_or(scan.header.first_lsn, |r| r.lsn.saturating_add(1)),
        motivo,
    }))
}

/// Decisão explícita do operador: continuar sem a cauda danificada. Os bytes vão
/// para a quarentena antes do corte. Exige o servidor parado.
pub fn abandonar_cauda(raiz: &Path) -> V6Result<Option<(CaudaDanificada, PathBuf)>> {
    let _trava = crate::trava::TravaDoLog::adquirir(raiz)?;
    let Some(dano) = analisar_cauda(raiz)? else {
        return Ok(None);
    };
    let copia = por_em_quarentena(raiz, &dano.caminho, dano.segmento, dano.offset)?;
    // Só depois do corte: um corte de energia entre os dois volta a recusar o
    // arranque, e repetir o comando resolve.
    Marcador::abrir(raiz)?.tentar(dano.segmento, dano.offset, true)?;
    Ok(Some((dano, copia)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vaga_rasgada_devolve_o_limite_anterior() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(confirmado(d.path(), 3).unwrap(), Confirmado::Desconhecido);
        let mut m = Marcador::abrir(d.path()).unwrap();
        m.publicar_segmento_novo(3, 100).unwrap();
        m.publicar_segmento_novo(3, 200).unwrap();
        assert_eq!(confirmado(d.path(), 3).unwrap(), Confirmado::Ate(200));
        assert_eq!(confirmado(d.path(), 4).unwrap(), Confirmado::Desconhecido);
        assert_eq!(confirmado(d.path(), 2).unwrap(), Confirmado::Desconhecido);
        // A sequência 2 foi para a vaga 0.
        let p = d.path().join(FICHEIRO);
        let mut b = std::fs::read(&p).unwrap();
        b[25] ^= 1;
        std::fs::write(&p, &b).unwrap();
        assert_eq!(confirmado(d.path(), 3).unwrap(), Confirmado::Ate(100));
        // Reabrir continua a sequência: a próxima ganha às duas.
        Marcador::abrir(d.path())
            .unwrap()
            .publicar_segmento_novo(5, 64)
            .unwrap();
        assert_eq!(confirmado(d.path(), 5).unwrap(), Confirmado::Ate(64));
    }
}
