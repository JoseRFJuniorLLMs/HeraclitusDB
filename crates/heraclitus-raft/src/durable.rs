//! SPEC-015/021 — raft-log **durável em disco** (`FileRaftLog`).
//!
//! O [`crate::consensus::MemRaftLog`] perde tudo num restart — o que quebra a
//! segurança do raft: um nó que reinicia sem se lembrar do voto do termo atual
//! pode votar DUAS VEZES no mesmo termo ⇒ split-brain. Este módulo fecha essa
//! lacuna: um WAL append-only com recuperação, onde o `fsync` acontece ANTES de
//! `log_io_completed` — ou seja, o ack de quórum passa a ser respaldado por
//! durabilidade real, não por memória.
//!
//! Layout em disco (um diretório):
//! - `entries.v2.wal` — frames HRW2 com comprimento, CRC do cabeçalho e CRC
//!   do payload; `entries.wal` é a origem legada preservada na migração:
//!   `Insert(Entry)`, `Truncate(index)`, `Purge(LogId)`. A cauda meia-escrita
//!   por um crash é truncada no `open` (o último registo incompleto é descartado
//!   — determinístico, sem corrupção silenciosa).
//! - `meta.bin` — `vote` + `committed`, reescrito atomicamente (tmp+rename) a
//!   cada mudança.
//!
//! O estado da máquina (o log de episódios) já é durável no `heraclitus_log`; a
//! recuperação COMPLETA do nó (state machine + este raft-log) é o passo seguinte
//! — ver o teste de restart e a nota de honestidade no header do
//! [`crate::consensus`].
//!
//! (`result_large_err` é inerente ao `StorageError` do openraft — silenciado.)
#![allow(clippy::result_large_err)]

use crate::consensus::{Aplicado, EpisodeStateMachine, NodeId, TypeConfig};
use heraclitus_core::mundo::fs::{File, OpenOptions};
use heraclitus_log::v6::duravel::{self, Confirmado, Marcador};
use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{Entry, LogId, StorageError, StorageIOError, Vote};
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const BINCODE_CFG: bincode::config::Configuration = bincode::config::standard();
const WAL_MAGIC: &[u8; 4] = b"HRW2";
const WAL_NAME: &str = "entries.v2.wal";
const FRAME_HEADER: usize = 12;
const MAX_WAL_RECORD_BYTES: usize = 64 << 20;
/// O maior pedido de escrita que cabe num registo, com a folga do que o consenso
/// lhe junta (termo, nó, índice). Um maior recusa-se antes de entrar: depois, o
/// openraft toma a recusa por disco estragado e para o nó.
pub const MAX_ENTRADA_BYTES: usize = MAX_WAL_RECORD_BYTES - 1024;

/// Um registo do WAL do raft-log.
#[derive(serde::Serialize, serde::Deserialize)]
enum LogRecord {
    Insert(Entry<TypeConfig>),
    /// Descarta entradas com `index >= self.0`.
    Truncate(u64),
    /// Descarta entradas com `index <= self.0.index`; fixa `last_purged`.
    Purge(LogId<NodeId>),
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Meta {
    vote: Option<Vote<NodeId>>,
    committed: Option<LogId<NodeId>>,
}

/// Uma entrada maior do que isto fica no WAL e lê-se quando for precisa. As partes
/// de um ficheiro grande são milhares de entradas de 4 MiB, e o openraft só esquece
/// as que passam das últimas mil.
///
/// Nos testes e no simulador quase todas passam do limite, para o caminho ser andado.
const MAIOR_EM_MEMORIA: usize = if cfg!(any(test, feature = "simulacao")) {
    64
} else {
    64 << 10
};
/// Quanto se manda de uma vez a um nó atrasado. O transporte recusa mensagens de mais
/// de 256 MiB, e quem recebe não faz mais nada enquanto as grava.
const MAIOR_ENVIO: usize = if cfg!(feature = "simulacao") {
    4 << 10
} else {
    8 << 20
};

struct Guardada {
    log_id: LogId<NodeId>,
    /// O tamanho do registo no WAL, com cabeçalho e soma.
    tamanho: usize,
    onde: Onde,
}

enum Onde {
    Memoria(Entry<TypeConfig>),
    /// No WAL, a partir deste byte.
    Disco(u64),
}

impl Guardada {
    fn nova(e: Entry<TypeConfig>, tamanho: usize, pos: u64) -> Self {
        Self {
            log_id: e.log_id,
            tamanho,
            onde: if tamanho > MAIOR_EM_MEMORIA {
                Onde::Disco(pos)
            } else {
                Onde::Memoria(e)
            },
        }
    }
}

struct Inner {
    dir: PathBuf,
    wal: File,
    /// Onde acaba o WAL, que é onde se escreve a seguir.
    fim: u64,
    entries: BTreeMap<u64, Guardada>,
    last_purged: Option<LogId<NodeId>>,
    meta: Meta,
    /// O `committed` que está no `meta.bin` e quando foi escrito (O7).
    committed_persistido: Option<LogId<NodeId>>,
    committed_persistido_em: heraclitus_core::mundo::relogio::Instant,
    /// Até onde o WAL já passou por um `fsync` (ver [`FileRaftLog::replay`]).
    marcador: Marcador,
    /// Uma escrita ou um `fsync` falhou. O que está no ficheiro a partir daí não
    /// se sabe, e o `fsync` seguinte pode dizer que sim sem ter escrito nada
    /// (o Linux faz isso): nada mais se grava até reabrir.
    estragado: bool,
    /// O openraft manda esquecer as entradas que um snapshot cobre antes de o
    /// snapshot estar instalado. Enquanto não está, ficam no disco.
    purga_adiada: Option<LogId<NodeId>>,
}

/// O WAL do raft é um ficheiro só: o "segmento" do limite é sempre este.
const LIMITE_DO_WAL: heraclitus_core::SegmentId = 1;

/// Auditoria 2026-10-16, O7: `save_committed` fazia tmp+fsync+rename+fsync do
/// directório a cada avanço do commit — dois fsyncs por lote replicado, só
/// para um valor que o Raft não exige durável (o openraft recupera-o do líder
/// depois de um restart). Aqui ele serve de defesa extra no `open`: recusar
/// truncar entradas abaixo da fronteira comprometida. Persistido com atraso, a
/// fronteira fica um pouco mais antiga e a verificação continua válida, só
/// menos estrita; as entradas reconhecidas continuam com fsync no `append`.
///
/// Grava-se quando: é o primeiro valor do processo, o commit avançou
/// [`COMMITTED_PERSISTIR_A_CADA`] entradas, passou
/// [`COMMITTED_PERSISTIR_APOS`] desde a última escrita, ou recuou; e sempre
/// que o voto é gravado (o `meta.bin` leva os dois) e quando o log fecha.
const COMMITTED_PERSISTIR_A_CADA: u64 = 1024;
const COMMITTED_PERSISTIR_APOS: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(test)]
thread_local! {
    /// Escritas do `meta.bin` nesta thread (os testes do O7 contam-nas).
    static ESCRITAS_META: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Drop for Inner {
    fn drop(&mut self) {
        if self.committed_persistido != self.meta.committed {
            let _ = self.write_meta();
        }
    }
}

fn io_err(e: impl std::fmt::Display) -> openraft::AnyError {
    openraft::AnyError::error(e.to_string())
}

/// Torna DURÁVEL a entrada de diretório (o `rename`/criação de um ficheiro só
/// altera metadados do diretório; sem este fsync um crash pode reverter o
/// rename e perder o voto acabado de gravar — split-brain).
///
/// Best-effort e honesto por plataforma: no **Linux** (alvo de produção) abrir o
/// diretório e `sync_all` funciona e dá durabilidade total; no **Windows** não
/// se pode abrir um diretório como `File` (isto vira no-op) e a durabilidade do
/// rename fica dependente da atomicidade do NTFS + journaling de metadados.
pub(crate) fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        // Production durability is qualified on Unix. std cannot open a
        // Windows directory for fsync; do not suppress errors on Unix.
        let _ = dir;
        Ok(())
    }
}

impl Inner {
    /// Serializa um registo no formato do WAL (`u32` LE de comprimento + bincode).
    fn encode_record(rec: &LogRecord) -> Result<Vec<u8>, StorageError<NodeId>> {
        let bytes = bincode::serde::encode_to_vec(rec, BINCODE_CFG)
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        if bytes.len() > MAX_WAL_RECORD_BYTES {
            return Err(StorageError::from(StorageIOError::write_logs(io_err(
                "raft WAL record exceeds 64 MiB",
            ))));
        }
        let len = u32::try_from(bytes.len())
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        let mut out = Vec::with_capacity(FRAME_HEADER + bytes.len() + 4);
        out.extend_from_slice(WAL_MAGIC);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&crc32fast::hash(&out).to_le_bytes());
        out.extend_from_slice(&bytes);
        out.extend_from_slice(&crc32fast::hash(&bytes).to_le_bytes());
        Ok(out)
    }

    /// Escreve sem sincronizar. O `fsync` fica a cargo de quem fecha o lote.
    /// Devolve onde o registo começa e o tamanho dele.
    fn write_record(&mut self, rec: &LogRecord) -> Result<(u64, usize), StorageError<NodeId>> {
        let framed = Self::encode_record(rec)?;
        self.em_estado()?;
        self.wal.write_all(&framed).map_err(|e| {
            self.estragado = true;
            StorageError::from(StorageIOError::write_logs(io_err(e)))
        })?;
        let pos = self.fim;
        self.fim += framed.len() as u64;
        Ok((pos, framed.len()))
    }

    /// Os bytes de um registo que já está no WAL, com a soma conferida.
    fn reler(&mut self, pos: u64, tamanho: usize) -> Result<Vec<u8>, StorageError<NodeId>> {
        let falha = |e| StorageError::from(StorageIOError::read_logs(e));
        let mut b = vec![0u8; tamanho];
        let lido = self
            .wal
            .seek(SeekFrom::Start(pos))
            .and_then(|_| self.wal.read_exact(&mut b));
        // As gravações continuam no fim, e não onde a leitura parou.
        if self.wal.seek(SeekFrom::Start(self.fim)).is_err() {
            self.estragado = true;
        }
        lido.map_err(|e| falha(io_err(e)))?;
        let corpo = &b[FRAME_HEADER..tamanho - 4];
        if b[..4] != WAL_MAGIC[..] || crc32fast::hash(corpo).to_le_bytes() != b[tamanho - 4..] {
            return Err(falha(io_err(format!(
                "a entrada no byte {pos} do WAL do raft não se lê"
            ))));
        }
        Ok(b)
    }

    fn entrada(&mut self, indice: u64) -> Result<Option<Entry<TypeConfig>>, StorageError<NodeId>> {
        let (pos, tamanho) = match self.entries.get(&indice) {
            None => return Ok(None),
            Some(g) => match &g.onde {
                Onde::Memoria(e) => return Ok(Some(e.clone())),
                Onde::Disco(pos) => (*pos, g.tamanho),
            },
        };
        let b = self.reler(pos, tamanho)?;
        match bincode::serde::decode_from_slice(&b[FRAME_HEADER..tamanho - 4], BINCODE_CFG) {
            Ok((LogRecord::Insert(e), _)) if e.log_id.index == indice => Ok(Some(e)),
            _ => Err(StorageError::from(StorageIOError::read_logs(io_err(
                format!("o byte {pos} do WAL do raft não é a entrada {indice}"),
            )))),
        }
    }

    /// As entradas de `range`, até ao tecto de bytes; pelo menos uma, se a houver.
    fn entradas(
        &mut self,
        range: impl RangeBounds<u64>,
        tecto: usize,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let mut bytes = 0usize;
        let indices: Vec<u64> = self
            .entries
            .range(range)
            .take_while(|(_, g)| {
                let cabe = bytes == 0 || bytes + g.tamanho <= tecto;
                bytes = bytes.saturating_add(g.tamanho);
                cabe
            })
            .map(|(i, _)| *i)
            .collect();
        let mut v = Vec::with_capacity(indices.len());
        for i in indices {
            v.extend(self.entrada(i)?);
        }
        Ok(v)
    }

    /// Um `fsync` do WAL. Tem de correr ANTES do ack — é o que torna a
    /// durabilidade real e não uma promessa.
    fn sync_wal(&mut self) -> Result<(), StorageError<NodeId>> {
        self.em_estado()?;
        self.wal
            .sync_all()
            .and_then(|_| self.wal.stream_position())
            .map(|ate| self.marcador.publicar(LIMITE_DO_WAL, ate))
            .map_err(|e| {
                self.estragado = true;
                StorageError::from(StorageIOError::write_logs(io_err(e)))
            })
    }

    fn em_estado(&self) -> Result<(), StorageError<NodeId>> {
        if self.estragado {
            return Err(StorageError::from(StorageIOError::write_logs(io_err(
                "o WAL do raft falhou uma gravação; é preciso reabrir o nó",
            ))));
        }
        Ok(())
    }

    fn publicar_limite(&mut self, bytes: u64) -> Result<(), StorageError<NodeId>> {
        self.marcador
            .publicar_segmento_novo(LIMITE_DO_WAL, bytes)
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))
    }

    fn append_record(&mut self, rec: &LogRecord) -> Result<(), StorageError<NodeId>> {
        self.write_record(rec)?;
        self.sync_wal()
    }

    /// R23: reescreve o WAL COMPACTADO (um `Purge(last_purged)` + os Inserts
    /// vivos), atomicamente (tmp + fsync + rename + fsync do diretório). Sem
    /// isto o `entries.wal` crescia PARA SEMPRE — Insert/Truncate/Purge são
    /// todos appends e nada nunca removia os bytes mortos (fuga de disco sem
    /// bound num cluster de vida longa). Chamado no `purge` (pós-snapshot, os
    /// vivos são poucos) e no `open` quando o replay consumiu compactações.
    fn rewrite_wal(&mut self) -> Result<(), StorageError<NodeId>> {
        let feito = self.reescrever();
        self.estragado = feito.is_err();
        feito
    }

    fn reescrever(&mut self) -> Result<(), StorageError<NodeId>> {
        let wal_path = self.dir.join(WAL_NAME);
        let tmp = self.dir.join("entries.v2.wal.tmp");
        let mut novas = BTreeMap::new();
        {
            let mut f = File::create(&tmp)
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
            let mut pos = 0u64;
            let mut por = |f: &mut File, b: &[u8]| {
                f.write_all(b)
                    .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
                pos += b.len() as u64;
                Ok::<_, StorageError<NodeId>>(pos - b.len() as u64)
            };
            if let Some(p) = self.last_purged {
                por(&mut f, &Self::encode_record(&LogRecord::Purge(p))?)?;
            }
            let indices: Vec<u64> = self.entries.keys().copied().collect();
            for i in indices {
                let g = &self.entries[&i];
                let nova = match &g.onde {
                    // Os bytes são os mesmos: não é preciso abrir a entrada.
                    Onde::Disco(de) => {
                        let (de, tamanho, log_id) = (*de, g.tamanho, g.log_id);
                        let pos = por(&mut f, &self.reler(de, tamanho)?)?;
                        Guardada {
                            log_id,
                            tamanho,
                            onde: Onde::Disco(pos),
                        }
                    }
                    Onde::Memoria(e) => {
                        let b = Self::encode_record(&LogRecord::Insert(e.clone()))?;
                        Guardada::nova(e.clone(), b.len(), por(&mut f, &b)?)
                    }
                };
                novas.insert(i, nova);
            }
            f.sync_all()
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        }
        // O limite é do ficheiro antigo. Entre a troca e o limite novo não se
        // pode dizer nada sobre o ficheiro, e "zero" é sempre verdade.
        self.publicar_limite(0)?;
        heraclitus_core::ficheiros::substituir(&tmp, &wal_path)
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        fsync_dir(&self.dir)
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        let mut wal = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        let tamanho = wal
            .seek(SeekFrom::End(0))
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        self.wal = wal;
        self.fim = tamanho;
        self.entries = novas;
        self.publicar_limite(tamanho)
    }

    fn write_meta(&mut self) -> Result<(), StorageError<NodeId>> {
        let bytes = bincode::serde::encode_to_vec(&self.meta, BINCODE_CFG)
            .map_err(|e| StorageError::from(StorageIOError::write_vote(io_err(e))))?;
        let tmp = self.dir.join("meta.bin.tmp");
        let final_path = self.dir.join("meta.bin");
        // Escrita atómica: grava no tmp, fsync, rename por cima.
        {
            let mut f = File::create(&tmp)
                .map_err(|e| StorageError::from(StorageIOError::write_vote(io_err(e))))?;
            f.write_all(&bytes)
                .and_then(|_| f.sync_all())
                .map_err(|e| StorageError::from(StorageIOError::write_vote(io_err(e))))?;
        }
        heraclitus_core::ficheiros::substituir(&tmp, &final_path)
            .map_err(|e| StorageError::from(StorageIOError::write_vote(io_err(e))))?;
        // Torna o rename durável — sem isto o voto podia reverter num crash.
        fsync_dir(&self.dir)
            .map_err(|e| StorageError::from(StorageIOError::write_vote(io_err(e))))?;
        self.committed_persistido = self.meta.committed;
        self.committed_persistido_em = heraclitus_core::mundo::relogio::Instant::now();
        #[cfg(test)]
        ESCRITAS_META.with(|c| c.set(c.get() + 1));
        Ok(())
    }

    fn last_log_id(&self) -> Option<LogId<NodeId>> {
        self.entries
            .values()
            .next_back()
            .map(|e| e.log_id)
            .or(self.last_purged)
    }
}

/// Raft-log durável: WAL append-only + meta atómica, recuperado no `open`.
#[derive(Clone)]
pub struct FileRaftLog {
    inner: Arc<Mutex<Inner>>,
    aplicado: Option<Aplicado>,
}

impl FileRaftLog {
    /// Abre (ou cria) o raft-log durável no diretório. Replaya o WAL para
    /// reconstruir as entradas + `last_purged`, trunca a cauda meia-escrita, e
    /// carrega o `meta.bin` (voto + committed).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StorageError<NodeId>> {
        let dir = dir.as_ref().to_path_buf();
        heraclitus_core::ficheiros::criar_pastas(&dir)
            .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?;

        let wal_path = dir.join(WAL_NAME);
        // A separate filename is the durable format discriminator. Never
        // interpret a damaged v2 magic as an empty legacy WAL. Migration
        // publishes v2 atomically and retains the legacy source for recovery.
        let migrate = match heraclitus_core::mundo::fs::metadata(&wal_path) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => return Err(StorageError::from(StorageIOError::read_logs(io_err(e)))),
        };
        let source = if migrate {
            dir.join("entries.wal")
        } else {
            wal_path.clone()
        };
        let limite = duravel::confirmado(&dir, LIMITE_DO_WAL)
            .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?;
        let confirmado = match limite {
            Confirmado::Ate(n) if !migrate => Some(n),
            _ => None,
        };
        let (entries, last_purged, valid_len, saw_compaction) =
            Self::replay(&source, migrate, confirmado)?;
        // Auditoria recursiva, iteração 3: validar a fronteira comprometida
        // durável ANTES de alterar o WAL. Um prefixo corrompido pode parecer
        // uma escrita final interrompida; a recuperação não pode descartar
        // entradas já comprometidas.
        let meta = Self::load_meta(&dir.join("meta.bin"))?;
        if let Some(committed) = meta.committed {
            let covered_by_purge = last_purged
                .is_some_and(|purged| purged.index > committed.index || purged == committed);
            if !covered_by_purge {
                if committed.index == 0 && entries.is_empty() && last_purged.is_none() {
                    // Estado inicial antes do primeiro append.
                } else {
                    let start = match last_purged {
                        Some(purged) => purged.index.saturating_add(1),
                        None => {
                            if entries.contains_key(&0) {
                                0
                            } else {
                                1
                            }
                        }
                    };
                    let mut expected = start;
                    let mut contiguous = start <= committed.index;
                    if contiguous {
                        for (&index, _) in entries.range(start..=committed.index) {
                            if index != expected {
                                contiguous = false;
                                break;
                            }
                            expected = expected.saturating_add(1);
                        }
                    }
                    if !contiguous
                        || entries.get(&committed.index).map(|e| e.log_id) != Some(committed)
                        || expected != committed.index.saturating_add(1)
                    {
                        return Err(StorageError::from(StorageIOError::read_logs(io_err(
                            "WAL raft does not cover durable committed frontier; refusing to truncate",
                        ))));
                    }
                }
            }
        }

        if migrate {
            // Do not create the authoritative path until the entire migrated
            // image has reached disk. A crash before rename must retry v1.
            let tmp = dir.join("entries.v2.wal.tmp");
            let mut f = File::create(&tmp)
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
            if let Some(p) = last_purged {
                f.write_all(&Inner::encode_record(&LogRecord::Purge(p))?)
                    .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
            }
            for g in entries.values() {
                // Do formato antigo vêm todas em memória.
                let Onde::Memoria(e) = &g.onde else { continue };
                f.write_all(&Inner::encode_record(&LogRecord::Insert(e.clone()))?)
                    .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
            }
            f.sync_all()
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
            drop(f);
            heraclitus_core::ficheiros::substituir(&tmp, &wal_path)
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
            fsync_dir(&dir)
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        }
        // Trunca a cauda meia-escrita (o último registo incompleto após crash).
        let wal = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false) // preserva o conteúdo existente; truncamos a cauda torn à mão
            .open(&wal_path)
            .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?;
        let tamanho = wal
            .metadata()
            .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?
            .len();
        // O que está depois do limite lê-se, mas pode nunca ter chegado ao disco
        // (um `fsync` que falhou): só vale depois de escrito outra vez.
        let por_confirmar = confirmado.is_some_and(|c| c != tamanho);
        if !migrate && !por_confirmar {
            wal.set_len(valid_len)
                .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        }
        wal.sync_all()
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        let mut wal = wal;
        let fim = wal
            .seek(SeekFrom::End(0))
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        let marcador = Marcador::abrir(&dir)
            .map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;
        // A entrada de diretório do WAL recém-criado tem de ser durável também.
        fsync_dir(&dir).map_err(|e| StorageError::from(StorageIOError::write_logs(io_err(e))))?;

        let mut inner = Inner {
            dir,
            wal,
            fim,
            entries,
            last_purged,
            committed_persistido: meta.committed,
            committed_persistido_em: heraclitus_core::mundo::relogio::Instant::now(),
            meta,
            marcador,
            estragado: false,
            purga_adiada: None,
        };
        // R23: se o replay consumiu Truncate/Purge, o ficheiro tem lixo morto —
        // compacta já, para que reaberturas sucessivas não acumulem para sempre.
        if (saw_compaction && !migrate) || por_confirmar {
            inner.rewrite_wal()?;
        } else {
            inner.publicar_limite(fim)?;
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            aplicado: None,
        })
    }

    /// Só se esquece no disco do que `sm` já lá tem.
    ///
    /// Sem isto, um nó que morresse a instalar um snapshot ficava sem as entradas
    /// (já purgadas) e sem o snapshot (por instalar), e nunca mais arrancava
    /// (achado pelo simulador).
    pub fn seguindo(mut self, sm: &EpisodeStateMachine) -> Self {
        self.aplicado = Some(sm.aplicado());
        self
    }

    /// Faz a purga adiada, se houver e a máquina de estados já lá chegou.
    ///
    /// Auditoria recursiva 2027-01-01 (#8): isto ESPERAVA sem prazo pelo
    /// snapshot. Se ele nunca viesse — ou se quem o instala precisasse do
    /// core do openraft, bloqueado aqui dentro do append — o nó encravava
    /// para sempre, sem erro. Esperar não é preciso para segurança: até ao
    /// `rewrite_wal`, as entradas purgadas continuam no ficheiro, logo
    /// gravar entradas novas a seguir é seguro (um restart relê tudo e a
    /// máquina de estados reaplica o que lhe falta). O que não pode
    /// acontecer antes de o snapshot estar instalado é o REWRITE que as
    /// deita fora — e esse só corre aqui, quando o aplicado já chegou.
    /// Enquanto não chega, a purga fica adiada e tenta-se outra vez na
    /// escrita seguinte; o custo é só um WAL por compactar.
    async fn purgar_o_adiado(&self) -> Result<(), StorageError<NodeId>> {
        let adiada = self.inner.lock().unwrap().purga_adiada;
        let (Some(ate), Some(aplicado)) = (adiada, self.aplicado.clone()) else {
            return Ok(());
        };
        let estado = *aplicado.borrow();
        match estado {
            // A máquina de estados parou (erro no apply/install): gravar
            // mais entradas por cima disso só escondia a paragem.
            None => Err(StorageError::from(StorageIOError::write_logs(io_err(
                "a máquina de estados parou antes de instalar o snapshot",
            )))),
            Some(a) if a >= Some(ate) => {
                let mut inner = self.inner.lock().unwrap();
                inner.purga_adiada = None;
                inner.rewrite_wal()
            }
            // Ainda a caminho: não bloquear quem escreve.
            Some(_) => Ok(()),
        }
    }

    /// Replaya o WAL registo a registo. Devolve (entradas, last_purged, offset
    /// do último registo COMPLETO, viu-compactações) — o offset serve para
    /// truncar a cauda torn; a flag dispara o rewrite compactado (R23).
    ///
    /// `confirmado` é até onde um `fsync` já tinha voltado com êxito. Um corte de
    /// energia pode deixar zeros ou sectores fora de ordem no que ainda não
    /// estava: dali para a frente, um registo ilegível é o fim do WAL, porque
    /// nenhuma dessas entradas foi reconhecida. Antes dali é corrupção, e o nó
    /// recusa arrancar. Sem limite (`None`, um WAL de uma versão anterior) não
    /// se sabe distinguir, e recusa-se sempre.
    #[allow(clippy::type_complexity)]
    fn replay(
        wal_path: &Path,
        legacy: bool,
        confirmado: Option<u64>,
    ) -> Result<(BTreeMap<u64, Guardada>, Option<LogId<NodeId>>, u64, bool), StorageError<NodeId>>
    {
        let mut entries: BTreeMap<u64, Guardada> = BTreeMap::new();
        let mut last_purged: Option<LogId<NodeId>> = None;
        let mut valid_len: u64 = 0;
        let mut saw_compaction = false;

        let file = match File::open(wal_path) {
            Ok(f) => f,
            // WAL ainda não existe: primeiro arranque legítimo.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((entries, last_purged, 0, false))
            }
            // Qualquer OUTRO erro tem de falhar alto, e aqui a consequência de
            // não o fazer é pior do que perder o voto. Este `valid_len` volta
            // ao chamador, que faz `wal.set_len(valid_len)` para cortar a cauda
            // meia-escrita — logo devolver 0 por causa de um EACCES, um EIO ou
            // descritores esgotados mandava truncar o WAL a ZERO. Um erro
            // transitório de permissões apagava todas as entradas do Raft.
            Err(e) => {
                return Err(StorageError::from(StorageIOError::read_logs(io_err(
                    format!(
                        "entries.wal existe mas não pôde ser aberto ({e}); recuso \
                         arrancar em vez de o truncar a zero"
                    ),
                ))))
            }
        };
        let file_size = file
            .metadata()
            .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?
            .len();
        if confirmado.is_some_and(|c| file_size < c) {
            return Err(StorageError::from(StorageIOError::read_logs(io_err(
                format!(
                    "o WAL do raft tem {file_size} bytes e já teve {} confirmados no disco",
                    confirmado.unwrap_or_default()
                ),
            ))));
        }
        let mut reader = BufReader::new(file);
        let mut pos: u64 = 0;
        // Um registo ilegível a partir de `pos` nunca foi reconhecido?
        let por_reconhecer = |pos: u64| confirmado.is_some_and(|c| pos >= c);
        loop {
            // Cauda torn vs corrupção a meio: uma cauda torn é um SUFIXO curto
            // (o crash parou a meio do write_all) — o ficheiro acaba DENTRO do
            // registo. Um registo cujos bytes estão TODOS presentes mas não
            // decodificam é bit-rot/corrupção — truncar aí descartava em
            // silêncio TODAS as entradas raft comprometidas a seguir (e
            // marcadores Truncate/Purge). Falha-se alto, como no meta.bin.
            let header_len = if legacy { 4 } else { FRAME_HEADER };
            if file_size - pos < header_len as u64 {
                break; // EOF limpo, ou prefixo de comprimento torn (< 4 bytes)
            }
            let mut header = vec![0u8; header_len];
            reader
                .read_exact(&mut header)
                .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?;
            let len = if legacy {
                u32::from_le_bytes(header[..4].try_into().unwrap()) as usize
            } else {
                if &header[..4] != WAL_MAGIC
                    || crc32fast::hash(&header[..8])
                        != u32::from_le_bytes(header[8..12].try_into().unwrap())
                {
                    if por_reconhecer(pos) {
                        break;
                    }
                    return Err(StorageError::from(StorageIOError::read_logs(io_err(
                        format!("WAL raft header checksum mismatch at {pos}; refusing to truncate"),
                    ))));
                }
                u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize
            };
            let trailer_len = if legacy { 0 } else { 4 };
            if len > MAX_WAL_RECORD_BYTES {
                return Err(StorageError::from(StorageIOError::read_logs(io_err(
                    "raft WAL record exceeds 64 MiB; refusing to allocate or truncate",
                ))));
            }
            if len as u64 + trailer_len > file_size - pos - header_len as u64 {
                break; // registo declarado além do EOF — cauda torn genuína
            }
            // Alocação LIMITADA pelos bytes que restam no ficheiro (nunca pelo
            // prefixo cru — um prefixo corrompido não pode pedir 4 GiB).
            let mut payload = vec![0u8; len];
            reader
                .read_exact(&mut payload)
                .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?;
            if !legacy {
                let mut crc = [0; 4];
                reader
                    .read_exact(&mut crc)
                    .map_err(|e| StorageError::from(StorageIOError::read_logs(io_err(e))))?;
                if crc32fast::hash(&payload) != u32::from_le_bytes(crc) {
                    if por_reconhecer(pos) {
                        break;
                    }
                    return Err(StorageError::from(StorageIOError::read_logs(io_err(
                        format!(
                            "WAL raft payload checksum mismatch at {pos}; refusing to truncate"
                        ),
                    ))));
                }
            }
            let rec: LogRecord = match bincode::serde::decode_from_slice(&payload, BINCODE_CFG) {
                Ok((r, used)) if used == payload.len() => r,
                Ok(_) => {
                    return Err(StorageError::from(StorageIOError::read_logs(io_err(
                        format!("WAL raft trailing payload bytes at {pos}"),
                    ))))
                }
                Err(e) => {
                    // Payload completo que não decodifica = corrupção a meio do
                    // WAL. Recusar arrancar (o operador limpa o dir e o nó
                    // re-replica dos pares) em vez de perder entradas em silêncio.
                    return Err(StorageError::from(StorageIOError::read_logs(io_err(
                        format!(
                            "registro corrupto no WAL raft (offset {pos}, {len} bytes): {e}; \
                             recuso truncar — apagar o diretório raft e re-replicar"
                        ),
                    ))));
                }
            };
            match rec {
                LogRecord::Insert(e) => {
                    // Um Insert que SUBSTITUI um índice existente também é lixo
                    // morto no ficheiro (entrada antiga sobrescrita).
                    let i = e.log_id.index;
                    let tamanho = header_len + len + trailer_len as usize;
                    let g = if legacy {
                        Guardada {
                            log_id: e.log_id,
                            tamanho,
                            onde: Onde::Memoria(e),
                        }
                    } else {
                        Guardada::nova(e, tamanho, pos)
                    };
                    if entries.insert(i, g).is_some() {
                        saw_compaction = true;
                    }
                }
                LogRecord::Truncate(idx) => {
                    let before = entries.len();
                    entries.split_off(&idx);
                    // Só conta como lixo se descartou algo — um WAL já compactado
                    // (que abre com um marcador Purge) não dispara rewrite eterno.
                    if entries.len() != before {
                        saw_compaction = true;
                    }
                }
                LogRecord::Purge(log_id) => {
                    let before = entries.len();
                    entries = entries.split_off(&(log_id.index + 1));
                    if entries.len() != before {
                        saw_compaction = true;
                    }
                    last_purged = Some(log_id);
                }
            }
            pos += header_len as u64 + len as u64 + trailer_len;
            valid_len = pos;
        }
        if let Some(c) = confirmado.filter(|c| valid_len < *c) {
            return Err(StorageError::from(StorageIOError::read_logs(io_err(
                format!("o WAL do raft lê-se até {valid_len} e estava confirmado até {c}"),
            ))));
        }
        Ok((entries, last_purged, valid_len, saw_compaction))
    }

    /// Escreve entradas de forma durável (WAL + fsync) e atualiza o espelho em
    /// memória, SEM o callback de flush do openraft. É o núcleo partilhado pelo
    /// trait `append` (que dispara o callback a seguir) e pelos testes.
    pub fn append_sync<I>(&self, entries: I) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>>,
    {
        let mut inner = self.inner.lock().unwrap();
        // UM fsync por lote, não um por entrada.
        //
        // Antes, cada `append_record` fazia `write_all` + `sync_all`, portanto
        // um lote de N entradas custava N fsyncs — todos com o mutex do WAL
        // segurado, o que serializa cada escritor do cluster atrás da latência
        // do disco multiplicada pelo tamanho do lote.
        //
        // A durabilidade é a mesma: o que a garante é o fsync acontecer ANTES
        // do ack, e o ack só existe depois desta função retornar. Um crash a
        // meio do lote deixa uma cauda meia-escrita, que é exactamente o que o
        // `replay` já trata — e nenhuma dessas entradas foi reconhecida.
        let mut escreveu = false;
        let mut anterior = inner.last_log_id().map(|l| l.index);
        for e in entries {
            // Um nó com outra versão pode ainda mandar um buraco (ver
            // `try_get_log_entries`): antes parar do que ficar diferente dos outros.
            let i = e.log_id.index;
            if anterior.is_some_and(|a| i > a + 1) {
                return Err(StorageIOError::write_log_entry(
                    e.log_id,
                    openraft::AnyError::error(format!(
                        "a entrada {i} não vem a seguir à {}",
                        anterior.unwrap_or(0)
                    )),
                )
                .into());
            }
            anterior = Some(i);
            let rec = LogRecord::Insert(e);
            let (pos, tamanho) = inner.write_record(&rec)?;
            if let LogRecord::Insert(e) = rec {
                inner.entries.insert(i, Guardada::nova(e, tamanho, pos));
            }
            escreveu = true;
        }
        if escreveu {
            inner.sync_wal()?;
        }
        Ok(())
    }

    fn load_meta(path: &Path) -> Result<Meta, StorageError<NodeId>> {
        match File::open(path) {
            Ok(mut f) => {
                let mut bytes = Vec::new();
                f.read_to_end(&mut bytes)
                    .map_err(|e| StorageError::from(StorageIOError::read_vote(io_err(e))))?;
                // `meta.bin` é escrito atomicamente (tmp+rename) — nunca fica
                // meio-escrito. Um decode que falhe = corrupção real (bit-rot) ou
                // mudança de formato: FALHAR ALTO. Descartar em silêncio um voto
                // persistido permitiria votar de novo no mesmo termo (split-brain).
                bincode::serde::decode_from_slice(&bytes, BINCODE_CFG)
                    .map(|(m, _)| m)
                    .map_err(|e| {
                        StorageError::from(StorageIOError::read_vote(io_err(format!(
                            "meta.bin corrompido (recusa arrancar em vez de perder o voto): {e}"
                        ))))
                    })
            }
            // SÓ `NotFound` é "primeiro arranque". O ramo anterior era
            // `Err(_) => Ok(Meta::default())`, e isso apanhava TODOS os erros
            // de I/O: permissões, EIO de um disco a falhar, descritores
            // esgotados. Qualquer um deles fazia o nó arrancar como se nunca
            // tivesse votado — que é exactamente o split-brain contra o qual o
            // comentário acima argumenta com todo o cuidado. A defesa estava
            // escrita para o decode e faltava no caminho de abertura.
            //
            // Um voto perdido não é uma degradação: é uma violação da
            // segurança do Raft. Um nó que vote duas vezes no mesmo termo pode
            // eleger dois líderes, e dois líderes escrevem histórias
            // divergentes no log que é a fonte da verdade. Recusar arrancar é
            // sempre preferível.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Meta::default()),
            Err(e) => Err(StorageError::from(StorageIOError::read_vote(io_err(
                format!(
                    "meta.bin existe mas não pôde ser lido ({e}); recuso arrancar \
                     em vez de esquecer o voto persistido"
                ),
            )))),
        }
    }
}

impl RaftLogReader<TypeConfig> for FileRaftLog {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        use std::ops::Bound;
        let mut inner = self.inner.lock().unwrap();
        let de = match range.start_bound() {
            Bound::Included(i) => *i,
            Bound::Excluded(i) => i + 1,
            Bound::Unbounded => 0,
        };
        // O princípio já se deitou fora: não se dá o resto como se fosse tudo.
        //
        // Quem foi líder pode ainda ter um envio à espera de vez quando, já seguidor,
        // limpa o log. O openraft lia então o que sobrava e mandava-o como a
        // continuação do que o outro nó tinha. Esse nó gravava-o com um buraco no
        // meio e ficava diferente dos outros para sempre (achado pelo simulador).
        // Vazio é um batimento, e a resposta diz-lhe que já não é líder.
        if inner.last_purged.is_some_and(|p| de <= p.index) && de > 0 {
            return Ok(Vec::new());
        }
        inner.entradas(range, usize::MAX)
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        // Ver `try_get_log_entries`.
        if inner.last_purged.is_some_and(|p| start <= p.index) && start > 0 {
            return Ok(Vec::new());
        }
        inner.entradas(start..end, MAIOR_ENVIO)
    }
}

impl RaftLogStorage<TypeConfig> for FileRaftLog {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let inner = self.inner.lock().unwrap();
        Ok(LogState {
            last_purged_log_id: inner.last_purged,
            last_log_id: inner.last_log_id(),
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().unwrap();
        inner.meta.vote = Some(*vote);
        inner.write_meta()
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().unwrap().meta.vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        // A fronteira não pode ficar no disco à frente do WAL.
        self.purgar_o_adiado().await?;
        let mut inner = self.inner.lock().unwrap();
        inner.meta.committed = committed;
        let gravar = match (committed, inner.committed_persistido) {
            (Some(novo), Some(gravado)) => {
                novo.index < gravado.index
                    || novo.index - gravado.index >= COMMITTED_PERSISTIR_A_CADA
                    || inner.committed_persistido_em.elapsed() >= COMMITTED_PERSISTIR_APOS
            }
            (novo, gravado) => novo != gravado,
        };
        if gravar {
            inner.write_meta()?;
        }
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().unwrap().meta.committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<TypeConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
    {
        self.purgar_o_adiado().await?;
        self.append_sync(entries)?; // um fsync por lote lá dentro
                                    // O fsync já aconteceu ⇒ o ack de quórum é respaldado por durabilidade.
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.purgar_o_adiado().await?;
        let mut inner = self.inner.lock().unwrap();
        inner.append_record(&LogRecord::Truncate(log_id.index))?;
        inner.entries.split_off(&log_id.index);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.purgar_o_adiado().await?;
        let ja_esta = self
            .aplicado
            .as_ref()
            .is_none_or(|a| matches!(*a.borrow(), Some(a) if a >= Some(log_id)));
        let mut inner = self.inner.lock().unwrap();
        inner.entries = inner.entries.split_off(&(log_id.index + 1));
        inner.last_purged = Some(log_id);
        if !ja_esta {
            inner.purga_adiada = Some(log_id);
            return Ok(());
        }
        // R23: o purge (pós-snapshot) deixa poucas entradas vivas — o momento
        // certo para compactar o ficheiro em vez de o deixar crescer para sempre.
        inner.rewrite_wal()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::episode_bytes;
    use heraclitus_core::{Episode, EventKind};
    use openraft::{CommittedLeaderId, EntryPayload};

    /// O maior pedido que se aceita cabe num registo, com os maiores números possíveis
    /// à volta: se não coubesse, o nó parava depois de o aceitar.
    #[test]
    fn a_maior_entrada_cabe_num_registo() {
        let registo = |bytes: usize| {
            LogRecord::Insert(Entry {
                log_id: LogId::new(CommittedLeaderId::new(u64::MAX, u64::MAX), u64::MAX),
                payload: EntryPayload::Normal(vec![0xff; bytes]),
            })
        };
        Inner::encode_record(&registo(MAX_ENTRADA_BYTES)).unwrap();
        assert!(Inner::encode_record(&registo(MAX_WAL_RECORD_BYTES)).is_err());
    }

    #[test]
    fn decodable_payload_bitflip_and_length_corruption_preserve_wal() {
        for at in [FRAME_HEADER + 1, 4, 8] {
            let dir = tempfile::tempdir().unwrap();
            let log = FileRaftLog::open(dir.path()).unwrap();
            log.append_sync([entry(1, 1, "body"), entry(2, 1, "later")])
                .unwrap();
            drop(log);
            let path = dir.path().join(WAL_NAME);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[at] ^= 1;
            std::fs::write(&path, &bytes).unwrap();
            assert!(FileRaftLog::open(dir.path()).is_err(), "offset {at}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    /// Um corte de energia deixa zeros no que ainda não estava sincronizado. O nó
    /// tem de arrancar sem essas entradas; e recusar se os zeros estiverem no que
    /// já tinha confirmado.
    #[test]
    fn lixo_na_cauda_por_confirmar_nao_impede_o_arranque() {
        let dir = tempfile::tempdir().unwrap();
        let log = FileRaftLog::open(dir.path()).unwrap();
        log.append_sync([entry(1, 1, "a"), entry(2, 1, "b")])
            .unwrap();
        drop(log);
        let caminho = dir.path().join(WAL_NAME);
        let certo = std::fs::read(&caminho).unwrap();
        let mut com_zeros = certo.clone();
        com_zeros.extend_from_slice(&[0; 4096]);
        std::fs::write(&caminho, &com_zeros).unwrap();
        let log = FileRaftLog::open(dir.path()).unwrap();
        assert_eq!(log.inner.lock().unwrap().entries.len(), 2);
        log.append_sync([entry(3, 1, "c")]).unwrap();
        drop(log);
        let mut mexido = std::fs::read(&caminho).unwrap();
        assert!(mexido.len() > certo.len() && mexido.len() < com_zeros.len());
        let meio = certo.len() - 8;
        mexido[meio..].fill(0);
        std::fs::write(&caminho, &mexido).unwrap();
        assert!(FileRaftLog::open(dir.path()).is_err());
        // E um ficheiro mais curto do que o confirmado também perdeu entradas.
        std::fs::write(&caminho, &certo).unwrap();
        assert!(FileRaftLog::open(dir.path()).is_err());
    }

    /// As entradas grandes ficam só no ficheiro. Têm de voltar iguais depois de o
    /// ficheiro crescer, encolher e reabrir, e um nó atrasado recebe-as aos poucos.
    #[tokio::test]
    async fn as_entradas_grandes_ficam_no_ficheiro_e_voltam_iguais() {
        let texto = |i: u64| {
            if i.is_multiple_of(5) {
                "p".into()
            } else {
                format!("{i} ").repeat(9000)
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let mut log = FileRaftLog::open(dir.path()).unwrap();
        let mut certas = BTreeMap::new();
        for i in 1..=20 {
            let e = entry(i, 1, &texto(i));
            certas.insert(i, bincode::serde::encode_to_vec(&e, BINCODE_CFG).unwrap());
            log.append_sync([e]).unwrap();
        }
        let confere = |v: &[Entry<TypeConfig>], indices: Vec<u64>| {
            assert_eq!(
                v.iter().map(|e| e.log_id.index).collect::<Vec<_>>(),
                indices
            );
            for e in v {
                let b = bincode::serde::encode_to_vec(e, BINCODE_CFG).unwrap();
                assert!(certas[&e.log_id.index] == b, "{}", e.log_id.index);
            }
        };
        {
            let mut inner = log.inner.lock().unwrap();
            let no_disco = |g: &Guardada| matches!(g.onde, Onde::Disco(_));
            assert!(inner.entries.values().filter(|g| no_disco(g)).count() >= 16);
            // Pelo menos uma, mesmo que não caiba; depois, só as que cabem.
            confere(&inner.entradas(2..9, 1).unwrap(), vec![2]);
            let tres = inner.entries[&2].tamanho * 3;
            confere(&inner.entradas(2..9, tres).unwrap(), vec![2, 3, 4]);
        }
        let algumas = log.limited_get_log_entries(4, 9).await.unwrap();
        confere(&algumas, (4..9).take(algumas.len().max(1)).collect());
        log.purge(LogId::new(CommittedLeaderId::new(1, 0), 7))
            .await
            .unwrap();
        log.append_sync([entry(21, 1, "a"), entry(22, 1, "b")])
            .unwrap();
        log.truncate(LogId::new(CommittedLeaderId::new(1, 0), 21))
            .await
            .unwrap();
        confere(
            &log.try_get_log_entries(8..).await.unwrap(),
            (8..21).collect(),
        );
        drop(log);
        let mut log = FileRaftLog::open(dir.path()).unwrap();
        confere(
            &log.try_get_log_entries(8..).await.unwrap(),
            (8..21).collect(),
        );

        // Um byte trocado no disco depois de abrir não passa por entrada boa.
        let pos = match log.inner.lock().unwrap().entries[&9].onde {
            Onde::Disco(p) => p as usize,
            Onde::Memoria(_) => unreachable!(),
        };
        let caminho = dir.path().join(WAL_NAME);
        let mut bytes = std::fs::read(&caminho).unwrap();
        bytes[pos + 200] ^= 1;
        std::fs::write(&caminho, &bytes).unwrap();
        assert!(log.try_get_log_entries(9..10).await.is_err());
        confere(
            &log.try_get_log_entries(10..12).await.unwrap(),
            vec![10, 11],
        );
    }

    #[test]
    fn legacy_wal_migration_is_persistent_and_keeps_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entries.wal");
        let mut bytes = Vec::new();
        for e in [entry(1, 1, "old"), entry(2, 1, "old-2")] {
            let payload = bincode::serde::encode_to_vec(LogRecord::Insert(e), BINCODE_CFG).unwrap();
            bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&payload);
        }
        std::fs::write(&path, &bytes).unwrap();
        let log = FileRaftLog::open(dir.path()).unwrap();
        assert_eq!(log.inner.lock().unwrap().entries.len(), 2);
        log.append_sync([entry(3, 1, "new")]).unwrap();
        drop(log);
        assert_eq!(std::fs::read(path).unwrap(), bytes);
        let log = FileRaftLog::open(dir.path()).unwrap();
        assert_eq!(log.inner.lock().unwrap().entries.len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_errors_are_not_suppressed() {
        let dir = tempfile::tempdir().unwrap();
        assert!(fsync_dir(&dir.path().join("missing")).is_err());
    }

    /// Auditoria 2026-10-16, O7: avanços pequenos e seguidos do commit não
    /// reescrevem o `meta.bin` um a um; um salto de
    /// `COMMITTED_PERSISTIR_A_CADA` entradas grava logo; e o valor mais recente
    /// chega ao disco quando o log fecha.
    #[tokio::test]
    async fn committed_e_persistido_com_atraso_e_ao_fechar() {
        let dir = tempfile::tempdir().unwrap();
        let id = |i: u64| entry(i, 1, "x").log_id;
        let ultimo = 1_200u64;
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            log.append_sync((1..=ultimo).map(|i| entry(i, 1, "x")))
                .unwrap();
            ESCRITAS_META.with(|c| c.set(0));
            for i in 1..=100 {
                log.save_committed(Some(id(i))).await.unwrap();
            }
            let escritas = ESCRITAS_META.with(|c| c.get());
            assert!(escritas <= 2, "{escritas} escritas para 100 avanços");

            let salto = 100 + COMMITTED_PERSISTIR_A_CADA;
            log.save_committed(Some(id(salto))).await.unwrap();
            let meta = FileRaftLog::load_meta(&dir.path().join("meta.bin")).unwrap();
            assert_eq!(meta.committed, Some(id(salto)));

            log.save_committed(Some(id(ultimo))).await.unwrap();
        }
        let mut reaberto = FileRaftLog::open(dir.path()).unwrap();
        assert_eq!(reaberto.read_committed().await.unwrap(), Some(id(ultimo)));
    }

    fn entry(index: u64, term: u64, body: &str) -> Entry<TypeConfig> {
        Entry {
            log_id: LogId::new(CommittedLeaderId::new(term, 0), index),
            payload: EntryPayload::Normal(episode_bytes(&Episode::new(
                "n",
                EventKind::Observation,
                body.as_bytes().to_vec(),
            ))),
        }
    }

    async fn append(log: &mut FileRaftLog, entries: Vec<Entry<TypeConfig>>) {
        // Vai pelo mesmo caminho durável do trait `append`, sem precisar do
        // `LogFlushed` (que é `pub(crate)` no openraft).
        log.append_sync(entries).unwrap();
    }

    #[tokio::test]
    async fn corrupt_meta_refuses_to_start_instead_of_losing_the_vote() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            log.save_vote(&Vote::new(3, 1)).await.unwrap();
        }
        // Corrupção real (bit-rot / mudança de formato) no meta.bin.
        std::fs::write(dir.path().join("meta.bin"), b"lixo nao-decodificavel").unwrap();
        // NÃO reinicia em silêncio a perder o voto (o que permitiria votar de
        // novo no mesmo termo → split-brain): falha alto.
        assert!(
            FileRaftLog::open(dir.path()).is_err(),
            "meta corrompido tem de recusar arrancar, não repor o voto a None"
        );
    }

    /// Um envio de quando este nó era líder, que acorda depois de o log ser limpo.
    #[tokio::test]
    async fn o_que_ja_se_limpou_nao_se_le_a_meio() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = FileRaftLog::open(dir.path()).unwrap();
        append(&mut log, (1..=6).map(|i| entry(i, 1, "x")).collect()).await;
        log.purge(entry(4, 1, "x").log_id).await.unwrap();
        assert!(log.try_get_log_entries(3..7).await.unwrap().is_empty());
        let resto = log.try_get_log_entries(5..7).await.unwrap();
        assert_eq!(resto.len(), 2);
        // E o buraco não se grava, venha de onde vier.
        assert!(log.append_sync([entry(9, 1, "x")]).is_err());
        log.append_sync([entry(7, 1, "x")]).unwrap();
    }

    #[tokio::test]
    async fn entries_and_vote_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(
                &mut log,
                vec![entry(1, 1, "a"), entry(2, 1, "b"), entry(3, 1, "c")],
            )
            .await;
            // O VOTO é a garantia anti-split-brain: tem de sobreviver ao restart.
            let vote = Vote::new(7, 2);
            log.save_vote(&vote).await.unwrap();
            log.save_committed(Some(LogId::new(CommittedLeaderId::new(1, 0), 2)))
                .await
                .unwrap();
        }
        // Reabre a partir do disco — nada em memória sobrevive.
        let mut log = FileRaftLog::open(dir.path()).unwrap();
        let st = log.get_log_state().await.unwrap();
        assert_eq!(
            st.last_log_id.unwrap().index,
            3,
            "entradas recuperadas do WAL"
        );
        assert_eq!(
            log.read_vote().await.unwrap(),
            Some(Vote::new(7, 2)),
            "voto durável"
        );
        assert_eq!(log.read_committed().await.unwrap().unwrap().index, 2);
        let got = log.try_get_log_entries(1..4).await.unwrap();
        assert_eq!(got.len(), 3);
    }

    #[tokio::test]
    async fn truncate_and_purge_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(&mut log, (1..=6).map(|i| entry(i, 1, "x")).collect()).await;
            // Trunca de 5 para cima (conflito de líder) e purga até 2 (snapshot).
            log.truncate(LogId::new(CommittedLeaderId::new(1, 0), 5))
                .await
                .unwrap();
            log.purge(LogId::new(CommittedLeaderId::new(1, 0), 2))
                .await
                .unwrap();
        }
        let mut log = FileRaftLog::open(dir.path()).unwrap();
        let st = log.get_log_state().await.unwrap();
        // Sobrevivem 3 e 4 (5,6 truncados; 1,2 purgados); last_purged = 2.
        assert_eq!(st.last_purged_log_id.unwrap().index, 2, "purge durável");
        assert_eq!(st.last_log_id.unwrap().index, 4, "truncate durável");
        let got = log.try_get_log_entries(0..100).await.unwrap();
        let idxs: Vec<u64> = got.iter().map(|e| e.log_id.index).collect();
        assert_eq!(idxs, vec![3, 4]);
    }

    #[tokio::test]
    async fn torn_tail_is_discarded_on_open() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(&mut log, vec![entry(1, 1, "a"), entry(2, 1, "b")]).await;
            log.save_committed(Some(entry(2, 1, "b").log_id))
                .await
                .unwrap();
        }
        // Simula um crash a meio da escrita do 3.º registo: acrescenta um prefixo
        // de comprimento a dizer 999 bytes mas só 3 bytes de payload.
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.path().join(WAL_NAME))
                .unwrap();
            let frame = Inner::encode_record(&LogRecord::Insert(entry(3, 1, "c"))).unwrap();
            f.write_all(&frame[..frame.len() / 2]).unwrap();
            f.sync_all().unwrap();
        }
        // O open descarta a cauda torn e recupera exatamente os 2 registos bons.
        let mut log = FileRaftLog::open(dir.path()).unwrap();
        assert_eq!(
            log.get_log_state()
                .await
                .unwrap()
                .last_log_id
                .unwrap()
                .index,
            2
        );
        // E o WAL foi truncado, por isso um novo append continua limpo.
        append(&mut log, vec![entry(3, 1, "c")]).await;
        let mut log2 = FileRaftLog::open(dir.path()).unwrap();
        assert_eq!(
            log2.get_log_state()
                .await
                .unwrap()
                .last_log_id
                .unwrap()
                .index,
            3
        );
    }

    #[tokio::test]
    async fn corrupt_length_preserves_wal_covering_committed_entries() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(
                &mut log,
                vec![entry(1, 1, "a"), entry(2, 1, "b"), entry(3, 1, "c")],
            )
            .await;
            log.save_committed(Some(entry(3, 1, "c").log_id))
                .await
                .unwrap();
        }
        let path = dir.path().join(WAL_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();
        assert!(FileRaftLog::open(dir.path()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[tokio::test]
    async fn purged_committed_frontier_is_valid_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(&mut log, vec![entry(1, 1, "a"), entry(2, 1, "b")]).await;
            log.save_committed(Some(entry(2, 1, "b").log_id))
                .await
                .unwrap();
            log.purge(entry(2, 1, "b").log_id).await.unwrap();
        }
        assert!(FileRaftLog::open(dir.path()).is_ok());
    }

    #[tokio::test]
    async fn unpurged_missing_prefix_fails_validation_on_open() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(
                &mut log,
                vec![entry(1, 1, "a"), entry(2, 1, "b"), entry(3, 1, "c")],
            )
            .await;
            log.save_committed(Some(entry(3, 1, "c").log_id))
                .await
                .unwrap();
        }
        // Simula perda de prefixo sem ter havido purge: reescreve o WAL apenas com os registos 2 e 3
        let wal_path = dir.path().join(WAL_NAME);
        let mut truncated_wal = std::fs::File::create(&wal_path).unwrap();
        use std::io::Write;
        for entry in [entry(2, 1, "b"), entry(3, 1, "c")] {
            let framed = Inner::encode_record(&LogRecord::Insert(entry)).unwrap();
            truncated_wal.write_all(&framed).unwrap();
        }
        truncated_wal.flush().unwrap();
        drop(truncated_wal);

        // A abertura deve falhar porque a entrada comprometida 3 existe mas a entrada 1 sumiu sem registo de purge
        assert!(FileRaftLog::open(dir.path()).is_err());
    }

    #[tokio::test]
    async fn invalid_meta_does_not_modify_a_torn_wal() {
        let dir = tempfile::tempdir().unwrap();
        {
            let log = FileRaftLog::open(dir.path()).unwrap();
            log.append_sync(vec![entry(1, 1, "a")]).unwrap();
        }
        let path = dir.path().join(WAL_NAME);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[1, 2, 3]);
        std::fs::write(&path, &bytes).unwrap();
        std::fs::write(dir.path().join("meta.bin"), b"invalid metadata").unwrap();
        assert!(FileRaftLog::open(dir.path()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[tokio::test]
    async fn midfile_corruption_fails_loud_instead_of_truncating() {
        // Durabilidade raft: bit-rot num registo A MEIO do WAL não pode ser
        // tratado como cauda torn — truncar aí descartava em silêncio todas as
        // entradas COMPROMETIDAS a seguir. O open tem de recusar arrancar
        // (como já faz com meta.bin corrupto), preservando o ficheiro intacto.
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            append(
                &mut log,
                vec![entry(1, 1, "a"), entry(2, 1, "b"), entry(3, 1, "c")],
            )
            .await;
        }
        let wal_path = dir.path().join(WAL_NAME);
        let before = std::fs::metadata(&wal_path).unwrap().len();
        // Corrompe o discriminante do enum do 1.º registo (primeiro byte do
        // payload, offset 4): o payload continua COMPLETO (len intacto) mas o
        // decode falha garantidamente (variante inválida) — e os registos 2 e 3,
        // comprometidos, ficam depois do ponto corrupto.
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&wal_path)
                .unwrap();
            f.seek(SeekFrom::Start(4)).unwrap();
            f.write_all(&[0xFF]).unwrap();
            f.sync_all().unwrap();
        }
        // Recusa alto — nada de truncar entradas comprometidas em silêncio.
        assert!(
            FileRaftLog::open(dir.path()).is_err(),
            "open devia falhar com corrupção a meio do WAL"
        );
        // E o ficheiro NÃO foi truncado (os dados ficam para forense/recuperação).
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), before);
    }

    /// Um erro de I/O que NÃO seja `NotFound` não pode ser lido como
    /// "primeiro arranque".
    ///
    /// Os dois caminhos de abertura faziam `Err(_) => estado vazio`, e isso
    /// apanhava permissões, EIO e descritores esgotados. As consequências não
    /// são degradações:
    ///
    /// - no `meta.bin`, o nó arrancava como se nunca tivesse votado, e um nó
    ///   que vote duas vezes no mesmo termo pode eleger dois líderes;
    /// - no `entries.wal` é pior, porque o `valid_len` devolvido vai para um
    ///   `set_len` — devolver 0 mandava truncar o WAL inteiro a zero.
    ///
    /// Testado só em Unix porque é onde as permissões de ficheiro se comportam
    /// como o teste precisa (e é a plataforma alvo).
    #[cfg(unix)]
    #[tokio::test]
    async fn um_meta_ilegivel_recusa_arrancar_em_vez_de_esquecer_o_voto() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = FileRaftLog::open(dir.path()).unwrap();
            log.save_vote(&Vote::new(7, 2)).await.unwrap();
        }
        let meta_path = dir.path().join("meta.bin");
        assert!(meta_path.exists(), "o voto tinha de ter sido persistido");

        std::fs::set_permissions(&meta_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Se o teste correr como root, as permissões não travam a leitura e não
        // há erro nenhum a simular. Saltar é honesto; um falso verde não é.
        let bloqueou = std::fs::File::open(&meta_path).is_err();
        let resultado = FileRaftLog::open(dir.path());
        std::fs::set_permissions(&meta_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        if !bloqueou {
            eprintln!("a correr com privilégios que ignoram permissões; teste saltado");
            return;
        }
        // Antes da correcção o `Err(_)` devolvia `Meta::default()` e o nó
        // arrancava como se nunca tivesse votado — e um nó que vote duas vezes
        // no mesmo termo pode eleger dois líderes. Só `NotFound` é primeiro
        // arranque; tudo o resto tem de recusar.
        assert!(
            resultado.is_err(),
            "um meta.bin ilegível tem de recusar arrancar em vez de esquecer o voto"
        );
    }
    /// Auditoria recursiva 2027-01-01 (#8): a purga adiada (snapshot ainda
    /// por instalar) fazia o append/save_committed seguinte esperar SEM
    /// prazo pela máquina de estados. Se o snapshot nunca chegasse — ou se
    /// quem o instala precisasse do core que está bloqueado aqui — o nó
    /// encravava para sempre, sem erro.
    #[tokio::test]
    async fn purga_adiada_nao_encrava_a_escrita_seguinte() {
        let dir = tempfile::tempdir().unwrap();
        let log = std::sync::Arc::new(
            heraclitus_log::AnyLog::open(
                crate::formato_de_teste(),
                dir.path().join("episodios"),
                1 << 20,
                heraclitus_core::FsyncPolicy::Always,
            )
            .unwrap(),
        );
        // SM vazia: aplicado = None, nunca chega ao ponto da purga.
        let sm = EpisodeStateMachine::open_durable(log, dir.path().join("sm")).unwrap();
        let mut raft = FileRaftLog::open(dir.path().join("raft"))
            .unwrap()
            .seguindo(&sm);
        raft.append_sync([entry(1, 1, "um"), entry(2, 1, "dois")])
            .unwrap();
        raft.purge(LogId::new(CommittedLeaderId::new(1, 0), 2))
            .await
            .unwrap();
        // A escrita seguinte tem de responder (ok ou erro), nunca pendurar.
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            raft.save_committed(Some(LogId::new(CommittedLeaderId::new(1, 0), 2))),
        )
        .await;
        assert!(
            matches!(r, Ok(Ok(()))),
            "save_committed ficou pendurado à espera do snapshot: {r:?}"
        );
        // E nada se perdeu: sem rewrite, o WAL continua com as entradas, e
        // um restart volta a vê-las (a purga só se persiste depois de o
        // snapshot estar instalado).
        raft.append_sync([entry(3, 1, "tres")]).unwrap();
        drop(raft);
        let mut reaberto = FileRaftLog::open(dir.path().join("raft")).unwrap();
        let entradas = reaberto.try_get_log_entries(0..=3).await.unwrap();
        assert_eq!(
            entradas.len(),
            3,
            "entradas perdidas com a purga adiada: {entradas:?}"
        );
    }
}
