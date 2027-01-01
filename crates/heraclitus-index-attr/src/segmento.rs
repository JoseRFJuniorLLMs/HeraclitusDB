//! Segmentos selados do índice de atributos em disco (issue #49).
//!
//! Antes desta correção, o `AttrIndex` mantinha TODOS os postings e o
//! dicionário inteiro em RAM (~623 B/registro medidos numa carga de 20M;
//! platô por OOM em 7,34M numa VM de 7,8 GB, e o boot morria a reconstruir
//! os índices). Agora o snapshot residente é só o segmento ATIVO, com teto
//! em bytes: ao passar do teto, ele é selado num ficheiro imutável ordenado
//! e a RAM é libertada. Consultas fazem fan-out ativo + segmentos.
//!
//! Formato do ficheiro `attr_seg_<watermark>_<seq>.bin` (derivado e
//! reconstruível a partir do log; NÃO é formato canónico):
//!
//! ```text
//! cabeçalho fixo de 128 B: magic "HATTRSG1", versão u16, watermark u64,
//!   applied u8, contagens e (offset,len) de cada secção
//! secção exact:   entradas ordenadas (campo, valor) ->
//!   varint len_campo, campo, varint len_valor, valor,
//!   varint n_postings, postings delta-varint (primeiro absoluto)
//! secção numeric: entradas ordenadas (campo, f64 codificado u64 LE) ->
//!   varint len_campo, campo, u64 LE, varint n, postings delta-varint
//! índice esparso exact/numeric: 1 entrada a cada 256, com offset na secção
//! bloom do exact: ~10 bits/chave — é o que evita ler todos os segmentos
//!   em cada lookup (a chave de idempotência é consultada a cada append)
//! campos: lista de campos presentes (para `conhece_campo` sem ler o disco)
//! ```
//!
//! Numa base que cifra em repouso, este mesmo conteúdo vai dentro do ficheiro
//! selado dos checkpoints (`heraclitus_crypto::stream`), com a mesma chave. As
//! posições são as do conteúdo em claro; uma leitura decifra só os pedaços de
//! 64 KiB em que toca.
//!
//! Em RAM por segmento ficam só: cabeçalho, índices esparsos, bloom e a
//! lista de campos — dezenas de KB a poucos MB, contra centenas de MB do
//! snapshot residente equivalente. A leitura de um bloco usa `pread`
//! (`read_exact_at`), sem carregar a secção.

use super::{Lsn, ResidentSnapshot, TABELA_CRC32};
use heraclitus_core::retencao::Intervalos;
use heraclitus_views::ckpt::{self, SealedFile, SealedWriter};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const MAGIC: &[u8; 8] = b"HATTRSG1";
/// v2 (auditoria 2027-01-01, achado #1): CRC-32 do ficheiro inteiro no
/// cabeçalho (bytes 10..14, calculado com esse campo a zero) e hash do
/// bloom estável entre versões de Rust. Segmentos v1 não têm CRC: são
/// recusados na abertura e o índice reconstrói por replay — derivado,
/// nunca canónico, por isso recusar é sempre seguro.
const VERSAO: u16 = 2;
/// Offset do CRC-32 no cabeçalho.
const CRC_OFF: usize = 10;
const CABECALHO: usize = 128;
/// Uma entrada esparsa a cada N entradas da secção.
const PASSO_ESPARSO: usize = 256;
/// Bits de bloom por chave (~1% de falso positivo com k=7).
const BITS_POR_CHAVE: usize = 10;
const BLOOM_K: usize = 7;

fn escrever_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn escrever_texto(out: &mut Vec<u8>, s: &str) {
    escrever_varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn escrever_postings(out: &mut Vec<u8>, postings: &[Lsn]) {
    escrever_varint(out, postings.len() as u64);
    let mut anterior = 0u64;
    for &lsn in postings {
        escrever_varint(out, lsn.wrapping_sub(anterior));
        anterior = lsn;
    }
}

/// Cursor de leitura sobre um bloco já lido do disco.
struct Cursor<'a> {
    dados: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *self.dados.get(self.pos)?;
            self.pos += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    fn texto(&mut self) -> Option<&'a str> {
        let len = self.varint()? as usize;
        let fim = self.pos.checked_add(len)?;
        let s = std::str::from_utf8(self.dados.get(self.pos..fim)?).ok()?;
        self.pos = fim;
        Some(s)
    }

    fn u64_le(&mut self) -> Option<u64> {
        let bytes = self.dados.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    fn postings(&mut self) -> Option<Vec<Lsn>> {
        let n = self.varint()? as usize;
        // Um n absurdo num ficheiro corrompido não pode virar alocação gigante.
        if n > self.dados.len() {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        let mut anterior = 0u64;
        for _ in 0..n {
            anterior = anterior.wrapping_add(self.varint()?);
            out.push(anterior);
        }
        Some(out)
    }

    fn saltar_postings(&mut self) -> Option<()> {
        let n = self.varint()?;
        for _ in 0..n {
            self.varint()?;
        }
        Some(())
    }
}

/// Hash do bloom ESTÁVEL entre versões de Rust e plataformas (auditoria
/// 2027-01-01, achado #1): o `DefaultHasher` não garante estabilidade — um
/// upgrade do toolchain podia gerar falsos negativos em massa sobre
/// segmentos gravados, e falso negativo aqui duplica append idempotente.
/// FNV-1a 64 com sementes distintas + finalizador splitmix64, só sobre
/// bytes e comprimentos explícitos.
fn hashes(campo: &str, valor: &str) -> (u64, u64) {
    fn fnv(semente: u64, partes: &[&[u8]]) -> u64 {
        let mut h = semente;
        for parte in partes {
            for &b in (parte.len() as u64)
                .to_le_bytes()
                .iter()
                .chain(parte.iter())
            {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        // splitmix64: avalanche para o FNV não deixar os bits altos fracos.
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^ (h >> 31)
    }
    (
        fnv(0xcbf2_9ce4_8422_2325, &[campo.as_bytes(), valor.as_bytes()]),
        fnv(0x8422_2325_cbf2_9ce4, &[valor.as_bytes(), campo.as_bytes()]) | 1,
    )
}

/// CRC-32 IEEE incremental (estado cru, sem inversão final) para verificar
/// o ficheiro em streaming sem o carregar.
fn crc32_atualizar(mut crc: u32, dados: &[u8]) -> u32 {
    for &byte in dados {
        crc = TABELA_CRC32[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

struct Bloom {
    bits: Vec<u8>,
}

impl Bloom {
    fn novo(chaves: usize) -> Self {
        let bytes = ((chaves * BITS_POR_CHAVE) / 8).max(128);
        Self {
            bits: vec![0; bytes],
        }
    }

    fn posicoes(&self, campo: &str, valor: &str) -> [usize; BLOOM_K] {
        let m = (self.bits.len() * 8) as u64;
        let (h1, h2) = hashes(campo, valor);
        let mut out = [0usize; BLOOM_K];
        for (i, p) in out.iter_mut().enumerate() {
            *p = (h1.wrapping_add((i as u64).wrapping_mul(h2)) % m) as usize;
        }
        out
    }

    fn inserir(&mut self, campo: &str, valor: &str) {
        for p in self.posicoes(campo, valor) {
            self.bits[p / 8] |= 1 << (p % 8);
        }
    }

    fn pode_conter(&self, campo: &str, valor: &str) -> bool {
        !self.bits.is_empty()
            && self
                .posicoes(campo, valor)
                .iter()
                .all(|&p| self.bits[p / 8] & (1 << (p % 8)) != 0)
    }
}

/// Um segmento selado: metadados em RAM, postings em disco.
pub struct Segmento {
    pub(crate) path: PathBuf,
    pub(crate) watermark: Lsn,
    pub(crate) exact_count: usize,
    exact_off: u64,
    exact_len: u64,
    numeric_off: u64,
    numeric_len: u64,
    esparso_exact: Vec<(String, String, u64)>,
    esparso_numeric: Vec<(String, u64, u64)>,
    bloom: Bloom,
    pub(crate) campos: Vec<String>,
    /// Aberto enquanto o segmento viver: abri-lo a cada consulta falhava quando o
    /// processo ficasse sem descritores, e uma falha dessas lia-se como "não há".
    ficheiro: Ficheiro,
    /// Uma leitura falhou, ou o que se leu não se entende.
    avariado: AtomicBool,
    /// Quantos dos registos que já saíram foram tirados daqui.
    limpo: AtomicU64,
}

/// As secções de um segmento, a encher por ordem de chave.
struct Seccoes {
    exact: Vec<u8>,
    exact_count: usize,
    esparso_exact: Vec<(String, String, u64)>,
    numeric: Vec<u8>,
    numeric_count: usize,
    esparso_numeric: Vec<(String, u64, u64)>,
    bloom: Bloom,
    campos: BTreeSet<String>,
}

impl Seccoes {
    fn novas(chaves: usize) -> Self {
        Self {
            exact: Vec::new(),
            exact_count: 0,
            esparso_exact: Vec::new(),
            numeric: Vec::new(),
            numeric_count: 0,
            esparso_numeric: Vec::new(),
            bloom: Bloom::novo(chaves),
            campos: BTreeSet::new(),
        }
    }

    fn campo(&mut self, campo: &str) {
        if !self.campos.contains(campo) {
            self.campos.insert(campo.to_owned());
        }
    }

    fn exacta(&mut self, campo: &str, valor: &str, postings: &[Lsn]) {
        if self.exact_count.is_multiple_of(PASSO_ESPARSO) {
            let onde = self.exact.len() as u64;
            self.esparso_exact
                .push((campo.to_owned(), valor.to_owned(), onde));
        }
        self.exact_count += 1;
        self.campo(campo);
        self.bloom.inserir(campo, valor);
        escrever_texto(&mut self.exact, campo);
        escrever_texto(&mut self.exact, valor);
        escrever_postings(&mut self.exact, postings);
    }

    fn numerica(&mut self, campo: &str, codificado: u64, postings: &[Lsn]) {
        if self.numeric_count.is_multiple_of(PASSO_ESPARSO) {
            let onde = self.numeric.len() as u64;
            self.esparso_numeric
                .push((campo.to_owned(), codificado, onde));
        }
        self.numeric_count += 1;
        self.campo(campo);
        escrever_texto(&mut self.numeric, campo);
        self.numeric.extend_from_slice(&codificado.to_le_bytes());
        escrever_postings(&mut self.numeric, postings);
    }
}

/// O ficheiro de um segmento, em claro ou cifrado. As posições são as do conteúdo.
enum Ficheiro {
    Claro(std::fs::File),
    Selado(Box<SealedFile>),
}

impl Ficheiro {
    /// `nome` é aquele com que o segmento fica: um cifrado só se abre por ele. Com
    /// chave, um em claro não serve, porque é de antes de a base cifrar.
    fn novo(f: std::fs::File, chave: Option<&[u8; 32]>, nome: &str) -> std::io::Result<Self> {
        Ok(match chave {
            None => Self::Claro(f),
            Some(chave) => Self::Selado(Box::new(SealedFile::new(f, chave, nome)?)),
        })
    }

    fn len(&self) -> std::io::Result<u64> {
        match self {
            Self::Claro(f) => Ok(f.metadata()?.len()),
            Self::Selado(f) => Ok(f.len()),
        }
    }

    fn read_at(&self, buf: &mut [u8], pos: u64) -> std::io::Result<usize> {
        match self {
            Self::Claro(f) => std::os::unix::fs::FileExt::read_at(f, buf, pos),
            Self::Selado(f) => f.read_at(buf, pos),
        }
    }
}

fn nome_de(path: &Path) -> String {
    let nome = path.file_name().unwrap_or_default();
    nome.to_string_lossy().into_owned()
}

/// Lê o ficheiro a partir de uma posição, sem mexer na dele.
struct Desde<'a>(&'a Ficheiro, u64);

impl Read for Desde<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read_at(buf, self.1)?;
        self.1 += n as u64;
        Ok(n)
    }
}

/// Quantos dos LSN até `watermark` já saíram.
fn saidos(fora: &Intervalos, watermark: Lsn) -> u64 {
    let fim = watermark.saturating_add(1);
    fora.iter()
        .map(|(de, ate)| ate.min(fim).saturating_sub(de))
        .sum()
}

fn por_u64(cabeca: &mut [u8; CABECALHO], offset: usize, v: u64) {
    cabeca[offset..offset + 8].copy_from_slice(&v.to_le_bytes());
}

fn ler_u64(cabeca: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(cabeca[offset..offset + 8].try_into().unwrap())
}

/// Varint em streaming sobre um leitor, com orçamento de bytes (`resto`):
/// descodificar uma página de postings não pode carregar o bloco inteiro.
fn varint_stream<R: Read>(r: &mut R, resto: &mut u64) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        if *resto == 0 {
            return None;
        }
        let mut b = [0u8; 1];
        r.read_exact(&mut b).ok()?;
        *resto -= 1;
        v |= ((b[0] & 0x7f) as u64) << shift;
        if b[0] & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn texto_stream<R: Read>(r: &mut R, resto: &mut u64) -> Option<String> {
    let len = varint_stream(r, resto)? as usize;
    if len as u64 > *resto {
        return None;
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).ok()?;
    *resto -= len as u64;
    String::from_utf8(buf).ok()
}

impl Segmento {
    pub(crate) fn nome(&self) -> String {
        nome_de(&self.path)
    }

    /// Sela o snapshot residente num ficheiro novo em `dir` e devolve o
    /// segmento pronto a consultar. Escrita tmp+rename+sync: um crash a meio
    /// deixa no máximo um `.tmp` órfão, nunca um segmento meio-escrito com
    /// nome final.
    pub(crate) fn selar(
        dir: &Path,
        seq: u64,
        snap: &ResidentSnapshot,
    ) -> std::io::Result<Segmento> {
        // Entradas exact ordenadas por (campo, valor): é a ordem que permite
        // busca binária no índice esparso + varredura de um bloco.
        let mut exact: Vec<(&str, &str, &Vec<Lsn>)> = snap
            .exact
            .iter()
            .filter_map(|(key, postings)| {
                snap.dictionary.decode(*key).map(|(c, v)| (c, v, postings))
            })
            .collect();
        exact.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

        let mut numeric: Vec<(&str, u64, &Vec<Lsn>)> = Vec::new();
        for (field_id, por_valor) in &snap.numeric {
            let Some(campo) = snap.dictionary.fields.get(*field_id) else {
                continue;
            };
            for (codificado, postings) in por_valor {
                numeric.push((campo, *codificado, postings));
            }
        }
        numeric.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));

        let mut seccoes = Seccoes::novas(exact.len());
        for (campo, valor, postings) in exact {
            seccoes.exacta(campo, valor, postings);
        }
        for (campo, codificado, postings) in numeric {
            seccoes.numerica(campo, codificado, postings);
        }
        std::fs::create_dir_all(dir)?;
        let nome = format!("attr_seg_{:020}_{:06}.bin", snap.watermark, seq);
        let tmp = dir.join(format!("{nome}.tmp"));
        let mut segmento = Self::gravar(&tmp, &nome, seccoes, snap.watermark, snap.applied)?;
        segmento.mudar_para(dir.join(&nome))?;
        Ok(segmento)
    }

    /// Dá ao ficheiro o nome com que fica, por cima do que lá estiver.
    pub(crate) fn mudar_para(&mut self, path: PathBuf) -> std::io::Result<()> {
        heraclitus_core::ficheiros::substituir(&self.path, &path)?;
        // O rename só é durável com fsync do diretório; sem ele um crash
        // pode ressuscitar o estado sem o segmento (ou com o .tmp).
        if let Some(dir) = path.parent() {
            heraclitus_core::ficheiros::sincronizar_pasta(dir)?;
        }
        self.path = path;
        Ok(())
    }

    /// Escreve em `path` as secções do segmento que se vai chamar `nome`, já no
    /// disco quando devolve.
    fn gravar(
        path: &Path,
        nome: &str,
        seccoes: Seccoes,
        watermark: Lsn,
        applied: bool,
    ) -> std::io::Result<Segmento> {
        let Seccoes {
            exact: sec_exact,
            exact_count,
            esparso_exact,
            numeric: sec_numeric,
            numeric_count,
            esparso_numeric,
            bloom,
            campos,
        } = seccoes;
        let mut sec_esparso: Vec<u8> = Vec::new();
        escrever_varint(&mut sec_esparso, esparso_exact.len() as u64);
        for (campo, valor, offset) in &esparso_exact {
            escrever_texto(&mut sec_esparso, campo);
            escrever_texto(&mut sec_esparso, valor);
            sec_esparso.extend_from_slice(&offset.to_le_bytes());
        }
        escrever_varint(&mut sec_esparso, esparso_numeric.len() as u64);
        for (campo, codificado, offset) in &esparso_numeric {
            escrever_texto(&mut sec_esparso, campo);
            sec_esparso.extend_from_slice(&codificado.to_le_bytes());
            sec_esparso.extend_from_slice(&offset.to_le_bytes());
        }

        let campos: Vec<String> = campos.into_iter().collect();
        let mut sec_campos: Vec<u8> = Vec::new();
        escrever_varint(&mut sec_campos, campos.len() as u64);
        for campo in &campos {
            escrever_texto(&mut sec_campos, campo);
        }

        let exact_off = CABECALHO as u64;
        let numeric_off = exact_off + sec_exact.len() as u64;
        let esparso_off = numeric_off + sec_numeric.len() as u64;
        let bloom_off = esparso_off + sec_esparso.len() as u64;
        let campos_off = bloom_off + bloom.bits.len() as u64;

        let mut cabeca = [0u8; CABECALHO];
        cabeca[..8].copy_from_slice(MAGIC);
        cabeca[8..10].copy_from_slice(&VERSAO.to_le_bytes());
        por_u64(&mut cabeca, 16, watermark);
        cabeca[24] = u8::from(applied);
        por_u64(&mut cabeca, 32, exact_count as u64);
        por_u64(&mut cabeca, 40, numeric_count as u64);
        por_u64(&mut cabeca, 48, exact_off);
        por_u64(&mut cabeca, 56, sec_exact.len() as u64);
        por_u64(&mut cabeca, 64, numeric_off);
        por_u64(&mut cabeca, 72, sec_numeric.len() as u64);
        por_u64(&mut cabeca, 80, esparso_off);
        por_u64(&mut cabeca, 88, sec_esparso.len() as u64);
        por_u64(&mut cabeca, 96, bloom_off);
        por_u64(&mut cabeca, 104, bloom.bits.len() as u64);
        por_u64(&mut cabeca, 112, campos_off);
        por_u64(&mut cabeca, 120, sec_campos.len() as u64);
        // CRC-32 do ficheiro inteiro (cabeçalho com o campo a zero + todas
        // as secções): qualquer byte corrompido invalida o segmento na
        // abertura e força replay, em vez de responder errado em silêncio.
        let mut crc = 0xFFFF_FFFFu32;
        for parte in [
            &cabeca[..],
            &sec_exact[..],
            &sec_numeric[..],
            &sec_esparso[..],
            &bloom.bits[..],
            &sec_campos[..],
        ] {
            crc = crc32_atualizar(crc, parte);
        }
        cabeca[CRC_OFF..CRC_OFF + 4].copy_from_slice(&(!crc).to_le_bytes());

        let mut f = std::io::BufWriter::with_capacity(
            64 << 10,
            std::fs::File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?,
        );
        let escrever = |f: &mut dyn Write| {
            f.write_all(&cabeca)?;
            f.write_all(&sec_exact)?;
            f.write_all(&sec_numeric)?;
            f.write_all(&sec_esparso)?;
            f.write_all(&bloom.bits)?;
            f.write_all(&sec_campos)
        };
        let chave = path.parent().and_then(ckpt::chave_de);
        if let Some(chave) = &chave {
            let mut selado = SealedWriter::new(f, chave, nome)?;
            escrever(&mut selado)?;
            f = selado.terminar()?;
        } else {
            escrever(&mut f)?;
        }
        let f = f.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        let ficheiro = Ficheiro::novo(f, chave.as_ref(), nome)?;

        Ok(Segmento {
            path: path.to_owned(),
            watermark,
            exact_count,
            exact_off,
            exact_len: sec_exact.len() as u64,
            numeric_off,
            numeric_len: sec_numeric.len() as u64,
            esparso_exact,
            esparso_numeric,
            bloom,
            campos,
            ficheiro,
            avariado: AtomicBool::new(false),
            limpo: AtomicU64::new(0),
        })
    }

    /// Uma cópia deste segmento sem os registos que saíram, escrita em `tmp`. `None`
    /// se não tem nenhum.
    pub(crate) fn sem(&self, fora: &Intervalos, tmp: &Path) -> std::io::Result<Option<Segmento>> {
        let n = saidos(fora, self.watermark);
        if self.limpo.load(Ordering::Relaxed) == n {
            return Ok(None);
        }
        let mal = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{}: segmento do índice ilegível", self.path.display()),
            )
        };
        let mut seccoes = Seccoes::novas(self.exact_count);
        let mut mudou = false;
        let mut fica = |mut postings: Vec<Lsn>| {
            let antes = postings.len();
            postings.retain(|l| !fora.contem(*l));
            mudou |= postings.len() != antes;
            (!postings.is_empty()).then_some(postings)
        };
        let bloco = self.ler_bloco(self.exact_off, self.exact_len)?;
        let mut cur = Cursor {
            dados: &bloco,
            pos: 0,
        };
        while cur.pos < bloco.len() {
            let campo = cur.texto().ok_or_else(mal)?;
            let valor = cur.texto().ok_or_else(mal)?;
            if let Some(p) = fica(cur.postings().ok_or_else(mal)?) {
                seccoes.exacta(campo, valor, &p);
            }
        }
        drop(bloco);
        let bloco = self.ler_bloco(self.numeric_off, self.numeric_len)?;
        let mut cur = Cursor {
            dados: &bloco,
            pos: 0,
        };
        while cur.pos < bloco.len() {
            let campo = cur.texto().ok_or_else(mal)?;
            let codificado = cur.u64_le().ok_or_else(mal)?;
            if let Some(p) = fica(cur.postings().ok_or_else(mal)?) {
                seccoes.numerica(campo, codificado, &p);
            }
        }
        if !mudou {
            self.limpo.store(n, Ordering::Relaxed);
            return Ok(None);
        }
        let novo = Self::gravar(tmp, &self.nome(), seccoes, self.watermark, true)?;
        novo.limpo.store(n, Ordering::Relaxed);
        Ok(Some(novo))
    }

    /// Nada do que está em `fora` chegou aqui.
    pub(crate) fn marcar_limpo(&self, fora: &Intervalos) {
        self.limpo
            .store(saidos(fora, self.watermark), Ordering::Relaxed);
    }

    /// Uma consulta a este segmento já não se leu. O que ele respondeu pode não ser tudo.
    pub(crate) fn avariado(&self) -> bool {
        self.avariado.load(Ordering::Relaxed)
    }

    fn ou_avaria<T: Default>(&self, lido: Option<T>) -> T {
        lido.unwrap_or_else(|| {
            if !self.avariado.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "heraclitus: o segmento {} do índice de atributos não se lê",
                    self.path.display()
                );
            }
            T::default()
        })
    }

    /// Abre um segmento existente lendo só cabeçalho + esparsos + bloom +
    /// campos. `None` se o ficheiro não for um segmento válido (o chamador
    /// degrada para rebuild por replay, como nos checkpoints).
    pub(crate) fn abrir(path: PathBuf, chave: Option<&[u8; 32]>) -> Option<Segmento> {
        let f = std::fs::File::open(&path).ok()?;
        let f = Ficheiro::novo(f, chave, &nome_de(&path)).ok()?;
        let tamanho = f.len().ok()?;
        if tamanho < CABECALHO as u64 {
            return None;
        }
        let mut cabeca = [0u8; CABECALHO];
        Desde(&f, 0).read_exact(&mut cabeca).ok()?;
        if &cabeca[..8] != MAGIC || u16::from_le_bytes(cabeca[8..10].try_into().ok()?) != VERSAO {
            return None;
        }
        // Limites das secções contra o tamanho REAL do ficheiro, antes de
        // qualquer alocação: o escritor grava secções contíguas a partir do
        // cabeçalho e o ficheiro acaba na última. Um cabeçalho corrompido
        // não pode pedir 2 GiB nem apontar para fora do ficheiro.
        let seccoes = [
            (ler_u64(&cabeca, 48), ler_u64(&cabeca, 56)),
            (ler_u64(&cabeca, 64), ler_u64(&cabeca, 72)),
            (ler_u64(&cabeca, 80), ler_u64(&cabeca, 88)),
            (ler_u64(&cabeca, 96), ler_u64(&cabeca, 104)),
            (ler_u64(&cabeca, 112), ler_u64(&cabeca, 120)),
        ];
        let mut esperado = CABECALHO as u64;
        for (off, len) in seccoes {
            if off != esperado || len > tamanho {
                return None;
            }
            esperado = esperado.checked_add(len)?;
        }
        if esperado != tamanho {
            return None;
        }
        // Contagens plausíveis: cada entrada ocupa pelo menos 1 byte na
        // sua secção; bloom vazio com chaves seria falso negativo certo.
        if ler_u64(&cabeca, 32) > seccoes[0].1
            || ler_u64(&cabeca, 40) > seccoes[1].1
            || (ler_u64(&cabeca, 32) > 0 && seccoes[3].1 == 0)
        {
            return None;
        }
        // CRC-32 do ficheiro inteiro em streaming (cabeçalho com o campo
        // a zero): corrupção em qualquer secção — bloom incluído — recusa
        // o segmento e o chamador reconstrói por replay.
        {
            let crc_gravado = u32::from_le_bytes(cabeca[CRC_OFF..CRC_OFF + 4].try_into().ok()?);
            let mut cabeca_zero = cabeca;
            cabeca_zero[CRC_OFF..CRC_OFF + 4].copy_from_slice(&[0; 4]);
            let mut crc = crc32_atualizar(0xFFFF_FFFF, &cabeca_zero);
            let mut de = Desde(&f, CABECALHO as u64);
            let mut buf = [0u8; 64 << 10];
            loop {
                match de.read(&mut buf).ok()? {
                    0 => break,
                    n => crc = crc32_atualizar(crc, &buf[..n]),
                }
            }
            if !crc != crc_gravado {
                return None;
            }
        }
        let ler_seccao = |off: u64, len: u64| -> Option<Vec<u8>> {
            if len > tamanho {
                return None;
            }
            let mut buf = vec![0u8; len as usize];
            Desde(&f, off).read_exact(&mut buf).ok()?;
            Some(buf)
        };
        let esparso_bytes = ler_seccao(ler_u64(&cabeca, 80), ler_u64(&cabeca, 88))?;
        let bloom_bits = ler_seccao(ler_u64(&cabeca, 96), ler_u64(&cabeca, 104))?;
        let campos_bytes = ler_seccao(ler_u64(&cabeca, 112), ler_u64(&cabeca, 120))?;

        let mut cur = Cursor {
            dados: &esparso_bytes,
            pos: 0,
        };
        let n = cur.varint()? as usize;
        let mut esparso_exact = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n {
            let campo = cur.texto()?.to_owned();
            let valor = cur.texto()?.to_owned();
            let offset = cur.u64_le()?;
            esparso_exact.push((campo, valor, offset));
        }
        let n = cur.varint()? as usize;
        let mut esparso_numeric = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n {
            let campo = cur.texto()?.to_owned();
            let codificado = cur.u64_le()?;
            let offset = cur.u64_le()?;
            esparso_numeric.push((campo, codificado, offset));
        }
        // Offsets esparsos dentro das suas secções (o CRC já cobre a
        // corrupção; isto cobre um escritor defeituoso).
        if esparso_exact
            .iter()
            .any(|(_, _, off)| *off >= seccoes[0].1 && seccoes[0].1 > 0)
            || esparso_numeric
                .iter()
                .any(|(_, _, off)| *off >= seccoes[1].1 && seccoes[1].1 > 0)
        {
            return None;
        }
        let mut cur = Cursor {
            dados: &campos_bytes,
            pos: 0,
        };
        let n = cur.varint()? as usize;
        let mut campos = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n {
            campos.push(cur.texto()?.to_owned());
        }

        Some(Segmento {
            path,
            watermark: ler_u64(&cabeca, 16),
            exact_count: ler_u64(&cabeca, 32) as usize,
            exact_off: ler_u64(&cabeca, 48),
            exact_len: ler_u64(&cabeca, 56),
            numeric_off: ler_u64(&cabeca, 64),
            numeric_len: ler_u64(&cabeca, 72),
            esparso_exact,
            esparso_numeric,
            bloom: Bloom { bits: bloom_bits },
            campos,
            ficheiro: f,
            avariado: AtomicBool::new(false),
            limpo: AtomicU64::new(0),
        })
    }

    fn ler_bloco(&self, offset_abs: u64, len: u64) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len as usize];
        Desde(&self.ficheiro, offset_abs).read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Postings de `(campo, valor)` neste segmento (vazio se ausente).
    pub(crate) fn lookup(&self, campo: &str, valor: &str) -> Vec<Lsn> {
        if !self.bloom.pode_conter(campo, valor) {
            return Vec::new();
        }
        self.ou_avaria(self.procurar(campo, valor))
    }

    fn procurar(&self, campo: &str, valor: &str) -> Option<Vec<Lsn>> {
        // Último bloco esparso com chave <= alvo.
        let idx = self
            .esparso_exact
            .partition_point(|(c, v, _)| (c.as_str(), v.as_str()) <= (campo, valor));
        if idx == 0 {
            return Some(Vec::new());
        }
        let inicio = self.esparso_exact[idx - 1].2;
        let fim = self
            .esparso_exact
            .get(idx)
            .map(|e| e.2)
            .unwrap_or(self.exact_len);
        let bloco = self.ler_bloco(self.exact_off + inicio, fim - inicio).ok()?;
        let mut cur = Cursor {
            dados: &bloco,
            pos: 0,
        };
        while cur.pos < bloco.len() {
            let (c, v) = (cur.texto()?, cur.texto()?);
            match (c, v).cmp(&(campo, valor)) {
                std::cmp::Ordering::Equal => return cur.postings(),
                std::cmp::Ordering::Greater => break,
                std::cmp::Ordering::Less => cur.saltar_postings()?,
            }
        }
        Some(Vec::new())
    }

    /// Uma página dos postings de `(campo, valor)`: os próximos `limit`
    /// LSNs ordenados em `(depois_de, bound)`, descodificados em streaming
    /// e parando no limite (auditoria 2027-01-01 #3 — o `lookup` completo
    /// lia o bloco esparso inteiro e descodificava todos os postings, sob
    /// o read-lock do índice, mesmo para um `LIMIT 5`). Saltar o prefixo
    /// `<= depois_de` continua a custar a leitura dos delta-varints, mas
    /// sem alocar nem guardar nada.
    pub(crate) fn lookup_pagina(
        &self,
        campo: &str,
        valor: &str,
        depois_de: Option<Lsn>,
        bound: Lsn,
        limit: usize,
        fora: &Intervalos,
    ) -> Vec<Lsn> {
        if limit == 0 || !self.bloom.pode_conter(campo, valor) {
            return Vec::new();
        }
        self.ou_avaria(self.pagina(campo, valor, depois_de, bound, limit, fora))
    }

    fn pagina(
        &self,
        campo: &str,
        valor: &str,
        depois_de: Option<Lsn>,
        bound: Lsn,
        limit: usize,
        fora: &Intervalos,
    ) -> Option<Vec<Lsn>> {
        let mut out = Vec::new();
        let idx = self
            .esparso_exact
            .partition_point(|(c, v, _)| (c.as_str(), v.as_str()) <= (campo, valor));
        if idx == 0 {
            return Some(out);
        }
        let inicio = self.esparso_exact[idx - 1].2;
        let de = Desde(&self.ficheiro, self.exact_off + inicio);
        let mut leitor = std::io::BufReader::with_capacity(64 << 10, de);
        let mut resto = self.exact_len - inicio;
        while resto > 0 {
            let c = texto_stream(&mut leitor, &mut resto)?;
            let v = texto_stream(&mut leitor, &mut resto)?;
            let ordem = (c.as_str(), v.as_str()).cmp(&(campo, valor));
            if ordem.is_gt() {
                break;
            }
            let n = varint_stream(&mut leitor, &mut resto)?;
            if ordem.is_lt() {
                for _ in 0..n {
                    varint_stream(&mut leitor, &mut resto)?;
                }
                continue;
            }
            let mut lsn = 0u64;
            for _ in 0..n {
                lsn = lsn.wrapping_add(varint_stream(&mut leitor, &mut resto)?);
                if lsn >= bound || out.len() >= limit {
                    break;
                }
                if depois_de.is_none_or(|d| lsn > d) && !fora.contem(lsn) {
                    out.push(lsn);
                }
            }
            break;
        }
        Some(out)
    }

    /// Postings numéricos de `campo` com valor codificado no intervalo.
    pub(crate) fn lookup_range(&self, campo: &str, lo: Bound<u64>, hi: Bound<u64>) -> Vec<Lsn> {
        if !self.campos.iter().any(|c| c == campo) {
            return Vec::new();
        }
        self.ou_avaria(self.intervalo(campo, lo, hi))
    }

    fn intervalo(&self, campo: &str, lo: Bound<u64>, hi: Bound<u64>) -> Option<Vec<Lsn>> {
        let lo_val = match lo {
            Bound::Included(v) | Bound::Excluded(v) => v,
            Bound::Unbounded => 0,
        };
        let idx = self
            .esparso_numeric
            .partition_point(|(c, cod, _)| (c.as_str(), *cod) <= (campo, lo_val));
        let inicio = if idx == 0 {
            0
        } else {
            self.esparso_numeric[idx - 1].2
        };
        // Lê do bloco inicial até ao fim da secção, parando ao passar do
        // intervalo. Intervalos largos leem mais — é o preço do fan-out,
        // pago em I/O sequencial, não em RAM.
        let bloco = self
            .ler_bloco(self.numeric_off + inicio, self.numeric_len - inicio)
            .ok()?;
        let mut out = Vec::new();
        let mut cur = Cursor {
            dados: &bloco,
            pos: 0,
        };
        while cur.pos < bloco.len() {
            let (c, cod) = (cur.texto()?, cur.u64_le()?);
            if c > campo {
                break;
            }
            let dentro = c == campo
                && match lo {
                    Bound::Included(v) => cod >= v,
                    Bound::Excluded(v) => cod > v,
                    Bound::Unbounded => true,
                }
                && match hi {
                    Bound::Included(v) => cod <= v,
                    Bound::Excluded(v) => cod < v,
                    Bound::Unbounded => true,
                };
            if c == campo
                && match hi {
                    Bound::Included(v) => cod > v,
                    Bound::Excluded(v) => cod >= v,
                    Bound::Unbounded => false,
                }
            {
                break;
            }
            if dentro {
                out.append(&mut cur.postings()?);
            } else {
                cur.saltar_postings()?;
            }
        }
        Some(out)
    }

    /// Varre a secção exact inteira em streaming (diff/fields/field_values).
    /// Custo O(segmento) em I/O sequencial, O(entrada) em RAM.
    pub(crate) fn scan_exact(&self, f: impl FnMut(&str, &str, &[Lsn])) {
        self.ou_avaria(self.varrer(f))
    }

    fn varrer(&self, mut f: impl FnMut(&str, &str, &[Lsn])) -> Option<()> {
        let de = Desde(&self.ficheiro, self.exact_off);
        let mut leitor = std::io::BufReader::with_capacity(64 << 10, de);
        let mut resto = self.exact_len;
        let mut postings = Vec::new();
        while resto > 0 {
            let campo = texto_stream(&mut leitor, &mut resto)?;
            let valor = texto_stream(&mut leitor, &mut resto)?;
            postings.clear();
            let mut lsn = 0u64;
            for _ in 0..varint_stream(&mut leitor, &mut resto)? {
                lsn = lsn.wrapping_add(varint_stream(&mut leitor, &mut resto)?);
                postings.push(lsn);
            }
            f(&campo, &valor, &postings);
        }
        Some(())
    }

    pub(crate) fn resident_bytes(&self) -> u64 {
        let esparso: usize = self
            .esparso_exact
            .iter()
            .map(|(c, v, _)| c.len() + v.len() + 48)
            .sum::<usize>()
            + self
                .esparso_numeric
                .iter()
                .map(|(c, _, _)| c.len() + 48)
                .sum::<usize>();
        (esparso + self.bloom.bits.len()) as u64
            + self.campos.iter().map(|c| c.len() as u64 + 24).sum::<u64>()
    }
}
