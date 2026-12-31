//! A forma de `std::fs`, por cima do disco de verdade ou de um simulado.
//!
//! Quem decide é o caminho: o que estiver debaixo de [`Disco::raiz`] é simulado,
//! tudo o resto vai ao `std::fs`. Só existe com a feature `simulacao`.
//!
//! [`Disco::raiz`]: super::disco::Disco::raiz

use super::disco::{localizar, Disco, Meta, Punho};
use std::ffi::OsString;
use std::fs as real;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub use real::{FileTimes, Permissions, TryLockError};

type Sitio = Option<(Disco, Vec<String>)>;

fn onde(p: &Path) -> io::Result<Sitio> {
    localizar(p).transpose()
}

pub trait Caminho {
    fn existe(&self) -> bool;
    fn e_pasta(&self) -> bool;
    fn e_ficheiro(&self) -> bool;
}

impl Caminho for Path {
    fn existe(&self) -> bool {
        match onde(self) {
            Ok(None) => self.exists(),
            Ok(Some((d, p))) => d.existe(&p),
            Err(_) => false,
        }
    }
    fn e_pasta(&self) -> bool {
        metadata(self).is_ok_and(|m| m.is_dir())
    }
    fn e_ficheiro(&self) -> bool {
        metadata(self).is_ok_and(|m| m.is_file())
    }
}

// ── metadados ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Metadata(DeMeta);

#[derive(Debug, Clone)]
enum DeMeta {
    Real(real::Metadata),
    Simulado(Meta),
}

#[allow(clippy::len_without_is_empty)]
impl Metadata {
    pub fn len(&self) -> u64 {
        match &self.0 {
            DeMeta::Real(m) => m.len(),
            DeMeta::Simulado(m) => m.tamanho,
        }
    }
    pub fn is_dir(&self) -> bool {
        match &self.0 {
            DeMeta::Real(m) => m.is_dir(),
            DeMeta::Simulado(m) => m.pasta,
        }
    }
    pub fn is_file(&self) -> bool {
        match &self.0 {
            DeMeta::Real(m) => m.is_file(),
            DeMeta::Simulado(m) => !m.pasta,
        }
    }
    pub fn is_symlink(&self) -> bool {
        matches!(&self.0, DeMeta::Real(m) if m.is_symlink())
    }
    pub fn file_type(&self) -> FileType {
        FileType {
            pasta: self.is_dir(),
            ficheiro: self.is_file(),
        }
    }
    pub fn modified(&self) -> io::Result<SystemTime> {
        match &self.0 {
            DeMeta::Real(m) => m.modified(),
            DeMeta::Simulado(m) => Ok(m.modificado),
        }
    }
    /// Os de verdade, se o ficheiro for de verdade.
    pub fn real(&self) -> Option<&real::Metadata> {
        match &self.0 {
            DeMeta::Real(m) => Some(m),
            DeMeta::Simulado(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileType {
    pasta: bool,
    ficheiro: bool,
}

impl FileType {
    pub fn is_dir(&self) -> bool {
        self.pasta
    }
    pub fn is_file(&self) -> bool {
        self.ficheiro
    }
}

// ── abrir ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub(super) struct Opcoes {
    pub le: bool,
    pub escreve: bool,
    pub acrescenta: bool,
    pub cria: bool,
    pub novo: bool,
    pub corta: bool,
}

#[derive(Debug, Clone)]
pub struct OpenOptions {
    o: Opcoes,
    real: real::OpenOptions,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! opcao {
    ($nome:ident, $campo:ident) => {
        pub fn $nome(&mut self, v: bool) -> &mut Self {
            self.o.$campo = v;
            self.real.$nome(v);
            self
        }
    };
}

impl OpenOptions {
    pub fn new() -> Self {
        Self {
            o: Opcoes::default(),
            real: real::OpenOptions::new(),
        }
    }
    opcao!(read, le);
    opcao!(write, escreve);
    opcao!(append, acrescenta);
    opcao!(create, cria);
    opcao!(create_new, novo);
    opcao!(truncate, corta);

    #[cfg(unix)]
    pub fn mode(&mut self, m: u32) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(&mut self.real, m);
        self
    }

    pub fn open(&self, p: impl AsRef<Path>) -> io::Result<File> {
        Ok(File(match onde(p.as_ref())? {
            None => DeFicheiro::Real(self.real.open(p)?),
            Some((d, partes)) => DeFicheiro::Simulado {
                punho: d.abrir(&partes, &self.o)?,
                posicao: Arc::default(),
                acrescenta: self.o.acrescenta,
            },
        }))
    }
}

// ── o ficheiro ───────────────────────────────────────────────────────────

pub struct File(DeFicheiro);

enum DeFicheiro {
    Real(real::File),
    Simulado {
        punho: Punho,
        posicao: Arc<Mutex<u64>>,
        acrescenta: bool,
    },
}

impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            DeFicheiro::Real(r) => r.fmt(f),
            DeFicheiro::Simulado { .. } => f.write_str("File(simulado)"),
        }
    }
}

impl From<real::File> for File {
    fn from(f: real::File) -> Self {
        Self(DeFicheiro::Real(f))
    }
}

/// Só para quem fala directamente com o sistema. Um ficheiro simulado não tem
/// descritor, e o que se pedir com este dá erro.
#[cfg(unix)]
impl std::os::fd::AsRawFd for File {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        match &self.0 {
            DeFicheiro::Real(f) => f.as_raw_fd(),
            DeFicheiro::Simulado { .. } => -1,
        }
    }
}

impl File {
    pub fn open(p: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new().read(true).open(p)
    }
    pub fn create(p: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(p)
    }
    pub fn create_new(p: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(p)
    }
    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }

    pub fn sync_all(&self) -> io::Result<()> {
        match &self.0 {
            DeFicheiro::Real(f) => f.sync_all(),
            DeFicheiro::Simulado { punho, .. } => punho.sincronizar(),
        }
    }
    pub fn sync_data(&self) -> io::Result<()> {
        match &self.0 {
            DeFicheiro::Real(f) => f.sync_data(),
            DeFicheiro::Simulado { punho, .. } => punho.sincronizar(),
        }
    }
    pub fn set_len(&self, n: u64) -> io::Result<()> {
        match &self.0 {
            DeFicheiro::Real(f) => f.set_len(n),
            DeFicheiro::Simulado { punho, .. } => punho.cortar(n),
        }
    }
    pub fn metadata(&self) -> io::Result<Metadata> {
        Ok(Metadata(match &self.0 {
            DeFicheiro::Real(f) => DeMeta::Real(f.metadata()?),
            DeFicheiro::Simulado { punho, .. } => DeMeta::Simulado(punho.meta()?),
        }))
    }
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(match &self.0 {
            DeFicheiro::Real(f) => DeFicheiro::Real(f.try_clone()?),
            DeFicheiro::Simulado {
                punho,
                posicao,
                acrescenta,
            } => DeFicheiro::Simulado {
                punho: punho.clonar()?,
                posicao: posicao.clone(),
                acrescenta: *acrescenta,
            },
        }))
    }
    pub fn set_permissions(&self, p: Permissions) -> io::Result<()> {
        match &self.0 {
            DeFicheiro::Real(f) => f.set_permissions(p),
            DeFicheiro::Simulado { .. } => Ok(()),
        }
    }
    pub fn try_lock(&self) -> Result<(), TryLockError> {
        match &self.0 {
            DeFicheiro::Real(f) => f.try_lock(),
            DeFicheiro::Simulado { punho, .. } => match punho.travar() {
                Ok(true) => Ok(()),
                Ok(false) => Err(TryLockError::WouldBlock),
                Err(e) => Err(TryLockError::Error(e)),
            },
        }
    }
    pub fn unlock(&self) -> io::Result<()> {
        match &self.0 {
            DeFicheiro::Real(f) => f.unlock(),
            DeFicheiro::Simulado { punho, .. } => punho.destravar(),
        }
    }

    pub fn read_at(&self, destino: &mut [u8], pos: u64) -> io::Result<usize> {
        match &self.0 {
            #[cfg(unix)]
            DeFicheiro::Real(f) => std::os::unix::fs::FileExt::read_at(f, destino, pos),
            #[cfg(windows)]
            DeFicheiro::Real(f) => std::os::windows::fs::FileExt::seek_read(f, destino, pos),
            DeFicheiro::Simulado { punho, .. } => punho.ler_em(pos, destino),
        }
    }
    pub fn seek_read(&self, destino: &mut [u8], pos: u64) -> io::Result<usize> {
        self.read_at(destino, pos)
    }
    pub fn read_exact_at(&self, mut destino: &mut [u8], mut pos: u64) -> io::Result<()> {
        while !destino.is_empty() {
            match self.read_at(destino, pos) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    destino = &mut destino[n..];
                    pos += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Read for &File {
    fn read(&mut self, destino: &mut [u8]) -> io::Result<usize> {
        match &self.0 {
            DeFicheiro::Real(f) => (&*f).read(destino),
            DeFicheiro::Simulado { punho, posicao, .. } => {
                let mut p = posicao.lock().unwrap_or_else(|e| e.into_inner());
                let n = punho.ler_em(*p, destino)?;
                *p += n as u64;
                Ok(n)
            }
        }
    }
}

impl Write for &File {
    fn write(&mut self, dados: &[u8]) -> io::Result<usize> {
        match &self.0 {
            DeFicheiro::Real(f) => (&*f).write(dados),
            DeFicheiro::Simulado {
                punho,
                posicao,
                acrescenta,
            } => {
                let mut p = posicao.lock().unwrap_or_else(|e| e.into_inner());
                let (em, n) = punho.escrever_em((!acrescenta).then_some(*p), dados)?;
                *p = em + n as u64;
                Ok(n)
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for &File {
    fn seek(&mut self, para: SeekFrom) -> io::Result<u64> {
        match &self.0 {
            DeFicheiro::Real(f) => (&*f).seek(para),
            DeFicheiro::Simulado { punho, posicao, .. } => {
                let mut p = posicao.lock().unwrap_or_else(|e| e.into_inner());
                let novo = match para {
                    SeekFrom::Start(n) => i128::from(n),
                    SeekFrom::Current(d) => i128::from(*p) + i128::from(d),
                    SeekFrom::End(d) => i128::from(punho.tamanho()?) + i128::from(d),
                };
                *p = u64::try_from(novo)
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                Ok(*p)
            }
        }
    }
}

impl Read for File {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        (&*self).read(b)
    }
}
impl Write for File {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        (&*self).write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self).flush()
    }
}
impl Seek for File {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        (&*self).seek(p)
    }
}

/// O ficheiro do sistema por trás deste, para `mmap` e io_uring. `None` num
/// simulado.
pub fn de_verdade(f: &File) -> Option<&real::File> {
    match &f.0 {
        DeFicheiro::Real(f) => Some(f),
        DeFicheiro::Simulado { .. } => None,
    }
}

// ── pastas ───────────────────────────────────────────────────────────────

pub struct ReadDir(DePasta);

enum DePasta {
    Real(real::ReadDir),
    Simulada(PathBuf, std::vec::IntoIter<(String, Meta)>),
}

#[derive(Debug)]
pub struct DirEntry(DeEntrada);

#[derive(Debug)]
enum DeEntrada {
    Real(real::DirEntry),
    Simulada(PathBuf, Meta),
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            DePasta::Real(r) => Some(r.next()?.map(|e| DirEntry(DeEntrada::Real(e)))),
            DePasta::Simulada(base, v) => v
                .next()
                .map(|(n, m)| Ok(DirEntry(DeEntrada::Simulada(base.join(n), m)))),
        }
    }
}

impl DirEntry {
    pub fn path(&self) -> PathBuf {
        match &self.0 {
            DeEntrada::Real(e) => e.path(),
            DeEntrada::Simulada(p, _) => p.clone(),
        }
    }
    pub fn file_name(&self) -> OsString {
        match &self.0 {
            DeEntrada::Real(e) => e.file_name(),
            DeEntrada::Simulada(p, _) => p.file_name().unwrap_or_default().to_owned(),
        }
    }
    pub fn metadata(&self) -> io::Result<Metadata> {
        Ok(Metadata(match &self.0 {
            DeEntrada::Real(e) => DeMeta::Real(e.metadata()?),
            DeEntrada::Simulada(_, m) => DeMeta::Simulado(*m),
        }))
    }
    pub fn file_type(&self) -> io::Result<FileType> {
        match &self.0 {
            DeEntrada::Real(e) => e.file_type().map(|t| FileType {
                pasta: t.is_dir(),
                ficheiro: t.is_file(),
            }),
            DeEntrada::Simulada(_, m) => Ok(FileType {
                pasta: m.pasta,
                ficheiro: !m.pasta,
            }),
        }
    }
}

// ── funções soltas ───────────────────────────────────────────────────────

pub fn read_dir(p: impl AsRef<Path>) -> io::Result<ReadDir> {
    let p = p.as_ref();
    Ok(ReadDir(match onde(p)? {
        None => DePasta::Real(real::read_dir(p)?),
        Some((d, partes)) => DePasta::Simulada(p.to_owned(), d.ler_pasta(&partes)?.into_iter()),
    }))
}

pub fn read(p: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let mut v = Vec::new();
    File::open(p)?.read_to_end(&mut v)?;
    Ok(v)
}

pub fn read_to_string(p: impl AsRef<Path>) -> io::Result<String> {
    String::from_utf8(read(p)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn write(p: impl AsRef<Path>, dados: impl AsRef<[u8]>) -> io::Result<()> {
    File::create(p)?.write_all(dados.as_ref())
}

pub fn metadata(p: impl AsRef<Path>) -> io::Result<Metadata> {
    let p = p.as_ref();
    Ok(Metadata(match onde(p)? {
        None => DeMeta::Real(real::metadata(p)?),
        Some((d, partes)) => DeMeta::Simulado(d.meta(&partes)?),
    }))
}

pub fn symlink_metadata(p: impl AsRef<Path>) -> io::Result<Metadata> {
    let p = p.as_ref();
    match onde(p)? {
        None => Ok(Metadata(DeMeta::Real(real::symlink_metadata(p)?))),
        Some(_) => metadata(p),
    }
}

pub fn exists(p: impl AsRef<Path>) -> io::Result<bool> {
    match metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn canonicalize(p: impl AsRef<Path>) -> io::Result<PathBuf> {
    let p = p.as_ref();
    match onde(p)? {
        None => real::canonicalize(p),
        Some((d, partes)) => {
            d.meta(&partes)?;
            Ok(partes.iter().fold(d.raiz(), |r, x| r.join(x)))
        }
    }
}

pub fn create_dir(p: impl AsRef<Path>) -> io::Result<()> {
    match onde(p.as_ref())? {
        None => real::create_dir(p),
        Some((d, partes)) => d.criar_pasta(&partes, false),
    }
}

pub fn create_dir_all(p: impl AsRef<Path>) -> io::Result<()> {
    match onde(p.as_ref())? {
        None => real::create_dir_all(p),
        Some((d, partes)) => d.criar_pasta(&partes, true),
    }
}

pub fn remove_file(p: impl AsRef<Path>) -> io::Result<()> {
    match onde(p.as_ref())? {
        None => real::remove_file(p),
        Some((d, partes)) => d.apagar(&partes, false, false),
    }
}

pub fn remove_dir(p: impl AsRef<Path>) -> io::Result<()> {
    match onde(p.as_ref())? {
        None => real::remove_dir(p),
        Some((d, partes)) => d.apagar(&partes, true, false),
    }
}

pub fn remove_dir_all(p: impl AsRef<Path>) -> io::Result<()> {
    match onde(p.as_ref())? {
        None => real::remove_dir_all(p),
        Some((d, partes)) => d.apagar(&partes, true, true),
    }
}

type NoMesmoDisco = (Disco, Vec<String>, Vec<String>);

/// Um caminho de verdade e um simulado não se misturam.
fn dois(de: &Path, para: &Path) -> io::Result<Option<NoMesmoDisco>> {
    match (onde(de)?, onde(para)?) {
        (None, None) => Ok(None),
        (Some((d, a)), Some((_, b))) => Ok(Some((d, a, b))),
        _ => Err(io::ErrorKind::CrossesDevices.into()),
    }
}

pub fn rename(de: impl AsRef<Path>, para: impl AsRef<Path>) -> io::Result<()> {
    match dois(de.as_ref(), para.as_ref())? {
        None => real::rename(de, para),
        Some((d, a, b)) => d.mudar_nome(&a, &b),
    }
}

pub fn hard_link(de: impl AsRef<Path>, para: impl AsRef<Path>) -> io::Result<()> {
    match dois(de.as_ref(), para.as_ref())? {
        None => real::hard_link(de, para),
        Some((d, a, b)) => d.ligar(&a, &b),
    }
}

pub fn copy(de: impl AsRef<Path>, para: impl AsRef<Path>) -> io::Result<u64> {
    if dois(de.as_ref(), para.as_ref())?.is_none() {
        return real::copy(de, para);
    }
    io::copy(&mut File::open(de)?, &mut File::create(para)?)
}

pub fn set_permissions(p: impl AsRef<Path>, x: Permissions) -> io::Result<()> {
    match onde(p.as_ref())? {
        None => real::set_permissions(p, x),
        Some(_) => Ok(()),
    }
}
