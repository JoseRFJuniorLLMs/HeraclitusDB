//! Um disco inventado, em memória, que falha como os de verdade.
//!
//! O que está escrito e o que está **no disco** são coisas diferentes, e é nessa
//! diferença que os bancos perdem dados. Aqui cada ficheiro tem os dois
//! conteúdos, e entre eles a fila do que ainda não passou por um `fsync`. O mesmo
//! para os nomes: criar, apagar ou mudar o nome a um ficheiro só fica garantido
//! depois do `fsync` da pasta.
//!
//! Numa queda de energia sobrevive o que estava sincronizado e uma parte
//! qualquer do resto, escolhida pela semente: nada, tudo, um prefixo com o último
//! sector rasgado, ou umas páginas sim e outras não, por qualquer ordem. É mais
//! cruel do que qualquer sistema de ficheiros real, mas nunca mais do que o POSIX
//! permite. O que o disco **não** faz, a não ser que se peça ([`Disco::apodrecer`]),
//! é perder ou trocar o que um `fsync` confirmou.

use super::acaso::Acaso;
use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

const PREFIXO: &str = "~disco";
const SECTOR: usize = 512;
const PAGINA: usize = 4096;

/// O que corre mal enquanto a máquina está ligada. Tudo a zero por omissão.
#[derive(Debug, Clone, Copy, Default)]
pub struct Falhas {
    /// Uma leitura devolve erro (e a seguinte pode correr bem).
    pub leitura: f64,
    /// Uma escrita devolve erro sem escrever nada.
    pub escrita: f64,
    /// Um `fsync` falha **e o sistema esquece o que faltava escrever**: o
    /// seguinte responde que sim sem ter escrito nada, como o Linux faz.
    pub sincronizar: f64,
    /// Leituras e escritas devolvem menos bytes do que os pedidos, o que é
    /// permitido e muito código esquece.
    pub curtas: f64,
    /// Bytes que cabem no disco. `None`: sem limite.
    pub capacidade: Option<u64>,
}

/// Como a máquina parou.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queda {
    /// O processo morreu; a memória do sistema operativo chegou ao disco.
    Processo,
    /// Faltou a energia: do que não estava sincronizado fica o que calhar.
    Energia,
}

/// O que se estragou num ficheiro, para o relatório da simulação.
#[derive(Debug, Clone)]
pub struct Podridao {
    pub ficheiro: PathBuf,
    pub posicao: u64,
    pub bytes: usize,
}

enum Dados {
    Escrever(usize, Vec<u8>),
    Cortar(usize),
}

impl Dados {
    fn aplicar(&self, v: &mut Vec<u8>) {
        match self {
            Self::Escrever(pos, d) => {
                if v.len() < pos + d.len() {
                    v.resize(pos + d.len(), 0);
                }
                v[*pos..pos + d.len()].copy_from_slice(d);
            }
            Self::Cortar(n) => v.resize(*n, 0),
        }
    }
}

enum No {
    Ficheiro {
        agora: Vec<u8>,
        disco: Vec<u8>,
        fila: Vec<Dados>,
        modificado: SystemTime,
    },
    Pasta {
        agora: BTreeMap<String, u64>,
        disco: BTreeMap<String, u64>,
    },
}

/// Uma mudança de nomes, indivisível: `(pasta, nome, para onde aponta)`.
type Nomes = Vec<(u64, String, Option<u64>)>;

struct Estado {
    acaso: Acaso,
    falhas: Falhas,
    nos: BTreeMap<u64, No>,
    proximo_no: u64,
    nomes: Vec<Nomes>,
    travas: BTreeMap<u64, u64>,
    proximo_punho: u64,
    ops: u64,
    cair_em: Option<u64>,
    caido: bool,
    arranque: u64,
    rasto: u64,
    /// Um sistema com diário (ext4, XFS, NTFS): o `fsync` de um ficheiro leva
    /// consigo as mudanças de nomes anteriores, e numa queda ficam as mais antigas.
    /// Sem ele vale só o que o POSIX promete, pasta a pasta.
    diario: bool,
}

/// O disco de uma máquina. Clonar dá outro punho para o mesmo.
#[derive(Clone)]
pub struct Disco(Arc<(u64, Mutex<Estado>)>);

fn discos() -> &'static RwLock<BTreeMap<u64, std::sync::Weak<(u64, Mutex<Estado>)>>> {
    static D: OnceLock<RwLock<BTreeMap<u64, std::sync::Weak<(u64, Mutex<Estado>)>>>> =
        OnceLock::new();
    D.get_or_init(Default::default)
}

pub(super) fn sem_energia() -> io::Error {
    io::Error::other("a máquina simulada está desligada")
}

fn erro(tipo: io::ErrorKind, texto: &str) -> io::Error {
    io::Error::new(tipo, texto.to_owned())
}

fn nao_existe() -> io::Error {
    io::ErrorKind::NotFound.into()
}

/// O disco e o caminho dentro dele, se `p` for de um disco simulado.
pub(super) fn localizar(p: &Path) -> Option<io::Result<(Disco, Vec<String>)>> {
    let mut c = p.components();
    if !matches!(c.next()?, Component::RootDir) || c.next()?.as_os_str() != PREFIXO {
        return None;
    }
    let id: u64 = c.next()?.as_os_str().to_str()?.parse().ok()?;
    let disco = discos()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .and_then(|w| w.upgrade());
    let mut partes = Vec::new();
    for x in c {
        match x {
            Component::Normal(n) => partes.push(n.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return Some(Err(erro(io::ErrorKind::InvalidInput, "caminho com .."))),
        }
    }
    Some(disco.map(|d| (Disco(d), partes)).ok_or_else(sem_energia))
}

impl Disco {
    pub fn novo(mut acaso: Acaso) -> Self {
        // Em Windows o banco não sincroniza pastas, porque lá não se pode.
        let diario = cfg!(windows) || acaso.chance(0.5);
        static PROXIMO: AtomicU64 = AtomicU64::new(1);
        let id = PROXIMO.fetch_add(1, Ordering::Relaxed);
        let vazia = No::Pasta {
            agora: BTreeMap::new(),
            disco: BTreeMap::new(),
        };
        let d = Arc::new((
            id,
            Mutex::new(Estado {
                acaso,
                falhas: Falhas::default(),
                nos: BTreeMap::from([(0, vazia)]),
                proximo_no: 1,
                nomes: Vec::new(),
                travas: BTreeMap::new(),
                proximo_punho: 1,
                ops: 0,
                cair_em: None,
                caido: false,
                arranque: 0,
                rasto: 0xcbf2_9ce4_8422_2325,
                diario,
            }),
        ));
        discos()
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::downgrade(&d));
        Self(d)
    }

    /// Onde o disco aparece: tudo o que `mundo::fs` abrir daqui para baixo é dele.
    pub fn raiz(&self) -> PathBuf {
        Path::new("/").join(PREFIXO).join(self.0 .0.to_string())
    }

    fn e(&self) -> MutexGuard<'_, Estado> {
        self.0 .1.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn falhar(&self, f: Falhas) {
        self.e().falhas = f;
    }

    /// A máquina desliga-se a meio da `n`-ésima operação de disco a contar daqui.
    pub fn cair_daqui_a(&self, n: u64) {
        let mut e = self.e();
        e.cair_em = Some(e.ops + n.max(1));
    }

    pub fn nao_cair(&self) {
        self.e().cair_em = None;
    }

    /// Desliga já.
    pub fn desligar(&self) {
        self.e().caido = true;
    }

    pub fn caido(&self) -> bool {
        self.e().caido
    }

    /// Operações de disco feitas até agora.
    pub fn operacoes(&self) -> u64 {
        self.e().ops
    }

    /// Resume tudo o que se passou neste disco: igual em duas simulações iguais.
    pub fn rasto(&self) -> u64 {
        self.e().rasto
    }

    /// Volta a ligar a máquina depois de `queda`. Os punhos antigos deixam de
    /// servir e as travas caem.
    pub fn religar(&self, queda: Queda) {
        let mut e = self.e();
        e.religar(queda);
    }

    /// Estraga o conteúdo já sincronizado de um ficheiro que `serve` aceite.
    pub fn apodrecer(&self, serve: impl Fn(&Path) -> bool) -> Option<Podridao> {
        self.e().apodrecer(serve)
    }

    /// O conteúdo de um ficheiro, sem contar como operação nem poder falhar.
    pub fn espreitar(&self, p: &Path) -> Option<Vec<u8>> {
        let (_, partes) = localizar(p)?.ok()?;
        let e = self.e();
        match e.nos.get(&e.achar(&partes)?)? {
            No::Ficheiro { agora, .. } => Some(agora.clone()),
            No::Pasta { .. } => None,
        }
    }

    /// Todos os ficheiros e o tamanho deles, pela ordem do nome.
    pub fn listar(&self) -> Vec<(PathBuf, u64)> {
        let e = self.e();
        let mut v = Vec::new();
        e.percorrer(0, &mut PathBuf::new(), &mut |p, _, f| {
            v.push((p.to_owned(), f.len() as u64));
        });
        v
    }

    // ── o que o `fs` pede ────────────────────────────────────────────────

    pub(super) fn abrir(&self, partes: &[String], o: &super::fs::Opcoes) -> io::Result<Punho> {
        let mut e = self.e();
        let morre = e.passo("abrir", partes.len() as u64, 0)?;
        let achado = e.achar(partes);
        let no = match achado {
            Some(_) if o.novo => return Err(io::ErrorKind::AlreadyExists.into()),
            Some(n) => {
                if matches!(e.nos.get(&n), Some(No::Pasta { .. })) && (o.escreve || o.acrescenta) {
                    return Err(e_pasta());
                }
                n
            }
            None if !o.cria && !o.novo => return Err(nao_existe()),
            None => {
                let (pasta, nome) = e.pai(partes)?;
                let n = e.criar(No::Ficheiro {
                    agora: Vec::new(),
                    disco: Vec::new(),
                    fila: Vec::new(),
                    modificado: super::relogio::agora(),
                });
                e.nomear(vec![(pasta, nome, Some(n))]);
                n
            }
        };
        if o.corta && achado.is_some() {
            e.dados(no, Dados::Cortar(0))?;
        }
        e.fim(morre)?;
        e.proximo_punho += 1;
        Ok(Punho {
            disco: self.clone(),
            no,
            id: e.proximo_punho,
            arranque: e.arranque,
        })
    }

    pub(super) fn meta(&self, partes: &[String]) -> io::Result<Meta> {
        let mut e = self.e();
        e.passo_leve()?;
        let n = e.achar(partes).ok_or_else(nao_existe)?;
        Ok(e.meta(n))
    }

    pub(super) fn existe(&self, partes: &[String]) -> bool {
        let e = self.e();
        !e.caido && e.achar(partes).is_some()
    }

    pub(super) fn ler_pasta(&self, partes: &[String]) -> io::Result<Vec<(String, Meta)>> {
        let mut e = self.e();
        e.passo_leve()?;
        let n = e.achar(partes).ok_or_else(nao_existe)?;
        let No::Pasta { agora, .. } = &e.nos[&n] else {
            return Err(e_pasta());
        };
        let mut v: Vec<_> = agora
            .iter()
            .map(|(nome, no)| (nome.clone(), e.meta(*no)))
            .collect();
        // Nenhum sistema de ficheiros promete ordem.
        e.acaso.baralhar(&mut v);
        Ok(v)
    }

    pub(super) fn criar_pasta(&self, partes: &[String], todas: bool) -> io::Result<()> {
        let mut e = self.e();
        let morre = e.passo("pasta", partes.len() as u64, 0)?;
        let desde = if todas { 1 } else { partes.len() };
        for i in desde..=partes.len() {
            match e.achar(&partes[..i]) {
                Some(n) => match e.nos[&n] {
                    No::Pasta { .. } if todas => {}
                    _ => return Err(io::ErrorKind::AlreadyExists.into()),
                },
                None => {
                    let (pasta, nome) = e.pai(&partes[..i])?;
                    let n = e.criar(No::Pasta {
                        agora: BTreeMap::new(),
                        disco: BTreeMap::new(),
                    });
                    e.nomear(vec![(pasta, nome, Some(n))]);
                }
            }
        }
        e.fim(morre)
    }

    pub(super) fn apagar(&self, partes: &[String], pasta: bool, tudo: bool) -> io::Result<()> {
        let mut e = self.e();
        let morre = e.passo("apagar", partes.len() as u64, u64::from(pasta))?;
        let n = e.achar(partes).ok_or_else(nao_existe)?;
        match &e.nos[&n] {
            No::Pasta { agora, .. } if pasta => {
                if !agora.is_empty() && !tudo {
                    return Err(e_pasta());
                }
            }
            No::Ficheiro { .. } if !pasta => {}
            _ => return Err(e_pasta()),
        }
        let (pai, nome) = e.pai(partes)?;
        e.nomear(vec![(pai, nome, None)]);
        e.fim(morre)
    }

    pub(super) fn mudar_nome(&self, de: &[String], para: &[String]) -> io::Result<()> {
        let mut e = self.e();
        let morre = e.passo("mudar", de.len() as u64, para.len() as u64)?;
        let n = e.achar(de).ok_or_else(nao_existe)?;
        if let Some(alvo) = e.achar(para) {
            let (origem_pasta, alvo_pasta) = (
                matches!(e.nos[&n], No::Pasta { .. }),
                matches!(&e.nos[&alvo], No::Pasta { .. }),
            );
            if origem_pasta != alvo_pasta {
                return Err(e_pasta());
            }
            if matches!(&e.nos[&alvo], No::Pasta { agora, .. } if !agora.is_empty()) {
                return Err(e_pasta());
            }
        }
        let (pa, na) = e.pai(de)?;
        let (pb, nb) = e.pai(para)?;
        e.nomear(vec![(pa, na, None), (pb, nb, Some(n))]);
        e.fim(morre)
    }

    pub(super) fn ligar(&self, de: &[String], para: &[String]) -> io::Result<()> {
        let mut e = self.e();
        let morre = e.passo("ligar", de.len() as u64, para.len() as u64)?;
        let n = e.achar(de).ok_or_else(nao_existe)?;
        if e.achar(para).is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let (pasta, nome) = e.pai(para)?;
        e.nomear(vec![(pasta, nome, Some(n))]);
        e.fim(morre)
    }
}

fn e_pasta() -> io::Error {
    erro(io::ErrorKind::Other, "não é o tipo de ficheiro esperado")
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Meta {
    pub pasta: bool,
    pub tamanho: u64,
    pub modificado: SystemTime,
}

/// Um ficheiro (ou pasta) aberto. A posição de leitura é de quem o tem.
pub(super) struct Punho {
    disco: Disco,
    no: u64,
    id: u64,
    arranque: u64,
}

impl Drop for Punho {
    fn drop(&mut self) {
        let mut e = self.disco.e();
        if e.travas.get(&self.no) == Some(&self.id) {
            e.travas.remove(&self.no);
        }
    }
}

impl Punho {
    fn e(&self) -> io::Result<MutexGuard<'_, Estado>> {
        let e = self.disco.e();
        if e.arranque != self.arranque {
            return Err(sem_energia());
        }
        Ok(e)
    }

    /// Outro punho para o mesmo ficheiro aberto: partilha a trava.
    pub fn clonar(&self) -> io::Result<Self> {
        drop(self.e()?);
        Ok(Self {
            disco: self.disco.clone(),
            no: self.no,
            // A trava é do original; largar a cópia não a solta.
            id: 0,
            arranque: self.arranque,
        })
    }

    pub fn meta(&self) -> io::Result<Meta> {
        let mut e = self.e()?;
        e.passo_leve()?;
        Ok(e.meta(self.no))
    }

    pub fn tamanho(&self) -> io::Result<u64> {
        Ok(self.e()?.meta(self.no).tamanho)
    }

    pub fn ler_em(&self, pos: u64, destino: &mut [u8]) -> io::Result<usize> {
        let mut e = self.e()?;
        e.passo_leve()?;
        let p = e.falhas.leitura;
        if e.acaso.chance(p) {
            return Err(e_io("leitura"));
        }
        let curta = {
            let p = e.falhas.curtas;
            e.acaso.chance(p)
        };
        let No::Ficheiro { agora, .. } = &e.nos[&self.no] else {
            return Err(e_pasta());
        };
        let resto = agora.get(pos as usize..).unwrap_or_default();
        let mut n = resto.len().min(destino.len());
        destino[..n].copy_from_slice(&resto[..n]);
        if curta && n > 1 {
            n = e.acaso.entre(1, n as u64) as usize;
        }
        Ok(n)
    }

    pub fn escrever_em(&self, pos: Option<u64>, dados: &[u8]) -> io::Result<(u64, usize)> {
        let mut e = self.e()?;
        let tamanho = e.meta(self.no).tamanho;
        let pos = pos.unwrap_or(tamanho);
        let morre = e.passo("escrever", self.no, pos)?;
        e.marcar(soma(dados));
        let p = e.falhas.escrita;
        if e.acaso.chance(p) {
            return Err(e_io("escrita"));
        }
        let mut n = dados.len();
        if let Some(c) = e.falhas.capacidade {
            let livre = c.saturating_sub(e.ocupado()) as usize;
            let cresce = (pos as usize + n).saturating_sub(tamanho as usize);
            if cresce > livre {
                n = n.saturating_sub(cresce - livre);
                if n == 0 {
                    return Err(erro(io::ErrorKind::StorageFull, "disco cheio"));
                }
            }
        }
        let p = e.falhas.curtas;
        if n > 1 && e.acaso.chance(p) {
            n = e.acaso.entre(1, n as u64) as usize;
        }
        if n > 0 && !(morre && e.acaso.chance(0.5)) {
            e.dados(self.no, Dados::Escrever(pos as usize, dados[..n].to_vec()))?;
        }
        e.fim(morre)?;
        Ok((pos, n))
    }

    pub fn cortar(&self, n: u64) -> io::Result<()> {
        let mut e = self.e()?;
        let morre = e.passo("cortar", self.no, n)?;
        if !(morre && e.acaso.chance(0.5)) {
            e.dados(self.no, Dados::Cortar(n as usize))?;
        }
        e.fim(morre)
    }

    pub fn sincronizar(&self) -> io::Result<()> {
        let mut e = self.e()?;
        let morre = e.passo("fsync", self.no, 0)?;
        let p = e.falhas.sincronizar;
        if e.acaso.chance(p) {
            if let Some(No::Ficheiro { fila, .. }) = e.nos.get_mut(&self.no) {
                fila.clear();
            }
            return Err(e_io("fsync"));
        }
        if !(morre && e.acaso.chance(0.5)) {
            e.sincronizar(self.no);
        }
        e.fim(morre)
    }

    /// `true` se ficou com a trava.
    pub fn travar(&self) -> io::Result<bool> {
        let mut e = self.e()?;
        e.passo_leve()?;
        match e.travas.get(&self.no) {
            Some(dono) if *dono != self.id => Ok(false),
            _ => {
                e.travas.insert(self.no, self.id);
                Ok(true)
            }
        }
    }

    pub fn destravar(&self) -> io::Result<()> {
        let mut e = self.e()?;
        if e.travas.get(&self.no) == Some(&self.id) {
            e.travas.remove(&self.no);
        }
        Ok(())
    }
}

fn e_io(onde: &str) -> io::Error {
    io::Error::other(format!("erro de disco simulado ({onde})"))
}

fn soma(d: &[u8]) -> u64 {
    d.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    })
}

impl Estado {
    fn marcar(&mut self, x: u64) {
        self.rasto = (self.rasto ^ x)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(29);
    }

    /// Conta uma operação que muda alguma coisa. `true`: a máquina morre a meio
    /// dela, e quem a faz decide se chegou a ter efeito.
    fn passo(&mut self, tipo: &str, a: u64, b: u64) -> io::Result<bool> {
        if self.caido {
            return Err(sem_energia());
        }
        self.ops += 1;
        self.marcar(soma(tipo.as_bytes()) ^ a.rotate_left(17) ^ b.rotate_left(41));
        super::dentro::actual(|m| m.relogio.avancar(Duration::from_micros(20)));
        Ok(self.cair_em.is_some_and(|n| self.ops >= n))
    }

    /// Uma operação que só lê: também pode ser a última, mas não deixa rasto.
    fn passo_leve(&mut self) -> io::Result<()> {
        if self.caido {
            return Err(sem_energia());
        }
        self.ops += 1;
        super::dentro::actual(|m| m.relogio.avancar(Duration::from_micros(5)));
        let morre = self.cair_em.is_some_and(|n| self.ops >= n);
        self.fim(morre)
    }

    fn fim(&mut self, morre: bool) -> io::Result<()> {
        if morre {
            self.caido = true;
            return Err(sem_energia());
        }
        Ok(())
    }

    fn achar(&self, partes: &[String]) -> Option<u64> {
        partes.iter().try_fold(0, |n, p| match self.nos.get(&n)? {
            No::Pasta { agora, .. } => agora.get(p).copied(),
            No::Ficheiro { .. } => None,
        })
    }

    fn pai(&self, partes: &[String]) -> io::Result<(u64, String)> {
        let (nome, pasta) = partes
            .split_last()
            .ok_or_else(|| erro(io::ErrorKind::InvalidInput, "a raiz do disco"))?;
        let n = self.achar(pasta).ok_or_else(nao_existe)?;
        matches!(self.nos[&n], No::Pasta { .. })
            .then(|| (n, nome.clone()))
            .ok_or_else(e_pasta)
    }

    fn criar(&mut self, no: No) -> u64 {
        let n = self.proximo_no;
        self.proximo_no += 1;
        self.nos.insert(n, no);
        n
    }

    fn nomear(&mut self, mudanca: Nomes) {
        for (pasta, nome, para) in &mudanca {
            if let Some(No::Pasta { agora, .. }) = self.nos.get_mut(pasta) {
                por(agora, nome, *para);
            }
        }
        self.nomes.push(mudanca);
    }

    fn dados(&mut self, no: u64, d: Dados) -> io::Result<()> {
        let Some(No::Ficheiro {
            agora,
            fila,
            modificado,
            ..
        }) = self.nos.get_mut(&no)
        else {
            return Err(e_pasta());
        };
        d.aplicar(agora);
        fila.push(d);
        *modificado = super::relogio::agora();
        Ok(())
    }

    fn meta(&self, no: u64) -> Meta {
        match &self.nos[&no] {
            No::Ficheiro {
                agora, modificado, ..
            } => Meta {
                pasta: false,
                tamanho: agora.len() as u64,
                modificado: *modificado,
            },
            No::Pasta { .. } => Meta {
                pasta: true,
                tamanho: 0,
                modificado: SystemTime::UNIX_EPOCH,
            },
        }
    }

    fn ocupado(&self) -> u64 {
        let mut n = 0;
        self.percorrer(0, &mut PathBuf::new(), &mut |_, _, f| n += f.len() as u64);
        n
    }

    fn percorrer(&self, no: u64, onde: &mut PathBuf, ver: &mut impl FnMut(&Path, u64, &[u8])) {
        match &self.nos[&no] {
            No::Ficheiro { agora, .. } => ver(onde, no, agora),
            No::Pasta { agora, .. } => {
                for (nome, n) in agora {
                    onde.push(nome);
                    self.percorrer(*n, onde, ver);
                    onde.pop();
                }
            }
        }
    }

    fn sincronizar(&mut self, no: u64) {
        match self.nos.get_mut(&no) {
            Some(No::Ficheiro { disco, fila, .. }) => {
                for d in fila.drain(..) {
                    d.aplicar(disco);
                }
                if self.diario {
                    let nomes = std::mem::take(&mut self.nomes);
                    self.gravar_nomes(nomes);
                }
            }
            Some(No::Pasta { .. }) => {
                let (feitos, faltam) = std::mem::take(&mut self.nomes)
                    .into_iter()
                    .partition(|m: &Nomes| m.iter().any(|(p, _, _)| *p == no));
                self.nomes = faltam;
                self.gravar_nomes(feitos);
            }
            None => {}
        }
    }

    fn gravar_nomes(&mut self, mudancas: Vec<Nomes>) {
        for (pasta, nome, para) in mudancas.into_iter().flatten() {
            if let Some(No::Pasta { disco, .. }) = self.nos.get_mut(&pasta) {
                por(disco, &nome, para);
            }
        }
    }

    fn religar(&mut self, queda: Queda) {
        match queda {
            Queda::Processo => {
                let nomes = std::mem::take(&mut self.nomes);
                self.gravar_nomes(nomes);
                let todos: Vec<u64> = self.nos.keys().copied().collect();
                todos.into_iter().for_each(|n| self.sincronizar(n));
                // O que um `fsync` falhado esqueceu continua na memória do
                // sistema, e é isso que o processo seguinte lê.
            }
            Queda::Energia => self.perder_energia(),
        }
        self.travas.clear();
        self.arranque += 1;
        self.caido = false;
        self.cair_em = None;
        // O que já não tem nome desaparece.
        let mut vivos = std::collections::BTreeSet::new();
        let mut ver = vec![0u64];
        while let Some(n) = ver.pop() {
            if vivos.insert(n) {
                if let Some(No::Pasta { agora, .. }) = self.nos.get(&n) {
                    ver.extend(agora.values().copied());
                }
            }
        }
        self.nos.retain(|n, _| vivos.contains(n));
        self.marcar(self.ops);
    }

    fn perder_energia(&mut self) {
        // Nomes: cada pasta guarda um prefixo das suas mudanças. Num sistema com
        // diário o prefixo é um só para todas.
        let nomes = std::mem::take(&mut self.nomes);
        let diario = self.diario;
        let mut ficam: BTreeMap<u64, u64> = BTreeMap::new();
        let mut quantas: BTreeMap<u64, u64> = BTreeMap::new();
        for (p, _, _) in nomes.iter().flatten() {
            *quantas.entry(if diario { 0 } else { *p }).or_default() += 1;
        }
        for (p, n) in quantas {
            ficam.insert(p, self.acaso.entre(0, n));
        }
        let mut sobrevivem = Vec::new();
        for m in nomes {
            let mut cabe = true;
            for (p, _, _) in &m {
                let resto = ficam.entry(if diario { 0 } else { *p }).or_default();
                cabe &= *resto > 0;
                *resto = resto.saturating_sub(1);
            }
            if cabe {
                sobrevivem.push(m);
            } else {
                // A partir da primeira que se perde, perdem-se as seguintes.
                m.iter().for_each(|(p, _, _)| {
                    ficam.insert(if diario { 0 } else { *p }, 0);
                });
            }
        }
        self.gravar_nomes(sobrevivem);

        let Self { nos, acaso, .. } = self;
        for no in nos.values_mut() {
            match no {
                No::Pasta { agora, disco } => agora.clone_from(disco),
                No::Ficheiro {
                    agora, disco, fila, ..
                } => {
                    if !fila.is_empty() {
                        *disco = rasgar(disco, std::mem::take(fila), acaso);
                    }
                    agora.clone_from(disco);
                }
            }
        }
    }

    fn apodrecer(&mut self, serve: impl Fn(&Path) -> bool) -> Option<Podridao> {
        let mut alvos = Vec::new();
        self.percorrer(0, &mut PathBuf::new(), &mut |p, n, f| {
            if !f.is_empty() && serve(p) {
                alvos.push((p.to_owned(), n));
            }
        });
        let (ficheiro, n) = self.acaso.escolher(&alvos)?.clone();
        let Some(No::Ficheiro { agora, disco, .. }) = self.nos.get_mut(&n) else {
            return None;
        };
        let pos = self.acaso.ate(agora.len() as u64) as usize;
        let zeros = self.acaso.chance(0.25);
        let (pos, bytes) = if zeros {
            let ini = pos / SECTOR * SECTOR;
            (ini, (agora.len() - ini).min(SECTOR))
        } else {
            (pos, 1)
        };
        let bit = 1u8 << self.acaso.ate(8);
        for v in [agora, disco] {
            for b in v.iter_mut().skip(pos).take(bytes) {
                *b = if zeros { 0 } else { *b ^ bit };
            }
        }
        Some(Podridao {
            ficheiro,
            posicao: pos as u64,
            bytes,
        })
    }
}

fn por(pasta: &mut BTreeMap<String, u64>, nome: &str, para: Option<u64>) {
    match para {
        Some(n) => pasta.insert(nome.to_owned(), n),
        None => pasta.remove(nome),
    };
}

/// O que fica no disco depois de faltar a energia com `fila` por sincronizar.
fn rasgar(disco: &[u8], fila: Vec<Dados>, acaso: &mut Acaso) -> Vec<u8> {
    let modo = acaso.ate(5);
    let quantas = match modo {
        0 => 0,
        1 | 4 => fila.len(),
        _ => acaso.entre(0, fila.len() as u64) as usize,
    };
    let mut novo = disco.to_vec();
    for d in &fila[..quantas] {
        d.aplicar(&mut novo);
    }
    match modo {
        // A escrita seguinte ficou a meio, num limite de sector.
        2 => {
            if let Some(Dados::Escrever(pos, d)) = fila.get(quantas) {
                let fim = (pos + acaso.ate(d.len() as u64 + 1) as usize) / SECTOR * SECTOR;
                if fim > *pos {
                    Dados::Escrever(*pos, d[..fim - pos].to_vec()).aplicar(&mut novo);
                }
            }
        }
        // As páginas chegaram por qualquer ordem: umas são as novas, outras as
        // antigas (ou zeros, se o ficheiro cresceu).
        3 | 4 => {
            let grao = if acaso.chance(0.5) { PAGINA } else { SECTOR };
            let tamanho = novo.len();
            for ini in (0..tamanho).step_by(grao) {
                let fim = (ini + grao).min(tamanho);
                if novo[ini..fim] != *disco.get(ini..fim).unwrap_or_default() && acaso.chance(0.5) {
                    for (i, b) in novo[ini..fim].iter_mut().enumerate() {
                        *b = disco.get(ini + i).copied().unwrap_or(0);
                    }
                }
            }
        }
        _ => {}
    }
    novo
}
