//! A chave com que o servidor assina o estado do log.
//!
//! O estado (quantos registos, que raiz, a que horas) sai como uma nota de
//! `tlog-checkpoint` sobre `signed-note` (C2SP), que qualquer ferramenta desse
//! ecossistema sabe ler. O que importa está fora daqui: quem confere tem de ter
//! recebido a chave pública por outro canal. Uma chave entregue pelo próprio
//! servidor só prova que ele concorda consigo mesmo.
//!
//! A chave privada não é a da cifra, não sai do servidor e não vai nos backups.

use heraclitus_core::ficheiros::{criar_pastas, sincronizar_pasta, trocar as trocar_ficheiro};
use heraclitus_core::mundo::fs::{self, Caminho as _};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const FICHEIRO_CHAVE: &str = "state.key";
const FICHEIRO_PUBLICA: &str = "state.pub";
const FICHEIRO_TROCAS: &str = "rotations.json";
/// Diz que chave de um equipamento é a desta base, em vez de `state.key`.
const FICHEIRO_REFERENCIA: &str = "state.ref";
const TROCA: &str = "heraclitusdb key rotation v1";

/// Quem tem a chave privada e assina com ela (Ed25519): um ficheiro deste
/// computador, ou um equipamento de onde ela não sai.
pub trait Assinante: Send + Sync {
    fn publica(&self) -> [u8; 32];
    fn assinar(&self, mensagem: &[u8]) -> io::Result<[u8; 64]>;
}

/// Um equipamento que cria e guarda chaves de onde elas não saem.
pub trait Cofre: Send + Sync {
    /// Cria uma chave e devolve com ela o que é preciso para a voltar a achar.
    fn criar(&self, rotulo: &str) -> io::Result<(String, Arc<dyn Assinante>)>;
    fn abrir(&self, referencia: &str) -> io::Result<Arc<dyn Assinante>>;
}

/// Para onde vai uma chave nova.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guarda {
    Ficheiro,
    Cofre,
}

struct EmFicheiro(Ed25519KeyPair);

impl EmFicheiro {
    fn de_pkcs8(pkcs8: &[u8]) -> io::Result<Self> {
        Ed25519KeyPair::from_pkcs8(pkcs8).map(Self).map_err(mau)
    }
}

impl Assinante for EmFicheiro {
    fn publica(&self) -> [u8; 32] {
        let mut k = [0; 32];
        k.copy_from_slice(self.0.public_key().as_ref());
        k
    }
    fn assinar(&self, mensagem: &[u8]) -> io::Result<[u8; 64]> {
        let mut s = [0; 64];
        s.copy_from_slice(self.0.sign(mensagem).as_ref());
        Ok(s)
    }
}

/// Abre a chave privada em `caminho`.
pub fn abrir_ficheiro(caminho: &Path) -> io::Result<Arc<dyn Assinante>> {
    Ok(Arc::new(EmFicheiro::de_pkcs8(&fs::read(caminho)?)?))
}

/// Cria uma chave privada em `caminho`, que não pode existir, só legível por quem
/// corre o programa.
pub fn criar_ficheiro(caminho: &Path) -> io::Result<Arc<dyn Assinante>> {
    if caminho.existe() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} já existe", caminho.display()),
        ));
    }
    Ok(Arc::new(EmFicheiro::de_pkcs8(&gerar(caminho)?)?))
}

/// O que uma chave assina. Entra na identificação dela: a mesma chave noutro
/// papel tem outro nome público.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Papel {
    /// Notas (`signed-note`, tipo 1): o estado de uma base, a chave de um autor. A
    /// primeira linha de cada nota diz de que é.
    Nota = 1,
    /// Ter visto o estado de outra base (`tlog-cosignature`, tipo 4).
    Testemunha = 4,
}

/// Uma chave pública com o nome por que os outros a conhecem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publica {
    nome: String,
    papel: Papel,
    chave: [u8; 32],
}

impl Publica {
    fn nova(nome: &str, papel: Papel, chave: [u8; 32]) -> io::Result<Self> {
        if nome.is_empty()
            || nome.len() > 255
            || nome.contains(|c: char| c.is_whitespace() || c.is_control() || c == '+')
        {
            return Err(mau("nome inválido"));
        }
        Ok(Self {
            nome: nome.into(),
            papel,
            chave,
        })
    }

    /// Lê uma chave pública escrita como sai do `Display`.
    pub fn ler(texto: &str, papel: Papel) -> io::Result<Self> {
        let ilegivel = || mau("chave pública ilegível");
        let mut partes = texto.trim().splitn(3, '+');
        let (Some(nome), Some(id), Some(dados)) = (partes.next(), partes.next(), partes.next())
        else {
            return Err(ilegivel());
        };
        let dados = de_base64(dados).ok_or_else(ilegivel)?;
        let (Some(&tipo), Ok(chave)) = (dados.first(), dados.get(1..).unwrap_or(&[]).try_into())
        else {
            return Err(ilegivel());
        };
        if tipo != papel as u8 {
            return Err(mau("esta chave pública serve para outra coisa"));
        }
        let k = Self::nova(nome, papel, chave)?;
        if k.identificacao() != id {
            return Err(mau("a identificação não é a desta chave"));
        }
        Ok(k)
    }

    pub fn nome(&self) -> &str {
        &self.nome
    }

    fn dados(&self) -> Vec<u8> {
        let mut d = vec![self.papel as u8];
        d.extend_from_slice(&self.chave);
        d
    }

    fn id(&self) -> [u8; 4] {
        let mut m = format!("{}\n", self.nome).into_bytes();
        m.extend_from_slice(&self.dados());
        let h = ring::digest::digest(&ring::digest::SHA256, &m);
        let h = h.as_ref();
        [h[0], h[1], h[2], h[3]]
    }

    /// Os oito caracteres por que duas pessoas confirmam que falam da mesma chave.
    pub fn identificacao(&self) -> String {
        self.id().iter().map(|b| format!("{b:02x}")).collect()
    }

    pub(crate) fn conferir(&self, mensagem: &[u8], assinatura: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, self.chave)
            .verify(mensagem, assinatura)
            .is_ok()
    }

    /// Se uma destas linhas é a assinatura desta chave sobre `texto`.
    pub(crate) fn assinou(&self, texto: &str, linhas: &str) -> bool {
        let inicio = format!("— {} ", self.nome);
        linhas.lines().any(|l| {
            l.strip_prefix(&inicio)
                .and_then(de_base64)
                .and_then(|d| Some((*d.first_chunk::<4>()?, d[4..].to_vec())))
                .is_some_and(|(id, s)| id == self.id() && self.conferir(texto.as_bytes(), &s))
        })
    }
}

/// `nome+identificação+base64(papel || chave)`: o que se entrega a quem confere.
impl std::fmt::Display for Publica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (id, dados) = (self.identificacao(), base64(&self.dados()));
        write!(f, "{}+{id}+{dados}", self.nome)
    }
}

/// Uma chave privada com o nome por que os outros a conhecem.
#[derive(Clone)]
pub struct ChaveComNome {
    publica: Publica,
    quem: Arc<dyn Assinante>,
}

impl ChaveComNome {
    pub fn nova(nome: &str, papel: Papel, quem: Arc<dyn Assinante>) -> io::Result<Self> {
        Ok(Self {
            publica: Publica::nova(nome, papel, quem.publica())?,
            quem,
        })
    }

    pub fn publica(&self) -> &Publica {
        &self.publica
    }

    pub(crate) fn assinar_bytes(&self, mensagem: &[u8]) -> io::Result<[u8; 64]> {
        self.quem.assinar(mensagem)
    }

    fn linha(&self, antes: &[u8], mensagem: &[u8]) -> io::Result<String> {
        let mut s = self.publica.id().to_vec();
        s.extend_from_slice(antes);
        s.extend_from_slice(&self.quem.assinar(mensagem)?);
        Ok(format!("— {} {}\n", self.publica.nome, base64(&s)))
    }

    /// A linha com que esta chave assina o texto de uma nota.
    pub(crate) fn assinar(&self, texto: &str) -> io::Result<String> {
        self.linha(&[], texto.as_bytes())
    }

    /// A linha com que uma testemunha diz que viu este estado a esta hora
    /// (segundos desde 1970).
    pub fn testemunhar(&self, texto: &str, hora: u64) -> io::Result<String> {
        if self.publica.papel != Papel::Testemunha {
            return Err(mau("esta chave não é de uma testemunha"));
        }
        let mensagem = format!("cosignature/v1\ntime {hora}\n{texto}");
        self.linha(&hora.to_be_bytes(), mensagem.as_bytes())
    }
}

pub struct ChaveDeEstado {
    chave: ChaveComNome,
    trocas: Vec<String>,
}

fn mau(m: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("chave de assinatura: {m}"),
    )
}

/// RFC 4648, com preenchimento.
pub fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b.chunks(3)
        .flat_map(|c| {
            let v = c.iter().fold(0u32, |v, x| v << 8 | u32::from(*x)) << (8 * (3 - c.len()));
            (0..4).map(move |i| {
                if i <= c.len() {
                    A[(v >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                }
            })
        })
        .collect()
}

pub(crate) fn de_base64(s: &str) -> Option<Vec<u8>> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sem = s.trim_end_matches('=');
    let mut v = Vec::with_capacity(sem.len() * 3 / 4);
    let (mut resto, mut bits) = (0u32, 0);
    for c in sem.bytes() {
        resto = resto << 6 | A.iter().position(|a| *a == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            v.push((resto >> bits) as u8);
        }
    }
    // Só a forma canónica: a que `base64` teria escrito.
    (base64(&v) == s).then_some(v)
}

impl ChaveDeEstado {
    /// Abre a chave em `dir`, criando-a na primeira vez. `nome` identifica a
    /// base e entra em tudo o que se assina.
    pub fn abrir_ou_criar(dir: &Path, nome: &str) -> io::Result<Self> {
        Self::abrir_ou_criar_em(dir, nome, None)
    }

    /// Como [`ChaveDeEstado::abrir_ou_criar`], com a chave num cofre.
    ///
    /// Uma base que já assina com um ficheiro não passa sozinha para o cofre, nem
    /// volta: os auditores só seguem uma troca assinada pelas duas chaves.
    pub fn abrir_ou_criar_em(
        dir: &Path,
        nome: &str,
        cofre: Option<&dyn Cofre>,
    ) -> io::Result<Self> {
        let quem = match (guardada(dir)?, cofre) {
            (Some(Guarda::Ficheiro), None) => abrir_ficheiro(&dir.join(FICHEIRO_CHAVE))?,
            (Some(Guarda::Ficheiro), Some(_)) => {
                return Err(mau(format!(
                    "está configurado um HSM, mas esta base assina com a chave em {}; passe-a \
                     com `heraclitus signing rotate`, que os auditores seguem",
                    dir.join(FICHEIRO_CHAVE).display()
                )))
            }
            (Some(Guarda::Cofre), None) => {
                return Err(mau(format!(
                    "a desta base está num HSM, segundo {}, e não há nenhum configurado; ver \
                     [signing_hsm]",
                    dir.join(FICHEIRO_REFERENCIA).display()
                )))
            }
            (Some(Guarda::Cofre), Some(c)) => abrir_no_cofre(dir, c)?,
            (None, _) if dir.join(FICHEIRO_PUBLICA).existe() => {
                // Criar outra calada faria todos os auditores tocar alarme.
                return Err(mau(format!(
                    "{} não existe, mas esta base já teve uma; reponha-a, ou apague {} para \
                     começar outra (os auditores vão ter de receber a chave nova)",
                    dir.join(FICHEIRO_CHAVE).display(),
                    dir.join(FICHEIRO_PUBLICA).display()
                )));
            }
            (None, None) => {
                criar_pastas(dir)?;
                criar_ficheiro(&dir.join(FICHEIRO_CHAVE))?
            }
            (None, Some(c)) => {
                criar_pastas(dir)?;
                let (referencia, quem) = c.criar(nome)?;
                trocar_ficheiro(&dir.join(FICHEIRO_REFERENCIA), referencia.as_bytes())?;
                quem
            }
        };
        let chave = ChaveComNome::nova(nome, Papel::Nota, quem)?;
        let trocas = match fs::read(dir.join(FICHEIRO_TROCAS)) {
            Ok(b) => que_levam_a(&chave.publica().to_string(), ler_trocas(&b)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let publica = dir.join(FICHEIRO_PUBLICA);
        let texto = format!("{}\n", chave.publica());
        if fs::read_to_string(&publica).ok().as_deref() != Some(&texto) {
            fs::write(publica, texto)?;
        }
        Ok(Self { chave, trocas })
    }

    /// Troca a chave em `dir`. A nota da troca fica assinada pelas duas, e é com
    /// ela que um auditor passa da antiga para a nova sem ninguém lha levar.
    pub fn trocar(dir: &Path, nome: &str, hora: &str) -> io::Result<(String, String)> {
        Self::trocar_para(dir, nome, hora, None, None)
    }

    /// Como [`ChaveDeEstado::trocar`], para onde se disser; por omissão, para onde já
    /// está. `cofre` tem de vir se a
    /// chave de agora ou a nova lá estiverem.
    pub fn trocar_para(
        dir: &Path,
        nome: &str,
        hora: &str,
        destino: Option<Guarda>,
        cofre: Option<&dyn Cofre>,
    ) -> io::Result<(String, String)> {
        let de_agora = guardada(dir)?;
        // Tirar a chave do HSM por esquecimento seria pior do que não a trocar.
        let destino = destino.or(de_agora).unwrap_or(Guarda::Ficheiro);
        let usado = cofre.filter(|_| de_agora != Some(Guarda::Ficheiro));
        let antiga = Self::abrir_ou_criar_em(dir, nome, usado)?;
        let tmp = dir.join("state.key.new");
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let (referencia, quem) = match destino {
            Guarda::Ficheiro => (None, criar_ficheiro(&tmp)?),
            Guarda::Cofre => {
                let c = cofre.ok_or_else(|| mau("não há nenhum HSM configurado"))?;
                let (r, q) = c.criar(nome)?;
                (Some(r), q)
            }
        };
        let nova = ChaveComNome::nova(nome, Papel::Nota, quem)?;
        let texto = format!(
            "{TROCA}\n{}\n{}\ntime {hora}\n",
            antiga.publica(),
            nova.publica()
        );
        let nota = format!(
            "{texto}\n{}{}",
            antiga.chave.assinar(&texto)?,
            nova.assinar(&texto)?
        );
        let mut trocas = antiga.trocas.clone();
        trocas.push(nota);
        // Primeiro a nota, depois a chave: um corte a meio deixa uma troca a mais na
        // lista, que se ignora ao abrir, e nunca uma chave nova sem explicação.
        trocar_ficheiro(
            &dir.join(FICHEIRO_TROCAS),
            escrever_trocas(&trocas).as_bytes(),
        )?;
        let apagar = |f: &str| match fs::remove_file(dir.join(f)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        // Enquanto houver referência é ela que manda.
        match referencia {
            None => {
                fs::rename(&tmp, dir.join(FICHEIRO_CHAVE))?;
                sincronizar_pasta(dir)?;
                apagar(FICHEIRO_REFERENCIA)?;
            }
            Some(r) => {
                trocar_ficheiro(&dir.join(FICHEIRO_REFERENCIA), r.as_bytes())?;
                apagar(FICHEIRO_CHAVE)?;
            }
        }
        fs::write(dir.join(FICHEIRO_PUBLICA), format!("{}\n", nova.publica()))?;
        sincronizar_pasta(dir)?;
        Ok((antiga.publica(), nova.publica().to_string()))
    }

    pub fn nome(&self) -> &str {
        self.chave.publica().nome()
    }

    /// As notas de todas as trocas de chave, por ordem.
    pub fn trocas(&self) -> &[String] {
        &self.trocas
    }

    /// `nome+identificação+base64(0x01 || chave)`: o que se entrega a quem confere.
    pub fn publica(&self) -> String {
        self.chave.publica().to_string()
    }

    /// Lê uma nota que esta chave assinou: o tamanho, a raiz e o primeiro LSN.
    /// `None` se não é desta chave. As outras assinaturas não se conferem.
    pub fn ler_nota(&self, nota: &str) -> Option<(u64, [u8; 32], u64)> {
        let (texto, linhas) = nota.rsplit_once("\n\n")?;
        let texto = format!("{texto}\n");
        if !self.chave.publica().assinou(&texto, linhas) {
            return None;
        }
        let mut l = texto.lines();
        let (nome, tamanho, raiz) = (l.next()?, l.next()?.parse().ok()?, l.next()?);
        let raiz = de_base64(raiz)?.try_into().ok()?;
        let base = l.find_map(|x| x.strip_prefix("base-lsn "))?.parse().ok()?;
        (nome == self.nome()).then_some((tamanho, raiz, base))
    }

    /// Assina um estado do log.
    pub fn assinar_estado(
        &self,
        tamanho: u64,
        raiz: &[u8; 32],
        base_lsn: u64,
        hora: &str,
    ) -> io::Result<String> {
        let texto = format!(
            "{}\n{tamanho}\n{}\nbase-lsn {base_lsn}\ntime {hora}\n",
            self.nome(),
            base64(raiz)
        );
        Ok(format!("{texto}\n{}", self.chave.assinar(&texto)?))
    }
}

/// Onde está a chave de `dir`. `None` se ainda não há nenhuma.
fn guardada(dir: &Path) -> io::Result<Option<Guarda>> {
    Ok(if dir.join(FICHEIRO_REFERENCIA).existe() {
        Some(Guarda::Cofre)
    } else if dir.join(FICHEIRO_CHAVE).existe() {
        Some(Guarda::Ficheiro)
    } else {
        None
    })
}

/// Abre a chave que a referência indica.
fn abrir_no_cofre(dir: &Path, cofre: &dyn Cofre) -> io::Result<Arc<dyn Assinante>> {
    let referencia = fs::read_to_string(dir.join(FICHEIRO_REFERENCIA))?;
    let quem = cofre.abrir(referencia.trim())?;
    // Um corte entre as duas escritas de uma troca deixa cá a antiga.
    match fs::remove_file(dir.join(FICHEIRO_CHAVE)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    Ok(quem)
}

/// As trocas que acabam na chave `publica`. Uma que ficou a meio, com a nota
/// escrita e a chave por trocar, levaria os auditores para uma chave que ninguém
/// tem.
fn que_levam_a(publica: &str, trocas: Vec<String>) -> Vec<String> {
    let mut alvo = publica.to_string();
    let mut v: Vec<String> = Vec::new();
    for t in trocas.into_iter().rev() {
        let mut l = t.lines().skip(1);
        if let (Some(antiga), Some(nova)) = (l.next(), l.next()) {
            if nova == alvo {
                alvo = antiga.into();
                v.push(t);
            }
        }
    }
    v.reverse();
    v
}

/// Cria um par em `caminho`, só legível por quem corre o servidor.
fn gerar(caminho: &Path) -> io::Result<Vec<u8>> {
    use std::io::Write;
    let par = par_novo()?;
    let tmp: PathBuf = caminho.with_extension("tmp");
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        #[allow(unused_imports)]
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(&par)?;
    f.sync_all()?;
    fs::rename(&tmp, caminho)?;
    Ok(par)
}

/// Um par novo, em PKCS#8.
fn par_novo() -> io::Result<Vec<u8>> {
    let mut semente = [0u8; 32];
    if heraclitus_core::mundo::acaso::encher(&mut semente) {
        // Numa simulação a chave também sai da semente dela.
        let publica = Ed25519KeyPair::from_seed_unchecked(&semente).map_err(mau)?;
        let mut p = b"\x30\x51\x02\x01\x01\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
        p.extend_from_slice(&semente);
        p.extend_from_slice(&[0x81, 0x21, 0x00]);
        p.extend_from_slice(publica.public_key().as_ref());
        return Ok(p);
    }
    Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map(|p| p.as_ref().to_vec())
        .map_err(|_| mau("o sistema não deu números aleatórios"))
}

// Uma lista JSON de textos. As notas só têm letras, dígitos, espaços, `+/=:.-`,
// o travessão e mudanças de linha: chega escapar estas.
fn escrever_trocas(t: &[String]) -> String {
    let itens: Vec<String> = t
        .iter()
        .map(|n| format!("  \"{}\"", n.replace('\n', "\\n")))
        .collect();
    format!("[\n{}\n]\n", itens.join(",\n"))
}

fn ler_trocas(b: &[u8]) -> io::Result<Vec<String>> {
    let s = std::str::from_utf8(b).map_err(mau)?.trim();
    let dentro = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| mau("rotations.json ilegível"))?
        .trim();
    if dentro.is_empty() {
        return Ok(Vec::new());
    }
    dentro
        .split(',')
        .map(|i| {
            i.trim()
                .strip_prefix('"')
                .and_then(|i| i.strip_suffix('"'))
                .filter(|i| !i.contains('"'))
                .map(|i| i.replace("\\n", "\n"))
                .ok_or_else(|| mau("rotations.json ilegível"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_da_rfc4648() {
        for (a, b) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(a.as_bytes()), b);
            assert_eq!(de_base64(b).as_deref(), Some(a.as_bytes()));
        }
        for mau in ["Zg", "Zh==", "Zg=", "Z g=", "="] {
            assert_eq!(de_base64(mau), None, "{mau}");
        }
    }

    #[test]
    fn a_chave_sobrevive_e_nao_nasce_outra_no_lugar_dela() {
        let d = tempfile::tempdir().unwrap();
        let a = ChaveDeEstado::abrir_ou_criar(d.path(), "heraclitusdb/x").unwrap();
        let b = ChaveDeEstado::abrir_ou_criar(d.path(), "heraclitusdb/x").unwrap();
        assert_eq!(a.publica(), b.publica());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.path().join(FICHEIRO_CHAVE)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_file(d.path().join(FICHEIRO_CHAVE)).unwrap();
        let e = ChaveDeEstado::abrir_ou_criar(d.path(), "heraclitusdb/x")
            .err()
            .unwrap();
        assert!(e.to_string().contains("já teve uma"), "{e}");
    }

    #[test]
    fn so_le_as_notas_que_assinou() {
        let d = tempfile::tempdir().unwrap();
        let k = ChaveDeEstado::abrir_ou_criar(d.path(), "heraclitusdb/x").unwrap();
        let nota = k
            .assinar_estado(7, &[9; 32], 2, "2026-01-02T03:04:05Z")
            .unwrap();
        assert_eq!(k.ler_nota(&nota), Some((7, [9; 32], 2)));
        let com_mais = format!("{nota}— testemunha AAAA\n");
        assert_eq!(k.ler_nota(&com_mais), Some((7, [9; 32], 2)));
        assert_eq!(k.ler_nota(&nota.replace("\n7\n", "\n8\n")), None);
        assert_eq!(k.ler_nota(""), None);
        ChaveDeEstado::trocar(d.path(), "heraclitusdb/x", "2026-01-03T00:00:00Z").unwrap();
        let outra = ChaveDeEstado::abrir_ou_criar(d.path(), "heraclitusdb/x").unwrap();
        assert_eq!(outra.ler_nota(&nota), None);
    }

    #[test]
    fn trocar_guarda_as_notas_por_ordem() {
        let d = tempfile::tempdir().unwrap();
        let (_, b) = ChaveDeEstado::trocar(d.path(), "n", "2026-01-01T00:00:00Z").unwrap();
        let (b2, c) = ChaveDeEstado::trocar(d.path(), "n", "2026-01-02T00:00:00Z").unwrap();
        assert_eq!(b, b2);
        let k = ChaveDeEstado::abrir_ou_criar(d.path(), "n").unwrap();
        assert_eq!(k.publica(), c);
        assert_eq!(k.trocas().len(), 2);
        assert!(k.trocas()[1].contains(&b) && k.trocas()[1].contains(&c));
    }

    #[test]
    fn uma_troca_a_meio_nao_engana_os_auditores() {
        let d = tempfile::tempdir().unwrap();
        let p = |f: &str| d.path().join(f);
        ChaveDeEstado::trocar(d.path(), "n", "2026-01-01T00:00:00Z").unwrap();
        let antes = std::fs::read(p(FICHEIRO_CHAVE)).unwrap();
        ChaveDeEstado::trocar(d.path(), "n", "2026-01-02T00:00:00Z").unwrap();
        // O corte: a nota já está na lista e a chave ainda é a anterior.
        std::fs::write(p(FICHEIRO_CHAVE), antes).unwrap();
        let k = ChaveDeEstado::abrir_ou_criar(d.path(), "n").unwrap();
        assert_eq!(k.trocas().len(), 1);
        assert!(k.trocas()[0].lines().nth(2) == Some(&k.publica()));
        // E a troca seguinte parte da chave que ficou.
        let (de, para) = ChaveDeEstado::trocar(d.path(), "n", "2026-01-03T00:00:00Z").unwrap();
        assert_eq!(de, k.publica());
        let k = ChaveDeEstado::abrir_ou_criar(d.path(), "n").unwrap();
        assert_eq!((k.trocas().len(), k.publica()), (2, para));
    }
}
