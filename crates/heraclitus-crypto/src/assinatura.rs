//! A chave com que o servidor assina o estado do log.
//!
//! O estado (quantos registos, que raiz, a que horas) sai como uma nota de
//! `tlog-checkpoint` sobre `signed-note` (C2SP), que qualquer ferramenta desse
//! ecossistema sabe ler. O que importa está fora daqui: quem confere tem de ter
//! recebido a chave pública por outro canal. Uma chave entregue pelo próprio
//! servidor só prova que ele concorda consigo mesmo.
//!
//! A chave privada não é a da cifra, não sai do servidor e não vai nos backups.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const FICHEIRO_CHAVE: &str = "state.key";
const FICHEIRO_PUBLICA: &str = "state.pub";
const FICHEIRO_TROCAS: &str = "rotations.json";
const TROCA: &str = "heraclitusdb key rotation v1";

/// Quem tem a chave privada e assina com ela (Ed25519): um ficheiro deste
/// computador, ou um equipamento de onde ela não sai.
pub trait Assinante: Send + Sync {
    fn publica(&self) -> [u8; 32];
    fn assinar(&self, mensagem: &[u8]) -> io::Result<[u8; 64]>;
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
    Ok(Arc::new(EmFicheiro::de_pkcs8(&std::fs::read(caminho)?)?))
}

/// Cria uma chave privada em `caminho`, que não pode existir, só legível por quem
/// corre o programa.
pub fn criar_ficheiro(caminho: &Path) -> io::Result<Arc<dyn Assinante>> {
    if caminho.exists() {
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
    /// O estado de uma base (`signed-note`, tipo 1).
    Base = 1,
    /// Ter visto o estado de outra base (`tlog-cosignature`, tipo 4).
    Testemunha = 4,
}

/// Uma chave com o nome por que os outros a conhecem.
#[derive(Clone)]
pub struct ChaveComNome {
    nome: String,
    papel: Papel,
    quem: Arc<dyn Assinante>,
}

impl ChaveComNome {
    pub fn nova(nome: &str, papel: Papel, quem: Arc<dyn Assinante>) -> io::Result<Self> {
        if nome.is_empty()
            || nome.len() > 255
            || nome.contains(|c: char| c.is_whitespace() || c.is_control() || c == '+')
        {
            return Err(mau("nome inválido"));
        }
        Ok(Self {
            nome: nome.into(),
            papel,
            quem,
        })
    }

    fn dados(&self) -> Vec<u8> {
        let mut d = vec![self.papel as u8];
        d.extend_from_slice(&self.quem.publica());
        d
    }

    fn id(&self) -> [u8; 4] {
        let mut m = format!("{}\n", self.nome).into_bytes();
        m.extend_from_slice(&self.dados());
        let h = ring::digest::digest(&ring::digest::SHA256, &m);
        let h = h.as_ref();
        [h[0], h[1], h[2], h[3]]
    }

    /// `nome+identificação+base64(papel || chave)`: o que se entrega a quem confere.
    pub fn publica(&self) -> String {
        let id: String = self.id().iter().map(|b| format!("{b:02x}")).collect();
        format!("{}+{id}+{}", self.nome, base64(&self.dados()))
    }

    fn linha(&self, antes: &[u8], mensagem: &[u8]) -> io::Result<String> {
        let mut s = self.id().to_vec();
        s.extend_from_slice(antes);
        s.extend_from_slice(&self.quem.assinar(mensagem)?);
        Ok(format!("— {} {}\n", self.nome, base64(&s)))
    }

    /// A linha com que esta chave assina o texto de uma nota.
    fn assinar(&self, texto: &str) -> io::Result<String> {
        self.linha(&[], texto.as_bytes())
    }

    /// A linha com que uma testemunha diz que viu este estado a esta hora
    /// (segundos desde 1970).
    pub fn testemunhar(&self, texto: &str, hora: u64) -> io::Result<String> {
        if self.papel != Papel::Testemunha {
            return Err(mau("esta chave não é de uma testemunha"));
        }
        let mensagem = format!("cosignature/v1\ntime {hora}\n{texto}");
        self.linha(&hora.to_be_bytes(), mensagem.as_bytes())
    }

    /// Se uma destas linhas é a assinatura desta chave sobre `texto`.
    fn assinou(&self, texto: &str, linhas: &str) -> bool {
        let inicio = format!("— {} ", self.nome);
        linhas.lines().any(|l| {
            l.strip_prefix(&inicio)
                .and_then(de_base64)
                .and_then(|d| Some((*d.first_chunk::<4>()?, d[4..].to_vec())))
                .is_some_and(|(id, s)| {
                    id == self.id()
                        && UnparsedPublicKey::new(&ED25519, self.quem.publica())
                            .verify(texto.as_bytes(), &s)
                            .is_ok()
                })
        })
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

fn de_base64(s: &str) -> Option<Vec<u8>> {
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
        let caminho = dir.join(FICHEIRO_CHAVE);
        let quem = match abrir_ficheiro(&caminho) {
            Ok(q) => q,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if dir.join(FICHEIRO_PUBLICA).exists() {
                    // Criar outra calada faria todos os auditores tocar alarme.
                    return Err(mau(format!(
                        "{} não existe, mas esta base já teve uma; reponha-a, ou apague {} \
                         para começar outra (os auditores vão ter de receber a chave nova)",
                        caminho.display(),
                        dir.join(FICHEIRO_PUBLICA).display()
                    )));
                }
                std::fs::create_dir_all(dir)?;
                criar_ficheiro(&caminho)?
            }
            Err(e) => return Err(e),
        };
        let trocas = match std::fs::read(dir.join(FICHEIRO_TROCAS)) {
            Ok(b) => ler_trocas(&b)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let chave = ChaveComNome::nova(nome, Papel::Base, quem)?;
        let chave = Self {
            trocas: que_levam_a(&chave.publica(), trocas),
            chave,
        };
        let publica = dir.join(FICHEIRO_PUBLICA);
        let texto = format!("{}\n", chave.publica());
        if std::fs::read_to_string(&publica).ok().as_deref() != Some(&texto) {
            std::fs::write(publica, texto)?;
        }
        Ok(chave)
    }

    /// Troca a chave em `dir`. A nota da troca fica assinada pelas duas, e é com
    /// ela que um auditor passa da antiga para a nova sem ninguém lha levar.
    pub fn trocar(dir: &Path, nome: &str, hora: &str) -> io::Result<(String, String)> {
        use std::io::Write;
        let antiga = Self::abrir_ou_criar(dir, nome)?;
        let tmp = dir.join("state.key.new");
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let nova = ChaveComNome::nova(nome, Papel::Base, criar_ficheiro(&tmp)?)?;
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
        // Primeiro a nota, depois a chave: um corte a meio deixa uma troca a mais
        // na lista, que se ignora ao abrir, e nunca uma chave nova sem explicação.
        let destino = dir.join(FICHEIRO_TROCAS);
        let lista = dir.join("rotations.json.tmp");
        // Pelo mesmo punho: em Windows só quem pode escrever pode sincronizar.
        let mut f = std::fs::File::create(&lista)?;
        f.write_all(escrever_trocas(&trocas).as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&lista, destino)?;
        std::fs::rename(&tmp, dir.join(FICHEIRO_CHAVE))?;
        std::fs::write(dir.join(FICHEIRO_PUBLICA), format!("{}\n", nova.publica()))?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok((antiga.publica(), nova.publica()))
    }

    pub fn nome(&self) -> &str {
        &self.chave.nome
    }

    /// As notas de todas as trocas de chave, por ordem.
    pub fn trocas(&self) -> &[String] {
        &self.trocas
    }

    /// `nome+identificação+base64(0x01 || chave)`: o que se entrega a quem confere.
    pub fn publica(&self) -> String {
        self.chave.publica()
    }

    /// Lê uma nota que esta chave assinou: o tamanho, a raiz e o primeiro LSN.
    /// `None` se não é desta chave. As outras assinaturas não se conferem.
    pub fn ler_nota(&self, nota: &str) -> Option<(u64, [u8; 32], u64)> {
        let (texto, linhas) = nota.rsplit_once("\n\n")?;
        let texto = format!("{texto}\n");
        if !self.chave.assinou(&texto, linhas) {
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
    let par = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| mau("o sistema não deu números aleatórios"))?;
    let tmp: PathBuf = caminho.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(par.as_ref())?;
    f.sync_all()?;
    std::fs::rename(&tmp, caminho)?;
    Ok(par.as_ref().to_vec())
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
