//! A chave com que o servidor assina o estado do log.
//!
//! O estado (quantos registos, que raiz, a que horas) sai como uma nota de
//! `tlog-checkpoint` sobre `signed-note` (C2SP), que qualquer ferramenta desse
//! ecossistema sabe ler. O que importa está fora daqui: quem confere tem de ter
//! recebido a chave pública por outro canal. Uma chave entregue pelo próprio
//! servidor só prova que ele concorda consigo mesmo.
//!
//! A chave privada não é a da cifra, não sai do servidor e não vai nos backups.

use heraclitus_core::mundo::fs::Caminho as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::io;
use std::path::{Path, PathBuf};

const FICHEIRO_CHAVE: &str = "state.key";
const FICHEIRO_PUBLICA: &str = "state.pub";
const FICHEIRO_TROCAS: &str = "rotations.json";
const TROCA: &str = "heraclitusdb key rotation v1";

pub struct ChaveDeEstado {
    nome: String,
    par: Ed25519KeyPair,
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

impl ChaveDeEstado {
    /// Abre a chave em `dir`, criando-a na primeira vez. `nome` identifica a
    /// base e entra em tudo o que se assina.
    pub fn abrir_ou_criar(dir: &Path, nome: &str) -> io::Result<Self> {
        let caminho = dir.join(FICHEIRO_CHAVE);
        let pkcs8 = match heraclitus_core::mundo::fs::read(&caminho) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if dir.join(FICHEIRO_PUBLICA).existe() {
                    // Criar outra calada faria todos os auditores tocar alarme.
                    return Err(mau(format!(
                        "{} não existe, mas esta base já teve uma; reponha-a, ou apague {} \
                         para começar outra (os auditores vão ter de receber a chave nova)",
                        caminho.display(),
                        dir.join(FICHEIRO_PUBLICA).display()
                    )));
                }
                heraclitus_core::ficheiros::criar_pastas(dir)?;
                gerar(&caminho)?
            }
            Err(e) => return Err(e),
        };
        let trocas = match heraclitus_core::mundo::fs::read(dir.join(FICHEIRO_TROCAS)) {
            Ok(b) => ler_trocas(&b)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let mut chave = Self::de_pkcs8(&pkcs8, nome, Vec::new())?;
        chave.trocas = que_levam_a(&chave.publica(), trocas);
        let publica = dir.join(FICHEIRO_PUBLICA);
        let texto = format!("{}\n", chave.publica());
        if heraclitus_core::mundo::fs::read_to_string(&publica)
            .ok()
            .as_deref()
            != Some(&texto)
        {
            heraclitus_core::mundo::fs::write(publica, texto)?;
        }
        Ok(chave)
    }

    fn de_pkcs8(pkcs8: &[u8], nome: &str, trocas: Vec<String>) -> io::Result<Self> {
        if nome.is_empty() || nome.contains(|c: char| c.is_whitespace() || c == '+') {
            return Err(mau("nome inválido"));
        }
        Ok(Self {
            nome: nome.into(),
            par: Ed25519KeyPair::from_pkcs8(pkcs8).map_err(mau)?,
            trocas,
        })
    }

    /// Troca a chave em `dir`. A nota da troca fica assinada pelas duas, e é com
    /// ela que um auditor passa da antiga para a nova sem ninguém lha levar.
    pub fn trocar(dir: &Path, nome: &str, hora: &str) -> io::Result<(String, String)> {
        use std::io::Write;
        let antiga = Self::abrir_ou_criar(dir, nome)?;
        let tmp = dir.join("state.key.new");
        match heraclitus_core::mundo::fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let nova = Self::de_pkcs8(&gerar(&tmp)?, nome, Vec::new())?;
        let texto = format!(
            "{TROCA}\n{}\n{}\ntime {hora}\n",
            antiga.publica(),
            nova.publica()
        );
        let nota = format!("{texto}\n{}{}", antiga.linha(&texto), nova.linha(&texto));
        let mut trocas = antiga.trocas.clone();
        trocas.push(nota);
        // Primeiro a nota, depois a chave: um corte a meio deixa uma troca a mais
        // na lista, que se ignora ao abrir, e nunca uma chave nova sem explicação.
        let destino = dir.join(FICHEIRO_TROCAS);
        let lista = dir.join("rotations.json.tmp");
        // Pelo mesmo punho: em Windows só quem pode escrever pode sincronizar.
        let mut f = heraclitus_core::mundo::fs::File::create(&lista)?;
        f.write_all(escrever_trocas(&trocas).as_bytes())?;
        f.sync_all()?;
        drop(f);
        heraclitus_core::mundo::fs::rename(&lista, destino)?;
        heraclitus_core::mundo::fs::rename(&tmp, dir.join(FICHEIRO_CHAVE))?;
        heraclitus_core::mundo::fs::write(
            dir.join(FICHEIRO_PUBLICA),
            format!("{}\n", nova.publica()),
        )?;
        #[cfg(unix)]
        heraclitus_core::mundo::fs::File::open(dir)?.sync_all()?;
        Ok((antiga.publica(), nova.publica()))
    }

    pub fn nome(&self) -> &str {
        &self.nome
    }

    /// As notas de todas as trocas de chave, por ordem.
    pub fn trocas(&self) -> &[String] {
        &self.trocas
    }

    fn dados(&self) -> Vec<u8> {
        let mut d = vec![1u8];
        d.extend_from_slice(self.par.public_key().as_ref());
        d
    }

    fn id(&self) -> [u8; 4] {
        let mut m = format!("{}\n", self.nome).into_bytes();
        m.extend_from_slice(&self.dados());
        let h = ring::digest::digest(&ring::digest::SHA256, &m);
        let h = h.as_ref();
        [h[0], h[1], h[2], h[3]]
    }

    /// `nome+identificação+base64(0x01 || chave)`: o que se entrega a quem confere.
    pub fn publica(&self) -> String {
        let id: String = self.id().iter().map(|b| format!("{b:02x}")).collect();
        format!("{}+{id}+{}", self.nome, base64(&self.dados()))
    }

    fn linha(&self, texto: &str) -> String {
        let mut s = self.id().to_vec();
        s.extend_from_slice(self.par.sign(texto.as_bytes()).as_ref());
        format!("— {} {}\n", self.nome, base64(&s))
    }

    /// Assina um estado do log.
    pub fn assinar_estado(
        &self,
        tamanho: u64,
        raiz: &[u8; 32],
        base_lsn: u64,
        hora: &str,
    ) -> String {
        let texto = format!(
            "{}\n{tamanho}\n{}\nbase-lsn {base_lsn}\ntime {hora}\n",
            self.nome,
            base64(raiz)
        );
        format!("{texto}\n{}", self.linha(&texto))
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
    let par = par_novo()?;
    let tmp: PathBuf = caminho.with_extension("tmp");
    let mut o = heraclitus_core::mundo::fs::OpenOptions::new();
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
    heraclitus_core::mundo::fs::rename(&tmp, caminho)?;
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
