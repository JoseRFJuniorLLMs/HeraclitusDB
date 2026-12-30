//! Ficheiros grandes selados em streaming (estado derivado em disco).
//!
//! Os envelopes de registo selam um blob inteiro de cada vez; um checkpoint
//! pode ter gigabytes. Aqui o texto vai em pedaços de 64 KiB, cada um com a sua
//! tag, no esquema STREAM: o contador entra no nonce, portanto trocar, repetir
//! ou retirar pedaços falha, e o último leva uma marca, portanto truncar
//! também. O leitor só entrega bytes já autenticados.
//!
//! ```text
//! "HRKLSTR1" | sal (32) | pedaço (64 KiB + 16) ... | último (0..=64 KiB + 16)
//! ```
//!
//! A chave de cada ficheiro é derivada do sal, para nenhum par (chave, nonce)
//! se repetir entre checkpoints.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use std::io::{self, Read, Write};

pub const STREAM_MAGIC: &[u8; 8] = b"HRKLSTR1";
const PEDACO: usize = 64 << 10;
const TAG: usize = 16;

struct Cifra {
    aead: ChaCha20Poly1305,
    aad: Vec<u8>,
    contador: u64,
}

impl Cifra {
    fn nova(chave: &[u8; 32], sal: &[u8; 32], contexto: &str) -> Self {
        let mut h = blake3::Hasher::new_keyed(chave);
        h.update(b"heraclitus.stream.v1");
        h.update(sal);
        let do_ficheiro = *h.finalize().as_bytes();
        Self {
            aead: ChaCha20Poly1305::new(Key::from_slice(&do_ficheiro)),
            aad: contexto.as_bytes().to_vec(),
            contador: 0,
        }
    }

    fn nonce(&mut self, ultimo: bool) -> io::Result<[u8; 12]> {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.contador.to_le_bytes());
        n[11] = u8::from(ultimo);
        self.contador = self
            .contador
            .checked_add(1)
            .ok_or_else(|| io::Error::other("ficheiro selado demasiado longo"))?;
        Ok(n)
    }
}

/// Escritor selado. [`Self::terminar`] é obrigatório: sem ele o ficheiro fica
/// sem a marca de fim e o leitor recusa-o.
pub struct SealedWriter<W: Write> {
    inner: W,
    cifra: Cifra,
    buf: Vec<u8>,
}

impl<W: Write> SealedWriter<W> {
    pub fn new(mut inner: W, chave: &[u8; 32], contexto: &str) -> io::Result<Self> {
        let mut sal = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sal);
        inner.write_all(STREAM_MAGIC)?;
        inner.write_all(&sal)?;
        Ok(Self {
            inner,
            cifra: Cifra::nova(chave, &sal, contexto),
            buf: Vec::with_capacity(PEDACO),
        })
    }

    fn despejar(&mut self, ultimo: bool) -> io::Result<()> {
        let nonce = self.cifra.nonce(ultimo)?;
        let selado = self
            .cifra
            .aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &self.buf,
                    aad: &self.cifra.aad,
                },
            )
            .map_err(|_| io::Error::other("falha a selar"))?;
        self.buf.clear();
        self.inner.write_all(&selado)
    }

    pub fn terminar(mut self) -> io::Result<W> {
        self.despejar(true)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for SealedWriter<W> {
    fn write(&mut self, dados: &[u8]) -> io::Result<usize> {
        // Um pedaço cheio só sai quando chegam mais bytes: até lá pode ser o
        // último, e o último leva outra marca.
        if self.buf.len() == PEDACO {
            self.despejar(false)?;
        }
        let n = dados.len().min(PEDACO - self.buf.len());
        self.buf.extend_from_slice(&dados[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Leitor selado: só entrega bytes cuja tag conferiu.
pub struct SealedReader<R: Read> {
    inner: R,
    cifra: Cifra,
    /// O pedaço seguinte, ainda selado: é preciso saber se há mais para saber
    /// se este é o último.
    adiante: Vec<u8>,
    claro: Vec<u8>,
    pos: usize,
    fim: bool,
}

impl<R: Read> SealedReader<R> {
    /// Lê o cabeçalho. Falha com `InvalidData` se não for um ficheiro selado.
    pub fn new(mut inner: R, chave: &[u8; 32], contexto: &str) -> io::Result<Self> {
        let mut magic = [0u8; 8];
        let mut sal = [0u8; 32];
        inner.read_exact(&mut magic)?;
        if &magic != STREAM_MAGIC {
            return Err(invalido("não é um ficheiro selado"));
        }
        inner.read_exact(&mut sal)?;
        let adiante = ler_pedaco(&mut inner)?;
        Ok(Self {
            inner,
            cifra: Cifra::nova(chave, &sal, contexto),
            adiante,
            claro: Vec::new(),
            pos: 0,
            fim: false,
        })
    }

    fn avancar(&mut self) -> io::Result<()> {
        let seguinte = if self.adiante.len() == PEDACO + TAG {
            ler_pedaco(&mut self.inner)?
        } else {
            Vec::new()
        };
        let ultimo = seguinte.is_empty();
        let nonce = self.cifra.nonce(ultimo)?;
        self.claro = self
            .cifra
            .aead
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &self.adiante,
                    aad: &self.cifra.aad,
                },
            )
            .map_err(|_| invalido("chave errada, ou ficheiro truncado ou alterado"))?;
        self.pos = 0;
        self.adiante = seguinte;
        self.fim = ultimo;
        Ok(())
    }
}

impl<R: Read> Read for SealedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.claro.len() {
            if self.fim || out.is_empty() {
                return Ok(0);
            }
            self.avancar()?;
        }
        let n = out.len().min(self.claro.len() - self.pos);
        out[..n].copy_from_slice(&self.claro[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn ler_pedaco(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(PEDACO + TAG);
    r.take((PEDACO + TAG) as u64).read_to_end(&mut v)?;
    Ok(v)
}

fn invalido(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [7; 32];

    fn selar(dados: &[u8]) -> Vec<u8> {
        let mut w = SealedWriter::new(Vec::new(), &K, "teste").unwrap();
        w.write_all(dados).unwrap();
        w.terminar().unwrap()
    }

    fn abrir(selado: &[u8], chave: &[u8; 32], ctx: &str) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        SealedReader::new(selado, chave, ctx)?.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn ida_e_volta_nas_fronteiras_dos_pedacos() {
        for n in [
            0,
            1,
            PEDACO - 1,
            PEDACO,
            PEDACO + 1,
            2 * PEDACO,
            3 * PEDACO + 5,
        ] {
            let dados: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            assert_eq!(abrir(&selar(&dados), &K, "teste").unwrap(), dados, "{n}");
        }
    }

    #[test]
    fn truncar_trocar_ou_alterar_falha() {
        let dados = vec![42u8; 3 * PEDACO];
        let s = selar(&dados);
        let ini = 40;
        let bloco = PEDACO + TAG;
        // Truncado exactamente numa fronteira: o caso que uma tag por pedaço
        // sem marca de fim deixava passar.
        assert!(abrir(&s[..ini + 2 * bloco], &K, "teste").is_err());
        assert!(abrir(&s[..ini + bloco + 9], &K, "teste").is_err());
        assert!(abrir(&s[..ini], &K, "teste").is_err());
        let mut trocado = s.clone();
        trocado[ini..ini + bloco].copy_from_slice(&s[ini + bloco..ini + 2 * bloco]);
        assert!(abrir(&trocado, &K, "teste").is_err());
        let mut alterado = s.clone();
        alterado[ini + 3] ^= 1;
        assert!(abrir(&alterado, &K, "teste").is_err());
        assert!(abrir(&s, &[8; 32], "teste").is_err());
        assert!(abrir(&s, &K, "outro").is_err());
        assert!(!s.windows(16).any(|w| w == [42u8; 16]));
    }
}
