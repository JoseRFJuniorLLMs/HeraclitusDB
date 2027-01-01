//! O registo canónico (`CanonicalRecordCodecV1`), lido a partir dos bytes.
//!
//! Tudo o que este conferidor mostra sai destes bytes, que são os mesmos que a
//! prova cobre. O pacote não traz uma segunda cópia legível: não há nada para
//! trocar por baixo.

use crate::Erro;
use std::collections::BTreeMap;

const DOMINIO: &[u8] = b"HRKL6:CANONICAL_RECORD:V1";
const DOMINIO_COMPROMISSO: &[u8] = b"HRKL6:COMMITMENT:V1";

/// Compromisso com o conteúdo em claro, gravado em claro num registo cifrado.
pub const ATRIBUTO_COMPROMISSO: &str = "__heraclitus_commitment";
/// Presente num registo cujos atributos estão cifrados.
pub const ATRIBUTO_CIFRADO: &str = "__heraclitus_encrypted_fields_v1";

#[derive(Debug, Clone, PartialEq)]
pub struct Registo {
    pub lsn: u64,
    pub hlc: u64,
    pub meta: [u8; 16],
    pub id: [u8; 16],
    pub ts_hlc: u64,
    pub agente: String,
    pub sessao: String,
    pub tipo: String,
    pub conteudo: Vec<u8>,
    /// Hiperbólico, esférico, euclidiano.
    pub vetor: Option<[Vec<f32>; 3]>,
    pub atributos: BTreeMap<String, String>,
    pub pais: Vec<[u8; 16]>,
    pub valido_de: Option<u64>,
    pub valido_ate: Option<u64>,
}

impl Registo {
    pub(crate) fn so_o_lsn(lsn: u64) -> Self {
        Self {
            lsn,
            hlc: 0,
            meta: [0; 16],
            id: [0; 16],
            ts_hlc: 0,
            agente: String::new(),
            sessao: String::new(),
            tipo: String::new(),
            conteudo: Vec::new(),
            vetor: None,
            atributos: BTreeMap::new(),
            pais: Vec::new(),
            valido_de: None,
            valido_ate: None,
        }
    }
}

/// `BLAKE3("HRKL6:CANONICAL_RECORD:V1" || registo)`: o dado da folha.
pub fn resumo(canonico: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMINIO).update(canonico);
    *h.finalize().as_bytes()
}

/// `BLAKE3("HRKL6:COMMITMENT:V1" || sal || registo em claro)`.
pub fn compromisso(sal: &[u8; 16], claro: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(DOMINIO_COMPROMISSO).update(sal).update(claro);
    *h.finalize().as_bytes()
}

struct Leitor<'a>(&'a [u8]);

impl<'a> Leitor<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Erro> {
        if n > self.0.len() {
            return Err(Erro::Formato("registro cortado".into()));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn fixo<const N: usize>(&mut self) -> Result<[u8; N], Erro> {
        let mut v = [0u8; N];
        v.copy_from_slice(self.bytes(N)?);
        Ok(v)
    }
    fn u8(&mut self) -> Result<u8, Erro> {
        Ok(self.fixo::<1>()?[0])
    }
    fn u64(&mut self) -> Result<u64, Erro> {
        Ok(u64::from_le_bytes(self.fixo()?))
    }
    fn varint(&mut self) -> Result<u64, Erro> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            let parte = u64::from(b & 0x7f);
            if i == 9 && parte > 1 {
                break;
            }
            v |= parte << (7 * i);
            if b & 0x80 == 0 {
                if b == 0 && i > 0 {
                    break;
                }
                return Ok(v);
            }
        }
        Err(Erro::Formato("comprimento mal codificado".into()))
    }
    /// Uma contagem de itens de `tamanho` bytes ou mais, que têm de caber no que
    /// falta ler: um número forjado nunca reserva memória.
    fn contagem(&mut self, tamanho: usize) -> Result<usize, Erro> {
        usize::try_from(self.varint()?)
            .ok()
            .filter(|n| n.checked_mul(tamanho).is_some_and(|t| t <= self.0.len()))
            .ok_or_else(|| Erro::Formato("contagem maior do que o registro".into()))
    }
    fn blob(&mut self) -> Result<&'a [u8], Erro> {
        let n = self.contagem(1)?;
        self.bytes(n)
    }
    fn texto(&mut self) -> Result<String, Erro> {
        String::from_utf8(self.blob()?.to_vec())
            .map_err(|_| Erro::Formato("texto que não é UTF-8".into()))
    }
    fn presenca(&mut self) -> Result<bool, Erro> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Erro::Formato("byte de presença inválido".into())),
        }
    }
    fn opcional(&mut self) -> Result<Option<u64>, Erro> {
        Ok(if self.presenca()? {
            Some(self.u64()?)
        } else {
            None
        })
    }
    fn reais(&mut self) -> Result<Vec<f32>, Erro> {
        let n = self.contagem(4)?;
        (0..n)
            .map(|_| Ok(f32::from_le_bytes(self.fixo()?)))
            .collect()
    }
}

/// Lê um registo canónico. Recusa bytes a mais.
pub fn ler(canonico: &[u8]) -> Result<Registo, Erro> {
    let mut l = Leitor(canonico);
    let r = Registo {
        lsn: l.u64()?,
        hlc: l.u64()?,
        meta: l.fixo()?,
        id: l.fixo()?,
        ts_hlc: l.u64()?,
        agente: l.texto()?,
        sessao: l.texto()?,
        tipo: match l.u8()? {
            1 => "Observation".into(),
            2 => "Action".into(),
            3 => "Message".into(),
            4 => "RetrievalFeedback".into(),
            5 => "FactDerived".into(),
            6 => "DemotionReceipt".into(),
            7 => l.texto()?,
            8 => "SystemMetric".into(),
            t => return Err(Erro::Formato(format!("tipo de registro desconhecido: {t}"))),
        },
        conteudo: l.blob()?.to_vec(),
        vetor: if l.presenca()? {
            Some([l.reais()?, l.reais()?, l.reais()?])
        } else {
            None
        },
        atributos: {
            let n = l.contagem(2)?;
            let mut m = BTreeMap::new();
            for _ in 0..n {
                let k = l.texto()?;
                if m.last_key_value().is_some_and(|(ultima, _)| *ultima >= k) {
                    return Err(Erro::Formato("atributos fora de ordem".into()));
                }
                m.insert(k, l.texto()?);
            }
            m
        },
        pais: {
            let n = l.contagem(16)?;
            (0..n).map(|_| l.fixo()).collect::<Result<_, _>>()?
        },
        valido_de: l.opcional()?,
        valido_ate: l.opcional()?,
    };
    if !l.0.is_empty() {
        return Err(Erro::Formato("bytes a mais no fim do registro".into()));
    }
    Ok(r)
}

/// O identificador no alfabeto dos ULID.
pub fn ulid(id: &[u8; 16]) -> String {
    const A: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let v = u128::from_be_bytes(*id);
    (0..26)
        .rev()
        .map(|i| A[(v >> (5 * i) & 31) as usize] as char)
        .collect()
}

/// O HLC guarda milissegundos desde 1970 nos 48 bits de cima.
pub fn data_do_hlc(hlc: u64) -> String {
    data_ms(hlc >> 16)
}

/// Milissegundos desde 1970 em ISO 8601, UTC.
pub fn data_ms(ms: u64) -> String {
    let (dias, resto) = ((ms / 86_400_000) as i64, ms % 86_400_000);
    // Dias para data civil (Howard Hinnant, `civil_from_days`).
    let z = dias + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        resto / 3_600_000,
        resto / 60_000 % 60,
        resto / 1000 % 60,
        resto % 1000
    )
}
