//! O auditor contínuo.
//!
//! Corre noutra máquina, com outro dono, e guarda o último estado assinado em que
//! confiou. A cada volta pede ao servidor um estado novo e a prova de que ele
//! continua o anterior. Um histórico reescrito, encolhido ou mostrado diferente a
//! outra pessoa não consegue essa prova, tenha quem o mudou o acesso que tiver ao
//! servidor.
//!
//! O estado confiado só avança com prova. Depois de um alarme fica onde estava, e
//! a resposta que o causou fica guardada ao lado, assinada pelo servidor.

pub use heraclitus_http::aviso;

use heraclitus_client::{tonic, Client};
use heraclitus_proof::{avancar, ChavePublica, Confiado, Erro, Estado, Testemunhas};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMATO: &str = "heraclitusdb/auditor-state/v1";
const FORMATO_HWM: &str = "heraclitusdb/auditor-high-water/v1";
/// Idade máxima aceite para a hora assinada do estado, por omissão.
///
/// Auditoria 2027-01-01: o auditor aceitava um estado assinado de qualquer
/// idade — um servidor (ou um intermediário com uma resposta antiga
/// guardada) congelava o histórico mostrado e o auditor dizia CERTO para
/// sempre, porque a prova de consistência de um estado velho continua
/// válida. O servidor assina com a hora actual a cada pedido, portanto
/// uma hora velha é replay, não uma base parada. 300s cobre skew de
/// relógio generoso sem deixar uma janela útil de congelamento.
pub const IDADE_MAXIMA_OMISSAO_SECS: u64 = 300;

/// Como correu uma volta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Volta {
    /// O histórico continua o que se conhecia.
    Certo { de: u64, para: u64 },
    /// Primeira vez: há um estado para comparar daqui em diante.
    Primeira { tamanho: u64 },
    /// O histórico não é o que era. Não é uma avaria de rede.
    Alarme(Alarme),
    /// Não se conseguiu saber.
    SemResposta(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarme {
    /// `history_shrunk`, `history_rewritten` ou `invalid_answer`.
    pub tipo: &'static str,
    pub motivo: String,
    /// Onde ficou a resposta do servidor.
    pub prova: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct MarcaDeAgua {
    format: String,
    tamanho: u64,
    #[serde(with = "raiz_hex")]
    raiz: [u8; 32],
    checked_at: u64,
}

mod raiz_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(raiz: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&raiz.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let texto = String::deserialize(d)?;
        let mut raiz = [0u8; 32];
        if texto.len() != 64 {
            return Err(serde::de::Error::custom("raiz com tamanho errado"));
        }
        for (i, par) in texto.as_bytes().chunks(2).enumerate() {
            raiz[i] = u8::from_str_radix(std::str::from_utf8(par).unwrap_or(""), 16)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(raiz)
    }
}

#[derive(Serialize, Deserialize)]
struct NoDisco {
    format: String,
    /// A chave em vigor, já com as trocas seguidas.
    key: String,
    /// A chave por onde se começou, que veio por fora.
    first_key: String,
    state: String,
    checked_at: u64,
}

pub fn agora() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH);
    d.map_or(0, |d| d.as_secs())
}

/// O estado confiado, num ficheiro.
pub struct Caderno {
    caminho: PathBuf,
    chave: ChavePublica,
    confiado: Option<Confiado>,
    idade_maxima_secs: u64,
    testemunhas: Option<Vigiadas>,
}

/// As testemunhas que se exigem, e há quanto tempo podem ter visto o estado.
struct Vigiadas {
    quem: Testemunhas,
    max_idade: u64,
}

impl Caderno {
    /// `chave` é a que o dono da base entregou por fora.
    pub fn abrir(caminho: &Path, chave: ChavePublica) -> Result<Self, String> {
        let confiado = match std::fs::read_to_string(caminho) {
            Ok(s) => Some(Self::ler(&s, &chave).map_err(|e| {
                format!(
                    "{}: {e}. Se a base é outra, use outro arquivo de estado",
                    caminho.display()
                )
            })?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", caminho.display())),
        };
        // Auditoria 2027-01-01: o estado local não tinha MAC nem marca de
        // água — repor uma cópia antiga do ficheiro (backup, rollback de
        // VM, mão alheia) fazia o auditor voltar a confiar num passado e
        // aceitar como crescimento o que já tinha visto, incluindo uma
        // reescrita posterior a esse ponto. A marca de água vive num
        // ficheiro ao lado: repor só o estado principal é detectado.
        // Repor os DOIS continua a ser possível para quem escreve na
        // pasta — sem um segredo/HSM não há MAC que o impeça, e fingir o
        // contrário seria pior. Quem precisa disso guarda a pasta noutra
        // máquina/dono, como o cabeçalho deste crate já manda.
        if let Some(hwm) = Self::ler_hwm(caminho)? {
            let (tamanho, raiz) = confiado
                .as_ref()
                .map_or((0, [0u8; 32]), |c| (c.estado.tamanho, c.estado.raiz));
            if tamanho < hwm.tamanho || (tamanho == hwm.tamanho && raiz != hwm.raiz) {
                return Err(format!(
                    "{}: o estado guardado ({tamanho} registros) está atrás da marca de água \
                     ({} registros) — o arquivo foi reposto para um passado. \
                     Se foi de propósito, apague também {}",
                    caminho.display(),
                    hwm.tamanho,
                    Self::caminho_hwm(caminho).display()
                ));
            }
        }
        Ok(Self {
            caminho: caminho.into(),
            chave,
            confiado,
            testemunhas: None,
            idade_maxima_secs: IDADE_MAXIMA_OMISSAO_SECS,
        })
    }

    /// Passa a aceitar só estados que estas testemunhas tenham visto há menos de
    /// `max_idade` segundos.
    pub fn exigir(&mut self, quem: Testemunhas, max_idade: u64) {
        self.testemunhas = Some(Vigiadas { quem, max_idade });
    }

    /// Idade máxima aceite para a hora assinada do estado do servidor.
    pub fn com_idade_maxima(mut self, secs: u64) -> Self {
        self.idade_maxima_secs = secs;
        self
    }

    fn caminho_hwm(caminho: &Path) -> PathBuf {
        let mut nome = caminho.file_name().unwrap_or_default().to_os_string();
        nome.push(".hwm.json");
        caminho.with_file_name(nome)
    }

    fn ler_hwm(caminho: &Path) -> Result<Option<MarcaDeAgua>, String> {
        let hwm = Self::caminho_hwm(caminho);
        match std::fs::read_to_string(&hwm) {
            Ok(s) => {
                let m: MarcaDeAgua =
                    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", hwm.display()))?;
                if m.format != FORMATO_HWM {
                    return Err(format!("{}: formato desconhecido", hwm.display()));
                }
                Ok(Some(m))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", hwm.display())),
        }
    }

    fn ler(s: &str, chave: &ChavePublica) -> Result<Confiado, String> {
        let d: NoDisco = serde_json::from_str(s).map_err(|e| e.to_string())?;
        if d.format != FORMATO {
            return Err(format!("formato desconhecido: {}", d.format));
        }
        if d.first_key != chave.texto() {
            return Err("o estado guardado foi começado com outra chave".into());
        }
        let atual = ChavePublica::ler(&d.key).map_err(|e| e.to_string())?;
        Ok(Confiado {
            estado: Estado::abrir(&d.state, &atual).map_err(|e| e.to_string())?,
            chave: atual,
            nota: d.state,
        })
    }

    pub fn confiado(&self) -> Option<&Confiado> {
        self.confiado.as_ref()
    }

    fn tamanho(&self) -> u64 {
        self.confiado.as_ref().map_or(0, |c| c.estado.tamanho)
    }

    /// Grava e só depois passa a confiar: um estado que se perdesse numa queda
    /// deixaria o auditor a aceitar menos do que já viu.
    fn guardar(&mut self, novo: Confiado) -> std::io::Result<()> {
        let d = NoDisco {
            format: FORMATO.into(),
            key: novo.chave.texto(),
            first_key: self.chave.texto(),
            state: novo.nota.clone(),
            checked_at: agora(),
        };
        heraclitus_core::ficheiros::trocar(&self.caminho, &serde_json::to_vec_pretty(&d)?)?;
        // Marca de água depois do estado: uma queda entre os dois deixa a
        // marca atrás do estado, que `abrir` aceita (e a próxima volta
        // actualiza). A ordem inversa deixaria a marca à frente e o
        // arranque seguinte recusaria um estado bom.
        let hwm = MarcaDeAgua {
            format: FORMATO_HWM.into(),
            tamanho: novo.estado.tamanho,
            raiz: novo.estado.raiz,
            checked_at: agora(),
        };
        heraclitus_core::ficheiros::trocar(
            &Self::caminho_hwm(&self.caminho),
            &serde_json::to_vec_pretty(&hwm)?,
        )?;
        self.confiado = Some(novo);
        Ok(())
    }

    /// Junta a resposta que não conferiu ao estado que ela contradiz: os dois
    /// estão assinados, e chegam para o mostrar a terceiros.
    fn guardar_prova(&self, resposta: &str) -> Option<PathBuf> {
        let mut nome = self.caminho.file_name()?.to_os_string();
        nome.push(format!(".alert-{}.json", agora()));
        let destino = self.caminho.with_file_name(nome);
        let corpo = serde_json::json!({
            "trusted_state": self.confiado.as_ref().map(|c| &c.nota),
            "trusted_key": self.confiado.as_ref().map(|c| c.chave.texto()),
            "server_answer": resposta,
        });
        heraclitus_core::ficheiros::trocar(&destino, corpo.to_string().as_bytes())
            .map_err(|e| tracing::error!(error = %e, "a prova do alarme não ficou guardada"))
            .ok()
            .map(|()| destino)
    }

    /// Uma volta completa.
    pub async fn volta(&mut self, cliente: &mut Client) -> Volta {
        let de = self.tamanho();
        let resposta = match &self.testemunhas {
            Some(_) => cliente.witnessed_state(de).await,
            None => cliente.signed_state(de).await,
        };
        match resposta {
            Ok(r) => self.receber(&r),
            Err(e) => Volta::SemResposta(recusa(&e)),
        }
    }

    /// Confere as testemunhas de um estado. `Some` é estarem lá, mas há demasiado
    /// tempo.
    fn testemunhado(&self, novo: &Confiado) -> Result<Option<String>, Erro> {
        let Some(v) = &self.testemunhas else {
            return Ok(None);
        };
        let mut horas: Vec<u64> = v
            .quem
            .conferir(&novo.nota)?
            .into_iter()
            .map(|t| t.hora)
            .collect();
        horas.sort_unstable_by(|a, b| b.cmp(a));
        // A hora a que já tinham assinado as que bastam.
        let ha = agora().saturating_sub(horas[v.quem.minimo() - 1]);
        Ok((ha > v.max_idade).then(|| {
            format!("o último estado com testemunhas que o servidor mostra tem {ha} segundos")
        }))
    }

    /// O que fazer com uma resposta do servidor.
    pub fn receber(&mut self, resposta: &str) -> Volta {
        let de = self.tamanho();
        let novo = avancar(&self.chave, self.confiado.as_ref(), resposta);
        match novo.and_then(|n| Ok((self.testemunhado(&n)?, n))) {
            // Continua o que se conhece, mas já não é de agora: pode haver outro mais
            // novo que não nos mostram.
            Ok((Some(m), _)) => Volta::SemResposta(m),
            Ok((None, novo)) => {
                // Frescura: a hora assinada tem de ser de agora. Sem isto
                // uma resposta antiga repetida congela o histórico. Com testemunhas
                // quem diz as horas são elas, e já se viram em cima.
                let velho = match self.testemunhas {
                    Some(_) => Ok(()),
                    None => fresco(&novo.estado.hora, agora(), self.idade_maxima_secs),
                };
                if let Err(motivo) = velho {
                    return Volta::Alarme(Alarme {
                        tipo: "stale_state",
                        motivo,
                        prova: self.guardar_prova(resposta),
                    });
                }
                let para = novo.estado.tamanho;
                let primeira = self.confiado.is_none();
                if let Err(e) = self.guardar(novo) {
                    return Volta::SemResposta(format!(
                        "o estado novo confere, mas não ficou guardado: {e}"
                    ));
                }
                if primeira {
                    Volta::Primeira { tamanho: para }
                } else {
                    Volta::Certo { de, para }
                }
            }
            Err(e) => Volta::Alarme(Alarme {
                tipo: tipo(&e),
                motivo: e.to_string(),
                prova: self.guardar_prova(resposta),
            }),
        }
    }
}

fn tipo(e: &Erro) -> &'static str {
    match e {
        Erro::Encolheu { .. } => "history_shrunk",
        Erro::Reescrito { .. } => "history_rewritten",
        Erro::Formato(_) | Erro::Falso(_) => "invalid_answer",
    }
}

pub fn recusa(e: &tonic::Status) -> String {
    format!("{}: {}", e.code().description(), e.message())
}

/// Confere que um estado que outra pessoa recebeu está no histórico que este
/// servidor mostra. Se não estiver, o servidor mostrou histórias diferentes.
pub async fn comparar(
    cliente: &mut Client,
    nota: &str,
    chave: &ChavePublica,
) -> Result<Volta, String> {
    let deles = Confiado {
        estado: Estado::abrir(nota, chave).map_err(|e| e.to_string())?,
        chave: chave.clone(),
        nota: nota.into(),
    };
    let de = deles.estado.tamanho;
    let resposta = match cliente.signed_state(de).await {
        Ok(r) => r,
        Err(e) => return Ok(Volta::SemResposta(recusa(&e))),
    };
    Ok(match avancar(chave, Some(&deles), &resposta) {
        Ok(c) if fresco(&c.estado.hora, agora(), IDADE_MAXIMA_OMISSAO_SECS).is_err() => {
            Volta::Alarme(Alarme {
                tipo: "stale_state",
                motivo: fresco(&c.estado.hora, agora(), IDADE_MAXIMA_OMISSAO_SECS).unwrap_err(),
                prova: None,
            })
        }
        Ok(c) => Volta::Certo {
            de,
            para: c.estado.tamanho,
        },
        Err(e) => Volta::Alarme(Alarme {
            tipo: tipo(&e),
            motivo: e.to_string(),
            prova: None,
        }),
    })
}

/// A hora assinada é de agora (dentro da idade máxima e do skew futuro)?
fn fresco(hora: &str, agora_secs: u64, idade_maxima_secs: u64) -> Result<(), String> {
    let Some(assinado) = ler_iso_utc(hora) else {
        return Err(format!(
            "o estado não traz uma hora assinada legível ({hora:?}); sem hora não há frescura"
        ));
    };
    if assinado > agora_secs.saturating_add(idade_maxima_secs) {
        return Err(format!(
            "a hora assinada do estado ({hora}) está no futuro face a este relógio"
        ));
    }
    if agora_secs.saturating_sub(assinado) > idade_maxima_secs {
        return Err(format!(
            "o estado assinado é de {hora}, há mais de {idade_maxima_secs}s — \
             resposta antiga repetida congela o histórico"
        ));
    }
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SS(.mmm)?Z` -> segundos Unix. O formato é o que o
/// servidor assina (`iso_ms_utc`); qualquer outra coisa é recusada em vez
/// de adivinhada.
fn ler_iso_utc(texto: &str) -> Option<u64> {
    let b = texto.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let numero = |de: usize, ate: usize| -> Option<i64> { texto.get(de..ate)?.parse().ok() };
    let (ano, mes, dia) = (numero(0, 4)?, numero(5, 7)?, numero(8, 10)?);
    let (h, m, s) = (numero(11, 13)?, numero(14, 16)?, numero(17, 19)?);
    if !(1..=12).contains(&mes) || !(1..=31).contains(&dia) || h > 23 || m > 59 || s > 60 {
        return None;
    }
    // Dias desde a época (algoritmo civil de Hinnant).
    let a = if mes <= 2 { ano - 1 } else { ano };
    let era = a.div_euclid(400);
    let yoe = a.rem_euclid(400);
    let mp = (mes + 9).rem_euclid(12);
    let doy = (153 * mp + 2) / 5 + dia - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let dias = era * 146_097 + doe - 719_468;
    let secs = dias * 86_400 + h * 3_600 + m * 60 + s;
    u64::try_from(secs).ok()
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn hora_assinada_velha_ou_futura_nao_e_fresca() {
        // Auditoria 2027-01-01: TOFU sem frescura — servidor congela o
        // histórico repetindo uma resposta antiga assinada.
        let agora = ler_iso_utc("2027-01-01T12:00:00.000Z").unwrap();
        assert!(fresco("2027-01-01T12:00:00.000Z", agora, 300).is_ok());
        assert!(fresco("2027-01-01T11:56:00Z", agora, 300).is_ok());
        assert!(fresco("2026-12-31T12:00:00Z", agora, 300).is_err(), "velha");
        assert!(
            fresco("2027-01-02T12:00:00Z", agora, 300).is_err(),
            "futura"
        );
        assert!(fresco("", agora, 300).is_err(), "sem hora");
        assert!(fresco("ontem", agora, 300).is_err(), "ilegível");
        assert_eq!(ler_iso_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(ler_iso_utc("2026-01-01T00:00:00Z"), Some(1_767_225_600));
    }
}
