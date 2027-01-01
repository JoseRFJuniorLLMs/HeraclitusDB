//! A testemunha.
//!
//! Outra instituição corre este programa. Ele nunca vê um registo: recebe só
//! quantos há e a raiz da árvore, confere que o histórico de agora continua o
//! último que viu, e assina que o viu. Quem exigir essa assinatura numa prova sabe
//! que ninguém lhe está a mostrar um histórico feito de propósito para si: a
//! testemunha não assina dois que se contradigam.
//!
//! O protocolo é o [tlog-witness](https://c2sp.org/tlog-witness), portanto outra
//! testemunha que o fale também serve.

pub mod coleta;
pub mod http;

use heraclitus_core::ficheiros::trocar;
use heraclitus_crypto::assinatura::{self, ChaveComNome, Papel};
use heraclitus_proof::arvore::{raiz_vazia, verificar_consistencia, Hash};
use heraclitus_proof::nota::{seguir_troca, so_de};
use heraclitus_proof::{hex, ChaveDeTestemunha, ChavePublica, Erro, Estado};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMATO: &str = "heraclitusdb/witness-log/v1";
/// Contradições guardadas por base. Chegam para o provar, e ninguém enche o disco.
const MAX_ALERTAS: usize = 50;

pub fn agora() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH);
    d.map_or(0, |d| d.as_secs())
}

/// Uma base que se testemunha.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoDisco {
    format: String,
    /// A chave em vigor, já com as trocas seguidas.
    key: String,
    /// O último estado visto, com a assinatura da base e a nossa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

/// Porque é que um pedido não teve assinatura.
#[derive(Debug, PartialEq, Eq)]
pub enum Recusa {
    /// Não se consegue ler.
    Ilegivel(String),
    /// A base não é das que se testemunham.
    Desconhecida,
    /// Não vem assinado pela chave da base.
    NaoAssinado(String),
    /// A prova parte de outro estado: o último que se viu tem este tamanho.
    OutroTamanho(u64),
    /// O histórico não continua o que se viu.
    NaoContinua(String),
    /// Problema nosso.
    Avaria(String),
}

impl std::fmt::Display for Recusa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ilegivel(m) | Self::NaoAssinado(m) | Self::NaoContinua(m) => f.write_str(m),
            Self::Desconhecida => f.write_str("esta testemunha não conhece essa base"),
            Self::OutroTamanho(n) => write!(f, "o último estado visto tem {n} registros"),
            Self::Avaria(m) => write!(f, "avaria da testemunha: {m}"),
        }
    }
}

impl From<std::io::Error> for Recusa {
    fn from(e: std::io::Error) -> Self {
        Self::Avaria(e.to_string())
    }
}

/// O que se sabe de uma base, para mostrar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vista {
    pub origem: String,
    pub chave: String,
    /// Tamanho e hora do último estado assinado.
    pub ultimo: Option<(u64, u64)>,
}

/// SHA-256 da origem, em hexadecimal: o nome dos ficheiros e dos endereços.
pub fn resumo_da_origem(origem: &str) -> String {
    hex(&Sha256::digest(origem))
}

pub struct Testemunha {
    dir: PathBuf,
    chave: ChaveComNome,
    publica: ChaveDeTestemunha,
    /// Conferir e gravar é um só passo: dois pedidos ao mesmo tempo podiam deixar
    /// guardado o mais pequeno.
    vez: Mutex<()>,
    _trava: Option<std::fs::File>,
}

fn mau(m: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, m.into())
}

impl Testemunha {
    /// Cria a chave da testemunha em `dir`.
    pub fn criar(dir: &Path, nome: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir.join("logs"))?;
        if dir.join("witness.pub").exists() {
            return Err(mau(format!("{} já é de uma testemunha", dir.display())));
        }
        let quem = assinatura::criar_ficheiro(&dir.join("witness.key"))?;
        let chave = ChaveComNome::nova(nome, Papel::Testemunha, quem)?;
        trocar(
            &dir.join("witness.pub"),
            format!("{}\n", chave.publica()).as_bytes(),
        )?;
        Self::com(dir, chave, None)
    }

    pub fn abrir(dir: &Path) -> std::io::Result<Self> {
        let publica = dir.join("witness.pub");
        let texto = std::fs::read_to_string(&publica).map_err(|e| {
            mau(format!(
                "{}: {e}. Crie a testemunha com `heraclitus-witness init`",
                publica.display()
            ))
        })?;
        let esperada = ChaveDeTestemunha::ler(&texto).map_err(|e| mau(e.to_string()))?;
        let quem = assinatura::abrir_ficheiro(&dir.join("witness.key"))?;
        let chave = ChaveComNome::nova(esperada.nome(), Papel::Testemunha, quem)?;
        if chave.publica().to_string() != esperada.texto() {
            return Err(mau("witness.key e witness.pub não são da mesma testemunha"));
        }
        Self::com(dir, chave, None)
    }

    /// Como [`Testemunha::abrir`], para responder a pedidos: só um processo de cada
    /// vez, senão cada um guardava o seu último estado.
    pub fn servir(dir: &Path) -> std::io::Result<Self> {
        let trava = std::fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(".lock"))?;
        trava.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => mau(format!(
                "{} já está a ser usado por outra testemunha a correr",
                dir.display()
            )),
            std::fs::TryLockError::Error(e) => e,
        })?;
        let t = Self::abrir(dir)?;
        Self::com(dir, t.chave, Some(trava))
    }

    fn com(dir: &Path, chave: ChaveComNome, trava: Option<std::fs::File>) -> std::io::Result<Self> {
        Ok(Self {
            dir: dir.into(),
            publica: ChaveDeTestemunha::ler(&chave.publica().to_string())
                .map_err(|e| mau(e.to_string()))?,
            chave,
            vez: Mutex::new(()),
            _trava: trava,
        })
    }

    pub fn publica(&self) -> String {
        self.publica.texto()
    }

    fn ficheiro(&self, origem: &str) -> PathBuf {
        let nome = format!("{}.json", resumo_da_origem(origem));
        self.dir.join("logs").join(nome)
    }

    fn a_vez(&self) -> MutexGuard<'_, ()> {
        self.vez.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Passa a testemunhar a base desta chave. A chave tem de ter vindo do dono da
    /// base, por um canal em que se confie.
    pub fn confiar(&self, chave: &ChavePublica) -> std::io::Result<()> {
        let caminho = self.ficheiro(&chave.nome);
        if caminho.exists() {
            return Err(mau(format!(
                "{} já é testemunhada; a troca de chave de uma base segue-se sozinha",
                chave.nome
            )));
        }
        let d = NoDisco {
            format: FORMATO.into(),
            key: chave.texto(),
            state: None,
        };
        trocar(&caminho, &serde_json::to_vec_pretty(&d)?)
    }

    fn ler(&self, caminho: &Path) -> Result<Option<(NoDisco, ChavePublica)>, Recusa> {
        let b = match std::fs::read(caminho) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let avaria = |m: String| Recusa::Avaria(format!("{}: {m}", caminho.display()));
        let d: NoDisco = serde_json::from_slice(&b).map_err(|e| avaria(e.to_string()))?;
        if d.format != FORMATO {
            return Err(avaria(format!("formato desconhecido: {}", d.format)));
        }
        let chave = ChavePublica::ler(&d.key).map_err(|e| avaria(e.to_string()))?;
        Ok(Some((d, chave)))
    }

    /// O último estado guardado. Só serve com a nossa assinatura: um ficheiro
    /// estragado não pode passar por "nunca vi esta base".
    fn ultimo(&self, d: &NoDisco) -> Result<Option<(Estado, u64)>, Recusa> {
        let Some(nota) = &d.state else {
            return Ok(None);
        };
        let ler = || -> Result<_, Erro> {
            let (texto, linhas) = nota
                .rsplit_once("\n\n")
                .ok_or_else(|| Erro::Formato("nota sem assinaturas".into()))?;
            let texto = format!("{texto}\n");
            let t = self
                .publica
                .procurar(&texto, linhas)?
                .ok_or_else(|| Erro::Falso("não tem a nossa assinatura".into()))?;
            Ok((Estado::ler(&texto)?, t.hora))
        };
        ler()
            .map(Some)
            .map_err(|e| Recusa::Avaria(format!("último estado guardado: {e}")))
    }

    /// `add-checkpoint`: confere que o estado continua o último e assina-o.
    pub fn testemunhar(&self, pedido: &str) -> Result<String, Recusa> {
        let (antigo, prova, nota) = ler_pedido(pedido)?;
        let origem = nota.lines().next().unwrap_or_default();
        let caminho = self.ficheiro(origem);
        let _vez = self.a_vez();
        let Some((mut d, chave)) = self.ler(&caminho)? else {
            return Err(Recusa::Desconhecida);
        };
        let novo = Estado::abrir(nota, &chave).map_err(|e| match e {
            Erro::Formato(m) => Recusa::Ilegivel(m),
            e => Recusa::NaoAssinado(e.to_string()),
        })?;
        if antigo > novo.tamanho {
            return Err(Recusa::Ilegivel(format!(
                "a prova parte de {antigo} registros, e o estado tem {}",
                novo.tamanho
            )));
        }
        let (raiz, base) = match self.ultimo(&d)? {
            Some((u, _)) if u.tamanho != antigo => return Err(Recusa::OutroTamanho(u.tamanho)),
            Some((u, _)) => (u.raiz, Some(u.base_lsn)),
            None if antigo != 0 => return Err(Recusa::OutroTamanho(0)),
            None => (raiz_vazia(), None),
        };
        let continua = verificar_consistencia(antigo, novo.tamanho, &raiz, &novo.raiz, &prova)
            && base.is_none_or(|b| b == novo.base_lsn);
        if !continua {
            // O mesmo tamanho com outra raiz contradiz-se sozinho. Fora disso a
            // culpa pode ser de quem mandou uma prova qualquer.
            if antigo == novo.tamanho {
                self.guardar_contradicao(origem, &d, nota);
            }
            return Err(Recusa::NaoContinua(format!(
                "este estado, com {} registros, não continua o último que se viu, com {antigo}",
                novo.tamanho
            )));
        }
        let nota = so_de(nota, &chave).map_err(|e| Recusa::Avaria(e.to_string()))?;
        let texto = &nota[..nota.rfind("\n\n").map_or(nota.len(), |i| i + 1)];
        let linha = self.chave.testemunhar(texto, agora())?;
        d.state = Some(format!("{nota}{linha}"));
        let corpo = serde_json::to_vec_pretty(&d).map_err(std::io::Error::from)?;
        trocar(&caminho, &corpo)?;
        Ok(linha)
    }

    fn guardar_contradicao(&self, origem: &str, d: &NoDisco, nota: &str) {
        let pasta = self.dir.join("alerts").join(resumo_da_origem(origem));
        let guardar = || -> std::io::Result<PathBuf> {
            std::fs::create_dir_all(&pasta)?;
            let n = std::fs::read_dir(&pasta)?.count();
            if n >= MAX_ALERTAS {
                return Err(mau("já há contradições guardadas que cheguem"));
            }
            let destino = pasta.join(format!("{}-{n}.json", agora()));
            let corpo = serde_json::json!({"key": d.key, "seen": d.state, "received": nota});
            trocar(&destino, corpo.to_string().as_bytes())?;
            Ok(destino)
        };
        match guardar() {
            Ok(f) => tracing::error!(
                base = origem, prova = %f.display(),
                "ALARME: a base assinou dois estados com o mesmo tamanho e conteúdos diferentes"
            ),
            Err(e) => tracing::error!(
                base = origem, error = %e,
                "ALARME: a base assinou dois estados que se contradizem; a prova não ficou guardada"
            ),
        }
    }

    /// Segue uma troca de chave da base, assinada pela que se conhece e pela nova.
    pub fn trocar_chave(&self, nota: &str) -> Result<(), Recusa> {
        // cabeçalho, chave antiga, chave nova
        let antiga = nota.lines().nth(1).unwrap_or_default();
        let antiga = ChavePublica::ler(antiga).map_err(|e| Recusa::Ilegivel(e.to_string()))?;
        let caminho = self.ficheiro(&antiga.nome);
        let _vez = self.a_vez();
        let Some((mut d, atual)) = self.ler(&caminho)? else {
            return Err(Recusa::Desconhecida);
        };
        if antiga != atual {
            // Já se passou por ela, ou falta outra pelo meio.
            return Err(Recusa::NaoAssinado(
                "a troca não parte da chave que se conhece".into(),
            ));
        }
        d.key = seguir_troca(nota, &atual)
            .map_err(|e| Recusa::NaoAssinado(e.to_string()))?
            .texto();
        let corpo = serde_json::to_vec_pretty(&d).map_err(std::io::Error::from)?;
        trocar(&caminho, &corpo)?;
        tracing::warn!(base = %atual.nome, chave = %d.key, "a base trocou de chave");
        Ok(())
    }

    /// O último estado assinado da base com este resumo de origem.
    pub fn estado(&self, resumo: &str) -> Result<Option<String>, Recusa> {
        if resumo.len() != 64 || !resumo.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let caminho = self.dir.join("logs").join(format!("{resumo}.json"));
        Ok(self.ler(&caminho)?.and_then(|(d, _)| d.state))
    }

    /// As bases que se testemunham.
    pub fn bases(&self) -> Result<Vec<Vista>, Recusa> {
        let mut v = Vec::new();
        for f in std::fs::read_dir(self.dir.join("logs"))? {
            let f = f?.path();
            if f.extension().is_none_or(|e| e != "json") {
                continue;
            }
            if let Some((d, chave)) = self.ler(&f)? {
                v.push(Vista {
                    origem: chave.nome.clone(),
                    chave: d.key.clone(),
                    ultimo: self.ultimo(&d)?.map(|(e, hora)| (e.tamanho, hora)),
                });
            }
        }
        v.sort_by(|a, b| a.origem.cmp(&b.origem));
        Ok(v)
    }
}

/// `old N`, as linhas da prova, uma linha vazia e a nota.
fn ler_pedido(pedido: &str) -> Result<(u64, Vec<Hash>, &str), Recusa> {
    let ilegivel = |m: &str| Recusa::Ilegivel(format!("pedido inválido: {m}"));
    let (cabeca, nota) = pedido
        .split_once("\n\n")
        .ok_or_else(|| ilegivel("falta a linha vazia antes do estado"))?;
    let mut linhas = cabeca.lines();
    let antigo = linhas
        .next()
        .and_then(|l| l.strip_prefix("old "))
        .and_then(|n| n.parse::<u64>().ok().filter(|v| v.to_string() == n))
        .ok_or_else(|| ilegivel("a primeira linha não é `old N`"))?;
    let prova = linhas
        .map(|l| de_base64(l).ok_or_else(|| ilegivel("um nó da prova não é um resumo em base64")))
        .collect::<Result<Vec<_>, _>>()?;
    if prova.len() > 63 {
        return Err(ilegivel("prova grande demais"));
    }
    Ok((antigo, prova, nota))
}

fn de_base64(s: &str) -> Option<Hash> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s).ok()?.try_into().ok()
}

/// O corpo de um `add-checkpoint`.
pub fn escrever_pedido(antigo: u64, prova: &[Vec<u8>], nota: &str) -> String {
    let mut s = format!("old {antigo}\n");
    for p in prova {
        s.push_str(&assinatura::base64(p));
        s.push('\n');
    }
    s + "\n" + nota
}
