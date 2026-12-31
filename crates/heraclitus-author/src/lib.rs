//! Assinar o que se envia ao HeraclitusDB, e cuidar da chave com que se assina.
//!
//! Uma aplicação em Rust chama [`assinar`] sobre o pedido e envia-o com
//! `Client::append_request`. As outras usam o programa `heraclitus-author`, ou fazem as
//! contas de `docs/md/FORMATO_DAS_PROVAS.md`, secção 7. O desenho das chaves está em
//! `docs/md/ASSINATURA_DE_AUTORIA.md`.

use heraclitus_core::data::{ler_iso, Fuso};
use heraclitus_core::EventId;
use heraclitus_crypto::assinatura::{abrir_ficheiro, criar_ficheiro, ChaveComNome, Papel, Publica};
use heraclitus_crypto::autoria::{validar_nome, Autoria, Envio};
use heraclitus_proto::v1::{AppendRequest, AuthorSignature};
use std::path::{Path, PathBuf};

pub use heraclitus_crypto::autoria::{Acto, Declaracao};

pub fn agora_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Uma data para assinar, em milissegundos desde 1970. Tem de trazer o fuso: sem ele
/// quem decidia era o servidor, e o que se assinou deixava de ser o que se grava.
pub fn data(campo: &str, texto: &str) -> Result<Option<u64>, String> {
    if texto.is_empty() {
        return Ok(None);
    }
    if let Ok(ms) = texto.parse() {
        return Ok(Some(ms));
    }
    let d = ler_iso(texto).ok_or_else(|| format!("{campo}: '{texto}' não é uma data"))?;
    let ms = d.inicio(Fuso::UTC);
    if ms != d.inicio(Fuso(60)) {
        return Err(format!(
            "{campo}: '{texto}' não diz em que fuso está; escreva-o, como em 2026-03-10T14:30-03:00"
        ));
    }
    u64::try_from(ms)
        .map(Some)
        .map_err(|_| format!("{campo}: não se guardam datas anteriores a 1970"))
}

/// Assina um pedido de gravação para `base`, o nome que vem na chave pública dela.
///
/// O pedido fica com as datas em milissegundos e, se não a tinha, com uma chave de
/// idempotência nova: ambas fazem parte do que se assina.
pub fn assinar(
    pedido: &mut AppendRequest,
    chave: &ChaveComNome,
    base: &str,
    hora: u64,
) -> Result<(), String> {
    let (de, ate) = (
        data("valid_from", &pedido.valid_from)?,
        data("valid_to", &pedido.valid_to)?,
    );
    let em_texto = |d: Option<u64>| d.map(|d| d.to_string()).unwrap_or_default();
    (pedido.valid_from, pedido.valid_to) = (em_texto(de), em_texto(ate));
    if pedido.idempotency_key.is_empty() {
        pedido.idempotency_key = ulid::Ulid::new().to_string();
    }
    let pais = pedido
        .parents
        .iter()
        .map(|p| {
            p.parse::<EventId>()
                .map(|id| id.0.to_bytes())
                .map_err(|_| format!("parents: '{p}' não é um identificador de evento"))
        })
        .collect::<Result<_, _>>()?;
    let envio = Envio {
        agente: &pedido.agent_id,
        sessao: &pedido.session_id,
        tipo: match &*pedido.kind {
            "" => "Observation",
            t => t,
        },
        conteudo: &pedido.content,
        vetor: (!(pedido.hyp.is_empty() && pedido.sph.is_empty() && pedido.euc.is_empty()))
            .then_some([&pedido.hyp, &pedido.sph, &pedido.euc]),
        atributos: pedido
            .attrs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
        pais,
        valido_de: de,
        valido_ate: ate,
    };
    let a = Autoria::assinar(chave, base, &pedido.idempotency_key, &envio, hora)
        .map_err(|e| e.to_string())?;
    pedido.author = Some(AuthorSignature {
        name: a.autor,
        signed_at_ms: a.hora,
        signature: a.assinatura.to_vec(),
    });
    Ok(())
}

/// Onde fica a parte pública da chave em `ficheiro`, com o nome.
fn ficheiro_publico(ficheiro: &Path) -> PathBuf {
    let mut p = ficheiro.as_os_str().to_os_string();
    p.push(".pub");
    p.into()
}

fn em(p: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", p.display())
}

/// Cria a chave privada em `ficheiro` e a pública em `ficheiro.pub`.
pub fn criar_chave(ficheiro: &Path, nome: &str) -> Result<ChaveComNome, String> {
    validar_nome(nome).map_err(|e| e.to_string())?;
    let publico = ficheiro_publico(ficheiro);
    if publico.exists() {
        return Err(format!("{} já existe", publico.display()));
    }
    let k = criar_ficheiro(ficheiro).map_err(em(ficheiro))?;
    let k = ChaveComNome::nova(nome, Papel::Nota, k).map_err(em(ficheiro))?;
    heraclitus_core::ficheiros::trocar(&publico, format!("{}\n", k.publica()).as_bytes())
        .map_err(em(&publico))?;
    Ok(k)
}

/// Abre uma chave criada por [`criar_chave`].
pub fn abrir_chave(ficheiro: &Path) -> Result<ChaveComNome, String> {
    let publico = ficheiro_publico(ficheiro);
    let texto = std::fs::read_to_string(&publico).map_err(em(&publico))?;
    let publica = Publica::ler(&texto, Papel::Nota).map_err(em(&publico))?;
    let k = abrir_ficheiro(ficheiro).map_err(em(ficheiro))?;
    let k = ChaveComNome::nova(publica.nome(), Papel::Nota, k).map_err(em(ficheiro))?;
    if *k.publica() != publica {
        return Err(format!(
            "{} não é a parte pública de {}",
            publico.display(),
            ficheiro.display()
        ));
    }
    Ok(k)
}

/// O nome da base: ele próprio, ou a chave pública dela.
pub fn nome_da_base(texto: &str) -> Result<String, String> {
    let t = texto.trim();
    if t.contains('+') {
        return Publica::ler(t, Papel::Nota)
            .map(|k| k.nome().to_string())
            .map_err(|e| e.to_string());
    }
    if t.is_empty() || t.contains(char::is_whitespace) {
        return Err("o nome da base não pode ter espaços".into());
    }
    Ok(t.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uma_data_sem_fuso_nao_se_assina() {
        assert_eq!(data("x", "").unwrap(), None);
        assert_eq!(data("x", "1773100800000").unwrap(), Some(1_773_100_800_000));
        assert_eq!(
            data("x", "2026-03-10T00:00:00Z").unwrap(),
            Some(1_773_100_800_000)
        );
        assert_eq!(
            data("x", "2026-03-10-03:00").unwrap(),
            Some(1_773_100_800_000 + 3 * 3_600_000)
        );
        assert!(data("x", "2026-03-10").unwrap_err().contains("fuso"));
        assert!(data("x", "1950-01-01Z").unwrap_err().contains("1970"));
        assert!(data("x", "ontem").is_err());
    }

    #[test]
    fn a_chave_volta_com_o_nome_que_tinha() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a.key"), d.path().join("b.key"));
        let k = criar_chave(&a, "maria.silva").unwrap();
        assert_eq!(abrir_chave(&a).unwrap().publica(), k.publica());
        assert!(criar_chave(&a, "maria.silva").is_err());
        assert!(criar_chave(&b, "maria silva").is_err());
        criar_chave(&b, "maria.silva").unwrap();
        std::fs::copy(ficheiro_publico(&a), ficheiro_publico(&b)).unwrap();
        assert!(abrir_chave(&b).is_err());
    }

    #[test]
    fn a_base_pelo_nome_ou_pela_chave() {
        let d = tempfile::tempdir().unwrap();
        let k = criar_chave(&d.path().join("k"), "heraclitusdb/0a").unwrap();
        let texto = format!("{}\n", k.publica());
        assert_eq!(nome_da_base(&texto).unwrap(), "heraclitusdb/0a");
        assert_eq!(
            nome_da_base("orgao/processos\n").unwrap(),
            "orgao/processos"
        );
        assert!(nome_da_base("a b").is_err() && nome_da_base("a+b+c").is_err());
    }
}
