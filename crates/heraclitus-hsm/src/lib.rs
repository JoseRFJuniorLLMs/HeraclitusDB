//! Chaves Ed25519 num HSM, por PKCS#11.
//!
//! A chave nasce no equipamento, marcada como não exportável, e as assinaturas
//! fazem-se lá. Quem copiar o disco do servidor não fica com ela.
//!
//! O que isto não impede: quem mandar no servidor enquanto ele corre pode pedir
//! assinaturas ao HSM. Para isso servem as testemunhas.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use heraclitus_crypto::assinatura::{Assinante, Cofre};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use zeroize::Zeroizing;

/// 1.3.101.112 (Ed25519), em DER.
const OID_ED25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
/// 1.2.840.10045.3.1.7 (P-256), em DER.
const OID_P256: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const PREFIXO: &str = "pkcs11:id=";

fn erro(m: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("HSM: {m}"))
}

/// O nome do erro, que é o que se procura no manual do fabricante, e não o
/// parágrafo da norma.
fn nome(e: &Error) -> String {
    match e {
        Error::Pkcs11(rv, funcao) => format!("C_{funcao:?}: {rv:?}"),
        e => e.to_string(),
    }
}

fn dele(e: Error) -> io::Error {
    erro(nome(&e))
}

/// Como chegar ao equipamento.
#[derive(Clone)]
pub struct Acesso {
    /// A biblioteca PKCS#11 do fabricante.
    pub modulo: PathBuf,
    /// A etiqueta do token, ou o número de série.
    pub token: String,
    pub pin: Zeroizing<String>,
}

impl std::fmt::Debug for Acesso {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Acesso({}, {})", self.modulo.display(), self.token)
    }
}

impl Acesso {
    /// Com o PIN num ficheiro, que só quem corre o servidor deve poder ler.
    pub fn com_pin_em(modulo: &Path, token: &str, pin: &Path) -> io::Result<Self> {
        let texto = std::fs::read_to_string(pin)
            .map(Zeroizing::new)
            .map_err(|e| erro(format!("{}: {e}", pin.display())))?;
        let pin = Zeroizing::new(texto.trim_end_matches(['\r', '\n']).to_string());
        if pin.is_empty() {
            return Err(erro("o ficheiro do PIN está vazio"));
        }
        Ok(Self {
            modulo: modulo.into(),
            token: token.into(),
            pin,
        })
    }
}

/// Um módulo só se inicia uma vez por processo, haja quantos tokens houver.
fn modulo(caminho: &Path) -> io::Result<Pkcs11> {
    static ABERTOS: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();
    let mut abertos = ABERTOS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(m) = abertos.get(caminho) {
        return Ok(m.clone());
    }
    let no_modulo = |e: Error| erro(format!("{}: {}", caminho.display(), nome(&e)));
    let m = Pkcs11::new(caminho).map_err(no_modulo)?;
    match m.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(e) => return Err(no_modulo(e)),
    }
    abertos.insert(caminho.into(), m.clone());
    Ok(m)
}

struct Aberta {
    sessao: Session,
    /// As chaves já achadas nesta sessão, por identificador.
    achadas: HashMap<Vec<u8>, ObjectHandle>,
}

struct Dentro {
    acesso: Acesso,
    aberta: Mutex<Estado>,
}

enum Estado {
    Fechada,
    Aberta(Box<Aberta>),
    /// O PIN foi recusado. Insistir bloqueava o token.
    PinRecusado,
}

/// Um token de um HSM.
#[derive(Clone)]
pub struct Hsm(Arc<Dentro>);

/// Erros de uma ligação que se perdeu: vale a pena abrir outra.
fn perdeu_se(e: &Error) -> bool {
    use RvError::*;
    matches!(
        e,
        Error::Pkcs11(
            SessionHandleInvalid
                | SessionClosed
                | DeviceRemoved
                | DeviceError
                | TokenNotPresent
                | UserNotLoggedIn
                | ObjectHandleInvalid
                | KeyHandleInvalid
                | FunctionFailed
                | GeneralError,
            _
        )
    )
}

impl Hsm {
    /// Liga e entra. Um erro de configuração vê-se aqui, e não na primeira
    /// assinatura.
    pub fn abrir(acesso: Acesso) -> io::Result<Self> {
        let h = Self(Arc::new(Dentro {
            acesso,
            aberta: Mutex::new(Estado::Fechada),
        }));
        h.com_sessao(|_| Ok(()))?;
        Ok(h)
    }

    fn estado(&self) -> MutexGuard<'_, Estado> {
        self.0.aberta.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn token(&self, m: &Pkcs11) -> io::Result<Slot> {
        let quer = &self.0.acesso.token;
        let mut vistos = Vec::new();
        let mut certos = Vec::new();
        for s in m.get_slots_with_initialized_token().map_err(dele)? {
            // Um leitor avariado não esconde os outros.
            let Ok(i) = m.get_token_info(s) else { continue };
            if i.label() == quer || i.serial_number() == quer {
                certos.push(s);
            }
            vistos.push(format!("{} (série {})", i.label(), i.serial_number()));
        }
        match certos[..] {
            [s] => Ok(s),
            [] => Err(erro(format!(
                "não há nenhum token '{quer}'; há: {}",
                if vistos.is_empty() {
                    "nenhum".into()
                } else {
                    vistos.join(", ")
                }
            ))),
            _ => Err(erro(format!(
                "há mais do que um token '{quer}'; indique o número de série: {}",
                vistos.join(", ")
            ))),
        }
    }

    fn ligar(&self) -> io::Result<Result<Aberta, Estado>> {
        let m = modulo(&self.0.acesso.modulo)?;
        let slot = self.token(&m)?;
        let sessao = m.open_rw_session(slot).map_err(dele)?;
        let pin = AuthPin::from(self.0.acesso.pin.as_str());
        match sessao.login(UserType::User, Some(&pin)) {
            Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(Error::Pkcs11(
                RvError::PinIncorrect
                | RvError::PinInvalid
                | RvError::PinLenRange
                | RvError::PinExpired
                | RvError::PinLocked,
                _,
            )) => return Ok(Err(Estado::PinRecusado)),
            Err(e) => return Err(dele(e)),
        }
        Ok(Ok(Aberta {
            sessao,
            achadas: HashMap::new(),
        }))
    }

    /// Faz `f` numa sessão aberta. Se a ligação se perdeu entretanto, abre outra e
    /// tenta mais uma vez: assinar duas vezes a mesma coisa não faz mal.
    fn com_sessao<T>(&self, f: impl Fn(&mut Aberta) -> Result<T, Falha>) -> io::Result<T> {
        let mut estado = self.estado();
        for ultima in [false, true] {
            if let Estado::Fechada = &*estado {
                *estado = match self.ligar()? {
                    Ok(a) => Estado::Aberta(Box::new(a)),
                    Err(e) => e,
                };
            }
            let Estado::Aberta(a) = &mut *estado else {
                return Err(erro(
                    "o PIN foi recusado; não se volta a tentar, para não bloquear o token. \
                     Corrija-o e reinicie",
                ));
            };
            match f(a) {
                Ok(v) => return Ok(v),
                Err(Falha::Nossa(m)) => return Err(erro(m)),
                Err(Falha::Dele(e)) => {
                    let outra_vez = perdeu_se(&e);
                    if outra_vez {
                        *estado = Estado::Fechada;
                    }
                    if ultima || !outra_vez {
                        return Err(dele(e));
                    }
                    tracing::warn!(error = %nome(&e), "a ligação ao HSM perdeu-se; abre-se outra");
                }
            }
        }
        unreachable!("a segunda volta devolve sempre")
    }
}

enum Falha {
    Dele(Error),
    Nossa(String),
}

impl From<Error> for Falha {
    fn from(e: Error) -> Self {
        Self::Dele(e)
    }
}

impl Aberta {
    /// A chave privada com este identificador, que tem de ser uma só.
    fn privada(&mut self, id: &[u8]) -> Result<ObjectHandle, Falha> {
        if let Some(k) = self.achadas.get(id) {
            return Ok(*k);
        }
        let achadas = self.sessao.find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::EC_EDWARDS),
            Attribute::Id(id.to_vec()),
        ])?;
        match achadas[..] {
            [k] => {
                self.achadas.insert(id.to_vec(), k);
                Ok(k)
            }
            [] => Err(Falha::Nossa(format!(
                "a chave {} não está neste token",
                escapar(id)
            ))),
            _ => Err(Falha::Nossa(format!(
                "há mais do que uma chave {} neste token",
                escapar(id)
            ))),
        }
    }

    fn publica(&self, id: &[u8]) -> Result<[u8; 32], Falha> {
        let achadas = self.sessao.find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::EC_EDWARDS),
            Attribute::Id(id.to_vec()),
        ])?;
        let Some(k) = achadas.first() else {
            return Err(Falha::Nossa(format!(
                "a parte pública da chave {} não está neste token",
                escapar(id)
            )));
        };
        let v = self
            .sessao
            .get_attributes(*k, &[AttributeType::EcPoint])?
            .into_iter()
            .find_map(|a| match a {
                Attribute::EcPoint(p) => ponto(&p),
                _ => None,
            });
        v.ok_or_else(|| Falha::Nossa("a chave pública veio num formato desconhecido".into()))
    }

    fn assinar(&mut self, id: &[u8], mensagem: &[u8]) -> Result<[u8; 64], Falha> {
        let k = self.privada(id)?;
        let como = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        let s = self.sessao.sign(&como, k, mensagem)?;
        s.try_into()
            .map_err(|_| Falha::Nossa("a assinatura veio com um tamanho errado".into()))
    }
}

/// Uns equipamentos dão os 32 bytes, outros embrulham-nos num OCTET STRING.
fn ponto(p: &[u8]) -> Option<[u8; 32]> {
    match p {
        [0x04, 0x20, k @ ..] if k.len() == 32 => k.try_into().ok(),
        k => k.try_into().ok(),
    }
}

/// O identificador como na RFC 7512: `%01%ab...`.
fn escapar(id: &[u8]) -> String {
    id.iter().map(|b| format!("%{b:02x}")).collect()
}

fn ler_referencia(r: &str) -> Option<Vec<u8>> {
    let id = r.trim().strip_prefix(PREFIXO)?.split([';', '?']).next()?;
    let v: Option<Vec<u8>> = id
        .split('%')
        .skip(1)
        .map(|h| {
            (h.len() == 2)
                .then(|| u8::from_str_radix(h, 16).ok())
                .flatten()
        })
        .collect();
    v.filter(|v| !v.is_empty() && escapar(v) == id)
}

/// Uma chave P-256 que já estava no equipamento, posta lá por quem o gere, como a de
/// um certificado institucional.
pub struct P256 {
    hsm: Hsm,
    rotulo: String,
    publica: Vec<u8>,
}

impl P256 {
    /// O ponto público, em SEC1 não comprimido.
    pub fn publica(&self) -> &[u8] {
        &self.publica
    }

    /// ECDSA com SHA-256: `r || s`.
    pub fn assinar(&self, mensagem: &[u8]) -> io::Result<[u8; 64]> {
        let resumo = ring::digest::digest(&ring::digest::SHA256, mensagem);
        let s: [u8; 64] = self.hsm.com_sessao(|a| {
            let k = a.uma(ObjectClass::PRIVATE_KEY, &self.rotulo)?;
            let s = a.sessao.sign(&Mechanism::Ecdsa, k, resumo.as_ref())?;
            s.try_into()
                .map_err(|_| Falha::Nossa("a assinatura veio com um tamanho errado".into()))
        })?;
        let como = &ring::signature::ECDSA_P256_SHA256_FIXED;
        ring::signature::UnparsedPublicKey::new(como, &self.publica)
            .verify(mensagem, &s)
            .map_err(|_| erro("a assinatura não confere com a chave pública"))?;
        Ok(s)
    }
}

impl Aberta {
    /// O objecto P-256 com esta etiqueta, que tem de ser um só.
    fn uma(&self, classe: ObjectClass, rotulo: &str) -> Result<ObjectHandle, Falha> {
        let achadas = self.sessao.find_objects(&[
            Attribute::Class(classe),
            Attribute::KeyType(KeyType::EC),
            Attribute::EcParams(OID_P256.to_vec()),
            Attribute::Label(rotulo.as_bytes().to_vec()),
        ])?;
        match achadas[..] {
            [k] => Ok(k),
            _ => Err(Falha::Nossa(format!(
                "há {} chaves P-256 '{rotulo}' ({}) neste token, e tem de haver uma",
                achadas.len(),
                if classe == ObjectClass::PRIVATE_KEY {
                    "privadas"
                } else {
                    "públicas"
                }
            ))),
        }
    }
}

impl Hsm {
    /// Uma chave P-256 pela etiqueta.
    pub fn p256(&self, rotulo: &str) -> io::Result<P256> {
        let publica = self.com_sessao(|a| {
            let k = a.uma(ObjectClass::PUBLIC_KEY, rotulo)?;
            let v = a.sessao.get_attributes(k, &[AttributeType::EcPoint])?;
            v.into_iter()
                .find_map(|x| match x {
                    // Com ou sem o OCTET STRING à volta.
                    Attribute::EcPoint(p) => match &p[..] {
                        [0x04, 0x41, d @ ..] if d.len() == 65 => Some(d.to_vec()),
                        d if d.len() == 65 => Some(d.to_vec()),
                        _ => None,
                    },
                    _ => None,
                })
                .ok_or_else(|| Falha::Nossa("a chave pública veio num formato desconhecido".into()))
        })?;
        let k = P256 {
            hsm: self.clone(),
            rotulo: rotulo.into(),
            publica,
        };
        k.assinar(b"heraclitusdb: prova de que a chave assina")?;
        Ok(k)
    }
}

struct NoHsm {
    hsm: Hsm,
    id: Vec<u8>,
    publica: [u8; 32],
}

impl NoHsm {
    /// Assina e confere: uma avaria do equipamento não pode pôr uma assinatura má
    /// numa prova.
    fn assinar(&self, mensagem: &[u8]) -> io::Result<[u8; 64]> {
        let s = self.hsm.com_sessao(|a| a.assinar(&self.id, mensagem))?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, self.publica)
            .verify(mensagem, &s)
            .map_err(|_| erro("a assinatura não confere com a chave pública"))?;
        Ok(s)
    }
}

impl Assinante for NoHsm {
    fn publica(&self) -> [u8; 32] {
        self.publica
    }
    fn assinar(&self, mensagem: &[u8]) -> io::Result<[u8; 64]> {
        NoHsm::assinar(self, mensagem)
    }
}

impl Hsm {
    /// Muitos HSM mais antigos só fazem RSA e ECDSA: diz-se com clareza.
    fn exigir_ed25519(&self) -> io::Result<()> {
        let m = modulo(&self.0.acesso.modulo)?;
        let slot = self.token(&m)?;
        if m.get_mechanism_list(slot)
            .map_err(dele)?
            .contains(&MechanismType::EDDSA)
        {
            return Ok(());
        }
        Err(erro(
            "este equipamento não assina com Ed25519 (CKM_EDDSA), de que as provas precisam",
        ))
    }

    fn chave(&self, id: Vec<u8>) -> io::Result<Arc<dyn Assinante>> {
        self.exigir_ed25519()?;
        let publica = self.com_sessao(|a| a.publica(&id))?;
        let k = NoHsm {
            hsm: self.clone(),
            id,
            publica,
        };
        // Já: uma chave que não assina tem de se saber ao arrancar.
        k.assinar(b"heraclitusdb: prova de que a chave assina")?;
        Ok(Arc::new(k))
    }
}

impl Cofre for Hsm {
    fn criar(&self, rotulo: &str) -> io::Result<(String, Arc<dyn Assinante>)> {
        self.exigir_ed25519()?;
        let mut id = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id)
            .map_err(|_| erro("o sistema não deu números aleatórios"))?;
        let comum = |classe: Attribute| {
            vec![
                classe,
                Attribute::Token(true),
                Attribute::Id(id.to_vec()),
                Attribute::Label(rotulo.as_bytes().to_vec()),
            ]
        };
        self.com_sessao(|a| {
            let mut publica = comum(Attribute::Verify(true));
            publica.push(Attribute::EcParams(OID_ED25519.to_vec()));
            let mut privada = comum(Attribute::Sign(true));
            privada.extend([
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
            ]);
            a.sessao
                .generate_key_pair(&Mechanism::EccEdwardsKeyPairGen, &publica, &privada)?;
            Ok(())
        })?;
        Ok((
            format!("{PREFIXO}{}", escapar(&id)),
            self.chave(id.to_vec())?,
        ))
    }

    fn abrir(&self, referencia: &str) -> io::Result<Arc<dyn Assinante>> {
        let id = ler_referencia(referencia)
            .ok_or_else(|| erro(format!("referência ilegível: {referencia}")))?;
        self.chave(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn referencias() {
        let id = [0, 0xab, 0x25];
        let r = format!("{PREFIXO}{}", escapar(&id));
        assert_eq!(r, "pkcs11:id=%00%ab%25");
        assert_eq!(ler_referencia(&r).unwrap(), id);
        assert_eq!(ler_referencia(&format!("{r};object=x")).unwrap(), id);
        for mau in [
            "",
            "pkcs11:id=",
            "pkcs11:id=%0",
            "pkcs11:id=%zz",
            "id=%00",
            "pkcs11:id=a%00",
        ] {
            assert_eq!(ler_referencia(mau), None, "{mau}");
        }
    }

    #[test]
    fn pontos() {
        let k = [4u8; 32];
        assert_eq!(ponto(&k), Some(k));
        assert_eq!(ponto(&[&[4, 32][..], &k].concat()), Some(k));
        assert_eq!(ponto(&[4; 33]), None);
        assert_eq!(ponto(&[]), None);
    }
}
