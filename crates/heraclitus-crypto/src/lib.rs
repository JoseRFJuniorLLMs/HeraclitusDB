//! heraclitus-crypto — encryption at rest with per-agent keys + crypto-shredding (§3.10).
//!
//! Each `agent_id` owns a 32-byte key, persisted as a file **outside the
//! immutable log**. Episode content plus the sensitive attribute/embedding
//! envelope are sealed at rest with ChaCha20-Poly1305 (AEAD). "Erasure" (LGPD/GDPR)
//! is **crypto-shredding**: destroy the key file and that agent's ciphertext
//! becomes permanently unreadable — the append-only log is never mutated.
//!
//! # Versões do envelope selado
//!
//! O envelope é `MAGIC(8) || nonce(12) || ciphertext+tag`, e o magic decide,
//! sem ambiguidade, que AAD foi autenticada:
//!
//! - **v1 (`HRKLENC1`, legado)** — a AAD é só o contexto do agente
//!   (`agent_id`, ou `agent_id\0fields-v1` no envelope de atributos). Não liga
//!   o registo concreto: o ciphertext de um evento podia ser colado no lugar
//!   de outro evento do mesmo agente (cut-and-paste/replay) e decifrava sem
//!   erro. Continua legível — os dados já persistidos ficam intactos — mas
//!   já não é escrito.
//! - **v2 (`HRKLENC2`)** — a AAD é o [`RecordContext`] canónico: agente,
//!   `event_id` e finalidade do blob (conteúdo vs. atributos), codificados
//!   com prefixos de comprimento. Trocar ciphertexts entre eventos, ou entre
//!   o conteúdo e o envelope de atributos do mesmo evento, falha a tag.
//!
//! Trocar o magic de um blob v2 para v1 (downgrade) também falha: a tag foi
//! calculada sobre a AAD v2 e o leitor v1 autentica outra AAD. O que a
//! compatibilidade não pode fechar: um blob v1 *antigo* continua a poder ser
//! colado no lugar de outro blob v1 do mesmo agente — a AAD v1 nunca ligou o
//! evento. Para tirar dados antigos dessa classe, reescrevê-los com
//! `heraclitus migrate-encrypt` (relê e volta a selar em v2).
//!
//! Backward compatibility: sealed blobs carry an 8-byte magic prefix. Legacy
//! plaintext content never starts with it, so a mixed log (old plaintext +
//! new ciphertext) reads correctly.

use heraclitus_core::mundo::fs::Caminho as _;
pub mod stream;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use dashmap::DashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

pub mod assinatura;
pub mod autoria;
pub mod provider;
pub use provider::*;

/// Um segredo novo de 32 bytes, em hexadecimal: o token de um utilizador.
pub fn segredo_novo() -> String {
    let mut b = [0u8; 32];
    aleatorio(&mut b);
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Magic prefix do envelope v1 (legado, só leitura): AAD = contexto do agente.
pub const ENC_MAGIC: &[u8; 8] = b"HRKLENC1";
/// Magic prefix do envelope v2: AAD = [`RecordContext`] (agente + `event_id`
/// + finalidade). É o único formato que [`seal_record`] escreve.
pub const ENC_MAGIC_V2: &[u8; 8] = b"HRKLENC2";
const NONCE_LEN: usize = 12;

/// Separação de domínio da AAD v2: nenhuma AAD v1 (um `agent_id` cru, com ou
/// sem o sufixo `\0fields-v1`) coincide com uma AAD v2 por acaso de bytes.
const RECORD_AAD_V2_DOMAIN: &[u8] = b"heraclitus-record-aad-v2\0";

/// Tombstone substituted for content whose key was crypto-shredded.
pub const SHREDDED: &[u8] = b"[shredded]";

/// Texto devolvido quando a chave NÃO está na keystore e também não há registo
/// de ter sido destruída. Pode ser um restauro sem a pasta das chaves, e não se
/// confunde com um apagamento: confundi-los dizia "apagado" a quem perdeu a
/// pasta, e escondia a perda.
pub const KEY_MISSING: &[u8] = b"[key missing]";

/// Versão do envelope selado, decidida pelo magic prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealVersion {
    /// `HRKLENC1`: AAD só com o contexto do agente (legado).
    V1,
    /// `HRKLENC2`: AAD com o [`RecordContext`] do evento.
    V2,
}

/// Identidade do registo a que um blob v2 fica autenticado.
///
/// O log não tem tenant nem colecção: o âmbito da chave é o `agent_id` (um
/// `KeyStore` por data dir) e o `event_id` (ULID) é globalmente único, por
/// isso `agent_id + event_id + purpose` identifica univocamente o blob. Os
/// restantes metadados do evento (HLC, kind, sessão) ficam de fora: a sua
/// integridade é guardada pelos checksums/raiz BLAKE3 dos segmentos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordContext<'a> {
    /// Agente dono da chave.
    pub agent_id: &'a str,
    /// `event_id` do evento (os 16 bytes do ULID).
    pub event_id: [u8; 16],
    /// Finalidade do blob dentro do evento (p.ex. `b"content"`, `b"fields"`),
    /// para o envelope de atributos não poder ocupar o lugar do conteúdo.
    pub purpose: &'a [u8],
}

impl RecordContext<'_> {
    /// AAD canónica v2. Os campos de tamanho variável levam prefixo de
    /// comprimento (u64 LE), pelo que a codificação é injectiva: contextos
    /// diferentes nunca produzem os mesmos bytes. **Formato persistido** — o
    /// vector dourado `envelope_v2_vector_dourado` prende-o.
    pub fn aad(&self) -> Vec<u8> {
        let agent = self.agent_id.as_bytes();
        let mut aad = Vec::with_capacity(
            RECORD_AAD_V2_DOMAIN.len() + 8 + agent.len() + 16 + 8 + self.purpose.len(),
        );
        aad.extend_from_slice(RECORD_AAD_V2_DOMAIN);
        aad.extend_from_slice(&(agent.len() as u64).to_le_bytes());
        aad.extend_from_slice(agent);
        aad.extend_from_slice(&self.event_id);
        aad.extend_from_slice(&(self.purpose.len() as u64).to_le_bytes());
        aad.extend_from_slice(self.purpose);
        aad
    }
}

/// Versão do envelope selado, ou `None` se `blob` não for um envelope.
///
/// # Limitação conhecida
///
/// Detecção por prefixo mágico: um payload em claro que comece literalmente
/// com `HRKLENC1`/`HRKLENC2` (8 bytes) seguido de >= 12 bytes adicionais será
/// incorrectamente classificado como cifrado, causando erro de decifra
/// (falha explícita, não corrupção silenciosa). Na prática a probabilidade
/// é negligenciável para conteúdo textual/bincode, mas o desenho ideal
/// usaria metadado de envelope em vez de heurística de conteúdo.
pub fn sealed_version(blob: &[u8]) -> Option<SealVersion> {
    if blob.len() < ENC_MAGIC.len() + NONCE_LEN {
        return None;
    }
    let magic = &blob[..ENC_MAGIC.len()];
    if magic == &ENC_MAGIC[..] {
        Some(SealVersion::V1)
    } else if magic == &ENC_MAGIC_V2[..] {
        Some(SealVersion::V2)
    } else {
        None
    }
}

/// True if `blob` looks like a sealed content blob (de qualquer versão; ver
/// a limitação documentada em [`sealed_version`]).
pub fn is_encrypted(blob: &[u8]) -> bool {
    sealed_version(blob).is_some()
}

fn seal_with_nonce(
    key: &[u8; 32],
    magic: &[u8; 8],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("chacha20poly1305 encrypt never fails for valid key/nonce");
    let mut out = Vec::with_capacity(magic.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(&magic[..]);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// Números aleatórios para chaves, nonces e sais.
pub(crate) fn aleatorio(destino: &mut [u8]) {
    if !heraclitus_core::mundo::acaso::encher(destino) {
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), destino);
    }
}

fn seal_with_magic(key: &[u8; 32], magic: &[u8; 8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    crate::aleatorio(&mut nonce);
    seal_with_nonce(key, magic, &nonce, plaintext, aad)
}

/// Decifra o corpo `nonce || ciphertext+tag` de um envelope cujo magic o
/// chamador já validou.
fn open_body(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let nonce = &blob[ENC_MAGIC.len()..ENC_MAGIC.len() + NONCE_LEN];
    let ct = &blob[ENC_MAGIC.len() + NONCE_LEN..];
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()
}

/// Sela `plaintext` no envelope **v2** (`HRKLENC2 || nonce(12) ||
/// ciphertext+tag`), autenticando o [`RecordContext`] do evento. É o selador
/// dos dados novos.
pub fn seal_record(key: &[u8; 32], plaintext: &[u8], ctx: &RecordContext<'_>) -> Vec<u8> {
    seal_with_magic(key, ENC_MAGIC_V2, plaintext, &ctx.aad())
}

/// Abre um envelope v2 autenticando `ctx`. Dados v1 exigem a política
/// persistida de [`KeyStore::open_record`]; o magic sozinho não concede
/// permissão de compatibilidade. Devolve `None` se o blob não for um
/// envelope, a chave estiver errada, ou a tag falhar (adulteração, corrupção,
/// ou blob v2 de outro evento/finalidade).
pub fn open_record(
    key: &[u8; 32],
    blob: &[u8],
    ctx: &RecordContext<'_>,
    _legacy_aad: &[u8],
) -> Option<Vec<u8>> {
    match sealed_version(blob)? {
        SealVersion::V1 => None,
        SealVersion::V2 => open_body(key, blob, &ctx.aad()),
    }
}

/// Explicit compatibility primitive for importing trusted legacy data. Normal
/// readers must use KeyStore::open_record, which checks the frozen inventory.
pub fn open_legacy_record_for_migration(
    key: &[u8; 32],
    blob: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if sealed_version(blob)? != SealVersion::V1 {
        return None;
    }
    open_body(key, blob, aad)
}

/// Sela no envelope **v1 legado** (`HRKLENC1`) com a AAD crua dada.
///
/// Não liga o evento — não serve para dados novos (ver [`seal_record`]).
/// Fica para quem precisa de reproduzir bytes da geração antiga, p.ex. os
/// testes que provam que logs v1 já persistidos continuam legíveis.
pub fn seal_v1(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    seal_with_magic(key, ENC_MAGIC, plaintext, aad)
}

/// A permitted legacy blob is bound to its original event and purpose.
pub fn legacy_record_binding(blob: &[u8], ctx: &RecordContext<'_>) -> Option<[u8; 32]> {
    if sealed_version(blob)? != SealVersion::V1 {
        return None;
    }
    let mut hash = blake3::Hasher::new();
    hash.update(b"heraclitus-legacy-binding-v1\0");
    hash.update(&ctx.aad());
    hash.update(blob);
    Some(*hash.finalize().as_bytes())
}

/// Extensão própria: não é a chave de um titular e o `agent_count` não a conta.
const DERIVED_KEY_FILE: &str = "derived-state.k1";

/// Per-agent key store. One key file per agent so a single agent can be
/// crypto-shredded by destroying exactly one file.
pub struct KeyStore {
    dir: PathBuf,
    cache: DashMap<String, [u8; 32]>,
    /// Exact legacy bindings imported once from the verified log. Absence
    /// means migration has not run, never permission to accept arbitrary v1.
    legacy_bindings: RwLock<Option<Vec<[u8; 32]>>>,
    /// Ordena o `shred` (escrita) contra `get`/`get_or_create` (leitura).
    ///
    /// A DashMap protege cada ENTRADA, nao a SEQUENCIA. O shred faz
    /// remove-da-cache -> sobrescrever-a-zeros -> apagar; sem isto, um
    /// `get_or_create` concorrente do mesmo agente caia entre os passos:
    /// falhava a cache, relia o ficheiro JA A ZEROS, e `read_key` aceitava-o
    /// — o agente passava a cifrar com uma chave de 32 bytes nulos, cacheada
    /// para o resto da vida do processo. Na janela mais estreita voltava a
    /// cachear a chave REAL, e o "apagado" que o servidor reportara revertia.
    guarda: RwLock<()>,
    /// Costura SO de teste (ver `shred`): barreira POR INSTANCIA, para um
    /// teste parar o seu proprio shred na janela critica sem prender os
    /// shreds dos outros testes que correm em paralelo no mesmo binario.
    /// Uma chave nova de cada vez.
    criacao: std::sync::Mutex<()>,
    #[cfg(test)]
    ponto_shred: std::sync::Mutex<Option<Arc<std::sync::Barrier>>>,
}

/// Restringe o diretório de chaves a owner-only (0700) no Unix. No Windows os
/// ficheiros herdam a ACL do perfil do utilizador e não há API std para endurecer
/// mais sem uma dependência de ACLs — no-op documentado, best-effort no Unix.
#[cfg(unix)]
fn restrict_dir_perms(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    heraclitus_core::mundo::fs::set_permissions(
        dir,
        heraclitus_core::mundo::fs::Permissions::from_mode(0o700),
    )
}
#[cfg(not(unix))]
fn restrict_dir_perms(_dir: &Path) -> io::Result<()> {
    // Windows: ACLs do perfil do utilizador; endurecimento documentado como
    // responsabilidade do runbook de deployment.
    Ok(())
}

/// Restringe um ficheiro de chave a owner-only (0600) no Unix. Aplica-se ao tmp
/// ANTES do rename atómico, para o ficheiro final nunca existir com permissões
/// largas (a chave em claro nunca fica world-readable, nem por um instante).
#[cfg(unix)]
fn restrict_file_perms(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    heraclitus_core::mundo::fs::set_permissions(
        path,
        heraclitus_core::mundo::fs::Permissions::from_mode(0o600),
    )
}
#[cfg(not(unix))]
fn restrict_file_perms(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Torna durável a *entrada de directório*, não só o conteúdo do ficheiro.
///
/// Sem isto o keystore tinha dois modos de falha simétricos e ambos graves:
/// uma chave criada com `sync_all` podia perder a sua entrada de directório
/// numa falha de energia — e com a chave desaparece tudo o que ela cifra; e um
/// `remove_file` do crypto-shred podia não ser durável — o ficheiro voltava, e
/// **um apagamento que reverte não é um apagamento**, o que numa base que
/// promete erasure por crypto-shred é falha de conformidade, não um detalhe.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        heraclitus_core::mundo::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        // Em Windows não é possível abrir um directório como ficheiro; o NTFS
        // torna a operação de metadados durável por outra via.
        let _ = dir;
        Ok(())
    }
}

impl KeyStore {
    /// Open (or create) the key directory.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Arc<Self>> {
        let dir = dir.into();
        heraclitus_core::ficheiros::criar_pastas(&dir)?;
        restrict_dir_perms(&dir)?;
        let legacy_bindings = match heraclitus_core::mundo::fs::read(dir.join("legacy-bindings.v1"))
        {
            Ok(bytes) => {
                if bytes.len() < 40
                    || &bytes[..8] != b"HRKLB001"
                    || (bytes.len() - 40) % 32 != 0
                    || blake3::hash(&bytes[..bytes.len() - 32]).as_bytes()
                        != &bytes[bytes.len() - 32..]
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid legacy encryption policy",
                    ));
                }
                let bindings: Vec<[u8; 32]> = bytes[8..bytes.len() - 32]
                    .chunks_exact(32)
                    .map(|b| b.try_into().unwrap())
                    .collect();
                if bindings.windows(2).any(|w| w[0] >= w[1]) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsorted legacy encryption policy",
                    ));
                }
                Some(bindings)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Arc::new(Self {
            dir,
            cache: DashMap::new(),
            legacy_bindings: RwLock::new(legacy_bindings),
            guarda: RwLock::new(()),
            criacao: Default::default(),
            #[cfg(test)]
            ponto_shred: std::sync::Mutex::new(None),
        }))
    }

    pub fn legacy_policy_initialized(&self) -> bool {
        self.legacy_bindings
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Freeze the exact v1 blobs and event contexts present at upgrade. A
    /// copied v1 ciphertext cannot acquire permission at a different event,
    /// purpose or agent, even when it authenticates under the old agent AAD.
    /// This inventory must come from a verified pre-upgrade log, before writes.
    pub fn initialize_legacy_policy(&self, mut bindings: Vec<[u8; 32]>) -> io::Result<()> {
        use std::io::Write;
        let mut policy = self
            .legacy_bindings
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if policy.is_some() {
            return Ok(());
        }
        bindings.sort_unstable();
        bindings.dedup();
        let tmp = self.dir.join("legacy-bindings.v1.tmp");
        let mut file = heraclitus_core::mundo::fs::File::create(&tmp)?;
        restrict_file_perms(&tmp)?;
        let mut digest = blake3::Hasher::new();
        file.write_all(b"HRKLB001")?;
        digest.update(b"HRKLB001");
        for binding in &bindings {
            file.write_all(binding)?;
            digest.update(binding);
        }
        file.write_all(digest.finalize().as_bytes())?;
        file.sync_all()?;
        drop(file);
        heraclitus_core::mundo::fs::rename(tmp, self.dir.join("legacy-bindings.v1"))?;
        sync_dir(&self.dir)?;
        *policy = Some(bindings);
        Ok(())
    }

    pub fn open_record(
        &self,
        key: &[u8; 32],
        blob: &[u8],
        ctx: &RecordContext<'_>,
        legacy_aad: &[u8],
    ) -> Option<Vec<u8>> {
        if sealed_version(blob)? == SealVersion::V1 {
            let fingerprint = legacy_record_binding(blob, ctx)?;
            let policy = self
                .legacy_bindings
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if policy.as_ref()?.binary_search(&fingerprint).is_err() {
                return None;
            }
            return open_legacy_record_for_migration(key, blob, legacy_aad);
        }
        open_record(key, blob, ctx, legacy_aad)
    }

    fn file_stem(agent_id: &str, max_legacy_bytes: usize) -> String {
        // Preserve every legacy filename that could hold both the key and
        // its .shredded marker (255-byte component limit). Hash longer IDs
        // into a separate, non-hex namespace; never truncate an identity.
        if agent_id.len() <= max_legacy_bytes {
            agent_id.bytes().map(|b| format!("{b:02x}")).collect()
        } else {
            format!("h-{}", blake3::hash(agent_id.as_bytes()).to_hex())
        }
    }

    fn key_path(&self, agent_id: &str) -> PathBuf {
        self.dir
            .join(format!("{}.key", Self::file_stem(agent_id, 125)))
    }

    /// Marca persistente de "este agente já foi crypto-shredded".
    ///
    /// Extensão diferente de `.key` de propósito: o `agent_count` conta só
    /// chaves vivas e a marca nunca pode ser lida como chave.
    fn shred_marker_path(&self, agent_id: &str) -> PathBuf {
        self.dir
            .join(format!("{}.shredded", Self::file_stem(agent_id, 123)))
    }

    /// `true` se alguma chave deste agente já foi destruída por [`Self::shred`].
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: depois de um shred, o
    /// append seguinte do MESMO `agent_id` (titular que regressa — o
    /// pseudónimo HMAC é determinista —, ou um retry tardio do produtor) cria
    /// uma chave nova K2 via [`Self::get_or_create`]. O blob selado não leva
    /// identificador de chave, portanto o leitor deixava de ver "sem chave"
    /// (= shredded) e passava a ver "chave presente que não abre" (= violação
    /// de integridade): os registos antigos, legitimamente apagados, viravam
    /// erro `Crypto` e qualquer scan do log inteiro abortava. Esta marca
    /// sobrevive à chave nova e deixa o leitor distinguir os dois casos.
    pub fn was_shredded(&self, agent_id: &str) -> bool {
        self.shred_marker_path(agent_id).existe()
    }

    /// Escreve a marca de [`Self::was_shredded`] SEM tocar na chave.
    /// Devolve `true` se a marca não existia (foi esta chamada que a criou).
    ///
    /// Auditoria recursiva 2026-10-03, iteração 2: os shreds feitos antes de
    /// a marca existir não a têm, e [`Self::shred`] não a pode escrever para
    /// eles — sem ficheiro de chave sai cedo, e com a chave nova K2 o scan de
    /// conformidade do servidor aborta em `Crypto` antes de lá chegar. O
    /// `shred_effect` do servidor usa isto para marcar ANTES do scan e, com a
    /// evidência que o scan recolhe, decidir se a marca fica.
    pub fn mark_shredded(&self, agent_id: &str) -> io::Result<bool> {
        let _g = self.guarda.write().unwrap_or_else(|e| e.into_inner());
        let existia = self.was_shredded(agent_id);
        self.escrever_marca(agent_id)?;
        Ok(!existia)
    }

    /// Remove a marca de [`Self::was_shredded`]. Só serve para desfazer uma
    /// marca que o PRÓPRIO chamador acabou de criar com
    /// [`Self::mark_shredded`] (`true`) e que não se confirmou — remover a
    /// marca de um shred real voltava a fazer os registos apagados parecerem
    /// adulteração. Auditoria recursiva 2026-10-03, iteração 2.
    pub fn unmark_shredded(&self, agent_id: &str) -> io::Result<()> {
        let _g = self.guarda.write().unwrap_or_else(|e| e.into_inner());
        match heraclitus_core::mundo::fs::remove_file(self.shred_marker_path(agent_id)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        sync_dir(&self.dir)
    }

    /// Cria a marca de forma durável (ficheiro E entrada de directório).
    /// Idempotente; o chamador segura a `guarda` em escrita.
    fn escrever_marca(&self, agent_id: &str) -> io::Result<()> {
        heraclitus_core::mundo::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.shred_marker_path(agent_id))?
            .sync_all()?;
        sync_dir(&self.dir)
    }

    fn read_key(path: &Path) -> Option<[u8; 32]> {
        Self::read_key_checked(path).ok().flatten()
    }

    /// Como [`Self::read_key`], mas distingue "não há chave" (`Ok(None)`) de
    /// "não foi possível ler o ficheiro" (`Err`).
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: o leitor de episódios
    /// cifrados trata "sem chave" como crypto-shredding e devolve o tombstone
    /// `[shredded]` com `Ok`. Com o `.ok()?` toda a falha de I/O (permissões,
    /// violação de partilha de um antivírus/backup, EMFILE...) virava "sem
    /// chave", e uma chave viva era relatada como apagada — e copiada assim,
    /// de forma durável, pelo `migrate-encrypted`. Só `NotFound` é ausência.
    fn read_key_checked(path: &Path) -> io::Result<Option<[u8; 32]>> {
        let bytes = match heraclitus_core::mundo::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if bytes.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "key file {} has {} bytes; expected 32",
                    path.display(),
                    bytes.len()
                ),
            ));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        // Uma chave toda a zeros nunca e uma chave: e o que o `shred` deixa no
        // ficheiro entre sobrescrever e apagar, e e publicamente conhecida.
        // Tratar isso como "nao ha chave" e defesa em profundidade por baixo
        // do lock — se alguma vez a ordenacao falhar, o pior caso passa a ser
        // "chave nova" em vez de "cifrar com zeros".
        if k.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        Ok(Some(k))
    }

    /// Fetch the agent's key, generating and persisting one on first use.
    ///
    /// Corrida do primeiro uso (TOCTOU): dois threads que falham a cache e o
    /// ficheiro geravam chaves DIFERENTES e ambos faziam rename para o mesmo
    /// destino — o último ganhava o disco, mas cada thread cacheava a SUA
    /// chave. Dados selados com a chave perdedora ficavam ilegíveis após
    /// restart. O árbitro é a tranca de criação e, entre instâncias, a ligação
    /// ao caminho final, que falha se ele já existir: exatamente um cria; os
    /// outros leem a chave do vencedor.
    ///
    /// A chave só aparece no caminho final depois de estar inteira no disco.
    /// Escrevê-la lá directamente deixava, num corte de energia, um ficheiro
    /// vazio ou a zeros, e aquele titular nunca mais podia gravar.
    pub fn get_or_create(&self, agent_id: &str) -> io::Result<[u8; 32]> {
        // Leitura partilhada: varios agentes criam chaves em paralelo; um
        // `shred` espera que todos saiam, e nenhum entra a meio dele.
        let _g = self.guarda.read().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = self.cache.get(agent_id) {
            return Ok(*k);
        }
        let path = self.key_path(agent_id);
        let key = match Self::read_key(&path) {
            Some(k) => k,
            None => self.criar_chave(&path)?,
        };
        // A competing reader may observe all 32 bytes before the creator's
        // fsync. Make the key AND directory durable before publishing it to
        // the cache; this also covers another KeyStore instance's creator.
        heraclitus_core::mundo::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?
            .sync_all()?;
        sync_dir(&self.dir)?;
        self.cache.insert(agent_id.to_string(), key);
        Ok(key)
    }

    fn criar_chave(&self, path: &Path) -> io::Result<[u8; 32]> {
        use std::io::Write as _;
        let _so_um = self.criacao.lock().unwrap_or_else(|e| e.into_inner());
        // Nomes curtos: o do titular já pode ocupar tudo o que o sistema deixa.
        let mut sorte = [0u8; 8];
        crate::aleatorio(&mut sorte);
        let sorte = format!("{:016x}", u64::from_le_bytes(sorte));
        let restos = match Self::read_key_checked(path) {
            Ok(Some(k)) => return Ok(k),
            // Zeros: um apagamento, ou uma criação, que um corte interrompeu.
            Ok(None) => path.existe(),
            // Curto: o mesmo. Uma chave só se usa depois de estar inteira no
            // disco, por isso nada foi cifrado com esta, a não ser que o disco a
            // tenha estragado depois; para esse caso guarda-se o que ficou.
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                if heraclitus_core::mundo::fs::metadata(path)?.len() > 32 {
                    return Err(e);
                }
                let copia = self.dir.join(format!("incompleta-{sorte}.bak"));
                heraclitus_core::mundo::fs::copy(path, &copia)?;
                restrict_file_perms(&copia)?;
                tracing::warn!(
                    copia = %copia.display(),
                    "um ficheiro de chave ficou incompleto e foi substituído por uma chave nova"
                );
                true
            }
            Err(e) => return Err(e),
        };
        let mut k = [0u8; 32];
        crate::aleatorio(&mut k);
        let tmp = self.dir.join(format!("nova-{sorte}.tmp"));
        let publicar = || {
            let mut f = heraclitus_core::mundo::fs::File::create_new(&tmp)?;
            // Vencedor: 0600 ANTES de escrever os bytes da chave.
            restrict_file_perms(&tmp)?;
            f.write_all(&k)?;
            f.sync_all()?;
            drop(f);
            if restos {
                return heraclitus_core::ficheiros::substituir(&tmp, path);
            }
            match heraclitus_core::mundo::fs::hard_link(&tmp, path) {
                Ok(()) => heraclitus_core::mundo::fs::remove_file(&tmp),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
                // Um sistema de ficheiros sem ligações.
                Err(_) => heraclitus_core::ficheiros::substituir(&tmp, path),
            }
        };
        match publicar() {
            Ok(()) => Ok(k),
            Err(e) => {
                let _ = heraclitus_core::mundo::fs::remove_file(&tmp);
                match Self::read_key_checked(path)? {
                    Some(outra) if e.kind() == io::ErrorKind::AlreadyExists => Ok(outra),
                    _ => Err(e),
                }
            }
        }
    }

    /// Fetch the agent's key if it still exists (`None` if never created or
    /// already shredded).
    ///
    /// Engole erros de I/O como `None`: serve apenas para quem tolera essa
    /// ambiguidade. Quem decide "foi crypto-shredded" a partir da resposta tem
    /// de usar [`Self::try_get`].
    pub fn get(&self, agent_id: &str) -> Option<[u8; 32]> {
        self.try_get(agent_id).ok().flatten()
    }

    /// Fetch the agent's key: `Ok(None)` only when there is no key (never
    /// created or already shredded); any I/O failure is an `Err`.
    ///
    /// Auditoria recursiva 2026-10-03, iteração 1: ver
    /// [`Self::read_key_checked`]. O fsync de publicação também propaga o erro
    /// — uma chave que se leu mas não se consegue tornar durável é uma falha,
    /// não um apagamento.
    pub fn try_get(&self, agent_id: &str) -> io::Result<Option<[u8; 32]>> {
        // Mesma corrida que o `get_or_create`: cache -> ficheiro -> insere.
        let _g = self.guarda.read().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = self.cache.get(agent_id) {
            return Ok(Some(*k));
        }
        let path = self.key_path(agent_id);
        let Some(k) = Self::read_key_checked(&path)? else {
            return Ok(None);
        };
        heraclitus_core::mundo::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?
            .sync_all()?;
        sync_dir(&self.dir)?;
        self.cache.insert(agent_id.to_string(), k);
        Ok(Some(k))
    }

    /// Crypto-shred (SPEC-0050 §98): destroy the agent's key, so the events
    /// encrypted with it stop being readable while staying in the log.
    ///
    /// Returns whether a key was present. Idempotent; never touches the log.
    ///
    /// # What this guarantees, and what it does not
    ///
    /// **The guarantee is the deletion of the key**, not the erasure of its
    /// bytes. `remove_file` unlinks it, the cache entry goes, and nothing in
    /// this process can decrypt those events again.
    ///
    /// The zero-fill before the unlink is **belt, and a weak one**: it is a
    /// rewrite *in place*, and in-place rewrites do not reliably erase
    /// anything on the storage this actually runs on. A copy-on-write
    /// filesystem (ReFS, btrfs, ZFS) writes the zeros to a new extent and
    /// leaves the old one until it is reclaimed; an SSD with wear levelling
    /// does the same at the flash-translation layer, whatever the filesystem
    /// asked for. Snapshots, replicas and backups are untouched by
    /// construction.
    ///
    /// So: do not tell anyone the key material is gone from the medium. Tell
    /// them the key is destroyed — which is the property §98 asks for and the
    /// one that holds. Erasure at the medium level needs full-disk encryption
    /// with a destroyed volume key, or physical destruction.
    pub fn shred(&self, agent_id: &str) -> io::Result<bool> {
        // Exclusivo durante a sequencia inteira (ver `guarda`).
        let _g = self.guarda.write().unwrap_or_else(|e| e.into_inner());
        self.cache.remove(agent_id);
        // Costura SO de teste: para o shred exactamente na janela entre limpar
        // a cache e zerar o ficheiro — a janela em que, sem o lock, um leitor
        // re-cacheava a chave real e o apagamento revertia. Sem isto a corrida
        // dura microssegundos e nao e provavel por mutacao.
        #[cfg(test)]
        if let Some(b) = self.ponto_shred.lock().unwrap().clone() {
            b.wait();
        }
        let path = self.key_path(agent_id);
        if !path.existe() {
            return Ok(false);
        }
        // Marca persistente ANTES de destruir a chave (ver `was_shredded`).
        // Por esta ordem, um crash a meio deixa "marca + chave ainda viva" —
        // inofensivo: os dados continuam a abrir com a chave real e o shred
        // pode ser repetido — e nunca "chave destruída sem marca", que era o
        // estado que fazia uma chave nova posterior parecer adulteração.
        // Falhar aqui aborta o shred sem tocar na chave.
        self.escrever_marca(agent_id)?;
        // Sobrescrever antes de remover, para os bytes da chave não ficarem no
        // disco. O `sync_all` a seguir não é zelo: sem ele os zeros ficam em
        // buffers e o bloco original pode sobreviver à falha.
        if let Ok(meta) = heraclitus_core::mundo::fs::metadata(&path) {
            if let Ok(f) = heraclitus_core::mundo::fs::OpenOptions::new()
                .write(true)
                .open(&path)
            {
                use std::io::Write as _;
                let mut f = f;
                let _ = f.write_all(&vec![0u8; meta.len() as usize]);
                let _ = f.sync_all();
            }
        }
        heraclitus_core::mundo::fs::remove_file(&path)?;
        // O apagamento só conta depois de a remoção ser durável. Sem este
        // fsync do directório, um crash logo a seguir ressuscitava a chave —
        // e um crypto-shred que reverte devolve acesso a dados que foram
        // declarados apagados.
        sync_dir(&self.dir)?;
        Ok(true)
    }

    /// Traz de `outra`, uma pasta de chaves mais recente, os apagamentos que este
    /// keystore não conhece. Uma chave igual à de lá fica: é a que o titular
    /// recebeu quando voltou. Devolve quantas destruiu.
    pub fn herdar_apagamentos(&self, outra: &Path) -> io::Result<u64> {
        let mut n = 0;
        for e in heraclitus_core::mundo::fs::read_dir(outra)? {
            let nome = e?.file_name();
            let Some(stem) = nome.to_str().and_then(|n| n.strip_suffix(".shredded")) else {
                continue;
            };
            let la = Self::read_key_checked(&outra.join(format!("{stem}.key")))?;
            let aqui = Self::read_key_checked(&self.dir.join(format!("{stem}.key")))?;
            n += u64::from(self.apagar_ficheiro(stem, la.is_none() || la != aqui)?);
        }
        Ok(n)
    }

    /// O ficheiro da chave viva do titular cujo identificador tem este BLAKE3, se
    /// ele não constar como apagado.
    fn vivo_por_resumo(&self, resumo: &str) -> io::Result<Option<String>> {
        for e in heraclitus_core::mundo::fs::read_dir(&self.dir)? {
            let nome = e?.file_name();
            let Some(stem) = nome.to_str().and_then(|n| n.strip_suffix(".key")) else {
                continue;
            };
            let deste = match stem.strip_prefix("h-") {
                Some(h) => h == resumo,
                None => (0..stem.len() / 2)
                    .map(|i| u8::from_str_radix(stem.get(2 * i..2 * i + 2)?, 16).ok())
                    .collect::<Option<Vec<u8>>>()
                    .is_some_and(|id| blake3::hash(&id).to_hex().as_str() == resumo),
            };
            if deste {
                let apagado = self.dir.join(format!("{stem}.shredded")).existe();
                return Ok((!apagado).then(|| stem.to_string()));
            }
        }
        Ok(None)
    }

    /// Este titular foi apagado, segundo quem pergunta, e a chave dele está aqui?
    pub fn ressuscitou(&self, resumo: &str) -> io::Result<bool> {
        Ok(self.vivo_por_resumo(resumo)?.is_some())
    }

    /// Destrói a chave do titular cujo identificador tem este BLAKE3, se ainda não
    /// constar como apagado.
    pub fn apagar_por_resumo(&self, resumo: &str) -> io::Result<bool> {
        match self.vivo_por_resumo(resumo)? {
            Some(stem) => self.apagar_ficheiro(&stem, true),
            None => Ok(false),
        }
    }

    /// Marca antes de destruir, como em [`Self::shred`].
    fn apagar_ficheiro(&self, stem: &str, chave: bool) -> io::Result<bool> {
        let _g = self.guarda.write().unwrap_or_else(|e| e.into_inner());
        self.cache.clear();
        heraclitus_core::mundo::fs::File::create(self.dir.join(format!("{stem}.shredded")))?
            .sync_all()?;
        sync_dir(&self.dir)?;
        let p = self.dir.join(format!("{stem}.key"));
        if !chave || !p.existe() {
            return Ok(false);
        }
        heraclitus_core::mundo::fs::write(&p, [0u8; 32])?;
        heraclitus_core::mundo::fs::remove_file(&p)?;
        sync_dir(&self.dir)?;
        Ok(true)
    }

    /// Chave do estado derivado que se grava em disco (checkpoints das views e
    /// índice de atributos). Criada na primeira vez; perdê-la só custa
    /// reconstruir as views do log.
    pub fn derived_state_key(&self) -> io::Result<[u8; 32]> {
        let _g = self.guarda.write().unwrap_or_else(|e| e.into_inner());
        let path = self.dir.join(DERIVED_KEY_FILE);
        if let Some(k) = Self::read_key_checked(&path)? {
            return Ok(k);
        }
        let mut k = [0u8; 32];
        crate::aleatorio(&mut k);
        let tmp = self.dir.join(format!("{DERIVED_KEY_FILE}.tmp"));
        {
            use std::io::Write as _;
            let mut f = heraclitus_core::mundo::fs::File::create(&tmp)?;
            restrict_file_perms(&tmp)?;
            f.write_all(&k)?;
            f.sync_all()?;
        }
        heraclitus_core::mundo::fs::rename(&tmp, &path)?;
        sync_dir(&self.dir)?;
        Ok(k)
    }

    /// Troca a chave do estado derivado. Depois de um crypto-shred, os
    /// checkpoints antigos (inclusive cópias que ficaram no disco) deixam de se
    /// abrir, e não só os do ficheiro que foi reescrito.
    pub fn rotate_derived_state_key(&self) -> io::Result<[u8; 32]> {
        {
            let _g = self.guarda.write().unwrap_or_else(|e| e.into_inner());
            match heraclitus_core::mundo::fs::remove_file(self.dir.join(DERIVED_KEY_FILE)) {
                Ok(()) => sync_dir(&self.dir)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        self.derived_state_key()
    }

    /// `true` se a pasta nunca foi usada: nem chave de titular, nem registo de
    /// alguma ter sido destruída, nem a chave do estado derivado — o que se vê
    /// depois de restaurar sem ela.
    pub fn is_blank(&self) -> io::Result<bool> {
        for e in heraclitus_core::mundo::fs::read_dir(&self.dir)? {
            let p = e?.path();
            if p.ends_with(DERIVED_KEY_FILE)
                || p.extension().is_some_and(|x| x == "key" || x == "shredded")
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Number of agents with a live key on disk.
    pub fn agent_count(&self) -> usize {
        heraclitus_core::mundo::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "key"))
                    .count()
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_unicode_ids_and_legacy_boundary_keys_survive_reopen_and_shred() {
        let dir = tempfile::tempdir().unwrap();
        let ids = [
            "x".repeat(123),
            "x".repeat(124),
            "x".repeat(125),
            "x".repeat(130),
            "α/🚀".repeat(100),
        ];
        let ks = KeyStore::open(dir.path()).unwrap();
        let keys: Vec<_> = ids.iter().map(|id| ks.get_or_create(id).unwrap()).collect();
        assert_eq!(ks.key_path("ana").file_name().unwrap(), "616e61.key");
        drop(ks);
        let ks = KeyStore::open(dir.path()).unwrap();
        for (id, key) in ids.iter().zip(keys) {
            assert_eq!(ks.try_get(id).unwrap(), Some(key));
            assert!(ks.shred(id).unwrap());
            assert!(ks.was_shredded(id));
            assert_eq!(ks.try_get(id).unwrap(), None);
            assert_ne!(ks.get_or_create(id).unwrap(), key);
        }
    }

    #[test]
    fn persisted_legacy_policy_rejects_v1_substitution_into_v2() {
        let dir = tempfile::tempdir().unwrap();
        let ks = KeyStore::open(dir.path()).unwrap();
        let key = ks.get_or_create("eva").unwrap();
        let old = ctx("eva", 1, b"content");
        let new = ctx("eva", 2, b"content");
        let blob = seal_v1(&key, b"old", b"eva");
        assert!(ks.open_record(&key, &blob, &old, b"eva").is_none());
        ks.initialize_legacy_policy(vec![legacy_record_binding(&blob, &old).unwrap()])
            .unwrap();
        drop(ks);
        let ks = KeyStore::open(dir.path()).unwrap();
        assert_eq!(ks.open_record(&key, &blob, &old, b"eva").unwrap(), b"old");
        assert!(ks.open_record(&key, &blob, &new, b"eva").is_none());
        assert!(ks
            .open_record(&key, &blob, &ctx("eva", 1, b"fields"), b"eva")
            .is_none());
        let v2 = seal_record(&key, b"new", &new);
        assert_eq!(ks.open_record(&key, &v2, &new, b"eva").unwrap(), b"new");
        // Subsequent opens/import attempts cannot extend the frozen inventory.
        ks.initialize_legacy_policy(vec![legacy_record_binding(&blob, &new).unwrap()])
            .unwrap();
        assert!(ks.open_record(&key, &blob, &new, b"eva").is_none());
    }

    fn ctx<'a>(agent_id: &'a str, event: u8, purpose: &'a [u8]) -> RecordContext<'a> {
        RecordContext {
            agent_id,
            event_id: [event; 16],
            purpose,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = [7u8; 32];
        let c = ctx("eva", 1, b"content");
        let blob = seal_record(&key, b"segredo do agente", &c);
        assert!(is_encrypted(&blob));
        assert_eq!(sealed_version(&blob), Some(SealVersion::V2));
        assert_eq!(&blob[..8], &ENC_MAGIC_V2[..]);
        assert_eq!(
            open_record(&key, &blob, &c, b"eva").unwrap(),
            b"segredo do agente"
        );
        // wrong agent fails
        assert!(open_record(&key, &blob, &ctx("outro", 1, b"content"), b"outro").is_none());
        // wrong key fails
        assert!(open_record(&[9u8; 32], &blob, &c, b"eva").is_none());
    }

    /// O ataque que a v2 fecha: dois eventos do MESMO agente (mesma chave);
    /// o blob de um colado no lugar do outro tem de falhar a tag. Com a AAD
    /// v1 (só o agente) os dois blobs eram permutáveis.
    #[test]
    fn trocar_ciphertexts_entre_eventos_falha_a_decifragem() {
        let key = [7u8; 32];
        let (a, b) = (ctx("eva", 0xA1, b"content"), ctx("eva", 0xB2, b"content"));
        let blob_a = seal_record(&key, b"evento A", &a);
        let blob_b = seal_record(&key, b"evento B", &b);
        assert!(open_record(&key, &blob_a, &b, b"eva").is_none());
        assert!(open_record(&key, &blob_b, &a, b"eva").is_none());
        assert_eq!(open_record(&key, &blob_a, &a, b"eva").unwrap(), b"evento A");

        // Dentro do mesmo evento, o envelope de atributos não ocupa o lugar
        // do conteúdo.
        let fields = seal_record(&key, b"attrs", &ctx("eva", 0xA1, b"fields"));
        assert!(open_record(&key, &fields, &a, b"eva").is_none());

        // Contraprova do defeito antigo: em v1 a troca passava.
        let v1_a = seal_v1(&key, b"evento A", b"eva");
        assert!(open_record(&key, &v1_a, &b, b"eva").is_none());
        assert_eq!(
            open_legacy_record_for_migration(&key, &v1_a, b"eva").unwrap(),
            b"evento A"
        );
    }

    /// Reescrever o magic `HRKLENC2` -> `HRKLENC1` não abre a porta da AAD
    /// fraca: a tag foi calculada sobre a AAD v2.
    #[test]
    fn downgrade_de_v2_para_v1_falha() {
        let key = [7u8; 32];
        let c = ctx("eva", 3, b"content");
        let mut blob = seal_record(&key, b"segredo", &c);
        blob[..8].copy_from_slice(&ENC_MAGIC[..]);
        assert_eq!(sealed_version(&blob), Some(SealVersion::V1));
        assert!(open_record(&key, &blob, &c, b"eva").is_none());
    }

    /// A AAD v2 é injectiva: deslocar bytes entre `agent_id` e `purpose` não
    /// produz a mesma AAD (os prefixos de comprimento separam os campos).
    #[test]
    fn aad_v2_e_injectiva_e_separada_da_v1() {
        let a = RecordContext {
            agent_id: "ab",
            event_id: [0; 16],
            purpose: b"c",
        };
        let b = RecordContext {
            agent_id: "a",
            event_id: [0; 16],
            purpose: b"bc",
        };
        assert_ne!(a.aad(), b.aad());
        assert!(a.aad().starts_with(RECORD_AAD_V2_DOMAIN));
        assert_ne!(ctx("eva", 1, b"x").aad(), ctx("eva", 2, b"x").aad());
    }

    /// Bytes v1 persistidos por builds anteriores (nonce fixo, chave e AAD
    /// conhecidas): têm de continuar a decifrar para sempre. Se este vector
    /// falhar, logs cifrados já existentes deixaram de ser legíveis.
    #[test]
    fn envelope_v1_vector_dourado_continua_legivel() {
        let key = [0x42u8; 32];
        let blob = unhex(V1_DOURADO);
        assert_eq!(sealed_version(&blob), Some(SealVersion::V1));
        // O contexto v2 é irrelevante para um blob v1; só a AAD legada conta.
        let c = ctx("eva", 0xEE, b"content");
        assert_eq!(
            open_legacy_record_for_migration(&key, &blob, b"eva").unwrap(),
            b"dados legados v1"
        );
        assert!(open_record(&key, &blob, &c, b"eva").is_none());
        assert!(open_record(&key, &blob, &c, b"outro").is_none());
        // O vector é exactamente o que a geração v1 escrevia.
        assert_eq!(
            hex(&seal_with_nonce(
                &key,
                ENC_MAGIC,
                &[0x24; NONCE_LEN],
                b"dados legados v1",
                b"eva"
            )),
            V1_DOURADO
        );
    }

    /// Prende o formato v2 (magic + layout da AAD) a bytes concretos: uma
    /// mudança acidental em `RecordContext::aad` tornaria ilegíveis os dados
    /// v2 já escritos, e este teste falha antes disso chegar a disco.
    #[test]
    fn envelope_v2_vector_dourado() {
        let key = [0x42u8; 32];
        let c = RecordContext {
            agent_id: "eva",
            event_id: *b"0123456789abcdef",
            purpose: b"content",
        };
        let blob = unhex(V2_DOURADO);
        assert_eq!(sealed_version(&blob), Some(SealVersion::V2));
        assert_eq!(
            open_record(&key, &blob, &c, b"eva").unwrap(),
            b"dados novos v2"
        );
        assert_eq!(
            hex(&seal_with_nonce(
                &key,
                ENC_MAGIC_V2,
                &[0x24; NONCE_LEN],
                b"dados novos v2",
                &c.aad()
            )),
            V2_DOURADO
        );
    }

    // Confirmado contra o `open` da geração v1 (antes desta versão): estes
    // bytes são exactamente o que um log cifrado antigo tem em disco.
    const V1_DOURADO: &str = "48524b4c454e43312424242424242424242424248066e16198fe34cde2\
                              0aece497376ba93225fd944335b51eb6f4aebe6c4d4ffd";
    const V2_DOURADO: &str = "48524b4c454e43322424242424242424242424248066e16198fe36c7f3\
                              04fbab92259ec22cb759745836f9afc685956358ea";

    #[test]
    fn plaintext_is_not_encrypted() {
        assert!(!is_encrypted(b"empresa X trocou de socio"));
        assert!(!is_encrypted(b""));
        // Um magic sem nonce completo não é envelope de nenhuma versão.
        assert_eq!(sealed_version(b"HRKLENC2curto"), None);
        assert_eq!(sealed_version(b"HRKLENC9............"), None);
    }

    #[test]
    fn keystore_create_get_shred() {
        let dir = tempfile::tempdir().unwrap();
        let ks = KeyStore::open(dir.path()).unwrap();
        let k1 = ks.get_or_create("eva").unwrap();
        // stable across calls
        assert_eq!(k1, ks.get_or_create("eva").unwrap());
        assert_eq!(Some(k1), ks.get("eva"));
        assert_eq!(ks.agent_count(), 1);

        // seal with the agent key, then shred -> key gone -> cannot open
        let c = ctx("eva", 1, b"content");
        let blob = seal_record(&k1, b"dados pessoais", &c);
        let legado = seal_v1(&k1, b"dados pessoais", b"eva");
        assert!(ks.shred("eva").unwrap());
        assert!(ks.get("eva").is_none());
        assert!(!ks.shred("eva").unwrap()); // idempotent
                                            // a fresh key for the same agent cannot decrypt the old blob
        let k2 = ks.get_or_create("eva").unwrap();
        assert!(open_record(&k2, &blob, &c, b"eva").is_none());
        assert!(open_record(&k2, &legado, &c, b"eva").is_none());
    }

    // No Unix (VM/produção Linux), a chave em claro no disco fica owner-only.
    // No Windows compila-se fora (ACLs herdam do perfil; sem API std).
    #[test]
    #[cfg(unix)]
    fn key_file_and_dir_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ks = KeyStore::open(dir.path()).unwrap();
        ks.get_or_create("eva").unwrap();
        let kmode = std::fs::metadata(ks.key_path("eva"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(kmode & 0o777, 0o600, "ficheiro .key deve ser 0600");
        let dmode = std::fs::metadata(dir.path()).unwrap().permissions().mode();
        assert_eq!(dmode & 0o777, 0o700, "dir de chaves deve ser 0700");
    }
}

#[cfg(test)]
mod testes_shred {
    use super::*;

    /// PROVA DETERMINISTA do lock. O shred desta instancia e parado na janela
    /// critica; um leitor tenta `get_or_create` durante a janela. COM
    /// exclusividade o leitor bloqueia ate o shred acabar e sai com uma chave
    /// NOVA. SEM ela (a mutacao) entra, le a chave real, re-cacheia-a, e depois
    /// do shred o `get` devolve a chave declarada apagada.
    #[test]
    fn leitor_na_janela_do_shred_nunca_reaviva_a_chave_apagada() {
        let (_d, ks) = loja();
        let antiga = ks.get_or_create("ana").unwrap();
        let barreira = Arc::new(std::sync::Barrier::new(2));
        *ks.ponto_shred.lock().unwrap() = Some(barreira.clone());

        let ks_shred = ks.clone();
        let fio_shred = std::thread::spawn(move || ks_shred.shred("ana"));
        // Esperar pelo FACTO, nao pelo relogio: a cache vazia para "ana"
        // significa que o shred ja executou o `remove` — e como o faz DEPOIS
        // de tomar o write-lock, esta agora parado na barreira com o lock na
        // mao. Um `sleep` aqui era uma corrida (o leitor podia ler a chave
        // antiga antes de o shred sequer comecar, o que e legitimo e nao e o
        // bug).
        let t0 = std::time::Instant::now();
        while ks.cache.get("ana").is_some() {
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(5),
                "o shred nunca chegou a janela"
            );
            std::thread::yield_now();
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let ks_leitor = ks.clone();
        std::thread::spawn(move || {
            let _ = tx.send(ks_leitor.get_or_create("ana"));
        });
        let na_janela = rx.recv_timeout(std::time::Duration::from_millis(300)).ok();

        barreira.wait();
        assert!(
            fio_shred.join().unwrap().unwrap(),
            "o shred tem de ter apagado"
        );
        *ks.ponto_shred.lock().unwrap() = None;

        if let Some(Ok(k)) = na_janela {
            assert_ne!(
                k, antiga,
                "o leitor entrou na janela e leu a chave que estava a ser apagada"
            );
        }
        assert_ne!(
            ks.get("ana"),
            Some(antiga),
            "o shred REVERTEU: a chave apagada voltou"
        );
    }

    /// O defeito: `shred` limpava a cache ANTES de zerar o ficheiro; um
    /// `get_or_create` concorrente relia o ficheiro a zeros, `read_key`
    /// aceitava-o, e o agente passava a cifrar com `[0; 32]` — cacheado para
    /// sempre. Estes testes fecham as duas portas: a chave nula nunca e uma
    /// chave, e o shred e exclusivo contra as leituras.
    fn loja() -> (tempfile::TempDir, Arc<KeyStore>) {
        let d = tempfile::tempdir().unwrap();
        let ks = KeyStore::open(d.path()).unwrap();
        (d, ks)
    }

    /// Um ficheiro de chave todo a zeros — o que o shred deixa entre
    /// sobrescrever e apagar, ou um crash a meio — NUNCA pode virar chave.
    #[test]
    fn ficheiro_a_zeros_nunca_e_uma_chave() {
        let (_d, ks) = loja();
        let k = ks.get_or_create("ana").unwrap();
        assert!(k.iter().any(|&b| b != 0), "uma chave a serio nao e nula");
        // Simular o estado intermedio do shred: ficheiro a zeros, cache vazia.
        ks.cache.remove("ana");
        std::fs::write(ks.key_path("ana"), [0u8; 32]).unwrap();
        // `get` nao pode devolver zeros.
        assert!(ks.get("ana").is_none(), "zeros no disco nao sao uma chave");
        // `get_or_create` tambem nao: falha alto (artefacto de crash) em vez
        // de cifrar com uma chave que toda a gente conhece.
        // Recusar e aceitavel; devolver [0;32] nunca.
        if let Ok(k) = ks.get_or_create("ana") {
            assert!(k.iter().any(|&b| b != 0), "devolveu a chave nula");
        }
        assert!(
            ks.cache
                .get("ana")
                .is_none_or(|k| k.iter().any(|&b| b != 0)),
            "a cache nao pode ficar envenenada com zeros"
        );
    }

    /// Depois do shred, o agente NAO tem chave (get = None, cache vazia) e a
    /// chave seguinte e nova — o apagamento nao reverte.
    #[test]
    fn shred_e_definitivo_e_a_chave_seguinte_e_nova() {
        let (_d, ks) = loja();
        let antiga = ks.get_or_create("ana").unwrap();
        assert!(ks.shred("ana").unwrap());
        assert!(ks.get("ana").is_none(), "depois do shred nao ha chave");
        assert!(
            ks.cache.get("ana").is_none(),
            "a cache nao pode ressuscitar o agente"
        );
        let nova = ks.get_or_create("ana").unwrap();
        assert_ne!(nova, antiga, "a chave nova nao pode ser a apagada");
        assert!(nova.iter().any(|&b| b != 0));
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: o shred deixa uma marca
    /// persistente que sobrevive à chave nova do mesmo agente e à reabertura
    /// do keystore — é o que deixa o leitor do log devolver o tombstone em vez
    /// de reportar adulteração nos registos selados com a chave destruída.
    #[test]
    fn shred_deixa_marca_persistente_que_sobrevive_a_chave_nova() {
        let (d, ks) = loja();
        ks.get_or_create("ana").unwrap();
        ks.get_or_create("rui").unwrap();
        assert!(!ks.was_shredded("ana"), "sem shred nao ha marca");
        assert!(ks.shred("ana").unwrap());
        assert!(ks.was_shredded("ana"));
        assert!(!ks.was_shredded("rui"), "a marca e por agente");
        // Chave nova do mesmo agente: a marca NAO desaparece.
        ks.get_or_create("ana").unwrap();
        assert!(ks.was_shredded("ana"));
        // A marca nao conta como chave viva.
        assert_eq!(ks.agent_count(), 2);
        // E e persistente: outra instancia sobre o mesmo directorio ve-a.
        let reaberto = KeyStore::open(d.path()).unwrap();
        assert!(reaberto.was_shredded("ana"));
        assert!(!reaberto.was_shredded("rui"));
        // Shred de um agente sem chave nao inventa marca.
        assert!(!ks.shred("ninguem").unwrap());
        assert!(!ks.was_shredded("ninguem"));
    }

    /// Auditoria recursiva 2026-10-03, iteração 2: um agente shredded antes
    /// de a marca existir (sem chave, sem marca) pode ser marcado sem chave;
    /// a marca é persistente, `mark_shredded` diz se foi ela que a criou, e
    /// `unmark_shredded` desfaz só essa marca sem tocar em chaves.
    #[test]
    fn marca_de_shred_pode_ser_escrita_e_desfeita_sem_chave() {
        let (d, ks) = loja();
        assert!(ks.mark_shredded("antigo").unwrap(), "marca nova");
        assert!(!ks.mark_shredded("antigo").unwrap(), "idempotente");
        assert!(ks.was_shredded("antigo"));
        assert_eq!(ks.agent_count(), 0, "a marca nao cria chave");
        assert!(KeyStore::open(d.path()).unwrap().was_shredded("antigo"));
        let viva = ks.get_or_create("viva").unwrap();
        assert!(ks.mark_shredded("viva").unwrap());
        ks.unmark_shredded("viva").unwrap();
        assert!(!ks.was_shredded("viva"));
        assert_eq!(ks.get("viva"), Some(viva), "desmarcar nao toca na chave");
        ks.unmark_shredded("nunca-marcado").unwrap();
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: uma falha de I/O ao ler a
    /// chave NÃO é ausência. O leitor de episódios decide "crypto-shredded" a
    /// partir de `Ok(None)`; se um erro de leitura também desse `None`, uma
    /// chave viva era relatada como apagada. Um directório no lugar do
    /// ficheiro dá um erro de leitura determinista em Unix e Windows.
    #[test]
    fn erro_de_io_na_chave_nao_e_confundido_com_shred() {
        let (d, ks) = loja();
        let k = ks.get_or_create("ana").unwrap();
        let path = ks.key_path("ana");
        let guardada = d.path().join("ana.key.bak");
        std::fs::rename(&path, &guardada).unwrap();
        std::fs::create_dir(&path).unwrap();

        // Instância nova: cache vazia, como depois de um restart.
        let fria = KeyStore::open(d.path()).unwrap();
        assert!(
            fria.try_get("ana").is_err(),
            "ficheiro de chave ilegível tem de ser erro, não `Ok(None)`"
        );
        // Ausência real continua a ser `Ok(None)`.
        assert_eq!(fria.try_get("ninguem").unwrap(), None);

        // Reposta a chave, volta a abrir — e nada ficou envenenado na cache.
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&guardada, &path).unwrap();
        assert_eq!(fria.try_get("ana").unwrap(), Some(k));

        // Depois de um shred verdadeiro, sim, `Ok(None)`.
        assert!(fria.shred("ana").unwrap());
        assert_eq!(fria.try_get("ana").unwrap(), None);
    }

    #[test]
    fn malformed_existing_key_is_not_shredding() {
        let (d, ks) = loja();
        ks.get_or_create("ana").unwrap();
        let path = ks.key_path("ana");
        for len in [0, 1, 31, 33, 64] {
            std::fs::write(&path, vec![1u8; len]).unwrap();
            let fria = KeyStore::open(d.path()).unwrap();
            assert_eq!(
                fria.try_get("ana").unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(!fria.was_shredded("ana"));
        }
        std::fs::remove_file(path).unwrap();
        assert_eq!(
            KeyStore::open(d.path()).unwrap().try_get("ana").unwrap(),
            None
        );
    }

    #[test]
    fn get_or_create_fails_fast_on_oversized_key_file() {
        let (d, ks) = loja();
        let path = ks.key_path("ana");
        std::fs::write(&path, vec![7u8; 64]).unwrap();
        let fria = KeyStore::open(d.path()).unwrap();
        let err = fria.get_or_create("ana").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("expected 32"),
            "deve preservar a razão de integridade: {err}"
        );
    }

    /// Stress: leitores concorrentes durante um shred nunca veem zeros nem a
    /// chave antiga depois de o shred ter devolvido. Com o lock isto e
    /// deterministicamente seguro; sem ele, apanhava zeros ou a chave velha.
    #[test]
    fn leitores_concorrentes_nunca_veem_zeros_durante_o_shred() {
        let (_d, ks) = loja();
        let antiga = ks.get_or_create("ana").unwrap();
        let vistas: std::sync::Arc<std::sync::Mutex<Vec<[u8; 32]>>> = Default::default();
        let mut fios = Vec::new();
        for _ in 0..8 {
            let ks = ks.clone();
            let vistas = vistas.clone();
            fios.push(std::thread::spawn(move || {
                for _ in 0..200 {
                    if let Ok(k) = ks.get_or_create("ana") {
                        vistas.lock().unwrap().push(k);
                    }
                }
            }));
        }
        // O que o lock garante e que ninguem tem em maos a chave que existia
        // ANTES de um shred depois de esse shred ter devolvido. Sem
        // exclusividade, um leitor cai entre o `remove` da cache e os zeros,
        // re-cacheia a chave real, e o "apagado" reverte em silencio.
        let mut revertidos = 0;
        for _ in 0..50 {
            let antes = ks.get_or_create("ana").unwrap();
            if ks.shred("ana").unwrap_or(false) && ks.get("ana") == Some(antes) {
                revertidos += 1;
            }
        }
        for f in fios {
            f.join().unwrap();
        }
        let vistas = vistas.lock().unwrap();
        assert!(!vistas.is_empty());
        assert!(
            vistas.iter().all(|k| k.iter().any(|&b| b != 0)),
            "um leitor viu a chave nula"
        );
        assert_eq!(
            revertidos, 0,
            "a chave apagada voltou a cache {revertidos} vezes: o shred reverteu"
        );
        let _ = antiga;
    }
}
