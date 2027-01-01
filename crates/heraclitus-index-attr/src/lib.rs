//! heraclitus-index-attr — o índice secundário AUTOMÁTICO.
//!
//! Um banco sem índices não é um banco. Esta view indexa **todos os atributos**
//! de cada evento — `(campo, valor) -> [LSN]` — para que uma consulta por CPF,
//! CNPJ, nome ou qualquer outro campo seja O(postings), não um scan do log.
//!
//! - **Automático/inteligente:** indexa qualquer campo presente nos `attrs`; não
//!   é preciso declarar índices.
//! - **View materializada:** `apply(lsn, event)` no append (read-your-own-writes)
//!   e reconstruível por replay determinístico a partir do LSN 0.
//! - **Persistido:** `checkpoint`/`open` (bincode) — num log de milhões de nós o
//!   arranque carrega o índice e só replaya a cauda, em vez de reconstruir tudo.
//!
//! O planeador de queries usa `lookup` para resolver `WHERE n.<campo> = "v"` sem
//! varrer a janela (ver heraclitus-query::plan).

use heraclitus_core::partes::{parte, PARTE_ATTR};
use heraclitus_core::retencao::{descartado, Intervalos};
use heraclitus_core::{CanonicalKeyCodec, Episode, EventKind, HeraclitusError, Lsn};
use heraclitus_views::View;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{hash_map::RandomState, BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::num::NonZeroU32;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod segmento;
use segmento::Segmento;

/// Uma linha do diff, ao nivel do CAMPO. Ver [`AttrIndex::diff`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffCampo {
    pub campo: String,
    /// Postings deste campo dentro de `[de, ate)`.
    pub eventos: usize,
    /// Postings na janela ANTERIOR de igual duracao — o termo de comparacao.
    pub eventos_anterior: usize,
    /// Valores cujo PRIMEIRO posting cai na janela — nunca antes vistos.
    pub valores_novos: usize,
    /// Valores com pelo menos um posting na janela.
    pub valores_ativos: usize,
    /// Valores que produziram eventos na janela anterior e ZERO nesta.
    pub valores_silenciosos: usize,
    /// Valores distintos indexados sob este campo, sem limite temporal.
    pub valores_total: usize,
    /// Postings totais do campo em todo o log — junto com `valores_total` diz
    /// se o campo e QUASE-UNICO (um valor distinto por evento, como um
    /// timestamp ou um uuid). Num campo desses "valor novo" nao e sinal
    /// nenhum: todos os valores sao novos por construcao. Quem apresenta
    /// precisa de saber isto para nao somar ruido a uma manchete.
    pub postings_total: usize,
    pub topo: Vec<DiffValor>,
}

/// Um valor concreto dentro de um [`DiffCampo`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffValor {
    pub valor: String,
    /// Postings dentro da janela.
    pub eventos: usize,
    /// Postings na janela anterior de igual duracao — o termo de comparacao
    /// que torna "calou-se" e "disparou" afirmacoes com significado.
    pub anterior: usize,
    /// Postings em TODO o passado antes de `de` — distingue "novo" de "ja ca
    /// estava" mesmo quando a janela anterior esta vazia.
    pub antes: usize,
    pub novo: bool,
    /// Estava ativo na janela anterior e emudeceu nesta.
    pub silencioso: bool,
}

/// Com limite (auditoria 2027-01-01): prefixo de comprimento forjado num
/// checkpoint adulterado não pode pedir alocação gigante/abortar. O teto é
/// generoso porque checkpoint legítimo pode ter centenas de MB.
const BINCODE_CFG: bincode::config::Configuration<
    bincode::config::LittleEndian,
    bincode::config::Varint,
    bincode::config::Limit<{ 4 * 1024 * 1024 * 1024 }>,
> = bincode::config::standard().with_limit::<{ 4 * 1024 * 1024 * 1024 }>();
const SNAPSHOT_FILE: &str = "attr_index.bin";
/// Onde se escreve um segmento limpo antes de ele tomar o lugar do antigo.
const LIMPEZA_FILE: &str = "attr_limpo.tmp";
/// Separador entre campo e valor na chave do índice (US, nunca aparece em dados).
const SEP: char = '\u{1f}';
/// Valores quase-ubíquos sem poder discriminante são ignorados (evita postings
/// gigantes que não ajudam a localizar nada).
const SKIP_VALUES: &[&str] = &["", "0", "-1", "nao", "sim", "true", "false", "null", "none"];
/// Valores maiores que isto são texto livre (descrições) — inúteis para busca
/// exata e fariam o índice explodir em RAM/disco. Identificadores e nomes
/// (CPF/CNPJ/códigos/razão social) ficam muito abaixo.
const MAX_VALUE_LEN: usize = 80;

/// Um par (campo, valor) de utilizador é indexável? Se NÃO, o índice de
/// atributos nunca o guardou, e uma procura por ele NÃO PODE ser respondida
/// pelo índice — quem perguntar tem de varrer.
///
/// Isto é a mesma decisão que o *ingest* toma ao construir o índice, extraída
/// para uma função pública por uma razão concreta: quando o planner assumia que
/// o índice sabia responder a tudo, uma procura por um valor ignorado
/// (`sim`, `true`, `0`, ou um texto longo) devolvia ZERO linhas sobre dados que
/// existem — o índice vazio era tomado como resposta final em vez de sinal de
/// "pergunta o log". O `Engine` chama isto para decidir se pode usar o índice
/// ou se tem de recuar para o varrimento.
///
/// O valor é comparado JÁ APARADO, como o *ingest* o guarda.
pub fn valor_indexavel(valor: &str) -> bool {
    let v = valor.trim();
    v.len() <= MAX_VALUE_LEN && !SKIP_VALUES.iter().any(|s| s.eq_ignore_ascii_case(v))
}

/// O índice tem um posting `_agent` guardado EXATAMENTE com esta grafia de
/// `agent_id`? Se NÃO, `lookup("_agent", agent_id)` devolve vazio mesmo com
/// eventos desse titular no log — e quem pergunta tem de varrer.
///
/// Auditoria recursiva 2026-10-03, iteração 1: o *ingest* não limita o
/// comprimento do `agent_id`, mas o `apply` só indexa `_agent` até
/// `MAX_VALUE_LEN` bytes, e guarda o valor aparado. Um titular no formato de
/// pseudonimização do próprio projeto (`titular:hmac-sha256:<64 hex>`, 84
/// bytes) ficava fora do índice e o `GET /titular/<id>` respondia "0 eventos"
/// com `indexado: true`. Usa o MESMO limite que o `apply`, para o `Engine` e
/// o índice nunca divergirem sobre o que lá está.
pub fn agente_indexavel(agent_id: &str) -> bool {
    let a = agent_id.trim();
    a == agent_id && !a.is_empty() && a.len() <= MAX_VALUE_LEN
}

/// Atributo reservado onde o `Engine` grava a chave de idempotência de um
/// `Append` (o `Engine` reexporta esta constante como `IDEMPOTENCY_KEY_ATTR`).
///
/// Este campo NÃO segue a regra de `valor_indexavel`, porque o índice não é
/// aqui um acelerador opcional: é a ÚNICA estrutura que o `Engine` consulta
/// para distinguir a primeira escrita de um retry. Auditoria recursiva
/// 2026-10-03, iteração 1: a chave passava a validação com valores como `0`,
/// `true`, `null` ou `sim`, mas o *ingest* saltava-os (SKIP_VALUES) — a
/// procura do retry vinha sempre vazia e o exactly-once quebrava em silêncio,
/// deixando duplicados (ou eventos diferentes com a mesma chave) para sempre
/// no log append-only. O mesmo para `AgentEvidence`, que não indexava atributo
/// nenhum.
pub const IDEMPOTENCY_KEY_FIELD: &str = "__heraclitus_idempotency_key";

/// O hash canónico do payload que o `Engine` grava ao lado da chave de
/// idempotência. É lido do PRÓPRIO episódio (depois de a chave dar o LSN) e
/// nunca procurado por valor, por isso não entra no índice: era um valor único
/// de 64 hex por evento, com dicionário e posting próprios. Uma consulta por
/// este campo recua para o varrimento (`conhece_campo` diz que não).
pub const IDEMPOTENCY_HASH_FIELD: &str = "__heraclitus_idempotency_hash";

/// Atributos internos com um valor aleatório por evento: nunca procurados por
/// valor, ficam fora do índice pela mesma razão do [`IDEMPOTENCY_HASH_FIELD`].
fn fora_do_indice(campo: &str) -> bool {
    matches!(
        campo,
        IDEMPOTENCY_HASH_FIELD
            | "__heraclitus_evidence_commitment"
            | "__heraclitus_evidence_salt"
            | "__heraclitus_author_proof"
    )
}

/// Pseudo-campo com o `agent_id` dos `AgentEvidence`, que a SPEC-0085 mantém
/// fora do `_agent` (e de todo o envelope genérico).
///
/// Sem ele, `MATCH (n) WHERE n.agent_id = "x"` não podia responder pelo índice:
/// o `_agent` não vê as evidências desse agente e a consulta tinha de varrer o
/// log inteiro (soak nightly de 20/10/2026: 23 → 557 ms de p50 entre 9,6 mil e
/// 81,8 mil eventos). É UM posting por evidência, o mesmo custo da excepção
/// que a chave de idempotência já tem — não o envelope de alta cardinalidade.
/// Fica separado do `_agent` para o relatório do titular (LGPD) não mudar.
pub const AGENT_EVIDENCE_FIELD: &str = "_agent_ev";

/// Os pseudo-campos do envelope: nunca vêm de `event.attrs` (o `Engine`
/// recusa-os na ingestão e o replay ignora-os em logs antigos).
pub const PSEUDO_CAMPOS: [&str; 3] = ["_agent", "_kind", AGENT_EVIDENCE_FIELD];

/// O `agent_id` aparado como o índice o guarda, se couber nele.
fn agente_do_envelope(event: &Episode) -> Option<&str> {
    let a = event.agent_id.trim();
    (!a.is_empty() && a.len() <= MAX_VALUE_LEN).then_some(a)
}

/// A chave de idempotência do episódio, tal como o índice a guarda (aparada),
/// se a tiver. Ignora só o que nunca pode ser uma chave válida (vazio ou acima
/// de MAX_VALUE_LEN — o `Engine` recusa chaves com mais de 80 caracteres).
fn chave_de_idempotencia(event: &Episode) -> Option<&str> {
    let v = event.attrs.get(IDEMPOTENCY_KEY_FIELD)?.trim();
    (!v.is_empty() && v.len() <= MAX_VALUE_LEN).then_some(v)
}

/// Magic do checkpoint comprimido. Um ficheiro v1 (bincode cru) nunca começa
/// por estes bytes, por isso a presença dele distingue os formatos sem ambiguidade.
const MAGIC_V2: &[u8; 4] = b"HATR";
/// **v3**: o `agent_id` passou a ser indexado sob `_agent`.
///
/// A subida de versao NAO e cosmetica — e o mecanismo de correcao. Um
/// checkpoint v2 foi escrito sem `_agent`; ao carrega-lo, o indice ficava a
/// conhecer o campo apenas para os eventos que chegassem DEPOIS, e a pegada de
/// um titular respondia "1 evento" sobre um log com 200. Dizer isso a um
/// titular de dados e uma declaracao falsa, e a guarda `indexado` nao a
/// apanhava: o campo existia, so estava incompleto.
///
/// Com a versao a subir, o `open` rejeita o checkpoint antigo e reconstroi por
/// replay a partir do LSN 0 — backfill completo, sem ninguem ter de se lembrar
/// de correr nada. Custa um replay no primeiro arranque apos a atualizacao.
/// **v4**: o `kind` passou a ser indexado sob `_kind`.
///
/// Mesma mecânica da v3, e pela mesma razão: um checkpoint v3 foi escrito sem
/// `_kind`. Carregá-lo deixava o índice a conhecer o campo só para os eventos
/// que chegassem DEPOIS — e uma query `MATCH (n:Contrato)` devolveria os
/// contratos novos e escondia os antigos, em silêncio, com ar de resposta
/// completa. Num banco de auditoria, uma resposta incompleta sem aviso é pior
/// que um erro.
///
/// Subir a versão faz o `open` recusar o checkpoint antigo e reconstruir por
/// replay desde o LSN 0. Custa um replay no primeiro arranque; num log de 10M
/// isso são minutos, uma vez.
#[cfg(test)]
const FORMAT_LEGACY_COMPRESSED: u16 = 4;
/// v5 troca apenas o checkpoint DERIVADO para IDs densos. O log canónico não
/// muda; checkpoints v4 e v1 continuam legíveis e são internados ao abrir.
///
/// Continua aceite em leitura por decisão explícita — ver [`FORMAT_CURRENT`].
#[cfg(test)]
const FORMAT_V5_SEM_CRC: u16 = 5;
/// **v6**: o cabeçalho passa a trazer um CRC-32 do resto do ficheiro.
///
/// Auditoria 2026-09-05, vaga 2 (R89). Até à v5 o checkpoint era
/// `MAGIC || versão || bincode`, sem uma única verificação de integridade, e a
/// corrupção era SILENCIOSA e COERENTE: um bit invertido no campo `base` de um
/// bloco DeltaBitpack faz `hume_kernel::compression` devolver `Some(..)` com o
/// comprimento certo e a lista inteira deslocada; um bit num byte ASCII do
/// dicionário muda o valor indexado (`cpf` -> `cpg`) e descodifica sem erro.
/// No GQL o pós-filtro `matches` do planner revalida e isso vira falsos
/// negativos; mas `Engine::titular` (resposta LGPD art. 18 I/II) usa o
/// `lookup("_agent", …)` cru — uma contagem errada e metadados de eventos de
/// OUTROS titulares apresentados como sendo deste. É exactamente a classe que
/// o perfil de release do workspace nomeia: "um índice silenciosamente errado
/// custa mais".
///
/// Layout: `MAGIC_V2 (4) || versão u16 LE (2) || crc u32 LE (4) || corpo`.
/// O CRC cobre `versão || corpo` (e não só o corpo) para que uma troca de byte
/// no número de versão também seja apanhada.
///
/// **Âmbito honesto**: isto detecta corrupção ACIDENTAL (bit rot, meio
/// degradado, escrita rasgada fora da janela do rename). NÃO é assinatura nem
/// MAC — quem adultera o corpo de propósito recalcula o CRC. Defesa contra
/// adulteração deliberada fica fora deste fix.
///
/// **v7**: separa os pseudo-campos do envelope dos atributos do cliente.
/// **v8**: acrescenta `_agent_ev` (o agente dos `AgentEvidence`). Um índice
/// v7 não tem esse posting para as evidências antigas, e o `Engine` toma
/// `_agent ∪ _agent_ev` como o conjunto COMPLETO de candidatos de
/// `agent_id = x`; por isso o v7 também é recusado.
/// **v9**: deixa de indexar `__heraclitus_idempotency_hash` (ver
/// `IDEMPOTENCY_HASH_FIELD`). Um v8 teria postings desse campo só para os
/// eventos antigos — uma resposta parcial —, por isso também é recusado.
/// Todos os formatos anteriores são recusados e reconstruídos do log.
/// O log canônico permanece inalterado; há um replay no primeiro arranque.
const FORMAT_CURRENT: u16 = 9;

#[cfg(test)]
mod regressions_g6 {
    use super::*;

    #[test]
    fn replay_nao_indexa_pseudocampos_do_cliente() {
        let mut idx = AttrIndex::new();
        let mut event = Episode::new("ana", EventKind::Observation, vec![]);
        event.attrs.insert("_agent".into(), "bia".into());
        event.attrs.insert("_kind".into(), "Forjado".into());
        idx.apply(0, &event);
        assert_eq!(&*idx.lookup("_agent", "ana"), &[0]);
        assert!(idx.lookup("_agent", "bia").is_empty());
        assert!(idx.lookup("_kind", "Forjado").is_empty());
        assert_eq!(&*idx.lookup("_kind", "Observation"), &[0]);
        assert_eq!(idx.field_entries("_agent"), 1);
    }

    #[test]
    fn checkpoint_v6_contaminado_exige_replay_mesmo_com_crc_correto() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = AttrIndex::new();
        idx.apply(0, &Episode::new("ana", EventKind::Observation, vec![]));
        idx.inner.upsert_exact("_agent", "bia", 0);
        idx.save(dir.path()).unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[4..6].copy_from_slice(&6u16.to_le_bytes());
        let crc = crc32_ieee(&[&bytes[4..6], &bytes[CABECALHO_V6..]]);
        bytes[6..10].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(path, bytes).unwrap();
        let (fresh, status) = AttrIndex::open_reportando(dir.path());
        assert_eq!(status, AberturaCheckpoint::Ilegivel);
        assert!(!fresh.has_applied());
        assert!(fresh.lookup("_agent", "bia").is_empty());
    }
}

/// Tabela do CRC-32 **IEEE 802.3** (polinómio reflectido `0xEDB88320`) — o
/// mesmo do `crc32fast`/zip/gzip. NÃO é CRC-32**C** (Castagnoli, `0x82F63B78`),
/// que é o que o log usa em `heraclitus-log::cpm`; os nomes são trocados com
/// frequência e aqui não se repete esse erro.
///
/// Feito à mão em vez de puxar `crc32fast`: são 4 bytes de checksum gravados
/// uma vez por checkpoint, e a dependência nova mexeria na entrada deste crate
/// no `Cargo.lock` do workspace por zero benefício de desempenho aqui. A
/// correcção da tabela está presa pelo vector conhecido em
/// `crc32_bate_com_o_vector_conhecido`.
pub(crate) const TABELA_CRC32: [u32; 256] = {
    let mut tabela = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        tabela[i] = c;
        i += 1;
    }
    tabela
};

/// CRC-32 IEEE sobre a concatenação de `partes` — sem as concatenar em memória
/// (o corpo do checkpoint pode ter centenas de MB).
fn crc32_ieee(partes: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for parte in partes {
        for &byte in *parte {
            crc = TABELA_CRC32[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
    }
    !crc
}

// CRC is computed while encoding, without an encoded snapshot in RAM.
struct CrcWriter<W> {
    inner: W,
    crc: u32,
}
impl<W: std::io::Write> std::io::Write for CrcWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(bytes)?;
        for &byte in &bytes[..n] {
            self.crc = TABELA_CRC32[((self.crc ^ byte as u32) & 0xff) as usize] ^ (self.crc >> 8);
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Dimensão do cabeçalho v6: magic (4) + versão (2) + CRC (4).
const CABECALHO_V6: usize = 10;

/// Espelho do [`ResidentSnapshot`] com os postings **comprimidos**.
///
/// A estrutura (chaves, mapas) continua a ir em bincode — é texto e metadados,
/// onde os codecs de inteiros não ajudam. O que muda são as colunas de `Lsn`:
/// postings de um índice invertido são LSNs em ordem crescente estrita, o caso
/// exato em que delta+bitpack ganha muito. Com 4 KB por posting a 8 bytes cada,
/// passar para ~1 bit por LSN não é um ganho marginal.
/// Abaixo disto o cabecalho do codec nunca compensa; nem vale a pena medir.
const MIN_PARA_MEDIR: usize = 8;

/// Escolhe a forma mais curta para uma coluna de postings.
///
/// Devolve `Some(blob)` se o codec ganhar, `None` se o bincode cru for melhor.
/// A escolha e MEDIDA, nao presumida: o bincode ja codifica inteiros em varint,
/// por isso uma lista de um LSN pequeno custa-lhe 1-2 bytes, enquanto o
/// cabecalho autodescritivo do codec custa 9 antes de qualquer dado.
fn escolher_forma(v: &[Lsn]) -> Option<Vec<u8>> {
    if v.len() < MIN_PARA_MEDIR {
        return None;
    }
    let packed = hume_kernel::compression::column::encode(v);
    let plain = bincode::serde::encode_to_vec(v, BINCODE_CFG)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    (packed.len() < plain).then_some(packed)
}

#[inline]
fn postings_estritamente_crescentes(postings: &[Lsn]) -> bool {
    postings.windows(2).all(|pair| pair[0] < pair[1])
}

/// ID reversível de `(field, value)`. O par ocupa 8 bytes em vez de uma
/// `String` de 24 bytes + alocação + os bytes repetidos do nome do campo.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct AttrKey {
    field: u32,
    value: u32,
}

/// Dicionário reversível que guarda os bytes de cada string exatamente uma vez.
///
/// `HashMap<String, id> + Vec<String>` duplicaria todos os bytes para oferecer
/// lookup e materialização. Aqui o mapa aponta para uma cadeia de IDs por hash;
/// a comparação final com o `Box<str>` torna colisões totalmente corretas.
/// `RandomState` mantém resistência a entradas adversariais.
struct StringDictionary {
    strings: Vec<Box<str>>,
    heads: HashMap<u64, NonZeroU32>,
    next_collision: Vec<Option<NonZeroU32>>,
    hash_builder: RandomState,
    /// Soma dos comprimentos de `strings`.
    bytes: u64,
}

impl Default for StringDictionary {
    fn default() -> Self {
        Self {
            strings: Vec::new(),
            heads: HashMap::new(),
            next_collision: Vec::new(),
            hash_builder: RandomState::new(),
            bytes: 0,
        }
    }
}

impl StringDictionary {
    fn resident_bytes(&self) -> u64 {
        use heraclitus_core::memoria::{de_hashmap, de_vec};
        de_vec::<Box<str>>(self.strings.capacity())
            + self.bytes
            + de_hashmap::<u64, NonZeroU32>(self.heads.capacity())
            + de_vec::<Option<NonZeroU32>>(self.next_collision.capacity())
    }

    #[inline]
    fn link(id: u32) -> NonZeroU32 {
        // `intern` never permits id == u32::MAX.
        NonZeroU32::new(id + 1).expect("dictionary id + 1 is non-zero")
    }

    #[inline]
    fn id_from_link(link: NonZeroU32) -> u32 {
        link.get() - 1
    }

    #[inline]
    fn hash(&self, text: &str) -> u64 {
        self.hash_builder.hash_one(text)
    }

    fn id(&self, text: &str) -> Option<u32> {
        let mut current = self.heads.get(&self.hash(text)).copied();
        while let Some(link) = current {
            let id = Self::id_from_link(link);
            if self.strings[id as usize].as_ref() == text {
                return Some(id);
            }
            current = self.next_collision[id as usize];
        }
        None
    }

    fn intern(&mut self, text: &str) -> u32 {
        if let Some(id) = self.id(text) {
            return id;
        }
        assert!(
            self.strings.len() < u32::MAX as usize,
            "attribute dictionary exhausted u32 IDs"
        );
        let id = self.strings.len() as u32;
        let hash = self.hash(text);
        let previous_head = self.heads.insert(hash, Self::link(id));
        self.strings.push(text.into());
        self.next_collision.push(previous_head);
        self.bytes += text.len() as u64;
        id
    }

    fn get(&self, id: u32) -> Option<&str> {
        self.strings.get(id as usize).map(AsRef::as_ref)
    }

    fn materialize(&self) -> Vec<String> {
        self.strings.iter().map(|s| s.to_string()).collect()
    }

    fn from_materialized(strings: Vec<String>) -> Option<Self> {
        let mut dictionary = Self::default();
        for (expected, text) in strings.into_iter().enumerate() {
            if dictionary.intern(&text) as usize != expected {
                return None; // string duplicada ou IDs não canónicos
            }
        }
        Some(dictionary)
    }
}

#[derive(Default)]
struct AttrDictionary {
    fields: StringDictionary,
    values: StringDictionary,
}

impl AttrDictionary {
    fn intern(&mut self, field: &str, value: &str) -> AttrKey {
        AttrKey {
            field: self.fields.intern(field),
            value: self.values.intern(value),
        }
    }

    fn key(&self, field: &str, value: &str) -> Option<AttrKey> {
        Some(AttrKey {
            field: self.fields.id(field)?,
            value: self.values.id(value)?,
        })
    }

    fn decode(&self, key: AttrKey) -> Option<(&str, &str)> {
        Some((self.fields.get(key.field)?, self.values.get(key.value)?))
    }
}

#[derive(Default)]
struct ResidentSnapshot {
    watermark: Lsn,
    applied: bool,
    dictionary: AttrDictionary,
    exact: HashMap<AttrKey, Vec<Lsn>>,
    numeric: HashMap<u32, BTreeMap<u64, Vec<Lsn>>>,
    /// Bytes alocados pelos postings de `exact` e `numeric`. Contados quando
    /// crescem: percorrer todas as chaves para os somar segurava as escritas
    /// dezenas de milissegundos, a cada 4096 registos.
    bytes_postings: u64,
}

/// Checkpoint v5: dicionários reversíveis + chaves densas, com postings ainda
/// escolhidos por tamanho entre bincode e o codec de colunas do HUME.
#[derive(Serialize, Deserialize)]
struct CompressedSnapshot {
    watermark: Lsn,
    applied: bool,
    fields: Vec<String>,
    values: Vec<String>,
    /// Colunas onde o bincode varint ja e melhor -- a maioria, num indice com
    /// muitos valores quase unicos.
    exact_plain: HashMap<AttrKey, Vec<Lsn>>,
    /// Colunas onde o codec ganha. Uma chave vive num mapa OU no outro.
    ///
    /// Sao dois mapas e nao um enum por coluna porque o discriminante custa um
    /// byte POR COLUNA: com 50.000 colunas minusculas isso sozinho fazia o
    /// ficheiro crescer 5,6%. Num ficheiro dominado por metadados, a
    /// autodescricao paga-se em bytes.
    exact_packed: HashMap<AttrKey, Vec<u8>>,
    numeric_plain: HashMap<u32, BTreeMap<u64, Vec<Lsn>>>,
    numeric_packed: HashMap<u32, BTreeMap<u64, Vec<u8>>>,
}

// Serialize the existing v6 wire layout while retaining only one compressed
// posting column at a time. No resident postings or dictionaries are cloned.
#[derive(Serialize)]
struct StreamingSnapshot<'a> {
    watermark: Lsn,
    applied: bool,
    fields: &'a [Box<str>],
    values: &'a [Box<str>],
    exact_plain: ExactColumns<'a>,
    exact_packed: ExactColumns<'a>,
    numeric_plain: NumericColumns<'a>,
    numeric_packed: NumericColumns<'a>,
}
struct ExactColumns<'a> {
    columns: &'a HashMap<AttrKey, Vec<Lsn>>,
    packed: bool,
}
impl Serialize for ExactColumns<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let count = self
            .columns
            .values()
            .filter(|v| escolher_forma(v).is_some() == self.packed)
            .count();
        let mut map = serializer.serialize_map(Some(count))?;
        for (key, values) in self.columns {
            match escolher_forma(values) {
                Some(blob) if self.packed => map.serialize_entry(key, &blob)?,
                None if !self.packed => map.serialize_entry(key, values)?,
                _ => {}
            }
        }
        map.end()
    }
}
struct NumericColumns<'a> {
    columns: &'a HashMap<u32, BTreeMap<u64, Vec<Lsn>>>,
    packed: bool,
}
struct NumericValues<'a> {
    values: &'a BTreeMap<u64, Vec<Lsn>>,
    packed: bool,
}
impl Serialize for NumericValues<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let count = self
            .values
            .values()
            .filter(|v| escolher_forma(v).is_some() == self.packed)
            .count();
        let mut map = serializer.serialize_map(Some(count))?;
        for (key, values) in self.values {
            match escolher_forma(values) {
                Some(blob) if self.packed => map.serialize_entry(key, &blob)?,
                None if !self.packed => map.serialize_entry(key, values)?,
                _ => {}
            }
        }
        map.end()
    }
}
impl Serialize for NumericColumns<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let count = self
            .columns
            .values()
            .filter(|by_value| {
                by_value
                    .values()
                    .any(|v| escolher_forma(v).is_some() == self.packed)
            })
            .count();
        let mut map = serializer.serialize_map(Some(count))?;
        for (field, by_value) in self.columns {
            if by_value
                .values()
                .any(|v| escolher_forma(v).is_some() == self.packed)
            {
                map.serialize_entry(
                    field,
                    &NumericValues {
                        values: by_value,
                        packed: self.packed,
                    },
                )?;
            }
        }
        map.end()
    }
}
impl<'a> From<&'a ResidentSnapshot> for StreamingSnapshot<'a> {
    fn from(s: &'a ResidentSnapshot) -> Self {
        Self {
            watermark: s.watermark,
            applied: s.applied,
            fields: &s.dictionary.fields.strings,
            values: &s.dictionary.values.strings,
            exact_plain: ExactColumns {
                columns: &s.exact,
                packed: false,
            },
            exact_packed: ExactColumns {
                columns: &s.exact,
                packed: true,
            },
            numeric_plain: NumericColumns {
                columns: &s.numeric,
                packed: false,
            },
            numeric_packed: NumericColumns {
                columns: &s.numeric,
                packed: true,
            },
        }
    }
}

impl From<&ResidentSnapshot> for CompressedSnapshot {
    fn from(s: &ResidentSnapshot) -> Self {
        let mut exact_plain = HashMap::new();
        let mut exact_packed = HashMap::new();
        for (k, v) in &s.exact {
            match escolher_forma(v) {
                Some(blob) => {
                    exact_packed.insert(*k, blob);
                }
                None => {
                    exact_plain.insert(*k, v.clone());
                }
            }
        }
        let mut numeric_plain: HashMap<u32, BTreeMap<u64, Vec<Lsn>>> = HashMap::new();
        let mut numeric_packed: HashMap<u32, BTreeMap<u64, Vec<u8>>> = HashMap::new();
        for (campo, por_valor) in &s.numeric {
            for (chave, v) in por_valor {
                match escolher_forma(v) {
                    Some(blob) => {
                        numeric_packed
                            .entry(*campo)
                            .or_default()
                            .insert(*chave, blob);
                    }
                    None => {
                        numeric_plain
                            .entry(*campo)
                            .or_default()
                            .insert(*chave, v.clone());
                    }
                }
            }
        }
        Self {
            watermark: s.watermark,
            applied: s.applied,
            fields: s.dictionary.fields.materialize(),
            values: s.dictionary.values.materialize(),
            exact_plain,
            exact_packed,
            numeric_plain,
            numeric_packed,
        }
    }
}

impl CompressedSnapshot {
    /// `None` se alguma coluna não descodificar — o chamador degrada para
    /// rebuild por replay, que é sempre correto por construção.
    fn expand(self) -> Option<ResidentSnapshot> {
        use hume_kernel::compression::column;
        let mut exact = self.exact_plain;
        for (k, blob) in self.exact_packed {
            exact.insert(k, column::decode(&blob)?);
        }
        let mut numeric = self.numeric_plain;
        for (campo, por_valor) in self.numeric_packed {
            let m = numeric.entry(campo).or_default();
            for (chave, blob) in por_valor {
                m.insert(chave, column::decode(&blob)?);
            }
        }
        let dictionary = AttrDictionary {
            fields: StringDictionary::from_materialized(self.fields)?,
            values: StringDictionary::from_materialized(self.values)?,
        };
        if exact.keys().any(|key| dictionary.decode(*key).is_none())
            || numeric
                .keys()
                .any(|field| dictionary.fields.get(*field).is_none())
            || exact
                .values()
                .any(|postings| !postings_estritamente_crescentes(postings))
            || numeric.values().any(|by_value| {
                by_value
                    .values()
                    .any(|postings| !postings_estritamente_crescentes(postings))
            })
        {
            return None;
        }
        let bytes_postings = exact
            .values()
            .chain(numeric.values().flat_map(|m| m.values()))
            .map(|p| heraclitus_core::memoria::de_vec::<Lsn>(p.capacity()))
            .sum();
        Some(ResidentSnapshot {
            watermark: self.watermark,
            applied: self.applied,
            dictionary,
            exact,
            numeric,
            bytes_postings,
        })
    }
}

/// Layout v4/v1 antigo, mantido exclusivamente para restore e para medir o
/// baseline. O estado residente nunca usa estas Strings compostas.
#[derive(Default, Serialize, Deserialize)]
struct LegacySnapshot {
    watermark: Lsn,
    applied: bool,
    /// `"campo\u{1f}valor" -> [LSN]` (postings em ordem crescente de LSN).
    exact: HashMap<String, Vec<Lsn>>,
    /// Índice ORDENADO por valor numérico: `campo -> valor(f64 ordenável) ->
    /// [LSN]` (padrão Qdrant de range filtering). A chave é o f64 mapeado num
    /// u64 que preserva a ordem total, para o BTreeMap poder fazer `range()`.
    /// Formato de checkpoint incompatível com o anterior: `open` degrada para
    /// rebuild por replay (correto por construção).
    numeric: HashMap<String, BTreeMap<u64, Vec<Lsn>>>,
}

#[cfg(test)]
#[derive(Serialize, Deserialize)]
struct LegacyCompressedSnapshot {
    watermark: Lsn,
    applied: bool,
    exact_plain: HashMap<String, Vec<Lsn>>,
    exact_packed: HashMap<String, Vec<u8>>,
    numeric_plain: HashMap<String, BTreeMap<u64, Vec<Lsn>>>,
    numeric_packed: HashMap<String, BTreeMap<u64, Vec<u8>>>,
}

#[cfg(test)]
impl From<&LegacySnapshot> for LegacyCompressedSnapshot {
    fn from(s: &LegacySnapshot) -> Self {
        let mut exact_plain = HashMap::new();
        let mut exact_packed = HashMap::new();
        for (key, postings) in &s.exact {
            match escolher_forma(postings) {
                Some(blob) => {
                    exact_packed.insert(key.clone(), blob);
                }
                None => {
                    exact_plain.insert(key.clone(), postings.clone());
                }
            }
        }
        let mut numeric_plain: HashMap<String, BTreeMap<u64, Vec<Lsn>>> = HashMap::new();
        let mut numeric_packed: HashMap<String, BTreeMap<u64, Vec<u8>>> = HashMap::new();
        for (field, by_value) in &s.numeric {
            for (value, postings) in by_value {
                match escolher_forma(postings) {
                    Some(blob) => {
                        numeric_packed
                            .entry(field.clone())
                            .or_default()
                            .insert(*value, blob);
                    }
                    None => {
                        numeric_plain
                            .entry(field.clone())
                            .or_default()
                            .insert(*value, postings.clone());
                    }
                }
            }
        }
        Self {
            watermark: s.watermark,
            applied: s.applied,
            exact_plain,
            exact_packed,
            numeric_plain,
            numeric_packed,
        }
    }
}

fn legacy_key(field: &str, value: &str) -> String {
    let mut key = String::with_capacity(field.len() + value.len() + 1);
    key.push_str(field);
    key.push(SEP);
    key.push_str(value);
    key
}

impl ResidentSnapshot {
    fn to_legacy(&self) -> LegacySnapshot {
        let exact = self
            .exact
            .iter()
            .filter_map(|(key, postings)| {
                let (field, value) = self.dictionary.decode(*key)?;
                Some((legacy_key(field, value), postings.clone()))
            })
            .collect();
        let numeric = self
            .numeric
            .iter()
            .filter_map(|(field, postings)| {
                Some((
                    self.dictionary.fields.get(*field)?.to_owned(),
                    postings.clone(),
                ))
            })
            .collect();
        LegacySnapshot {
            watermark: self.watermark,
            applied: self.applied,
            exact,
            numeric,
        }
    }

    fn upsert_exact(&mut self, field: &str, value: &str, lsn: Lsn) -> AttrKey {
        let key = self.dictionary.intern(field, value);
        let postings = self.exact.entry(key).or_default();
        contar(&mut self.bytes_postings, postings, |p| {
            insert_sorted(p, lsn)
        });
        key
    }

    fn upsert_numeric(&mut self, field: u32, valor: u64, lsn: Lsn) {
        let postings = self
            .numeric
            .entry(field)
            .or_default()
            .entry(valor)
            .or_default();
        contar(&mut self.bytes_postings, postings, |p| {
            insert_sorted(p, lsn)
        });
    }

    /// Uma cópia sem os registos de `fora`. Os dicionários também são novos: os
    /// valores que só o que saiu tinha não podem ficar neles.
    fn sem(&self, fora: &Intervalos) -> Self {
        use heraclitus_core::memoria::de_vec;
        let mut novo = Self {
            watermark: self.watermark,
            applied: self.applied,
            ..Self::default()
        };
        let mut bytes = 0;
        let mut ficam = |lsns: &[Lsn]| {
            let mut v: Vec<Lsn> = lsns.iter().copied().filter(|l| !fora.contem(*l)).collect();
            v.shrink_to_fit();
            bytes += de_vec::<Lsn>(v.capacity());
            (!v.is_empty()).then_some(v)
        };
        for (chave, lsns) in &self.exact {
            if let (Some((campo, valor)), Some(lsns)) =
                (self.dictionary.decode(*chave), ficam(lsns))
            {
                novo.exact
                    .insert(novo.dictionary.intern(campo, valor), lsns);
            }
        }
        for (campo, por_valor) in &self.numeric {
            let por_valor: BTreeMap<_, _> = por_valor
                .iter()
                .filter_map(|(k, v)| Some((*k, ficam(v)?)))
                .collect();
            if let (Some(campo), false) = (self.dictionary.fields.get(*campo), por_valor.is_empty())
            {
                let campo = novo.dictionary.fields.intern(campo);
                novo.numeric.insert(campo, por_valor);
            }
        }
        novo.bytes_postings = bytes;
        novo
    }

    fn postings(&self, field: &str, value: &str) -> Option<&[Lsn]> {
        let key = self.dictionary.key(field, value)?;
        self.exact.get(&key).map(Vec::as_slice)
    }

    /// Bytes residentes, estimados pelas capacidades (ver
    /// `heraclitus_core::memoria`). O(campos): pergunta-se a cada passo.
    fn resident_bytes(&self) -> u64 {
        use heraclitus_core::memoria::{de_btree, de_hashmap};
        self.dictionary.fields.resident_bytes()
            + self.dictionary.values.resident_bytes()
            + de_hashmap::<AttrKey, Vec<Lsn>>(self.exact.capacity())
            + de_hashmap::<u32, BTreeMap<u64, Vec<Lsn>>>(self.numeric.capacity())
            + self
                .numeric
                .values()
                .map(|mapa| de_btree::<u64, Vec<Lsn>>(mapa.len()))
                .sum::<u64>()
            + self.bytes_postings
    }
}

// SPEC-009: a chave numérica ordenável é o `CanonicalKeyCodec::encode_f64` do
// core — ordem total correta, com colapso de NaN e normalização de -0.0→+0.0
// (o `f64_ordered` ad-hoc anterior não tratava esses casos). Para todo valor
// finito ≠ -0.0 a codificação é bit-idêntica à anterior, logo os checkpoints
// existentes permanecem legíveis.

/// Como é que o checkpoint foi (ou não foi) aproveitado.
///
/// Auditoria 2026-09-05, vaga 2 (R90). Existe para o chamador poder AVISAR.
/// Até aqui, `open` devolvia um índice vazio tanto para "não há ficheiro"
/// (primeiro arranque, normal) como para "havia e foi recusado" (corrompido,
/// formato desconhecido, CRC v6 que não bate) — e as duas degradações eram
/// mudas. Não há incorrecção: o `Engine::open` replaya o log inteiro e o índice
/// fica certo. O que há é CUSTO e SILÊNCIO: um checkpoint corrompido
/// transforma um arranque de cauda num rebuild integral (minutos ou horas num
/// log grande) e a fase de boot imprimia exactamente a mesma linha nos dois
/// casos, pelo que o operador não conseguia distinguir "lento porque o
/// checkpoint estava corrompido" de "lento por outra razão" — e uma corrupção
/// recorrente (disco, fsync, downgrade de formato) nunca chegava a ser notada.
///
/// O precedente está no crate irmão: `ViewRegistry::open` degrada de forma
/// equivalente MAS avisa (`heraclitus-views/src/lib.rs:122`, "watermarks.json
/// ilegível; as views vão ser reconstruídas do LSN 0").
///
/// O aviso não é emitido aqui: este crate não depende de `tracing` e não vale
/// uma dependência nova por uma linha de log. Quem chama (`heraclitus-server`)
/// já a tem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AberturaCheckpoint {
    /// Snapshot lido; só a cauda `(watermark, head]` vai ser replayada.
    Carregado,
    /// Não havia ficheiro: primeiro arranque ou log virgem. Normal, não avisa.
    Ausente,
    /// O ficheiro existia e foi RECUSADO (magic/versão/bincode/expand/CRC).
    /// O índice vai ser reconstruído desde o LSN 0.
    Ilegivel,
    /// O ficheiro existe mas não se leu (permissão, EIO, ...). Distinto de
    /// [`AberturaCheckpoint::Ausente`] de propósito: é sintoma de hardware.
    ErroIo(String),
}

/// Teto padrão do segmento ativo em RAM (issue #49). Ao passar dele, o
/// snapshot residente é selado em disco e a RAM libertada. Sobrescrevível
/// com `HERACLITUS_ATTR_RAM_MB` (0 = sem teto, comportamento antigo).
const TETO_PADRAO_BYTES: u64 = 256 << 20;

fn teto_bytes() -> u64 {
    match std::env::var("HERACLITUS_ATTR_RAM_MB") {
        Ok(v) => v
            .trim()
            .parse::<u64>()
            .map(|mb| mb << 20)
            .unwrap_or(TETO_PADRAO_BYTES),
        Err(_) => TETO_PADRAO_BYTES,
    }
}

/// Índice invertido de atributos. Persistido e reconstruível por replay.
///
/// O estado residente é só o segmento ATIVO, com teto em bytes; segmentos
/// selados vivem em disco (ver `segmento`) e as consultas fazem fan-out.
/// Antes, tudo vivia em RAM (~623 B/registro) e o boot morria por OOM a
/// reconstruir o índice inteiro (issue #49).
pub struct AttrIndex {
    inner: ResidentSnapshot,
    /// Segmentos selados em disco, do mais antigo ao mais recente.
    segmentos: Vec<Arc<Segmento>>,
    /// Os registos que as ordens de retenção mandaram sair. Quem consulta deixa de os
    /// ver já. Da memória e do checkpoint saem na gravação seguinte, e dos segmentos
    /// por [`AttrIndex::por_limpar`].
    fora: Arc<Intervalos>,
    /// O que está em memória ainda pode ter registos de `fora`.
    sujo: bool,
    /// Diretório dos segmentos/checkpoint, quando conhecido (`open`/`save`).
    /// Sem diretório não há para onde selar: o índice fica residente.
    dir: std::sync::Mutex<Option<PathBuf>>,
    /// O que está a ser gravado por quem chamou [`AttrIndex::congelar`]. Já
    /// não muda: grava-se sem lock nenhum, e as consultas continuam a lê-lo.
    congelado: Option<Arc<ResidentSnapshot>>,
    /// O que entrou enquanto `congelado` era gravado e ainda não voltou ao
    /// ativo, e as chaves que faltam (ver [`AttrIndex::juntar`]).
    por_juntar: Option<ResidentSnapshot>,
    faltam_juntar: Vec<AttrKey>,
    /// Quem tem o índice sela-o por fora (`cheio` + `congelar`). Sem isto,
    /// o `apply` sela ali mesmo: serve no replay, em que ninguém espera.
    selado_por_fora: bool,
    /// Teto de bytes do segmento ativo (0 = sem teto).
    teto: u64,
    /// Applies desde a última verificação de teto.
    desde_check: u32,
    /// Sequência para nomes de segmento únicos dentro do mesmo watermark.
    seq_segmento: u64,
    /// Há mutações que o último `save` (ou o checkpoint carregado) não cobre.
    ///
    /// Sem isto o arranque e o checkpoint periódico regravavam o índice
    /// INTEIRO mesmo sem um único evento novo — escrita completa e um
    /// `sync_all` por nada a cada boot e a cada intervalo. Só `apply`/`reset`
    /// mudam o estado (ambos com `&mut self`), e `save` corre com `&self` sob o
    /// lock de leitura, portanto nenhuma mutação se cruza com ele. Na gravação
    /// por fora, `congelar` baixa-o e uma falha volta a levantá-lo.
    dirty: std::sync::atomic::AtomicBool,
}

impl Default for AttrIndex {
    fn default() -> Self {
        Self {
            inner: ResidentSnapshot::default(),
            segmentos: Vec::new(),
            fora: Arc::default(),
            sujo: false,
            congelado: None,
            por_juntar: None,
            faltam_juntar: Vec::new(),
            selado_por_fora: false,
            dir: std::sync::Mutex::new(None),
            teto: teto_bytes(),
            desde_check: 0,
            seq_segmento: 0,
            dirty: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl AttrIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Um índice por encher que pode selar em `dir`. Não lê nem apaga o que lá
    /// está: os segmentos anteriores ainda podem estar a servir consultas, e
    /// saem no primeiro checkpoint deste.
    pub fn vazio_em(dir: impl AsRef<Path>) -> Self {
        let mut idx = Self::default();
        idx.usar(dir.as_ref());
        idx
    }

    fn usar(&mut self, dir: &Path) {
        *self.dir.get_mut().unwrap() = Some(dir.to_path_buf());
        // Um segmento novo nunca toma o nome de um que já lá esteja.
        self.seq_segmento = segmentos_em_disco(dir)
            .iter()
            .filter_map(|p| p.file_stem()?.to_str()?.rsplit('_').next()?.parse().ok())
            .max()
            .unwrap_or(0);
    }

    /// O que está em memória, do mais antigo para o mais novo: o que está a
    /// ser gravado, o que entrou entretanto e o ativo. Fora das gravações é só
    /// o ativo.
    fn camadas(&self) -> impl Iterator<Item = &ResidentSnapshot> {
        (self.congelado.as_deref().into_iter())
            .chain(self.por_juntar.as_ref())
            .chain(std::iter::once(&self.inner))
    }

    /// Cada par (campo, valor) em memória uma vez só, com os postings todos.
    fn cada_residente(&self, mut f: impl FnMut(&str, &str, &[Lsn])) {
        let camadas: Vec<_> = self.camadas().collect();
        for (i, camada) in camadas.iter().enumerate() {
            for (key, postings) in &camada.exact {
                let Some((campo, valor)) = camada.dictionary.decode(*key) else {
                    continue;
                };
                if camadas[..i]
                    .iter()
                    .any(|c| c.postings(campo, valor).is_some())
                {
                    continue; // já saiu, junto com o desta camada
                }
                let mut todos = Cow::Borrowed(postings.as_slice());
                for outra in &camadas[i + 1..] {
                    let mais = outra.postings(campo, valor).unwrap_or(&[]);
                    acrescentar(&mut todos, Cow::Borrowed(mais));
                }
                if self.sujo {
                    todos.to_mut().retain(|l| !self.fora.contem(*l));
                    if todos.is_empty() {
                        continue;
                    }
                }
                f(campo, valor, &todos);
            }
        }
    }

    /// Watermark total: o maior entre o que está em memória e os selados.
    fn watermark_total(&self) -> Lsn {
        self.segmentos
            .iter()
            .map(|s| s.watermark)
            .chain(self.camadas().map(|c| c.watermark))
            .max()
            .unwrap_or(0)
    }

    /// Sela o segmento ativo em disco se ele passou do teto de RAM.
    /// Chamado do `apply` no replay, em que um só fio entrega os LSNs por
    /// ordem; falha de I/O mantém o estado residente e tenta de novo na
    /// próxima verificação — selar é otimização de memória, nunca pode perder
    /// postings.
    ///
    /// Com escritas ao vivo é o dono do índice que sela, por
    /// [`congelar`](Self::congelar): aqui, uma escrita ficava com o lock
    /// durante segundos, e o LSN 6 podia ser selado com o 5 ainda por indexar.
    fn talvez_selar(&mut self) {
        if !self.selado_por_fora && self.cheio() {
            self.selar_aqui();
        }
    }

    /// Passa o que está em memória para um segmento em disco, seja quanto for.
    #[doc(hidden)]
    pub fn selar(&mut self) {
        let teto = std::mem::replace(&mut self.teto, 1);
        self.selar_aqui();
        self.teto = teto;
    }

    fn selar_aqui(&mut self) {
        let Some(dir) = self.dir.lock().unwrap().clone() else {
            return;
        };
        let Some(gravacao) = self.congelar() else {
            return;
        };
        let gravado = match gravacao.gravar(&dir) {
            Ok(gravado) => Some(gravado),
            Err(e) => {
                eprintln!(
                    "heraclitus: selagem do índice de atributos falhou ({e}); \
                     a manter o segmento residente"
                );
                None
            }
        };
        drop(self.terminar(gravado));
        while self.juntar(usize::MAX) {}
    }

    /// Passou do teto de RAM e pode ser selado?
    fn cheio(&self) -> bool {
        self.teto > 0
            && self.congelado.is_none()
            && self.por_juntar.is_none()
            && !self.inner.exact.is_empty()
            && self.inner.resident_bytes() > self.teto
            && self.dir.lock().unwrap().is_some()
    }

    /// Daqui em diante o `apply` nunca sela: quem tem o índice pergunta
    /// [`precisa_de_selar`](Self::precisa_de_selar) e grava por fora do lock.
    pub fn selar_por_fora(&mut self) {
        self.selado_por_fora = true;
    }

    /// O último `apply` deixou o segmento ativo acima do teto.
    pub fn precisa_de_selar(&self) -> bool {
        self.selado_por_fora && self.desde_check == 0 && self.cheio()
    }

    /// Separa tudo o que há para gravar, em tempo que não depende do tamanho:
    /// o segmento ativo fica imutável e as escritas seguintes entram num novo.
    /// `None` se não há nada que o disco não tenha.
    ///
    /// Quem chama garante que nenhum append está entre o log e o índice (no
    /// `Engine`, o lado exclusivo do `index_gate`): o que se grava é
    /// exatamente o que o índice tinha neste instante, e o watermark gravado
    /// não cobre nenhum LSN por indexar.
    ///
    /// Depois: [`Gravacao::gravar`] sem lock, [`terminar`](Self::terminar) e
    /// [`juntar`](Self::juntar) até devolver `false`. Uma gravação de cada vez.
    pub fn congelar(&mut self) -> Option<Gravacao> {
        // De uma gravação que entrou em pânico antes de chegar a `terminar`.
        drop(self.terminar(None));
        if self.congelado.is_some() || !self.is_dirty() {
            return None;
        }
        while self.juntar(usize::MAX) {}
        let selar = self.cheio();
        let (fora, sujo) = (self.fora.clone(), self.sujo);
        let dados = Arc::new(std::mem::take(&mut self.inner));
        self.inner.watermark = dados.watermark;
        self.inner.applied = dados.applied;
        self.congelado = Some(dados.clone());
        *self.dirty.get_mut() = false;
        if selar {
            self.seq_segmento += 1;
            // Vai encher outra vez até ao mesmo tamanho. Sem isto, as tabelas
            // duplicavam pelo caminho, cada vez com o lock na mão.
            self.inner.exact.reserve(dados.exact.len());
            let textos = &mut self.inner.dictionary.values;
            textos.heads.reserve(dados.dictionary.values.heads.len());
        }
        Some(Gravacao {
            dados,
            fora,
            sujo,
            selar: selar.then_some(self.seq_segmento),
            segmentos: self.nomes_dos_segmentos(),
        })
    }

    /// Fecha a gravação: `Some` com o que ela deu, `None` se falhou. Também em
    /// tempo constante. Selado, o que foi congelado deixa a memória (largue-se
    /// o que volta daqui já fora do lock: libertar também demora); se não,
    /// volta a ser o segmento ativo.
    pub fn terminar(&mut self, gravado: Option<Gravado>) -> impl Send {
        let congelado = self.congelado.take()?;
        let (mut limpos, mut segmento) = (None, None);
        match gravado {
            None => *self.dirty.get_mut() = true,
            Some(g) => {
                // Uma ordem que chegou entretanto fica para a gravação seguinte.
                self.sujo &= !Arc::ptr_eq(&g.fora, &self.fora);
                (limpos, segmento) = (g.limpos, g.segmento);
            }
        }
        if let Some(segmento) = segmento {
            self.segmentos.push(Arc::new(segmento));
            return Some(congelado);
        }
        let (dados, largado) = match limpos {
            Some(limpos) => (Ok(limpos), Some(congelado)),
            None => (Arc::try_unwrap(congelado), None),
        };
        match dados {
            Ok(dados) => {
                let entrou = std::mem::replace(&mut self.inner, dados);
                self.inner.watermark = self.inner.watermark.max(entrou.watermark);
                self.inner.applied |= entrou.applied;
                if !entrou.exact.is_empty() {
                    self.faltam_juntar = entrou.exact.keys().copied().collect();
                    self.por_juntar = Some(entrou);
                }
            }
            // A `Gravacao` ainda existe algures: as consultas continuam a
            // ler esta camada, e nada se perde.
            Err(dados) => self.congelado = Some(dados),
        }
        largado
    }

    /// Devolve ao ativo umas `n` chaves do que entrou durante a gravação, e
    /// diz se faltam mais. Cada passo é curto: quem chama larga o lock entre
    /// eles.
    pub fn juntar(&mut self, n: usize) -> bool {
        use heraclitus_core::memoria::de_vec;
        let Some(de) = &mut self.por_juntar else {
            return false;
        };
        let mut feitas = 0;
        while feitas < n {
            let Some(key) = self.faltam_juntar.pop() else {
                break;
            };
            let (Some(novos), Some((campo, valor))) =
                (de.exact.remove(&key), de.dictionary.decode(key))
            else {
                continue;
            };
            feitas += 1 + novos.len() / 64;
            de.bytes_postings -= de_vec::<Lsn>(novos.capacity());
            let key = self.inner.dictionary.intern(campo, valor);
            contar(
                &mut self.inner.bytes_postings,
                self.inner.exact.entry(key).or_default(),
                |p| juntar_postings(p, novos),
            );
        }
        while feitas < n {
            let Some(campo) = de.numeric.keys().next().copied() else {
                self.por_juntar = None;
                return false;
            };
            let Some((valor, novos)) = de.numeric.get_mut(&campo).and_then(|m| m.pop_first())
            else {
                de.numeric.remove(&campo);
                continue;
            };
            feitas += 1 + novos.len() / 64;
            de.bytes_postings -= de_vec::<Lsn>(novos.capacity());
            let nome = de.dictionary.fields.get(campo).expect("campo conhecido");
            let campo = self.inner.dictionary.fields.intern(nome);
            contar(
                &mut self.inner.bytes_postings,
                self.inner
                    .numeric
                    .entry(campo)
                    .or_default()
                    .entry(valor)
                    .or_default(),
                |p| juntar_postings(p, novos),
            );
        }
        true
    }

    fn nomes_dos_segmentos(&self) -> Vec<String> {
        self.segmentos.iter().map(|s| s.nome()).collect()
    }

    /// Abre o índice carregando o checkpoint de `dir` (vazio se não existir).
    pub fn open(dir: impl AsRef<Path>) -> Self {
        Self::open_reportando(dir).0
    }

    /// Como [`AttrIndex::open`], mas **diz o que aconteceu ao checkpoint**.
    ///
    /// Auditoria 2026-09-05, vaga 2 (R90).
    pub fn open_reportando(dir: impl AsRef<Path>) -> (Self, AberturaCheckpoint) {
        let path = dir.as_ref().join(SNAPSHOT_FILE);
        // v7 exige replay dos formatos anteriores: estes podem conter
        // postings de _agent/_kind forjados por atributos do cliente.
        // CRC e descodificação continuam em streaming.
        let chave = heraclitus_views::ckpt::chave_de(dir.as_ref());
        let selado = heraclitus_views::ckpt::esta_selado(&path);
        let lido = match (selado, &chave) {
            (true, Some(chave)) => Self::abrir_selado(&path, chave),
            (true, None) => Ok(Some(None)),
            (false, _) => Self::abrir_corrente_em_streaming(&path),
        };
        let _ = std::fs::remove_file(dir.as_ref().join(LIMPEZA_FILE));
        let montar = |inner: ResidentSnapshot, segmentos: Vec<Arc<Segmento>>, dirty: bool| {
            let mut idx = AttrIndex {
                inner,
                dirty: dirty.into(),
                ..AttrIndex::default()
            };
            idx.usar(dir.as_ref());
            idx.segmentos = segmentos;
            idx
        };
        let do_zero = |estado| {
            let dirty = estado != AberturaCheckpoint::Ausente;
            (
                montar(ResidentSnapshot::default(), Vec::new(), dirty),
                estado,
            )
        };
        let (inner, lista) = match lido {
            Ok(Some(Some(lido))) => lido,
            Ok(_) => return do_zero(AberturaCheckpoint::Ilegivel),
            // Segmentos sem checkpoint não são um índice completo: a cauda
            // ativa vivia no checkpoint. Sem ele, o conjunto tem um buraco
            // silencioso — ilegível, replay desde 0 (auditoria 2027-01-01 #1).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return do_zero(match segmentos_em_disco(dir.as_ref()).is_empty() {
                    true => AberturaCheckpoint::Ausente,
                    false => AberturaCheckpoint::Ilegivel,
                });
            }
            Err(e) => return do_zero(AberturaCheckpoint::ErroIo(e.to_string())),
        };
        // Segmentos selados em disco (issue #49): só metadados/bloom sobem
        // para RAM. É o checkpoint que diz quais fazem parte do índice: um que
        // ele não cita foi selado depois dele (o replay da cauda repõe o que
        // tinha) ou é de um índice anterior. Um que falte ou não se leia
        // invalida o conjunto, porque um fan-out parcial responderia "não há"
        // sobre dados que existem.
        //
        // Os checkpoints da 4.1.0 não trazem a lista. Aí, selado depois do
        // checkpoint é o que tem watermark acima do dele; e não se aproveita,
        // porque a 4.1.0 selava com appends ainda por indexar.
        let citados = lista.is_some();
        let caminhos = match lista {
            Some(nomes) => nomes.iter().map(|n| dir.as_ref().join(n)).collect(),
            None => segmentos_em_disco(dir.as_ref()),
        };
        let mut segmentos = Vec::with_capacity(caminhos.len());
        for caminho in caminhos {
            match Segmento::abrir(caminho, chave.as_ref()) {
                Some(s) if citados || s.watermark <= inner.watermark => segmentos.push(Arc::new(s)),
                Some(_) => {}
                None => return do_zero(AberturaCheckpoint::Ilegivel),
            }
        }
        (
            // Em claro numa base que cifra: regravar no próximo save.
            montar(inner, segmentos, chave.is_some() && !selado),
            AberturaCheckpoint::Carregado,
        )
    }

    /// Este índice alguma vez viu este campo? O(1) — só o dicionário.
    ///
    /// Existe para quem consulta poder distinguir "não há correspondências" de
    /// "este índice NÃO SABE responder a isto". `lookup`/`lookup_range`
    /// devolvem vazio nos dois casos, e um chamador que trate esse vazio como
    /// autoritativo responde ZERO linhas sobre dados que existem — foi o que
    /// aconteceu com os campos do envelope (`ts_hlc`), que o pós-filtro do
    /// planner serve mas que o `apply` daqui nunca indexa (auditoria
    /// 2026-09-05, A48/A49). O `field_entries` faz a mesma distinção mas é
    /// O(#chaves do índice): não serve para o caminho quente de uma query.
    pub fn conhece_campo(&self, field: &str) -> bool {
        self.camadas()
            .any(|c| c.dictionary.fields.id(field).is_some())
            || self
                .segmentos
                .iter()
                .any(|s| s.campos.iter().any(|c| c == field))
    }

    /// Bytes residentes, estimados pelas capacidades (ver
    /// `heraclitus_core::memoria`). O(campos + segmentos).
    pub fn resident_bytes(&self) -> u64 {
        self.camadas().map(|c| c.resident_bytes()).sum::<u64>()
            + self
                .segmentos
                .iter()
                .map(|s| s.resident_bytes())
                .sum::<u64>()
    }

    fn ficam(&self, mut lsns: Vec<Lsn>) -> Vec<Lsn> {
        if !self.fora.is_empty() {
            lsns.retain(|l| !self.fora.contem(*l));
        }
        lsns
    }

    /// O que se mostra dos postings que estão em memória.
    fn visiveis<'a>(&self, lsns: &'a [Lsn]) -> Cow<'a, [Lsn]> {
        match self.sujo {
            true => Cow::Owned(self.ficam(lsns.to_vec())),
            false => Cow::Borrowed(lsns),
        }
    }

    /// As ordens de retenção que o log já tem, ao abrir.
    pub fn ordens_ao_abrir(&mut self, fora: Intervalos) {
        let tem = |v: &Vec<Lsn>| v.iter().any(|l| fora.contem(*l));
        self.sujo = !fora.is_empty() && self.inner.exact.values().any(tem);
        *self.dirty.get_mut() |= self.sujo;
        self.fora = Arc::new(fora);
    }

    /// Varre um segmento sem o que já saiu.
    fn varrer(&self, segmento: &Segmento, mut f: impl FnMut(&str, &str, &[Lsn])) {
        if self.fora.is_empty() {
            return segmento.scan_exact(f);
        }
        let mut ficam = Vec::new();
        segmento.scan_exact(|campo, valor, lsns| {
            ficam.clear();
            ficam.extend(lsns.iter().copied().filter(|l| !self.fora.contem(*l)));
            if !ficam.is_empty() {
                f(campo, valor, &ficam);
            }
        });
    }

    /// Erro se um dos segmentos em disco deixou de se ler: o "não há" deste índice já
    /// não quer dizer que não haja. Quem decide por ele pergunta isto depois.
    pub fn integro(&self) -> Result<(), HeraclitusError> {
        match self.segmentos.iter().find(|s| s.avariado()) {
            None => Ok(()),
            Some(s) => Err(HeraclitusError::Storage(std::io::Error::other(format!(
                "não consegui ler {}; reinicie o servidor para refazer o índice",
                s.path.display()
            )))),
        }
    }

    /// Os segmentos em disco, para lhes tirar o que já saiu sem ter o índice fechado.
    pub fn por_limpar(&self) -> Limpeza {
        Limpeza {
            segmentos: self.segmentos.clone(),
            fora: self.fora.clone(),
        }
    }

    /// Põe no lugar os segmentos que a [`Limpeza`] refez.
    pub fn trocar(&mut self, velho: &Arc<Segmento>, mut novo: Segmento) -> std::io::Result<()> {
        match self.segmentos.iter_mut().find(|s| Arc::ptr_eq(s, velho)) {
            Some(lugar) => {
                novo.mudar_para(velho.path.clone())?;
                *lugar = Arc::new(novo);
                Ok(())
            }
            // O índice recomeçou entretanto, e este segmento já não é dele.
            None => std::fs::remove_file(&novo.path),
        }
    }

    /// LSNs (ordenados, sem duplicados) dos eventos cujo `field == value`.
    /// Vazio se nada bate. Fan-out: o que está em memória + segmentos selados
    /// em disco (bloom evita ler segmentos que não têm a chave). Com uma fonte
    /// só, que é o comum, devolve a fatia residente sem alocar.
    pub fn lookup(&self, field: &str, value: &str) -> Cow<'_, [Lsn]> {
        let mut out = Cow::Borrowed(&[][..]);
        for segmento in &self.segmentos {
            acrescentar(
                &mut out,
                Cow::Owned(self.ficam(segmento.lookup(field, value))),
            );
        }
        for postings in self.camadas().filter_map(|c| c.postings(field, value)) {
            acrescentar(&mut out, self.visiveis(postings));
        }
        out
    }

    /// Uma página dos postings de `field == value`: os próximos `limit`
    /// LSNs ordenados, sem duplicados, em `(depois_de, bound)`
    /// (`depois_de = None` = desde o início). Auditoria 2027-01-01 #3: o
    /// `lookup` completo materializava o posting inteiro — com I/O de
    /// segmento — sob o read-lock de quem consulta, mesmo para `LIMIT 5`.
    /// Aqui cada fonte (ativo + cada segmento selado) contribui no máximo
    /// `limit` LSNs descodificados em streaming, e o merge corta em
    /// `limit`: uma página curta significa posting esgotado no intervalo.
    pub fn lookup_pagina(
        &self,
        field: &str,
        value: &str,
        depois_de: Option<Lsn>,
        bound: Lsn,
        limit: usize,
    ) -> Vec<Lsn> {
        if limit == 0 {
            return Vec::new();
        }
        let mut out: Vec<Lsn> = Vec::new();
        for postings in self.camadas().filter_map(|c| c.postings(field, value)) {
            let inicio = match depois_de {
                Some(d) => postings.partition_point(|l| *l <= d),
                None => 0,
            };
            out.extend(
                postings[inicio..]
                    .iter()
                    .copied()
                    .take_while(|l| *l < bound)
                    .filter(|l| !self.sujo || !self.fora.contem(*l))
                    .take(limit),
            );
        }
        for segmento in &self.segmentos {
            out.extend(segmento.lookup_pagina(field, value, depois_de, bound, limit, &self.fora));
        }
        out.sort_unstable();
        out.dedup();
        out.truncate(limit);
        out
    }

    /// Todos os LSNs cujo `agent_id`, aparado, é `agente`: o `_agent` dos
    /// eventos gerais mais o `_agent_ev` das evidências, ordenados e sem
    /// duplicados. Um SUPERCONJUNTO do `agent_id == agente` exacto (um
    /// `" ana "` gravado aparece em `"ana"`); quem pergunta revalida.
    ///
    /// `None` quando o valor nunca podia ter sido indexado (vazio, com espaço
    /// nas pontas, ou acima de MAX_VALUE_LEN): aí "vazio" não quereria dizer
    /// "não há", e quem pergunta tem de varrer. Os frames H-VM (`agent_id =
    /// "hvm"`) não passam por este índice; a decisão sobre eles é do `Engine`.
    pub fn lsns_do_agente(&self, agente: &str) -> Option<Vec<Lsn>> {
        if agente != agente.trim() || agente.is_empty() || agente.len() > MAX_VALUE_LEN {
            return None;
        }
        let gerais = self.lookup("_agent", agente);
        let evidencias = self.lookup(AGENT_EVIDENCE_FIELD, agente);
        let mut lsns = Vec::with_capacity(gerais.len() + evidencias.len());
        lsns.extend_from_slice(&gerais);
        lsns.extend_from_slice(&evidencias);
        lsns.sort_unstable();
        lsns.dedup();
        Some(lsns)
    }

    /// LSNs (ordenados, sem duplicados) dos eventos cujo valor NUMÉRICO de
    /// `field` cai no intervalo `[min, max]` (bounds à la `BTreeMap::range`).
    /// Vazio se o campo não tem valores numéricos indexados.
    pub fn lookup_range(&self, field: &str, min: Bound<f64>, max: Bound<f64>) -> Vec<Lsn> {
        let enc = |b: Bound<f64>| match b {
            Bound::Included(v) => Bound::Included(CanonicalKeyCodec::encode_f64(v)),
            Bound::Excluded(v) => Bound::Excluded(CanonicalKeyCodec::encode_f64(v)),
            Bound::Unbounded => Bound::Unbounded,
        };
        let (lo, hi) = (enc(min), enc(max));
        // `BTreeMap::range` PANICA se o início for maior que o fim (ou se ambos
        // forem Excluded e iguais). Uma query GQL de sintaxe VÁLIDA chega aqui
        // com um intervalo vazio — p.ex. `WHERE n.v > 100 AND n.v < 10`. Como
        // este código corre com o Mutex do índice de atributos BLOQUEADO, o
        // panic ENVENENAVA-O: a partir daí todo `index_applied` falhava e o nó
        // deixava de aceitar escritas até reiniciar. Intervalo vazio ⇒ zero
        // resultados, que é a resposta correta.
        let vazio = match (&lo, &hi) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a), Bound::Excluded(b))
            | (Bound::Excluded(a), Bound::Included(b))
            | (Bound::Excluded(a), Bound::Excluded(b)) => a >= b,
            _ => false,
        };
        if vazio {
            return Vec::new();
        }
        let mut out: Vec<Lsn> = Vec::new();
        for camada in self.camadas() {
            let campo = camada.dictionary.fields.id(field);
            if let Some(by_value) = campo.and_then(|id| camada.numeric.get(&id)) {
                out.extend(
                    by_value
                        .range((lo, hi))
                        .flat_map(|(_, postings)| postings.iter().copied())
                        .filter(|l| !self.sujo || !self.fora.contem(*l)),
                );
            }
        }
        for segmento in &self.segmentos {
            out.extend(self.ficam(segmento.lookup_range(field, lo, hi)));
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Nº de pares (campo,valor) distintos indexados. Com segmentos, é a
    /// soma por segmento (um par repetido em dois segmentos conta duas
    /// vezes): contar distintos exatos exigiria varrer todos os segmentos.
    pub fn keys(&self) -> usize {
        let mut residentes = self.inner.exact.len();
        if self.sujo || self.camadas().count() > 1 {
            residentes = 0;
            self.cada_residente(|_, _, _| residentes += 1);
        }
        residentes + self.segmentos.iter().map(|s| s.exact_count).sum::<usize>()
    }

    /// Valores distintos indexados sob `field`, com quantos LSNs cada um.
    ///
    /// Com `field = "_agent"` responde "que fontes escrevem neste log, e
    /// quanto" — sem varrer o log, so lendo o indice.
    pub fn field_values(&self, field: &str) -> Vec<(String, usize)> {
        let mut contagem: HashMap<String, usize> = HashMap::new();
        self.cada_residente(|campo, valor, lsns| {
            if campo == field {
                *contagem.entry(valor.to_owned()).or_insert(0) += lsns.len();
            }
        });
        for segmento in &self.segmentos {
            self.varrer(segmento, |campo, valor, lsns| {
                if campo == field {
                    *contagem.entry(valor.to_owned()).or_insert(0) += lsns.len();
                }
            });
        }
        let mut v: Vec<(String, usize)> = contagem.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }

    /// Primeiro e ultimo LSN indexados para `(field, value)`.
    ///
    /// Os postings estao em ordem crescente por invariante do `apply`, logo sao
    /// as pontas — sem percorrer nada.
    pub fn field_span(&self, field: &str, value: &str) -> Option<(Lsn, Lsn)> {
        let l = self.lookup(field, value);
        match (l.first(), l.last()) {
            (Some(a), Some(b)) => Some((*a, *b)),
            _ => None,
        }
    }

    /// Campos indexados -> quantos valores distintos cada um tem.
    ///
    /// E o "que dados guardamos?" ao nivel do ESQUEMA, derivado do que esta
    /// mesmo no log em vez de uma folha de calculo mantida a mao — a
    /// materia-prima do registo de operacoes de tratamento (LGPD art. 37).
    pub fn fields(&self) -> BTreeMap<String, usize> {
        // Distintos exatos entre ativo e segmentos via hash do par: memória
        // transitória de 8 B/par, sem materializar as strings dos segmentos.
        use std::collections::HashSet;
        use std::hash::{Hash, Hasher};
        let hash_par = |campo: &str, valor: &str| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            campo.hash(&mut h);
            0xffu8.hash(&mut h);
            valor.hash(&mut h);
            h.finish()
        };
        let mut vistos: HashSet<u64> = HashSet::new();
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        self.cada_residente(|campo, valor, _| {
            if vistos.insert(hash_par(campo, valor)) {
                *m.entry(campo.to_owned()).or_insert(0) += 1;
            }
        });
        for segmento in &self.segmentos {
            self.varrer(segmento, |campo, valor, _| {
                if vistos.insert(hash_par(campo, valor)) {
                    *m.entry(campo.to_owned()).or_insert(0) += 1;
                }
            });
        }
        m
    }

    /// Quantos valores distintos existem indexados sob `field`.
    ///
    /// Serve para distinguir "nao ha dados" de "este indice nao conhece este
    /// campo" — que e a diferenca entre responder a um titular "nao temos nada
    /// sobre si" e "o nosso indice e anterior a esta funcionalidade". A
    /// primeira resposta, dada por engano, e uma declaracao falsa a um titular
    /// de dados.
    pub fn field_entries(&self, field: &str) -> usize {
        self.field_values(field).len()
    }

    /// Diff entre dois instantes do log: `[de, ate)`.
    ///
    /// Num log append-only nada desaparece — por isso um diff aqui NAO e "o que
    /// foi apagado". E outra coisa, e mais util a quem investiga: **o que
    /// apareceu que nunca antes existira**, e **o que existia e calou-se**.
    ///
    /// - `novo` — o primeiro posting deste valor cai dentro da janela. Um IP,
    ///   um utilizador ou um comando que o sistema nunca tinha visto.
    /// - `silencioso` — tinha postings ANTES de `de` e nenhum na janela. Numa
    ///   plataforma forense isto pesa tanto como o resto: uma fonte que se cala
    ///   pode ser o atacante a desligar o registo.
    ///
    /// Custo: uma passagem pelas chaves do indice e duas buscas binarias por
    /// chave (os postings estao ordenados por invariante do `apply`). Nao le o
    /// log — trabalha so sobre o indice.
    pub fn diff(&self, de: Lsn, ate: Lsn, topo: usize) -> Vec<DiffCampo> {
        // A janela ANTERIOR e o termo de comparacao. Sem ela, "calou-se" seria
        // "nao apareceu nesta janela", que num log com historia e verdade sobre
        // quase tudo — um numero grande, alarmante e sem informacao nenhuma.
        // Medido: numa janela de 24 h sobre este log, 527 dos 561 valores
        // "calaram-se" por essa definicao. Comparando com a janela anterior de
        // igual duracao, os que de facto pararam sao os que interessam.
        let largura = ate.saturating_sub(de);
        let ant = de.saturating_sub(largura);
        let mut por_campo: BTreeMap<String, DiffCampo> = BTreeMap::new();

        // O mesmo cálculo para o segmento ativo e para cada segmento
        // selado. Um par repetido entre segmentos entra duas vezes com
        // postings parciais — as janelas somam certo, mas `novo` pode
        // disparar no segmento onde o valor reaparece. Aceitável para um
        // relatório forense; o caminho quente (lookup) é exato.
        let mut processar = |campo: &str, valor: &str, lsns: &[Lsn]| {
            // `partition_point` num vetor ordenado: quantos LSN sao < bound.
            let ate_i = lsns.partition_point(|l| *l < ate);
            let de_i = lsns.partition_point(|l| *l < de);
            let ant_i = lsns.partition_point(|l| *l < ant);
            let na_janela = ate_i.saturating_sub(de_i);
            let na_anterior = de_i.saturating_sub(ant_i);

            let e = por_campo
                .entry(campo.to_string())
                .or_insert_with(|| DiffCampo {
                    campo: campo.to_string(),
                    eventos: 0,
                    eventos_anterior: 0,
                    valores_novos: 0,
                    valores_ativos: 0,
                    valores_silenciosos: 0,
                    valores_total: 0,
                    postings_total: 0,
                    topo: Vec::new(),
                });
            e.valores_total += 1;
            e.postings_total += lsns.len();

            // Um valor cujo primeiro posting so aparece DEPOIS da janela ainda
            // nao existia no instante `ate` — nao pertence a este diff.
            if lsns.first().is_none_or(|f| *f >= ate) {
                return;
            }

            let novo = de_i == 0 && na_janela > 0;
            let silencioso = na_janela == 0 && na_anterior > 0;
            e.eventos += na_janela;
            e.eventos_anterior += na_anterior;
            if na_janela > 0 {
                e.valores_ativos += 1;
                if novo {
                    e.valores_novos += 1;
                }
            }
            if silencioso {
                e.valores_silenciosos += 1;
            }

            // Um valor sem atividade nem numa janela nem na outra nao tem nada
            // a dizer sobre este intervalo — nao entra no topo.
            if na_janela > 0 || na_anterior > 0 {
                e.topo.push(DiffValor {
                    valor: valor.to_string(),
                    eventos: na_janela,
                    anterior: na_anterior,
                    antes: de_i,
                    novo,
                    silencioso,
                });
            }
        };
        self.cada_residente(&mut processar);
        for segmento in &self.segmentos {
            self.varrer(segmento, |campo, valor, lsns| processar(campo, valor, lsns));
        }

        let mut out: Vec<DiffCampo> = por_campo.into_values().collect();
        for c in out.iter_mut() {
            // Ordem por relevancia forense: primeiro o que nunca existiu, depois
            // o que emudeceu, e so entao o volume. Alfabetico como desempate
            // para o resultado ser estavel entre chamadas.
            c.topo.sort_by(|a, b| {
                b.novo
                    .cmp(&a.novo)
                    .then_with(|| b.silencioso.cmp(&a.silencioso))
                    .then_with(|| b.eventos.max(b.anterior).cmp(&a.eventos.max(a.anterior)))
                    .then_with(|| a.valor.cmp(&b.valor))
            });
            c.topo.truncate(topo);
        }
        out.sort_by(|a, b| {
            b.eventos
                .max(b.eventos_anterior)
                .cmp(&a.eventos.max(a.eventos_anterior))
                .then_with(|| a.campo.cmp(&b.campo))
        });
        out
    }

    pub fn is_empty(&self) -> bool {
        self.camadas().all(|c| c.exact.is_empty())
            && self.segmentos.iter().all(|s| s.exact_count == 0)
    }

    /// Lê um checkpoint no formato CORRENTE (magic + v6 + CRC) em duas
    /// passagens de streaming: primeiro o CRC (R89: verificado ANTES de
    /// descodificar), depois a descodificação. `Ok(None)` = outro formato;
    /// `Ok(Some(None))` = formato corrente mas recusado (CRC/corpo).
    fn abrir_corrente_em_streaming(path: &Path) -> std::io::Result<Option<Option<Lido>>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path)?;
        let mut cabeca = [0u8; CABECALHO_V6];
        match f.read_exact(&mut cabeca) {
            Ok(()) => {}
            // Mais curto do que o cabeçalho: não é um checkpoint deste formato.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            // Tudo o resto é I/O a sério e tem de chegar ao chamador como tal
            // (`ErroIo`, não `Ilegivel`): no Linux um `File::open` de um
            // directório abre, e é a leitura que falha com EISDIR — no
            // Windows já falhava no `open`. Antes de v7 este erro chegava ao
            // `fs::read` do caminho de compatibilidade; sem ele, era engolido.
            Err(e) => return Err(e),
        }
        if &cabeca[..4] != MAGIC_V2 || u16::from_le_bytes([cabeca[4], cabeca[5]]) != FORMAT_CURRENT
        {
            return Ok(None);
        }
        let crc_lido = u32::from_le_bytes([cabeca[6], cabeca[7], cabeca[8], cabeca[9]]);
        // O CRC cobre `versão || corpo`, como na escrita.
        let mut crc = !crc32_ieee(&[&cabeca[4..6]]);
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            for &byte in &buf[..n] {
                crc = TABELA_CRC32[((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
            }
        }
        drop(buf);
        if !crc != crc_lido {
            return Ok(Some(None));
        }
        f.seek(SeekFrom::Start(CABECALHO_V6 as u64))?;
        let mut r = std::io::BufReader::with_capacity(1 << 20, f);
        let Ok(snapshot) =
            bincode::serde::decode_from_std_read::<CompressedSnapshot, _, _>(&mut r, BINCODE_CFG)
        else {
            return Ok(Some(None));
        };
        let mut resto = Vec::new();
        r.read_to_end(&mut resto)?;
        Ok(Some(lista_de_segmentos(&resto).and_then(|segmentos| {
            snapshot.expand().map(|dados| (dados, segmentos))
        })))
    }

    /// O mesmo snapshot, selado (ver [`heraclitus_views::ckpt`]). A tag faz as
    /// vezes do CRC.
    fn abrir_selado(path: &Path, chave: &[u8; 32]) -> std::io::Result<Option<Option<Lido>>> {
        use std::io::Read;
        let f = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(path)?);
        let Ok(mut r) = heraclitus_views::ckpt::SealedReader::new(f, chave, SNAPSHOT_FILE) else {
            return Ok(Some(None));
        };
        let mut versao = [0u8; 2];
        if r.read_exact(&mut versao).is_err() || u16::from_le_bytes(versao) != FORMAT_CURRENT {
            return Ok(Some(None));
        }
        let snapshot =
            bincode::serde::decode_from_std_read::<CompressedSnapshot, _, _>(&mut r, BINCODE_CFG)
                .ok();
        // Ler até ao fim confere a marca do último pedaço.
        let mut resto = Vec::new();
        let inteiro = r.read_to_end(&mut resto).is_ok();
        Ok(Some(snapshot.filter(|_| inteiro).and_then(|snapshot| {
            Some((snapshot.expand()?, lista_de_segmentos(&resto)?))
        })))
    }

    /// `true` se houve `apply`/`reset` desde o último `save` bem-sucedido.
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(std::sync::atomic::Ordering::Acquire)
    }

    /// `true` se o índice já consumiu algum LSN — incluindo eventos que não
    /// geram postings, como `AgentEvidence`. Distingue "watermark 0 porque o
    /// LSN 0 foi aplicado" de "nada aplicado".
    pub fn has_applied(&self) -> bool {
        self.camadas().any(|c| c.applied) || !self.segmentos.is_empty()
    }

    /// Tamanho que o checkpoint teria **sem** compressão de postings — o
    /// baseline v1 (bincode cru do snapshot).
    ///
    /// Existe para o `benches/compression_gain.rs` poder comparar contra a
    /// alternativa real em vez de contra um número citado de memória. O ganho
    /// da compressão varia entre −83% e zero consoante o perfil do índice;
    /// um valor fixo em documentação seria verdade num caso e mentira noutro.
    pub fn snapshot_bincode_len(&self) -> usize {
        bincode::serde::encode_to_vec(self.inner.to_legacy(), BINCODE_CFG)
            .map(|b| b.len())
            .unwrap_or(0)
    }

    /// Grava o checkpoint em `dir` (escrita atómica tmp+rename), completo e
    /// na hora: quando volta, `dir` só tem ficheiros com o que este índice tem.
    ///
    /// Quem segura o lock do índice durante esta chamada segura as escritas.
    /// Com a base ao vivo, ver [`AttrIndex::congelar`].
    pub fn save(&self, dir: impl AsRef<Path>) -> Result<(), HeraclitusError> {
        if self.camadas().count() > 1 {
            return Err(HeraclitusError::StorageEngine(
                "o índice de atributos já está a ser gravado".into(),
            ));
        }
        *self.dir.lock().unwrap() = Some(dir.as_ref().to_path_buf());
        let limpos = self.sujo.then(|| self.inner.sem(&self.fora));
        let dados = limpos.as_ref().unwrap_or(&self.inner);
        gravar_checkpoint(dir.as_ref(), dados, &self.nomes_dos_segmentos())?;
        self.dirty
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }
}

/// Uma gravação do índice feita sem lock: o que se grava já não muda.
pub struct Gravacao {
    dados: Arc<ResidentSnapshot>,
    /// O que não se pode gravar, e se `dados` ainda tem disso.
    fora: Arc<Intervalos>,
    sujo: bool,
    /// A sequência do segmento novo, se o que se grava é para selar.
    selar: Option<u64>,
    segmentos: Vec<String>,
}

/// O que uma [`Gravacao`] deixou, para [`AttrIndex::terminar`].
pub struct Gravado {
    segmento: Option<Segmento>,
    /// Os dados sem o que saiu, para ficarem no lugar dos que se congelaram.
    limpos: Option<ResidentSnapshot>,
    fora: Arc<Intervalos>,
}

impl Gravacao {
    /// O último LSN que esta gravação cobre.
    pub fn watermark(&self) -> Lsn {
        self.dados.watermark
    }

    pub fn gravar(mut self, dir: &Path) -> Result<Gravado, HeraclitusError> {
        let limpos = self.sujo.then(|| self.dados.sem(&self.fora));
        let dados = limpos.as_ref().unwrap_or(&self.dados);
        let Some(seq) = self.selar.filter(|_| !dados.exact.is_empty()) else {
            gravar_checkpoint(dir, dados, &self.segmentos)?;
            return Ok(Gravado {
                segmento: None,
                limpos,
                fora: self.fora,
            });
        };
        let segmento = Segmento::selar(dir, seq, dados)?;
        segmento.marcar_limpo(&self.fora);
        self.segmentos.push(segmento.nome());
        // O checkpoint que cita o segmento, com o ativo vazio a partir daqui:
        // é ele que faz o segmento contar num arranque.
        let vazio = ResidentSnapshot {
            watermark: self.dados.watermark,
            applied: self.dados.applied,
            ..ResidentSnapshot::default()
        };
        if let Err(e) = gravar_checkpoint(dir, &vazio, &self.segmentos) {
            let _ = std::fs::remove_file(&segmento.path);
            return Err(e);
        }
        Ok(Gravado {
            segmento: Some(segmento),
            limpos: None,
            fora: self.fora,
        })
    }
}

/// Os segmentos de um índice num instante, e o que tem de sair deles.
pub struct Limpeza {
    segmentos: Vec<Arc<Segmento>>,
    fora: Arc<Intervalos>,
}

impl Limpeza {
    /// Refaz cada segmento que ainda tem registos que saíram e entrega-o a `trocar`,
    /// um de cada vez. Uma limpeza de cada vez em cada pasta.
    pub fn correr(
        &self,
        mut trocar: impl FnMut(&Arc<Segmento>, Segmento) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        for velho in &self.segmentos {
            let tmp = velho.path.with_file_name(LIMPEZA_FILE);
            let feito = velho.sem(&self.fora, &tmp).and_then(|novo| match novo {
                Some(novo) => trocar(velho, novo),
                None => Ok(()),
            });
            if feito.is_err() {
                let _ = std::fs::remove_file(&tmp);
                return feito;
            }
        }
        Ok(())
    }
}

/// O que vem depois do corpo do checkpoint: os segmentos que ele cita. Nada, se é
/// da 4.1.0, que não os citava. `None` se não se percebe.
fn lista_de_segmentos(resto: &[u8]) -> Option<Option<Vec<String>>> {
    if resto.is_empty() {
        return Some(None);
    }
    let (nomes, n): (Vec<String>, _) =
        bincode::serde::decode_from_slice(resto, BINCODE_CFG).ok()?;
    (n == resto.len() && nomes.iter().all(|n| e_segmento(n))).then_some(Some(nomes))
}

fn e_segmento(nome: &str) -> bool {
    nome.starts_with("attr_seg_") && nome.ends_with(".bin")
}

fn segmentos_em_disco(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e_segmento(&e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

/// O checkpoint: o que está em memória e os nomes dos segmentos selados que
/// fazem o resto do índice.
fn gravar_checkpoint(
    dir: &Path,
    dados: &ResidentSnapshot,
    segmentos: &[String],
) -> Result<(), HeraclitusError> {
    std::fs::create_dir_all(dir)?;
    {
        // v6: magic + versão + CRC-32 + bincode do snapshot com as colunas
        // comprimidas. O CRC cobre `versão || corpo` (R89 — ver
        // `FORMAT_CURRENT`), para que um byte trocado na versão não passe.
        let comprimido = StreamingSnapshot::from(dados);
        let cabeca = FORMAT_CURRENT.to_le_bytes();
        let dst = dir.join(SNAPSHOT_FILE);
        let tmp = dir.join(format!("{SNAPSHOT_FILE}.tmp"));
        if let Some(chave) = heraclitus_views::ckpt::chave_de(dir) {
            use std::io::Write;
            let f = std::io::BufWriter::with_capacity(64 << 10, std::fs::File::create(&tmp)?);
            let mut w = heraclitus_views::ckpt::SealedWriter::new(f, &chave, SNAPSHOT_FILE)?;
            w.write_all(&cabeca)?;
            bincode::serde::encode_into_std_write(&comprimido, &mut w, BINCODE_CFG)
                .and_then(|_| bincode::serde::encode_into_std_write(segmentos, &mut w, BINCODE_CFG))
                .map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
            w.terminar()?
                .into_inner()
                .map_err(|e| HeraclitusError::from(e.into_error()))?
                .sync_all()?;
        } else {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(MAGIC_V2)?;
            f.write_all(&cabeca)?;
            f.write_all(&[0; 4])?;
            let mut writer = CrcWriter {
                inner: std::io::BufWriter::with_capacity(64 << 10, f),
                crc: !crc32_ieee(&[&cabeca]),
            };
            bincode::serde::encode_into_std_write(&comprimido, &mut writer, BINCODE_CFG)
                .and_then(|_| {
                    // Depois do corpo, e coberta pelo CRC. Quem lê o formato
                    // sem ela pára no fim do corpo.
                    bincode::serde::encode_into_std_write(segmentos, &mut writer, BINCODE_CFG)
                })
                .map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
            writer.flush()?;
            let checksum = !writer.crc;
            let file = writer.inner.get_mut();
            file.seek(SeekFrom::Start(6))?;
            file.write_all(&checksum.to_le_bytes())?;
            file.sync_all()?;
        }
        heraclitus_core::ficheiros::substituir(&tmp, &dst)?;
        heraclitus_core::ficheiros::sincronizar_pasta(dir)?;
    }
    // Segmentos que este checkpoint não cita são de uma encarnação anterior
    // (rebuild pós-shred, reset) ou de um arranque que não os aproveitou.
    // Apagam-se só agora: antes, um crash entre apagar e gravar deixava o
    // checkpoint anterior sem parte dos segmentos dele.
    for entrada in std::fs::read_dir(dir)?.flatten() {
        let nome = entrada.file_name();
        let nome = nome.to_string_lossy();
        let segmento = nome.strip_suffix(".tmp").unwrap_or(&nome);
        if e_segmento(segmento) && !segmentos.iter().any(|s| *s == nome) {
            let _ = std::fs::remove_file(entrada.path());
        }
    }
    Ok(())
}

impl View for AttrIndex {
    fn name(&self) -> &str {
        "attr"
    }

    fn apply(&mut self, lsn: Lsn, event: &Episode) {
        *self.dirty.get_mut() = true;
        // Do que a retenção descartou não há nada a procurar.
        if descartado(event) || self.fora.contem(lsn) {
            self.inner.watermark = self.inner.watermark.max(lsn);
            self.inner.applied = true;
            return;
        }
        // De uma parte só se procura a que envio pertence e se já lá está.
        if parte(event) {
            if let Some(chave) = chave_de_idempotencia(event) {
                self.inner.upsert_exact(IDEMPOTENCY_KEY_FIELD, chave, lsn);
            }
            if let Some(envio) = event.attrs.get(PARTE_ATTR) {
                self.inner.upsert_exact(PARTE_ATTR, envio, lsn);
            }
            self.inner.watermark = self.inner.watermark.max(lsn);
            self.inner.applied = true;
            return;
        }
        // SPEC-0085: AgentEvidence is already durably indexed by its dedicated
        // evidence plane. Duplicating its high-cardinality envelope into the
        // generic AttrIndex lets a denied-action flood allocate RAM without
        // gaining any application-query capability. Consume the LSN so boot
        // does not replay it forever, but create no generic postings.
        if matches!(&event.kind, EventKind::Custom(kind) if kind == "AgentEvidence") {
            // Duas excepções, um posting cada. A chave de idempotência: sem
            // ela, um `Append` idempotente de `AgentEvidence` nunca reconhecia
            // o retry e duplicava (auditoria recursiva 2026-10-03, iteração 1).
            // E o agente, sob `_agent_ev` (ver `AGENT_EVIDENCE_FIELD`). Nenhuma
            // delas é o envelope de alta cardinalidade que a SPEC-0085 quer
            // manter fora daqui.
            if let Some(chave) = chave_de_idempotencia(event) {
                self.inner.upsert_exact(IDEMPOTENCY_KEY_FIELD, chave, lsn);
            }
            if let Some(agente) = agente_do_envelope(event) {
                self.inner.upsert_exact(AGENT_EVIDENCE_FIELD, agente, lsn);
            }
            self.inner.watermark = self.inner.watermark.max(lsn);
            self.inner.applied = true;
            return;
        }

        // Inserção ORDENADA com dedup por LSN (binary_search): torna o apply
        // idempotente (replay que sobrepõe o watermark re-entrega LSNs já
        // aplicados → skip) E tolerante a entregas fora de ordem (dois appends
        // concorrentes podem indexar 6 antes de 5 — o guard antigo
        // `lsn <= watermark → return` DESCARTAVA o 5 para sempre, um buraco
        // silencioso na view). Mantém o invariante "postings em ordem crescente".
        // `agent_id` entra como pseudo-atributo, sob a chave reservada
        // `_agent`.
        //
        // Porquê: o `agent_id` é a chave por que a cifra em repouso deriva as
        // chaves e por que o crypto-shred apaga — no modelo do Forge é o
        // **titular** dos dados. Sem estar indexado, responder "que dados têm
        // sobre mim?" (LGPD art. 18, I e II) obrigava a varrer o log inteiro:
        // 51 segundos a 10 milhões de registos, medido. Um banco que assenta a
        // conformidade neste campo tem de conseguir procurá-lo.
        //
        // O prefixo `_` evita colisão com um atributo de utilizador chamado
        // "agent": as chaves de utilizador vêm de `event.attrs`, que nunca
        // produz `_agent`.
        if let Some(a) = agente_do_envelope(event) {
            self.inner.upsert_exact("_agent", a, lsn);
        }

        // O `kind` entra como pseudo-atributo sob a chave reservada `_kind`,
        // pela MESMA razão que o `_agent` — e com consequências maiores.
        //
        // `n.tipo` / `n.kind` é o predicado mais usado de toda a camada de
        // grafo: cada `MATCH (n:Contrato)` é isso. E era exatamente o campo
        // que o planner classificava como "builtin", logo **incapaz de usar
        // índice** — resolvia-se sempre por varrimento do log com pós-filtro.
        //
        // Medido a 2026-08-19 sobre o log real de 10 093 244 eventos: coletar
        // os 13 891 nós de kind `Contrato` levou **7m27s** (128 queries de
        // janela de 100k LSN), e o kind seguinte expirou. Com 21 kinds nas
        // regras de aresta, o edge-builder re-varria o log inteiro 21 vezes —
        // e nunca terminava. A construção do grafo, que é o diferencial do
        // produto, parava na prática nos ~250 mil eventos.
        //
        // O rótulo vem de `EventKind::label()` (heraclitus-core), a definição
        // única partilhada com o planner: se as duas divergissem, a procura
        // devolvia zero linhas sobre dados existentes.
        {
            let k = event.kind.label();
            let k = k.trim();
            if !k.is_empty() && k.len() <= MAX_VALUE_LEN {
                self.inner.upsert_exact("_kind", k, lsn);
            }
        }

        for (field, value) in &event.attrs {
            // Também no replay: logs anteriores podem ter atributos forjados.
            if PSEUDO_CAMPOS.contains(&field.as_str()) || fora_do_indice(field) {
                continue;
            }
            let v = value.trim();
            // A MESMA decisão que `valor_indexavel` — e agora é literalmente
            // ela, para o índice e a consulta nunca divergirem sobre o que está
            // indexado. `eq_ignore_ascii_case` compara sem alocar.
            let indexavel = valor_indexavel(v);
            // A chave de idempotência entra SEMPRE no índice exato, mesmo
            // quando é um SKIP_VALUE (`0`, `true`, ...): é por este lookup que
            // o `Engine` deteta o retry (auditoria recursiva 2026-10-03,
            // iteração 1). O resto do tratamento não muda.
            let chave_idem =
                field == IDEMPOTENCY_KEY_FIELD && chave_de_idempotencia(event).is_some();
            if !(indexavel || chave_idem) {
                continue;
            }
            let key = self.inner.upsert_exact(field, v, lsn);
            if !indexavel {
                continue;
            }
            // Valor numérico entra também no índice ordenado (range filtering).
            // Os SKIP_VALUES continuam de fora — "0"/"-1" ubíquos gerariam
            // postings gigantes sem poder discriminante.
            if let Ok(n) = v.parse::<f64>() {
                if n.is_finite() {
                    self.inner
                        .upsert_numeric(key.field, CanonicalKeyCodec::encode_f64(n), lsn);
                }
            }
        }
        // Watermark só avança (max): regressão persistida causaria re-replay —
        // agora inócuo (idempotente), mas o avanço-só mantém a semântica exata.
        self.inner.watermark = self.inner.watermark.max(lsn);
        self.inner.applied = true;
        // Teto de RAM do segmento ativo (issue #49), conferido de vez em quando.
        self.desde_check += 1;
        if self.desde_check >= 4096 {
            self.desde_check = 0;
            self.talvez_selar();
        }
    }

    fn watermark(&self) -> Lsn {
        self.watermark_total()
    }

    fn checkpoint(&self, dir: &Path) -> Result<(), HeraclitusError> {
        self.save(dir)
    }

    fn reset(&mut self) {
        self.inner = ResidentSnapshot::default();
        self.congelado = None;
        self.por_juntar = None;
        self.sujo = false;
        // Segmentos contêm valores em claro: reset (rebuild/shred) apaga-os.
        for segmento in self.segmentos.drain(..) {
            let _ = std::fs::remove_file(&segmento.path);
        }
        *self.dirty.get_mut() = true;
    }

    /// Quem consulta deixa de ver `saem` já. O resto faz-se na gravação seguinte.
    fn esquecer(&mut self, saem: &Intervalos) -> bool {
        Arc::make_mut(&mut self.fora).unir(saem);
        self.sujo = true;
        *self.dirty.get_mut() = true;
        true
    }
}

/// Um checkpoint lido: o que vai para a memória e, se ele os cita, os nomes dos
/// segmentos selados.
type Lido = (ResidentSnapshot, Option<Vec<String>>);

/// Muda `postings` e acerta em `bytes` o que a alocação cresceu.
fn contar(bytes: &mut u64, postings: &mut Vec<Lsn>, f: impl FnOnce(&mut Vec<Lsn>)) {
    use heraclitus_core::memoria::de_vec;
    let antes = de_vec::<Lsn>(postings.capacity());
    f(postings);
    *bytes = (*bytes + de_vec::<Lsn>(postings.capacity())).saturating_sub(antes);
}

/// Junta `novos` a `postings`, as duas ordenadas. Quase sempre só se sobrepõem
/// na ponta; o que está para trás dela não se mexe.
fn juntar_postings(postings: &mut Vec<Lsn>, novos: Vec<Lsn>) {
    if postings.is_empty() {
        *postings = novos;
        return;
    }
    let Some(primeiro) = novos.first() else {
        return;
    };
    let corte = postings.partition_point(|l| l < primeiro);
    let sobrepostos = postings.len() > corte;
    postings.extend(novos);
    if sobrepostos {
        let mut ponta = postings.split_off(corte);
        ponta.sort(); // duas sequências já ordenadas: uma passagem
        ponta.dedup();
        postings.append(&mut ponta);
    }
}

/// `mais` junta-se a `out`, que continua ordenado e sem duplicados.
fn acrescentar<'a>(out: &mut Cow<'a, [Lsn]>, mais: Cow<'a, [Lsn]>) {
    if out.is_empty() {
        *out = mais;
    } else if !mais.is_empty() {
        juntar_postings(out.to_mut(), mais.into_owned());
    }
}

/// Insere `lsn` mantendo a posting ordenada, sem duplicar.
fn insert_sorted(v: &mut Vec<Lsn>, lsn: Lsn) {
    match v.last().copied() {
        None => v.push(lsn),
        Some(last) if last < lsn => v.push(lsn),
        Some(last) if last == lsn => {}
        Some(_) => {
            if let Err(i) = v.binary_search(&lsn) {
                v.insert(i, lsn);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::{Episode, EventKind};

    fn ep(cnpj: &str, nome: &str) -> Episode {
        let mut e = Episode::new("etl", EventKind::Observation, nome.as_bytes().to_vec());
        e.attrs.insert("cnpj".into(), cnpj.into());
        e.attrs.insert("nome".into(), nome.into());
        e
    }

    /// Um evento de UMA fonte, para as janelas do `diff` terem valores
    /// distinguiveis sem depender do `ep()` acima (que fixa cnpj/nome).
    fn ev(fonte: &str) -> Episode {
        let mut e = Episode::new("etl", EventKind::Observation, b"x".to_vec());
        e.attrs.insert("fonte".into(), fonte.into());
        e
    }

    /// O que um diff num log append-only pode e nao pode afirmar.
    ///
    /// Este e o teste que impede a regressao que ja aconteceu uma vez: com
    /// "calou-se" definido como "nao apareceu nesta janela", 527 dos 561
    /// valores deste log apareciam como calados — um numero alarmante e sem
    /// informacao. O criterio tem de ser contra a JANELA ANTERIOR.
    #[test]
    fn diff_compara_com_a_janela_anterior_nao_com_todo_o_passado() {
        let mut idx = AttrIndex::new();
        // Janela anterior [0,4): A tres vezes, B uma vez.
        idx.apply(0, &ev("A"));
        idx.apply(1, &ev("A"));
        idx.apply(2, &ev("A"));
        idx.apply(3, &ev("B"));
        // Janela [4,8): A continua (mais devagar), B cala-se, C nasce.
        idx.apply(4, &ev("A"));
        idx.apply(5, &ev("C"));
        idx.apply(6, &ev("C"));
        idx.apply(7, &ev("C"));

        let d = idx.diff(4, 8, 10);
        let f = d.iter().find(|c| c.campo == "fonte").expect("campo fonte");

        assert_eq!(f.eventos, 4, "quatro eventos na janela");
        assert_eq!(f.eventos_anterior, 4, "quatro na janela anterior");
        assert_eq!(f.valores_total, 3, "A, B, C");
        assert_eq!(f.postings_total, 8);

        let v = |n: &str| f.topo.iter().find(|x| x.valor == n).unwrap();

        // C nunca existira antes: e a unica coisa NOVA.
        assert!(v("C").novo, "C aparece pela primeira vez na janela");
        assert_eq!(f.valores_novos, 1);
        assert!(!v("A").novo, "A ja ca estava");

        // B estava ativo e parou. A NAO parou — abrandou.
        assert!(v("B").silencioso, "B estava ativo antes e emudeceu");
        assert!(!v("A").silencioso, "A abrandou, nao parou");
        assert_eq!(f.valores_silenciosos, 1);

        // O termo de comparacao por valor e a janela anterior, nao o passado
        // todo — e o que permite dizer "-67%" em vez de "existiu".
        assert_eq!(v("A").eventos, 1);
        assert_eq!(v("A").anterior, 3);
    }

    /// Sem janela anterior (de = 0) nada se pode ter calado: nao havia periodo
    /// antes onde algo pudesse estar a falar. O contrario — marcar tudo o que
    /// so aparece mais tarde como "silencioso" — seria uma afirmacao inventada.
    #[test]
    fn diff_desde_o_inicio_nao_inventa_silencio() {
        let mut idx = AttrIndex::new();
        idx.apply(0, &ev("A"));
        idx.apply(1, &ev("B"));

        let d = idx.diff(0, 2, 10);
        let f = d.iter().find(|c| c.campo == "fonte").unwrap();
        assert_eq!(f.eventos_anterior, 0);
        assert_eq!(
            f.valores_silenciosos, 0,
            "sem janela anterior nao ha silencio"
        );
        assert_eq!(f.valores_novos, 2, "tudo e novo quando se comeca do zero");
    }

    /// Um valor que so nasce DEPOIS do fim da janela nao pertence ao diff — no
    /// instante `ate` ele ainda nao existia. Confundir isto faria o painel
    /// mostrar o futuro dentro de uma consulta ao passado, que e exatamente o
    /// que um AS OF tem de impedir.
    #[test]
    fn diff_ignora_o_que_so_nasce_depois_da_janela() {
        let mut idx = AttrIndex::new();
        idx.apply(0, &ev("A"));
        idx.apply(1, &ev("A"));
        idx.apply(2, &ev("FUTURO"));

        let d = idx.diff(0, 2, 10);
        let f = d.iter().find(|c| c.campo == "fonte").unwrap();
        assert!(
            !f.topo.iter().any(|v| v.valor == "FUTURO"),
            "um valor posterior a `ate` nao pode aparecer num AS OF anterior"
        );
        assert_eq!(f.valores_novos, 1, "so A");
        // `valores_total` e deliberadamente SEM limite temporal (cardinalidade
        // do campo hoje), por isso conta os dois — e a unica grandeza aqui que
        // olha para alem de `ate`.
        assert_eq!(f.valores_total, 2);
    }

    #[test]
    fn agent_evidence_only_advances_watermark_without_generic_postings() {
        let mut idx = AttrIndex::new();
        let mut e = Episode::new(
            "hostile-agent",
            EventKind::Custom("AgentEvidence".into()),
            br#"{\"evidence_id\":\"synthetic\"}"#.to_vec(),
        );
        e.attrs
            .insert("agent.evidence_id".into(), "unique-high-cardinality".into());
        e.attrs.insert("agent.tool".into(), "exec".into());
        idx.apply(77, &e);
        assert_eq!(idx.watermark(), 77);
        // A única chave é o agente sob `_agent_ev` (um posting por evidência,
        // para `agent_id = x` não varrer o log); o envelope fica de fora.
        assert_eq!(
            idx.keys(),
            1,
            "Agent evidence must stay out of generic AttrIndex"
        );
        assert_eq!(&*idx.lookup(AGENT_EVIDENCE_FIELD, "hostile-agent"), &[77]);
        assert!(idx.lookup("agent.tool", "exec").is_empty());
        assert!(idx
            .lookup("agent.evidence_id", "unique-high-cardinality")
            .is_empty());
        assert!(idx.lookup("_agent", "hostile-agent").is_empty());
        assert!(idx.lookup("_kind", "AgentEvidence").is_empty());
    }

    /// O hash de idempotência fica fora do índice (v9); a chave continua, e o
    /// campo do hash é desconhecido — uma consulta por ele varre o log.
    #[test]
    fn hash_de_idempotencia_nao_entra_no_indice() {
        let mut idx = AttrIndex::new();
        let mut e = Episode::new("ana", EventKind::Observation, vec![]);
        e.attrs
            .insert(IDEMPOTENCY_KEY_FIELD.into(), "pedido-1".into());
        e.attrs
            .insert(IDEMPOTENCY_HASH_FIELD.into(), "ab".repeat(32));
        e.attrs.insert("cor".into(), "azul".into());
        idx.apply(0, &e);
        assert_eq!(&*idx.lookup(IDEMPOTENCY_KEY_FIELD, "pedido-1"), &[0]);
        assert_eq!(&*idx.lookup("cor", "azul"), &[0]);
        assert!(idx
            .lookup(IDEMPOTENCY_HASH_FIELD, &"ab".repeat(32))
            .is_empty());
        assert!(!idx.conhece_campo(IDEMPOTENCY_HASH_FIELD));
    }

    /// `lsns_do_agente` junta `_agent` e `_agent_ev`, ordenado e sem
    /// duplicados, e recusa ("varre") valores que o índice nunca guardaria.
    #[test]
    fn lsns_do_agente_cobre_eventos_e_evidencias() {
        let mut idx = AttrIndex::new();
        let evidencia =
            |agente: &str| Episode::new(agente, EventKind::Custom("AgentEvidence".into()), vec![]);
        idx.apply(3, &Episode::new("ana", EventKind::Observation, vec![]));
        idx.apply(1, &evidencia("ana"));
        idx.apply(2, &Episode::new(" ana ", EventKind::Observation, vec![]));
        idx.apply(4, &Episode::new("bia", EventKind::Observation, vec![]));
        idx.apply(5, &evidencia("bia"));
        // Um atributo forjado com o nome do pseudo-campo não cria posting.
        let mut forjado = Episode::new("eva", EventKind::Observation, vec![]);
        forjado
            .attrs
            .insert(AGENT_EVIDENCE_FIELD.into(), "ana".into());
        idx.apply(6, &forjado);

        assert_eq!(idx.lsns_do_agente("ana"), Some(vec![1, 2, 3]));
        assert_eq!(idx.lsns_do_agente("bia"), Some(vec![4, 5]));
        assert_eq!(idx.lsns_do_agente("ninguem"), Some(vec![]));
        assert_eq!(idx.lsns_do_agente(" ana"), None);
        assert_eq!(idx.lsns_do_agente(""), None);
        assert_eq!(idx.lsns_do_agente(&"x".repeat(MAX_VALUE_LEN + 1)), None);
    }

    /// Auditoria recursiva 2026-10-03, iteração 1: a chave de idempotência é
    /// indexada mesmo quando o valor é um SKIP_VALUE e mesmo em
    /// `AgentEvidence` — o `Engine` deteta retries só por este lookup.
    #[test]
    fn idempotency_key_is_indexed_even_when_skip_value_or_agent_evidence() {
        let mut idx = AttrIndex::new();
        for (lsn, chave) in ["0", "-1", "TRUE", "null", "Sim", "nao", "none"]
            .into_iter()
            .enumerate()
        {
            let mut e = ep("11222333000144", "OMEGA LTDA");
            e.attrs.insert(IDEMPOTENCY_KEY_FIELD.into(), chave.into());
            idx.apply(lsn as Lsn, &e);
            assert_eq!(&*idx.lookup(IDEMPOTENCY_KEY_FIELD, chave), &[lsn as Lsn]);
        }
        // Valores de utilizador continuam sujeitos aos SKIP_VALUES.
        let mut e = ep("11222333000144", "OMEGA LTDA");
        e.attrs.insert("ativo".into(), "0".into());
        idx.apply(10, &e);
        assert!(idx.lookup("ativo", "0").is_empty());
        // O SKIP_VALUE da chave não entra no índice numérico (range).
        assert!(idx
            .lookup_range(
                IDEMPOTENCY_KEY_FIELD,
                Bound::Included(-1.0),
                Bound::Included(0.0)
            )
            .is_empty());

        let mut ev = Episode::new(
            "agent",
            EventKind::Custom("AgentEvidence".into()),
            b"{}".to_vec(),
        );
        ev.attrs.insert("agent.tool".into(), "exec".into());
        ev.attrs.insert(IDEMPOTENCY_KEY_FIELD.into(), "ev-1".into());
        idx.apply(20, &ev);
        assert_eq!(&*idx.lookup(IDEMPOTENCY_KEY_FIELD, "ev-1"), &[20]);
        assert!(idx.lookup("agent.tool", "exec").is_empty());
        assert!(idx.lookup("_kind", "AgentEvidence").is_empty());
    }

    #[test]
    fn indexes_any_field_and_looks_up_fast() {
        let mut idx = AttrIndex::new();
        idx.apply(0, &ep("11222333000144", "OMEGA LTDA"));
        idx.apply(1, &ep("99888777000100", "ALFA SA"));
        idx.apply(2, &ep("11222333000144", "OMEGA LTDA")); // mesma empresa, outro evento

        assert_eq!(&*idx.lookup("cnpj", "11222333000144"), &[0, 2]);
        assert_eq!(&*idx.lookup("cnpj", "99888777000100"), &[1]);
        assert_eq!(&*idx.lookup("nome", "ALFA SA"), &[1]);
        assert!(idx.lookup("cnpj", "inexistente").is_empty());
        assert_eq!(idx.watermark(), 2);
    }

    #[test]
    fn replay_idempotent_no_duplicate_postings() {
        let mut idx = AttrIndex::new();
        let e = ep("11222333000144", "OMEGA LTDA");
        idx.apply(0, &e);
        idx.apply(0, &e); // replay sobreposto do MESMO lsn -> ignorado
        assert_eq!(&*idx.lookup("cnpj", "11222333000144"), &[0]);
    }

    #[test]
    fn out_of_order_apply_indexes_both_events() {
        // Appends concorrentes podem entregar 6 antes de 5 (o log atribui o LSN,
        // mas o index_applied corre fora de qualquer guarda de ordem). O guard
        // antigo `lsn <= watermark → return` DESCARTAVA o 5 para sempre — um
        // buraco silencioso na view que nem o replay pós-restart cobria (o
        // watermark persistido dizia 6). Ambos têm de ficar indexados, ordenados.
        let mut idx = AttrIndex::new();
        idx.apply(6, &ep("11222333000144", "OMEGA LTDA"));
        idx.apply(5, &ep("11222333000144", "OMEGA LTDA")); // atrasado, fora de ordem
        assert_eq!(&*idx.lookup("cnpj", "11222333000144"), &[5, 6]);
        // E o watermark não regrediu.
        assert_eq!(idx.watermark(), 6);
    }

    #[test]
    fn skips_ubiquitous_placeholder_values() {
        let mut idx = AttrIndex::new();
        let mut e = Episode::new("etl", EventKind::Observation, vec![]);
        e.attrs.insert("vencedor_flag".into(), "0".into());
        e.attrs.insert("cnpj".into(), "".into());
        idx.apply(0, &e);
        assert!(idx.lookup("vencedor_flag", "0").is_empty());
        assert!(idx.lookup("cnpj", "").is_empty());
    }

    #[test]
    fn skips_long_free_text_values() {
        let mut idx = AttrIndex::new();
        let mut e = Episode::new("etl", EventKind::Observation, vec![]);
        let desc = "objeto: ".to_string() + &"contratacao de servicos diversos ".repeat(5);
        assert!(desc.len() > 80);
        e.attrs.insert("objeto".into(), desc.clone());
        e.attrs.insert("cnpj".into(), "11222333000144".into());
        idx.apply(0, &e);
        assert!(
            idx.lookup("objeto", &desc).is_empty(),
            "texto livre não é indexado"
        );
        assert_eq!(
            &*idx.lookup("cnpj", "11222333000144"),
            &[0],
            "identificador curto é indexado"
        );
    }

    #[test]
    fn range_lookup_over_numeric_values() {
        // C1.6 (padrão Qdrant): WHERE n.valor > x AND n.valor < y sem scan.
        let mut idx = AttrIndex::new();
        let val = |v: &str| {
            let mut e = Episode::new("etl", EventKind::Observation, vec![]);
            e.attrs.insert("valor".into(), v.into());
            e
        };
        for (lsn, v) in [
            (0, "-50.5"),
            (1, "10"),
            (2, "99.9"),
            (3, "100"),
            (4, "3000"),
            (5, "abc"),
        ] {
            idx.apply(lsn, &val(v));
        }

        use std::ops::Bound::*;
        assert_eq!(
            idx.lookup_range("valor", Included(10.0), Included(100.0)),
            &[1, 2, 3]
        );
        assert_eq!(
            idx.lookup_range("valor", Excluded(10.0), Excluded(100.0)),
            &[2]
        );
        // Negativos ordenam corretamente (f64_ordered preserva a ordem total).
        assert_eq!(idx.lookup_range("valor", Unbounded, Excluded(0.0)), &[0]);
        assert_eq!(
            idx.lookup_range("valor", Included(100.0), Unbounded),
            &[3, 4]
        );
        // Não-numéricos ("abc") ficam fora do índice ordenado; campo inexistente = vazio.
        assert!(idx.lookup_range("outro", Unbounded, Unbounded).is_empty());

        // O checkpoint preserva o índice numérico.
        let dir = tempfile::tempdir().unwrap();
        idx.save(dir.path()).unwrap();
        let re = AttrIndex::open(dir.path());
        assert_eq!(
            re.lookup_range("valor", Included(10.0), Included(100.0)),
            &[1, 2, 3]
        );
    }

    #[test]
    fn negative_zero_unifies_with_positive_zero_in_range() {
        // Regressão do `f64_ordered` ad-hoc: "-0.0" recebia uma chave distinta de
        // "0.0", pelo que um range [0,0] perdia o evento com -0.0. O
        // CanonicalKeyCodec normaliza -0.0→+0.0, corrigindo isto.
        let mut idx = AttrIndex::new();
        let val = |v: &str| {
            let mut e = Episode::new("etl", EventKind::Observation, vec![]);
            e.attrs.insert("saldo".into(), v.into());
            e
        };
        idx.apply(0, &val("0.0"));
        idx.apply(1, &val("-0.0"));

        use std::ops::Bound::*;
        // Um range exatamente em zero deve apanhar AMBOS os eventos.
        assert_eq!(
            idx.lookup_range("saldo", Included(0.0), Included(0.0)),
            &[0, 1],
            "-0.0 e +0.0 são o mesmo número e têm de partilhar a chave"
        );
    }

    #[test]
    fn checkpoint_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = AttrIndex::new();
        idx.apply(0, &ep("11222333000144", "OMEGA LTDA"));
        idx.apply(1, &ep("99888777000100", "ALFA SA"));
        idx.save(dir.path()).unwrap();

        let re = AttrIndex::open(dir.path());
        assert_eq!(&*re.lookup("cnpj", "11222333000144"), &[0]);
        assert_eq!(&*re.lookup("nome", "ALFA SA"), &[1]);
        assert_eq!(re.watermark(), 1);
    }

    /// Auditoria 2027-01-01, achado #1: segmento selado sem CRC/manifesto —
    /// um byte corrompido (bloom/exact) tem de invalidar o conjunto e forçar
    /// replay, nunca responder "não há" em silêncio. E checkpoint perdido
    /// com segmentos presentes também é ilegível (a cauda ativa sumiria).
    #[test]
    fn segmento_selado_corrompido_ou_sem_checkpoint_exige_replay() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = AttrIndex::open(dir.path());
        idx.teto = 1; // sela na primeira verificação (4096 applies)
        for i in 0..4096u64 {
            idx.apply(i, &ep(&format!("cnpj{i:05}"), "EMPRESA"));
        }
        assert_eq!(idx.segmentos.len(), 1, "a montagem tem de selar 1 segmento");
        idx.save(dir.path()).unwrap();
        drop(idx);

        // Íntegro: carrega e responde a partir do segmento.
        let (re, abertura) = AttrIndex::open_reportando(dir.path());
        assert_eq!(abertura, AberturaCheckpoint::Carregado);
        assert_eq!(&*re.lookup("cnpj", "cnpj00042"), &[42]);
        drop(re);

        let seg = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("attr_seg_"))
            })
            .expect("segmento selado em disco");
        let original = std::fs::read(&seg).unwrap();

        // Um byte virado no meio do ficheiro (secção exact/bloom).
        let mut corrompido = original.clone();
        let meio = corrompido.len() / 2;
        corrompido[meio] ^= 0xff;
        std::fs::write(&seg, &corrompido).unwrap();
        let (_, abertura) = AttrIndex::open_reportando(dir.path());
        assert_eq!(
            abertura,
            AberturaCheckpoint::Ilegivel,
            "segmento corrompido tem de forçar replay, não responder errado"
        );

        // Restaurado o segmento, apaga o checkpoint: segmentos sem a cauda
        // ativa não são um índice completo.
        std::fs::write(&seg, &original).unwrap();
        std::fs::remove_file(dir.path().join(SNAPSHOT_FILE)).unwrap();
        let (_, abertura) = AttrIndex::open_reportando(dir.path());
        assert_eq!(
            abertura,
            AberturaCheckpoint::Ilegivel,
            "segmentos sem checkpoint têm de forçar replay"
        );
    }

    #[test]
    fn esquecer_e_como_nunca_ter_aplicado() {
        let saem = Intervalos::try_from(vec![(0, 3), (5, 6), (9, 10)]).unwrap();
        let (mut a, mut b) = (AttrIndex::new(), AttrIndex::new());
        for n in 0..12u64 {
            let mut e = Episode::new(format!("ag{}", n % 3), EventKind::Observation, vec![]);
            e.attrs.insert("valor".into(), format!("{}.5", n % 5));
            e.attrs.insert("unico".into(), format!("so-o-{n}"));
            a.apply(n, &e);
            if !saem.contem(n) {
                b.apply(n, &e);
            }
        }
        assert!(a.esquecer(&saem));
        assert_eq!(a.keys(), b.keys());
        assert_eq!(a.lookup("unico", "so-o-1"), &[] as &[Lsn]);
        assert_eq!(a.lookup("_agent", "ag0"), b.lookup("_agent", "ag0"));
        let tudo = (Bound::Unbounded, Bound::Unbounded);
        assert_eq!(
            a.lookup_range("valor", tudo.0, tudo.1),
            b.lookup_range("valor", tudo.0, tudo.1)
        );
        // Nem no ficheiro ficam os valores que saíram.
        let d = tempfile::tempdir().unwrap();
        a.save(d.path()).unwrap();
        let bytes = std::fs::read(d.path().join(SNAPSHOT_FILE)).unwrap();
        let tem = |s: &str| bytes.windows(s.len()).any(|w| w == s.as_bytes());
        assert!(tem("so-o-4") && !tem("so-o-2") && !tem("so-o-9"));
    }

    #[test]
    fn rebuild_by_replay_equals_incremental() {
        // determinismo: indexar 0..N incrementalmente == reconstruir do zero.
        let build = |n: u64| {
            let mut idx = AttrIndex::new();
            for i in 0..n {
                idx.apply(i, &ep(&format!("cnpj{}", i % 3), &format!("nome{i}")));
            }
            idx
        };
        let a = build(30);
        let mut b = AttrIndex::new();
        b.reset();
        for i in 0..30u64 {
            b.apply(i, &ep(&format!("cnpj{}", i % 3), &format!("nome{i}")));
        }
        assert_eq!(a.lookup("cnpj", "cnpj0"), b.lookup("cnpj", "cnpj0"));
        assert_eq!(
            &*a.lookup("cnpj", "cnpj0"),
            &[0, 3, 6, 9, 12, 15, 18, 21, 24, 27]
        );
    }

    #[test]
    fn dictionary_is_reversible_and_reduces_logical_key_storage() {
        let mut index = AttrIndex::new();
        let mut lsn = 0u64;
        for field in 0..64 {
            for value in 0..128 {
                let mut event = Episode::new("etl", EventKind::Observation, Vec::new());
                event
                    .attrs
                    .insert(format!("field-{field:02}"), format!("value-{value:03}"));
                index.apply(lsn, &event);
                lsn += 1;
            }
        }

        assert_eq!(std::mem::size_of::<AttrKey>(), 8);
        assert_eq!(index.field_entries("field-17"), 128);
        assert_eq!(index.field_values("field-17").len(), 128);
        assert_eq!(&*index.lookup("field-17", "value-042"), &[17 * 128 + 42]);

        // Compara somente a parte que muda (chaves/dicionários); Vec<Posting>
        // e buckets do HashMap existem nos dois desenhos e cancelam-se.
        let legacy = index.inner.to_legacy();
        let legacy_key_storage: usize = legacy
            .exact
            .keys()
            .map(|key| std::mem::size_of::<String>() + key.capacity())
            .sum();
        let dictionary_string_storage = index
            .inner
            .dictionary
            .fields
            .strings
            .iter()
            .chain(&index.inner.dictionary.values.strings)
            .map(|text| std::mem::size_of::<Box<str>>() + text.len())
            .sum::<usize>();
        let dictionary_entries = index.inner.dictionary.fields.strings.len()
            + index.inner.dictionary.values.strings.len();
        let resident_key_storage = index.inner.exact.len() * std::mem::size_of::<AttrKey>()
            + dictionary_string_storage
            + dictionary_entries
                * (std::mem::size_of::<u64>()
                    + std::mem::size_of::<NonZeroU32>()
                    + std::mem::size_of::<Option<NonZeroU32>>());
        assert!(
            resident_key_storage * 3 < legacy_key_storage,
            "dense={resident_key_storage} legacy={legacy_key_storage}"
        );
    }
}

#[cfg(test)]
mod compressao_tests {
    use super::*;

    fn indice_com(n: u64) -> AttrIndex {
        let mut ix = AttrIndex::new();
        for lsn in 0..n {
            let mut ep = Episode::new(
                "a",
                heraclitus_core::EventKind::Custom("T".into()),
                b"x".to_vec(),
            );
            ep.attrs.insert("campo".into(), "valor".into());
            ep.attrs.insert("seq".into(), lsn.to_string());
            ix.apply(lsn, &ep);
        }
        ix
    }

    #[test]
    fn checkpoint_v2_faz_roundtrip_exato() {
        let dir = tempfile::tempdir().unwrap();
        let antes = indice_com(5_000);
        antes.save(dir.path()).unwrap();
        let depois = AttrIndex::open(dir.path());
        assert_eq!(
            depois.lookup("campo", "valor"),
            antes.lookup("campo", "valor")
        );
        assert_eq!(depois.lookup("campo", "valor").len(), 5_000);
    }

    /// Vector conhecido do CRC-32 IEEE: `crc32("123456789") == 0xCBF43926`.
    /// A tabela é gerada à mão (sem `crc32fast`); sem este teste, um erro no
    /// polinómio dava um checksum internamente coerente e nunca se notava.
    #[test]
    fn crc32_bate_com_o_vector_conhecido() {
        assert_eq!(crc32_ieee(&[b"123456789"]), 0xCBF4_3926);
        // Fatiar não pode mudar o resultado (o `save` passa versão + corpo).
        assert_eq!(crc32_ieee(&[b"1234", b"56789"]), 0xCBF4_3926);
        assert_eq!(crc32_ieee(&[]), 0);
    }

    #[test]
    fn save_grava_v7_com_crc_verificavel() {
        let dir = tempfile::tempdir().unwrap();
        indice_com(10).save(dir.path()).unwrap();
        let bytes = std::fs::read(dir.path().join(SNAPSHOT_FILE)).unwrap();
        assert!(
            bytes.starts_with(MAGIC_V2),
            "checkpoint tem de trazer o magic v2"
        );
        assert_eq!(
            u16::from_le_bytes([bytes[4], bytes[5]]),
            FORMAT_CURRENT,
            "checkpoint novo deve usar dictionary IDs + CRC (v6)"
        );
        let crc_gravado = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        assert_eq!(
            crc_gravado,
            crc32_ieee(&[&bytes[4..6], &bytes[CABECALHO_V6..]]),
            "o CRC gravado tem de cobrir versao + corpo"
        );
        // Mata a mutacao "gravar um CRC constante/zero".
        assert_ne!(crc_gravado, 0, "CRC de um corpo real nao e zero");
    }

    /// Um v7 íntegro não tem `_agent_ev` para as evidências antigas, e o
    /// `Engine` toma `_agent ∪ _agent_ev` como completo: tem de ser recusado e
    /// reconstruído do log, não aceite com o buraco.
    #[test]
    fn checkpoint_v7_sem_agent_ev_exige_replay() {
        let dir = tempfile::tempdir().unwrap();
        indice_com(100).save(dir.path()).unwrap();
        let caminho = dir.path().join(SNAPSHOT_FILE);
        let mut bytes = std::fs::read(&caminho).unwrap();
        bytes[4..6].copy_from_slice(&7u16.to_le_bytes());
        let crc = crc32_ieee(&[&bytes[4..6], &bytes[CABECALHO_V6..]]);
        bytes[6..10].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(&caminho, bytes).unwrap();

        let (lido, status) = AttrIndex::open_reportando(dir.path());
        assert_eq!(status, AberturaCheckpoint::Ilegivel);
        assert!(!lido.has_applied());
    }

    /// Checkpoints sem o isolamento de pseudo-campos exigem replay.
    #[test]
    fn checkpoint_v5_sem_crc_exige_replay() {
        let dir = tempfile::tempdir().unwrap();
        let original = indice_com(1_000);
        let corpo =
            bincode::serde::encode_to_vec(CompressedSnapshot::from(&original.inner), BINCODE_CFG)
                .unwrap();
        let mut bytes = Vec::with_capacity(corpo.len() + 6);
        bytes.extend_from_slice(MAGIC_V2);
        bytes.extend_from_slice(&FORMAT_V5_SEM_CRC.to_le_bytes());
        bytes.extend_from_slice(&corpo);
        std::fs::write(dir.path().join(SNAPSHOT_FILE), bytes).unwrap();

        let (lido, status) = AttrIndex::open_reportando(dir.path());
        assert_eq!(status, AberturaCheckpoint::Ilegivel);
        assert!(!lido.has_applied());
        assert!(lido.fields().is_empty());
    }

    /// Sem isto, o primeiro arranque depois desta mudanca deitava fora um
    /// checkpoint valido e reconstruia o indice inteiro por replay -- correto,
    /// mas caro e silencioso.
    #[test]
    fn checkpoint_v1_legado_exige_replay() {
        let dir = tempfile::tempdir().unwrap();
        let ix = indice_com(200);
        // Grava no formato ANTIGO: bincode cru, sem magic.
        let cru = bincode::serde::encode_to_vec(ix.inner.to_legacy(), BINCODE_CFG).unwrap();
        std::fs::write(dir.path().join(SNAPSHOT_FILE), &cru).unwrap();

        let (lido, status) = AttrIndex::open_reportando(dir.path());
        assert_eq!(status, AberturaCheckpoint::Ilegivel);
        assert!(!lido.has_applied());
        assert!(lido.fields().is_empty());
    }

    #[test]
    fn checkpoint_v4_comprimido_exige_replay() {
        let dir = tempfile::tempdir().unwrap();
        let original = indice_com(5_000);
        let legacy = original.inner.to_legacy();
        let compressed = LegacyCompressedSnapshot::from(&legacy);
        let body = bincode::serde::encode_to_vec(&compressed, BINCODE_CFG).unwrap();
        let mut bytes = Vec::with_capacity(body.len() + 6);
        bytes.extend_from_slice(MAGIC_V2);
        bytes.extend_from_slice(&FORMAT_LEGACY_COMPRESSED.to_le_bytes());
        bytes.extend_from_slice(&body);
        std::fs::write(dir.path().join(SNAPSHOT_FILE), bytes).unwrap();

        let (restored, status) = AttrIndex::open_reportando(dir.path());
        assert_eq!(status, AberturaCheckpoint::Ilegivel);
        assert!(!restored.has_applied());
        assert!(restored.fields().is_empty());
    }

    #[test]
    fn dictionary_checkpoint_is_smaller_than_v4_for_repeated_fields() {
        let index = indice_com(20_000);
        let legacy = index.inner.to_legacy();
        let legacy_body =
            bincode::serde::encode_to_vec(LegacyCompressedSnapshot::from(&legacy), BINCODE_CFG)
                .unwrap();
        let current_body =
            bincode::serde::encode_to_vec(CompressedSnapshot::from(&index.inner), BINCODE_CFG)
                .unwrap();
        assert!(
            current_body.len() < legacy_body.len(),
            "v5={} v4={} bytes",
            current_body.len(),
            legacy_body.len()
        );
    }

    #[test]
    fn checkpoint_corrompido_degrada_para_rebuild_em_vez_de_panicar() {
        let dir = tempfile::tempdir().unwrap();
        indice_com(100).save(dir.path()).unwrap();
        let p = dir.path().join(SNAPSHOT_FILE);
        let mut bytes = std::fs::read(&p).unwrap();
        // Estraga o meio do corpo comprimido, mantendo o magic.
        let meio = bytes.len() / 2;
        bytes[meio] ^= 0xFF;
        bytes.truncate(bytes.len() - 3);
        std::fs::write(&p, &bytes).unwrap();

        let lido = AttrIndex::open(dir.path()); // nao pode entrar em panico
                                                // Auditoria 2026-09-05, vaga 2 (R89): a forma antiga deste assert era
                                                // `lido.is_empty() || !lookup(..).is_empty()`, que ACEITAVA
                                                // explicitamente o resultado errado -- servir postings de um ficheiro
                                                // corrompido passava no teste. Por isso o R89 nunca foi apanhado aqui.
        assert!(
            lido.is_empty(),
            "checkpoint corrompido tem de degradar para rebuild, nao servir postings"
        );
    }

    /// Auditoria 2026-09-05, vaga 2 (R90): a degradacao tem de deixar rasto.
    ///
    /// `open` devolvia um indice vazio tanto para "nao ha ficheiro" (primeiro
    /// arranque, normal) como para "havia e foi recusado" (corrupcao), e o
    /// chamador nao tinha por onde distinguir os dois -- logo nao podia avisar.
    /// Um checkpoint corrompido transforma um arranque de cauda num rebuild
    /// integral (minutos/horas num log grande) e a fase de boot imprimia
    /// exactamente a mesma linha nos dois casos.
    #[test]
    fn checkpoint_corrompido_e_reportado_como_ilegivel_e_nao_como_ausente() {
        let dir = tempfile::tempdir().unwrap();
        // 1) sem ficheiro -> Ausente (nao pode gerar aviso no primeiro arranque)
        assert_eq!(
            AttrIndex::open_reportando(dir.path()).1,
            AberturaCheckpoint::Ausente
        );
        // 2) checkpoint valido -> Carregado
        indice_com(100).save(dir.path()).unwrap();
        let (ok, estado) = AttrIndex::open_reportando(dir.path());
        assert_eq!(estado, AberturaCheckpoint::Carregado);
        assert!(!ok.is_empty());
        // 3) corpo estragado com o magic intacto -> Ilegivel + indice vazio
        let p = dir.path().join(SNAPSHOT_FILE);
        let mut bytes = std::fs::read(&p).unwrap();
        let meio = bytes.len() / 2;
        bytes[meio] ^= 0xFF;
        bytes.truncate(bytes.len() - 3);
        std::fs::write(&p, &bytes).unwrap();
        let (lido, estado) = AttrIndex::open_reportando(dir.path());
        assert_eq!(
            estado,
            AberturaCheckpoint::Ilegivel,
            "corrupcao tem de ser distinguivel de ausencia"
        );
        assert!(lido.is_empty());
        // 4) formato futuro desconhecido (magic ok, versao 999) -> Ilegivel
        let mut futuro = MAGIC_V2.to_vec();
        futuro.extend_from_slice(&999u16.to_le_bytes());
        futuro.extend_from_slice(&[0u8; 32]);
        std::fs::write(&p, &futuro).unwrap();
        assert_eq!(
            AttrIndex::open_reportando(dir.path()).1,
            AberturaCheckpoint::Ilegivel
        );
        // 5) erro de I/O real (o "ficheiro" e um DIRECTORIO) -> ErroIo, nao
        //    Ausente: permissao negada / EIO sao sintoma de disco a morrer e
        //    nao podem ser confundidos com "primeiro arranque".
        let dir_io = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir_io.path().join(SNAPSHOT_FILE)).unwrap();
        assert!(
            matches!(
                AttrIndex::open_reportando(dir_io.path()).1,
                AberturaCheckpoint::ErroIo(_)
            ),
            "erro de I/O nao pode ser reportado como ausencia"
        );
    }

    /// Auditoria 2026-09-05, vaga 2 (R89): um unico bit invertido no corpo do
    /// checkpoint nao pode virar postings ERRADOS servidos como bons.
    ///
    /// O codec de colunas (`hume_kernel::compression`) descodifica corpo
    /// corrompido sem se queixar: um bit no campo `base` de um bloco
    /// DeltaBitpack desloca a lista inteira e devolve `Some(..)` com o
    /// comprimento certo e os valores errados. `Engine::titular` (resposta
    /// LGPD art. 18) NAO pos-filtra o `lookup`, por isso isso seria contagem
    /// errada e eventos de OUTROS titulares apresentados como sendo deste.
    /// A propriedade exigida e binaria: ou o checkpoint e recusado (indice
    /// vazio -> rebuild por replay), ou devolve EXACTAMENTE o original.
    #[test]
    fn corrupcao_de_um_bit_no_checkpoint_nunca_devolve_postings_errados() {
        let dir = tempfile::tempdir().unwrap();
        let ix = indice_postings_longos(2_000, 4);
        ix.save(dir.path()).unwrap();
        let esperado = ix.lookup("classe", "c0").to_vec();
        assert_eq!(esperado.len(), 500, "postings longos: 2000/4 valores");

        let p = dir.path().join(SNAPSHOT_FILE);
        let original = std::fs::read(&p).unwrap();
        // So o CORPO (a partir do fim do cabecalho v6: magic 4 + versao 2 +
        // crc 4). Determinista: ~200 posicoes espacadas, bit 0 em cada.
        let inicio = 10usize;
        let passo = ((original.len() - inicio) / 200).max(1);

        let mut errados = Vec::new();
        let mut offset = inicio;
        while offset < original.len() {
            let mut bytes = original.clone();
            bytes[offset] ^= 0x01;
            std::fs::write(&p, &bytes).unwrap();
            let lido = AttrIndex::open(dir.path());
            if !lido.is_empty() && &*lido.lookup("classe", "c0") != esperado.as_slice() {
                errados.push(offset);
            }
            offset += passo;
        }
        assert!(
            errados.is_empty(),
            "checkpoint corrompido serviu postings errados nos offsets {errados:?}"
        );
    }

    /// Indice onde os POSTINGS dominam: poucos valores distintos, muitos
    /// eventos cada. E o caso que a compressao existe para atacar -- na pratica
    /// campos como risk_level, action_class, agent_id.
    fn indice_postings_longos(n: u64, valores: u64) -> AttrIndex {
        let mut ix = AttrIndex::new();
        for lsn in 0..n {
            let mut ep = Episode::new(
                "a",
                heraclitus_core::EventKind::Custom("T".into()),
                b"x".to_vec(),
            );
            ep.attrs
                .insert("classe".into(), format!("c{}", lsn % valores));
            ix.apply(lsn, &ep);
        }
        ix
    }

    fn tamanhos(ix: &AttrIndex) -> (u64, u64) {
        let dir = tempfile::tempdir().unwrap();
        ix.save(dir.path()).unwrap();
        let v2 = std::fs::metadata(dir.path().join(SNAPSHOT_FILE))
            .unwrap()
            .len();
        let v1 = bincode::serde::encode_to_vec(ix.inner.to_legacy(), BINCODE_CFG)
            .unwrap()
            .len() as u64;
        (v1, v2)
    }

    /// O ponto de tudo isto. Quando os postings sao longos e ordenados -- o caso
    /// que a compressao ataca -- o ganho tem de ser grande, nao marginal.
    #[test]
    fn postings_longos_encolhem_muito() {
        let (v1, v2) = tamanhos(&indice_postings_longos(50_000, 10));
        assert!(v2 * 5 < v1, "esperado >5x menor; v1={v1} v2={v2}");
    }

    /// E o contrapeso: num indice dominado por valores quase unicos, os postings
    /// sao curtos e o bincode varint ja e bom. Comprimir NAO pode piorar.
    ///
    /// A primeira versao comprimia tudo e este caso CRESCEU de 587 KB para
    /// 1.09 MB -- o cabecalho de 9 bytes por coluna aplicado a 20.000 listas de
    /// um elemento. Foi por isso que a escolha passou a ser medida por coluna.
    #[test]
    fn postings_curtos_nunca_pioram() {
        let (v1, v2) = tamanhos(&indice_com(20_000));
        assert!(v2 <= v1, "regressao: v2={v2} > v1={v1}");
    }
}

#[cfg(test)]
mod medicao_attr {
    use super::*;
    use heraclitus_core::{Episode, EventKind};
    use std::time::Instant;

    fn evento(i: usize) -> Episode {
        let mut e = Episode::new(
            "agente",
            EventKind::Observation,
            format!("evento {i}").into_bytes(),
        );
        // Atributos realistas: alguns campos, muitos valores distintos.
        e.attrs.insert(
            "cpf".into(),
            format!("{:011}", i * 7919 % 100_000_000_000u64 as usize),
        );
        e.attrs.insert(
            "tipo".into(),
            ["contrato", "aditivo", "rescisao"][i % 3].into(),
        );
        e.attrs.insert("orgao".into(), format!("org-{}", i % 50));
        e.attrs.insert("valor".into(), format!("{}", i % 10_000));
        e
    }

    /// `cargo test -p heraclitus-index-attr --lib medicao -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn custo_de_indexar_e_consultar() {
        for n in [20_000usize, 100_000] {
            let mut idx = AttrIndex::new();
            let eventos: Vec<Episode> = (0..n).map(evento).collect();

            let t0 = Instant::now();
            for (i, e) in eventos.iter().enumerate() {
                idx.apply(i as u64, e);
            }
            let indexar = t0.elapsed();

            let t1 = Instant::now();
            let mut total = 0usize;
            for i in 0..20_000 {
                total += idx.lookup("orgao", &format!("org-{}", i % 50)).len();
            }
            let consultar = t1.elapsed();

            println!(
                "n={n:>7}  indexar {:>10.3?} ({:>7.2?}/evento)  ·  20k consultas {:>10.3?} ({:>7.2?}/consulta, {total} hits)",
                indexar,
                indexar / n as u32,
                consultar,
                consultar / 20_000
            );
        }
    }

    /// A/B do desenho anterior (`String "field<SEP>value"`) contra os IDs
    /// densos. Sem limiar temporal para não tornar CI flakey; execute em
    /// release e compare também os bytes lógicos impressos.
    ///
    /// `cargo test -p heraclitus-index-attr --release dictionary_vs_composite_keys_ab -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn dictionary_vs_composite_keys_ab() {
        use std::hint::black_box;

        let pairs: Vec<(String, String, Lsn)> = (0..200_000u64)
            .map(|lsn| {
                (
                    format!("field-{:03}", lsn % 256),
                    format!("value-{lsn:09}"),
                    lsn,
                )
            })
            .collect();

        let mut dense = ResidentSnapshot::default();
        let started = Instant::now();
        for (field, value, lsn) in &pairs {
            dense.upsert_exact(field, value, *lsn);
        }
        let dense_insert = started.elapsed();

        let mut legacy = HashMap::<String, Vec<Lsn>>::new();
        let started = Instant::now();
        for (field, value, lsn) in &pairs {
            insert_sorted(legacy.entry(legacy_key(field, value)).or_default(), *lsn);
        }
        let legacy_insert = started.elapsed();

        let started = Instant::now();
        let mut dense_hits = 0u64;
        for query in 0..1_000_000usize {
            let (field, value, _) = &pairs[(query * 7919) % pairs.len()];
            let key = dense.dictionary.key(black_box(field), black_box(value));
            dense_hits ^= key
                .and_then(|key| dense.exact.get(&key))
                .and_then(|postings| postings.first())
                .copied()
                .unwrap_or_default();
        }
        let dense_lookup = started.elapsed();

        // O código anterior já reutilizava a String temporária em lookup; este
        // buffer reproduz isso para não favorecer artificialmente os IDs.
        let mut buffer = String::new();
        let started = Instant::now();
        let mut legacy_hits = 0u64;
        for query in 0..1_000_000usize {
            let (field, value, _) = &pairs[(query * 7919) % pairs.len()];
            buffer.clear();
            buffer.push_str(black_box(field));
            buffer.push(SEP);
            buffer.push_str(black_box(value));
            legacy_hits ^= legacy
                .get(buffer.as_str())
                .and_then(|postings| postings.first())
                .copied()
                .unwrap_or_default();
        }
        let legacy_lookup = started.elapsed();
        assert_eq!(dense_hits, legacy_hits);

        let dense_text_bytes: usize = dense
            .dictionary
            .fields
            .strings
            .iter()
            .chain(&dense.dictionary.values.strings)
            .map(|text| text.len())
            .sum();
        let legacy_text_bytes: usize = legacy.keys().map(|key| key.len()).sum();
        eprintln!(
            "AttrIndex IDs: insert={dense_insert:?} lookup={dense_lookup:?} utf8={dense_text_bytes}; composite: insert={legacy_insert:?} lookup={legacy_lookup:?} utf8={legacy_text_bytes}"
        );
    }

    /// Issue #49: com teto baixo, o segmento ativo sela em disco e as
    /// consultas continuam exatas (fan-out ativo + segmentos), incluindo
    /// após reabrir só com metadados em RAM.
    #[test]
    fn selagem_em_disco_mantem_consultas_exatas() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = AttrIndex::open(dir.path());
        idx.teto = 8 << 10;
        for lsn in 0..20_000u64 {
            let mut ep = Episode::new("etl", EventKind::Observation, vec![]);
            ep.attrs.insert("orgao".into(), format!("org-{}", lsn % 50));
            ep.attrs
                .insert("descricao".into(), format!("registro numero {lsn}"));
            ep.attrs.insert("valor".into(), format!("{}", lsn % 1000));
            idx.apply(lsn, &ep);
        }
        assert!(!idx.segmentos.is_empty(), "devia ter selado segmentos");
        assert_eq!(idx.lookup("orgao", "org-7").len(), 400);
        assert_eq!(&*idx.lookup("descricao", "registro numero 12345"), &[12345]);
        assert!(idx.lookup("descricao", "registro numero 99999").is_empty());
        assert_eq!(
            idx.lookup_range(
                "valor",
                std::ops::Bound::Included(10.0),
                std::ops::Bound::Included(10.0)
            )
            .len(),
            20
        );
        assert!(idx.conhece_campo("descricao"));
        assert_eq!(idx.field_entries("orgao"), 50);
        assert_eq!(idx.watermark(), 19_999);
        idx.save(dir.path()).unwrap();

        let reaberto = AttrIndex::open(dir.path());
        assert_eq!(reaberto.lookup("orgao", "org-7").len(), 400);
        assert_eq!(
            &*reaberto.lookup("descricao", "registro numero 12345"),
            &[12345]
        );
        assert_eq!(reaberto.watermark(), 19_999);
        assert!(reaberto.has_applied());
    }

    /// Auditoria 2027-01-01 #3: `lookup_pagina` sobre um posting grande
    /// selado em disco devolve páginas exactas (concatenadas = `lookup`
    /// completo no intervalo), sem materializar o resto.
    #[test]
    fn lookup_pagina_sobre_posting_grande_selado() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = AttrIndex::open(dir.path());
        idx.teto = 8 << 10;
        for lsn in 0..30_000u64 {
            let mut ep = Episode::new("etl", EventKind::Observation, vec![]);
            ep.attrs.insert("orgao".into(), "mesmo".into());
            ep.attrs
                .insert("descricao".into(), format!("registro numero {lsn}"));
            idx.apply(lsn, &ep);
        }
        assert!(!idx.segmentos.is_empty(), "devia ter selado segmentos");
        let completo: Vec<Lsn> = idx.lookup("orgao", "mesmo").into_owned();
        assert_eq!(completo.len(), 30_000);
        // Primeira página pequena: só os 5 primeiros.
        assert_eq!(
            idx.lookup_pagina("orgao", "mesmo", None, u64::MAX, 5),
            vec![0, 1, 2, 3, 4]
        );
        // Paginar até ao fim reconstrói o posting exacto.
        let mut tudo = Vec::new();
        let mut depois_de = None;
        loop {
            let pagina = idx.lookup_pagina("orgao", "mesmo", depois_de, u64::MAX, 1024);
            if pagina.is_empty() {
                break;
            }
            depois_de = pagina.last().copied();
            tudo.extend(pagina);
        }
        assert_eq!(tudo, completo);
        // Bound exclusivo e depois_de a meio.
        assert_eq!(
            idx.lookup_pagina("orgao", "mesmo", Some(9), 15, 100),
            vec![10, 11, 12, 13, 14]
        );
        assert!(idx.lookup_pagina("orgao", "mesmo", None, 0, 5).is_empty());
        assert!(idx
            .lookup_pagina("orgao", "mesmo", None, u64::MAX, 0)
            .is_empty());
        assert!(idx
            .lookup_pagina("orgao", "outro", None, u64::MAX, 5)
            .is_empty());
    }

    fn variado(i: u64) -> Episode {
        let mut e = Episode::new("etl", EventKind::Observation, vec![]);
        e.attrs.insert("chave".into(), format!("unico-{i}"));
        e.attrs.insert("orgao".into(), format!("org-{}", i % 7));
        e.attrs
            .insert("valor".into(), format!("{}", i * 37 % 101 + 2));
        if i.is_multiple_of(3) {
            e.attrs.insert(format!("campo{}", i % 5), "raro".into());
        }
        e
    }

    fn de_raiz(n: u64) -> AttrIndex {
        let mut idx = AttrIndex::new();
        for i in 0..n {
            idx.apply(i, &variado(i));
        }
        idx
    }

    /// As duas respondem o mesmo, e as contas da memória batem certo.
    fn iguais(a: &AttrIndex, b: &AttrIndex) {
        use std::ops::Bound::{Included, Unbounded};
        assert_eq!(a.watermark(), b.watermark());
        assert_eq!(a.has_applied(), b.has_applied());
        let campos = b.fields();
        assert_eq!(a.fields(), campos);
        for campo in campos.keys() {
            assert!(a.conhece_campo(campo));
            let valores = b.field_values(campo);
            assert_eq!(a.field_values(campo), valores);
            // `field_values` já comparou todos; aqui bastam uns tantos.
            for (valor, _) in valores.iter().step_by(valores.len() / 50 + 1) {
                assert_eq!(a.lookup(campo, valor), b.lookup(campo, valor));
                assert_eq!(a.field_span(campo, valor), b.field_span(campo, valor));
                assert_eq!(
                    a.lookup_pagina(campo, valor, Some(5), 900, 4),
                    b.lookup_pagina(campo, valor, Some(5), 900, 4)
                );
            }
        }
        for (de, ate) in [(Unbounded, Unbounded), (Included(20.0), Included(40.0))] {
            assert_eq!(
                a.lookup_range("valor", de, ate),
                b.lookup_range("valor", de, ate)
            );
        }
        if a.segmentos.is_empty() {
            let d = |i: &AttrIndex| format!("{:?}", i.diff(200, 400, 10));
            assert_eq!(d(a), d(b));
            assert_eq!(a.keys(), b.keys());
        }
        for c in a.camadas() {
            let postings = c
                .exact
                .values()
                .chain(c.numeric.values().flat_map(|m| m.values()));
            let bytes: usize = postings.map(|p| p.capacity() * 8).sum();
            assert_eq!(c.bytes_postings, bytes as u64);
            for d in [&c.dictionary.fields, &c.dictionary.values] {
                assert_eq!(
                    d.bytes,
                    d.strings.iter().map(|s| s.len() as u64).sum::<u64>()
                );
            }
        }
    }

    /// Gravar por fora do lock, com escritas, falhas e quedas em qualquer
    /// ponto: em nenhum momento o índice difere de um replay do zero.
    #[test]
    fn gravar_por_fora_nunca_difere_de_um_replay() {
        let (mut selados, mut voltas, mut quedas) = (0, 0, 0);
        for semente in 1..=25u64 {
            let mut x = semente;
            let mut sorte = |n: u64| {
                x = x
                    .wrapping_mul(0x5851_F42D_4C95_7F2D)
                    .wrapping_add(semente | 1);
                (x >> 33) % n
            };
            let dir = tempfile::tempdir().unwrap();
            let cifrada = semente == 5; // decifrar em debug é lento
            heraclitus_views::ckpt::definir_chave(dir.path(), cifrada.then_some([9; 32]));
            let abrir = || {
                let mut idx = AttrIndex::open(dir.path());
                idx.teto = 60 << 10;
                idx.selar_por_fora();
                idx
            };
            let (mut idx, mut n, mut gravacao) = (abrir(), 0u64, None);
            let mut certo = de_raiz(0);
            for passo in 0..200 {
                match sorte(12) {
                    0..=4 => {
                        for _ in 0..sorte(40) {
                            idx.apply(n, &variado(n));
                            certo.apply(n, &variado(n));
                            n += 1;
                        }
                    }
                    5 | 6 if gravacao.is_none() => gravacao = idx.congelar(),
                    7 | 8 => {
                        if let Some(g) = gravacao.take() {
                            let g: Gravacao = g;
                            // Uma em quatro falha.
                            let gravado = (sorte(4) > 0).then(|| g.gravar(dir.path()).unwrap());
                            selados += gravado.iter().filter(|g| g.segmento.is_some()).count();
                            drop(idx.terminar(gravado));
                            voltas += usize::from(idx.por_juntar.is_some());
                        }
                    }
                    9 | 10 => {
                        idx.juntar(1 + sorte(30) as usize);
                    }
                    11 if sorte(3) == 0 => {
                        // Uma queda, às vezes com a gravação já toda no disco
                        // e o índice sem saber. O replay traz a cauda.
                        if let Some(g) = gravacao.take().filter(|_| sorte(2) == 0) {
                            g.gravar(dir.path()).unwrap();
                        }
                        idx = abrir();
                        let desde = match idx.has_applied() {
                            true => idx.watermark() + 1,
                            false => 0,
                        };
                        assert!(desde <= n);
                        (desde..n).for_each(|i| idx.apply(i, &variado(i)));
                        quedas += 1;
                    }
                    _ => {}
                }
                if passo % 9 == 0 {
                    iguais(&idx, &certo);
                }
            }
            iguais(&idx, &certo);
            assert!(!cifrada || nada_legivel(dir.path()));
        }
        assert!(selados > 10 && voltas > 50 && quedas > 50);
    }

    fn nada_legivel(dir: &Path) -> bool {
        std::fs::read_dir(dir).unwrap().flatten().all(|e| {
            let b = std::fs::read(e.path()).unwrap();
            !b.windows(6).any(|w| w == b"unico-")
        })
    }

    /// Uma base que passou a cifrar não aproveita os segmentos em claro: refaz
    /// o índice, e o primeiro checkpoint apaga-os.
    #[test]
    fn segmentos_em_claro_nao_sobrevivem_a_cifra() {
        let dir = tempfile::tempdir().unwrap();
        let encher = |mut idx: AttrIndex| {
            idx.teto = 1;
            (0..9_000).for_each(|i| idx.apply(i, &variado(i)));
            assert_eq!(idx.segmentos.len(), 2);
            idx.save(dir.path()).unwrap();
        };
        encher(AttrIndex::open(dir.path()));
        assert!(!nada_legivel(dir.path()), "pressuposto do teste");
        heraclitus_views::ckpt::definir_chave(dir.path(), Some([9; 32]));
        let (idx, estado) = AttrIndex::open_reportando(dir.path());
        assert_eq!(estado, AberturaCheckpoint::Ilegivel);
        encher(idx);
        assert!(nada_legivel(dir.path()));
        let (re, estado) = AttrIndex::open_reportando(dir.path());
        assert_eq!(estado, AberturaCheckpoint::Carregado);
        assert_eq!(re.segmentos.len(), 2);
        iguais(&re, &de_raiz(9_000));

        // Um pedaço estragado, ou um segmento com o nome de outro, não passam.
        let (um, outro) = (re.segmentos[0].path.clone(), re.segmentos[1].path.clone());
        let bytes = std::fs::read(&um).unwrap();
        for mau in [&bytes[..bytes.len() - 1], &std::fs::read(&outro).unwrap()] {
            std::fs::write(&um, mau).unwrap();
            let estado = AttrIndex::open_reportando(dir.path()).1;
            assert_eq!(estado, AberturaCheckpoint::Ilegivel);
        }
        std::fs::write(&um, bytes).unwrap();
        let estado = AttrIndex::open_reportando(dir.path()).1;
        assert_eq!(estado, AberturaCheckpoint::Carregado);
        // Outra chave, a de depois de um apagamento: nada se aproveita.
        heraclitus_views::ckpt::definir_chave(dir.path(), Some([8; 32]));
        let estado = AttrIndex::open_reportando(dir.path()).1;
        assert_eq!(estado, AberturaCheckpoint::Ilegivel);
    }

    /// Um checkpoint como a 4.1.0 os escrevia: sem a lista dos segmentos.
    fn tirar_a_lista(dir: &Path) {
        let caminho = dir.join(SNAPSHOT_FILE);
        let mut b = std::fs::read(&caminho).unwrap();
        let (_, corpo) = bincode::serde::decode_from_slice::<CompressedSnapshot, _>(
            &b[CABECALHO_V6..],
            BINCODE_CFG,
        )
        .unwrap();
        assert!(b.len() > CABECALHO_V6 + corpo);
        b.truncate(CABECALHO_V6 + corpo);
        let crc = crc32_ieee(&[&b[4..6], &b[CABECALHO_V6..]]);
        b[6..10].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(caminho, b).unwrap();
    }

    /// Uma pasta da 4.1.0 abre-se e aproveita-se; só não conta o que ela selou
    /// depois do último checkpoint, que podia ter um buraco. O replay repõe-o.
    #[test]
    fn segmentos_da_4_1_0_posteriores_ao_checkpoint_nao_contam() {
        let dir = tempfile::tempdir().unwrap();
        let caminho = dir.path().join(SNAPSHOT_FILE);
        let mut idx = AttrIndex::open(dir.path());
        idx.teto = 1;
        (0..5_000).for_each(|i| idx.apply(i, &variado(i)));
        idx.save(dir.path()).unwrap();
        tirar_a_lista(dir.path());
        let antes = std::fs::read(&caminho).unwrap();
        (5_000..9_000).for_each(|i| idx.apply(i, &variado(i)));
        assert_eq!(idx.segmentos.len(), 2);
        std::fs::write(&caminho, antes).unwrap();

        let (mut re, estado) = AttrIndex::open_reportando(dir.path());
        assert_eq!(estado, AberturaCheckpoint::Carregado);
        assert_eq!((re.segmentos.len(), re.watermark()), (1, 4_999));
        (5_000..9_000).for_each(|i| re.apply(i, &variado(i)));
        iguais(&re, &de_raiz(9_000));
        re.save(dir.path()).unwrap();
        assert_eq!(segmentos_em_disco(dir.path()).len(), 1);
        iguais(&AttrIndex::open(dir.path()), &re);
    }

    /// Um segmento que o checkpoint cita e já não está lá: faltam registos, e
    /// o índice tem de dizer que não sabe.
    #[test]
    fn segmento_citado_que_falta_exige_replay() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = AttrIndex::open(dir.path());
        idx.teto = 1;
        (0..9_000).for_each(|i| idx.apply(i, &variado(i)));
        idx.save(dir.path()).unwrap();
        let segmentos = segmentos_em_disco(dir.path());
        assert_eq!(segmentos.len(), 2);
        std::fs::remove_file(&segmentos[0]).unwrap();
        let (re, estado) = AttrIndex::open_reportando(dir.path());
        assert_eq!(estado, AberturaCheckpoint::Ilegivel);
        assert!(!re.has_applied() && re.is_empty());
    }
}

/// O que os segmentos em disco têm de garantir quando há retenção, quedas e discos que
/// falham. A referência é sempre um índice só em RAM.
#[cfg(test)]
mod retencao_e_quedas {
    use super::*;

    fn registo(n: u64) -> Episode {
        let mut e = Episode::new(format!("ag{}", n % 3), EventKind::Observation, vec![]);
        e.attrs.insert("valor".into(), format!("{}.5", n % 7));
        e.attrs.insert("unico".into(), format!("so-o-{n}-"));
        e
    }

    /// `n` registos, selados de 100 em 100; o resto fica em RAM.
    fn com_segmentos(dir: &Path, n: u64) -> AttrIndex {
        let mut idx = AttrIndex::open(dir);
        for lsn in 0..n {
            if lsn > 0 && lsn % 100 == 0 {
                idx.selar();
            }
            idx.apply(lsn, &registo(lsn));
        }
        idx
    }

    fn iguais(a: &AttrIndex, b: &AttrIndex, n: u64) {
        for lsn in 0..n {
            let v = format!("so-o-{lsn}-");
            assert_eq!(a.lookup("unico", &v), b.lookup("unico", &v), "{v}");
        }
        for v in 0..7 {
            let v = format!("{v}.5");
            assert_eq!(a.lookup("valor", &v), b.lookup("valor", &v));
            assert_eq!(
                a.lookup_pagina("valor", &v, Some(20), 280, 9),
                b.lookup_pagina("valor", &v, Some(20), 280, 9)
            );
        }
        let (de, ate) = (Bound::Included(1.0), Bound::Excluded(5.5));
        assert_eq!(
            a.lookup_range("valor", de, ate),
            b.lookup_range("valor", de, ate)
        );
        assert_eq!(a.field_values("_agent"), b.field_values("_agent"));
        assert_eq!(a.fields(), b.fields());
        assert_eq!(a.watermark(), b.watermark());
        a.integro().unwrap();
    }

    fn limpar(idx: &mut AttrIndex) {
        let limpeza = idx.por_limpar();
        limpeza.correr(|v, n| idx.trocar(v, n)).unwrap();
    }

    /// O texto está nalgum ficheiro? Numa base que cifra, procura-se no que se
    /// decifra com a chave dela, e em claro não pode estar nunca.
    fn no_disco(dir: &Path, texto: &str) -> bool {
        let tem = |b: &[u8]| b.windows(texto.len()).any(|w| w == texto.as_bytes());
        let chave = heraclitus_views::ckpt::chave_de(dir);
        std::fs::read_dir(dir).unwrap().flatten().any(|f| {
            let bytes = std::fs::read(f.path()).unwrap();
            let Some(chave) = chave else {
                return tem(&bytes);
            };
            assert!(!tem(&bytes), "{texto} em claro em {:?}", f.file_name());
            let nome = f.file_name().into_string().unwrap();
            let mut claro = Vec::new();
            heraclitus_views::ckpt::SealedReader::new(&bytes[..], &chave, &nome)
                .and_then(|mut r| std::io::Read::read_to_end(&mut r, &mut claro))
                .unwrap();
            tem(&claro)
        })
    }

    /// Uma pasta em claro e uma cifrada.
    fn pastas() -> impl Iterator<Item = tempfile::TempDir> {
        [None, Some([5; 32])].into_iter().map(|chave| {
            let d = tempfile::tempdir().unwrap();
            heraclitus_views::ckpt::definir_chave(d.path(), chave);
            d
        })
    }

    #[test]
    fn o_que_a_retencao_leva_sai_tambem_dos_segmentos() {
        pastas().for_each(|d| a_retencao_leva(&d));
    }

    fn a_retencao_leva(d: &tempfile::TempDir) {
        let mut a = com_segmentos(d.path(), 330);
        assert_eq!(a.segmentos.len(), 3);
        a.save(d.path()).unwrap();
        // Um segmento perde tudo, outro uma parte, outro nada, e a RAM também perde.
        let saem = Intervalos::try_from(vec![(0, 100), (150, 160), (310, 312)]).unwrap();
        let mut b = AttrIndex::new();
        for n in (0..330).filter(|n| !saem.contem(*n)) {
            b.apply(n, &registo(n));
        }
        assert!(a.esquecer(&saem));
        iguais(&a, &b, 330);
        // Um registo que a ordem levou, aplicado outra vez, não volta.
        a.apply(155, &registo(155));
        iguais(&a, &b, 330);

        // A queda antes da limpeza: o disco ainda os tem, e o arranque torna a esquecer.
        let mut a = AttrIndex::open(d.path());
        assert!(no_disco(d.path(), "so-o-155-"));
        a.esquecer(&saem);
        iguais(&a, &b, 330);

        // A queda a meio dela: um segmento limpo, e a cópia do outro por acabar.
        let limpeza = a.por_limpar();
        let mut primeiro = true;
        let parou = limpeza.correr(|v, n| {
            if !std::mem::take(&mut primeiro) {
                std::mem::forget(n);
                return Err(std::io::Error::other("queda"));
            }
            a.trocar(v, n)
        });
        assert!(parou.is_err());
        iguais(&a, &b, 330);
        std::fs::write(d.path().join(LIMPEZA_FILE), "so-o-155-").unwrap();
        let mut a = AttrIndex::open(d.path());
        assert!(!d.path().join(LIMPEZA_FILE).exists());
        a.esquecer(&saem);
        iguais(&a, &b, 330);

        limpar(&mut a);
        a.save(d.path()).unwrap();
        for n in 0..330 {
            let ha = no_disco(d.path(), &format!("so-o-{n}-"));
            assert_eq!(ha, !saem.contem(n), "{n}");
        }
        iguais(&a, &b, 330);
        // A segunda vez não reescreve nada.
        a.por_limpar()
            .correr(|_, _| panic!("já estava limpo"))
            .unwrap();
        let (a, estado) = AttrIndex::open_reportando(d.path());
        assert_eq!(estado, AberturaCheckpoint::Carregado);
        iguais(&a, &b, 330);
    }

    /// A ordem chega com uma gravação a meio, e entretanto também se escreve.
    #[test]
    fn uma_ordem_a_meio_da_gravacao_vale_ja_e_limpa_se_na_seguinte() {
        for (selar, d) in [false, true]
            .into_iter()
            .flat_map(|s| pastas().map(move |d| (s, d)))
        {
            let mut a = com_segmentos(d.path(), 250);
            a.selar_por_fora();
            a.teto = u64::from(selar);
            let gravacao = a.congelar().unwrap();
            (250..260).for_each(|n| a.apply(n, &registo(n)));
            let saem = Intervalos::try_from(vec![(90, 110), (240, 255)]).unwrap();
            a.esquecer(&saem);
            (260..270).for_each(|n| a.apply(n, &registo(n)));
            let mut b = AttrIndex::new();
            for n in (0..270).filter(|n| !saem.contem(*n)) {
                b.apply(n, &registo(n));
            }
            iguais(&a, &b, 270);
            drop({
                let gravado = gravacao.gravar(d.path()).unwrap();
                a.terminar(Some(gravado))
            });
            iguais(&a, &b, 270);
            while a.juntar(3) {
                iguais(&a, &b, 270);
            }
            assert!(a.sujo && a.is_dirty());

            let gravado = a.congelar().unwrap().gravar(d.path()).unwrap();
            drop(a.terminar(Some(gravado)));
            while a.juntar(7) {}
            assert!(!a.sujo);
            limpar(&mut a);
            iguais(&a, &b, 270);
            for n in 0..270 {
                let ha = no_disco(d.path(), &format!("so-o-{n}-"));
                assert_eq!(ha, !saem.contem(n), "{n}");
            }
            let mut a = AttrIndex::open(d.path());
            a.ordens_ao_abrir(saem);
            assert!(!a.is_dirty());
            iguais(&a, &b, 270);
        }
    }

    #[test]
    fn um_segmento_que_falta_refaz_o_indice() {
        let d = tempfile::tempdir().unwrap();
        let a = com_segmentos(d.path(), 330);
        a.save(d.path()).unwrap();
        std::fs::remove_file(&a.segmentos[1].path).unwrap();
        let (a, estado) = AttrIndex::open_reportando(d.path());
        assert_eq!(estado, AberturaCheckpoint::Ilegivel);
        assert!(!a.has_applied() && a.segmentos.is_empty());

        // E um índice que recomeçou, se cair antes de gravar, não se dá por inteiro.
        let d = tempfile::tempdir().unwrap();
        let mut a = com_segmentos(d.path(), 330);
        a.save(d.path()).unwrap();
        a.reset();
        drop(a);
        assert!(!AttrIndex::open(d.path()).has_applied());
    }

    #[test]
    fn um_segmento_que_nao_se_le_nao_passa_por_vazio() {
        let d = tempfile::tempdir().unwrap();
        let idx = com_segmentos(d.path(), 150);
        assert_eq!(&*idx.lookup("unico", "so-o-7-"), &[7]);
        idx.integro().unwrap();
        // O ficheiro encolheu debaixo do processo: as leituras falham.
        std::fs::File::options()
            .write(true)
            .open(&idx.segmentos[0].path)
            .unwrap()
            .set_len(10)
            .unwrap();
        assert!(idx.lookup("unico", "so-o-7-").is_empty());
        assert!(idx.integro().is_err());
        let limpeza = {
            let mut idx = idx;
            idx.esquecer(&Intervalos::try_from(vec![(0, 3)]).unwrap());
            idx.por_limpar()
        };
        assert!(limpeza.correr(|_, _| Ok(())).is_err());
    }
}
