//! Refazer um segmento estragado com os registos de outra cópia.
//!
//! O catálogo guarda a raiz lógica de cada segmento, que resume todos os registos
//! dele. Um segmento refeito só entra se der essa raiz, venham os registos de onde
//! vierem: a outra cópia não precisa de ser de confiança. O ficheiro estragado não se
//! apaga, fica de quarentena.
//!
//! A raiz não distingue um registo da casca dele (ver [`crate::casca`]). Por isso uma
//! casca só se aceita se houver no log uma ordem da retenção que a explique.

use super::*;
use crate::casca::{Casca, Intervalos};
use crate::v6::block::decode_block_records;
use crate::v6::header::FILE_HEADER_LEN;
use crate::v6::merkle::MerkleAccumulatorV1;
use crate::v6::raw::{decode_raw_record, encode_raw_record_into, RawDecoded, RegistoNovo};
use crate::v6::receipts::PackReceipt;
use heraclitus_core::retencao::{Ordem, ORDEM_AGENTE};
use heraclitus_core::runtime::{GenerationState, PhysicalGeneration};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::RangeInclusive;

const CTX: &str = "reparo HRKL v6";
/// Registos que se pedem de cada vez a outra cópia.
const PEDIDO: u64 = 1_000;
/// Passados estes bytes, a resposta fica por aí, e os outros registos pedem-se depois.
const MAX_RESPOSTA: usize = 8 << 20;

/// Um registo tal como está no disco de quem o tem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistoBruto {
    pub lsn: Lsn,
    pub hlc: u64,
    pub payload: Vec<u8>,
}

/// Vai buscar a outra cópia os registos `[de, ate)`. Pode trazer só os primeiros.
pub type Trazer<'a> = dyn FnMut(Lsn, Lsn) -> Result<Vec<RegistoBruto>, HeraclitusError> + 'a;

/// De onde se podem trazer registos.
pub type Fontes<'a> = Vec<Box<Trazer<'a>>>;

/// Primeiro só com o que há cá, depois com cada cópia por si, porque uma delas pode
/// mentir, e no fim com todas: cada uma pode ter perdido registos diferentes.
fn com_cada<T>(
    fontes: &mut Fontes<'_>,
    mut f: impl FnMut(&mut Trazer<'_>) -> Result<T, HeraclitusError>,
) -> Result<T, HeraclitusError> {
    let mut r = f(&mut |_, _| Err(HeraclitusError::Query("nenhuma cópia o tem".into())));
    for fonte in fontes.iter_mut() {
        if r.is_ok() {
            return r;
        }
        r = f(fonte);
    }
    if r.is_err() && fontes.len() > 1 {
        r = f(&mut |de, ate| {
            let mut v = fontes.iter_mut().filter_map(|t| t(de, ate).ok());
            let v = v.find(|v| v.iter().map(|r| r.lsn).eq(de..ate));
            v.ok_or_else(|| HeraclitusError::Query("nenhuma cópia os tem todos".into()))
        });
    }
    r
}

/// Um segmento que voltou a estar inteiro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reparo {
    pub segmento: SegmentId,
    /// Os registos dele, `[de, ate)`.
    pub de: Lsn,
    pub ate: Lsn,
    /// Quantos vieram de outra cópia. Os outros ainda se liam cá.
    pub trazidos: u64,
    /// A geração por onde passa a ler-se.
    pub geracao: u32,
}

type Registos = BTreeMap<Lsn, (u64, Vec<u8>)>;

/// O que a retenção fez nos registos de um segmento.
#[derive(Default)]
struct Exame {
    cascas: Vec<Lsn>,
    /// O que mandam sair as ordens que estão no próprio segmento.
    ordens: Intervalos,
}

impl Exame {
    fn ver(&mut self, lsn: Lsn, payload: &[u8], chaves: Option<&KeyStore>) {
        if Casca::ler(payload).is_some() {
            self.cascas.push(lsn);
            return;
        }
        let agente = ORDEM_AGENTE.as_bytes();
        if !payload.windows(agente.len()).any(|w| w == agente) {
            return;
        }
        let ler = || {
            let versao = crate::format::FORMAT_VERSION;
            let mut e = crate::decode_episode_payload_with_meta(versao, payload)?.episode;
            crate::decrypt_storage_episode_in_place(&mut e, chaves)?;
            Ok::<_, HeraclitusError>(Ordem::ler(lsn, &e))
        };
        if let Ok(Some(o)) = ler() {
            self.ordens.unir(&o.saem);
        }
    }

    fn de(registos: &Registos, chaves: Option<&KeyStore>) -> Self {
        let mut e = Self::default();
        for (lsn, (_, payload)) in registos {
            e.ver(*lsn, payload, chaves);
        }
        e
    }

    /// Os registos sem conteúdo que nenhuma ordem explica.
    fn sem_ordem<'a>(&'a self, fora: &'a Intervalos) -> impl Iterator<Item = Lsn> + 'a {
        let explicada = |l: &Lsn| fora.contem(*l) || self.ordens.contem(*l);
        self.cascas.iter().copied().filter(move |l| !explicada(l))
    }
}

/// Recebe o LSN, o HLC, o payload e a posição no ficheiro, que só conta num segmento RAW.
type Achar<'a> = dyn FnMut(Lsn, u64, &[u8], usize) + 'a;

/// O que ainda se consegue ler de um ficheiro com os registos `lsns`. Cada registo ou
/// bloco tem a sua soma, por isso o que vem depois de um estrago continua a servir.
fn ler_o_que_resta(
    path: &Path,
    layout: PhysicalLayout,
    lsns: RangeInclusive<Lsn>,
    achar: &mut Achar<'_>,
) -> V6Result<()> {
    if layout == PhysicalLayout::Packed {
        let r = open_packed(path, HARD_MAX_BLOCK_BYTES)?;
        for i in 0..r.block_count() {
            let Ok((header, corpo)) = r.read_block(i, &mut ScanCounters::default()) else {
                continue;
            };
            for r in decode_block_records(&header, &corpo).unwrap_or_default() {
                achar(r.lsn, r.hlc, r.payload, 0);
            }
        }
        return Ok(());
    }
    let bytes = heraclitus_core::mundo::fs::read(path)?;
    let (mut pos, mut proximo) = (FILE_HEADER_LEN, *lsns.start());
    while pos < bytes.len() {
        match decode_raw_record(&bytes[pos..]) {
            RawDecoded::Record {
                lsn,
                hlc,
                payload,
                total,
            } => {
                achar(lsn, hlc, payload, pos);
                (pos, proximo) = (pos + total, lsn + 1);
            }
            RawDecoded::Footer(_) => break,
            RawDecoded::Torn => {
                // O registo que falhou é o `proximo`. Mais à frente há um com um LSN
                // maior e a soma certa.
                let seguinte = |i: &usize| {
                    let lsn = bytes[i + 8..i + 16].try_into().map(u64::from_le_bytes);
                    lsn.is_ok_and(|l| l > proximo && l <= *lsns.end())
                        && matches!(decode_raw_record(&bytes[*i..]), RawDecoded::Record { .. })
                };
                match (pos + 1..bytes.len().saturating_sub(16)).find(seguinte) {
                    Some(i) => pos = i,
                    None => break,
                }
            }
        }
    }
    Ok(())
}

/// O que se lê de todas as gerações de um segmento. Se uma tem o registo e outra a casca
/// dele, fica a casca se está em `fora`, e o registo se não.
fn salvar(root: &Path, desc: &SegmentDescriptorV2, fora: &Intervalos) -> Registos {
    let mut r = Registos::new();
    let lsns = desc.first_lsn..=desc.last_lsn;
    for g in &desc.generations {
        let Ok(path) = resolve_location(root, &g.location) else {
            continue;
        };
        let _ = ler_o_que_resta(
            &path,
            g.layout,
            lsns.clone(),
            &mut |lsn, hlc, payload, _| {
                let nova = Casca::ler(payload).is_some();
                let melhor = r.get(&lsn).is_none_or(|(_, p)| {
                    let velha = Casca::ler(p).is_some();
                    velha != nova && nova == fora.contem(lsn)
                });
                if melhor && lsns.contains(&lsn) {
                    r.insert(lsn, (hlc, payload.to_vec()));
                }
            },
        );
    }
    r
}

/// Traz `[de, ate)`. Se a outra cópia não os tem todos, parte ao meio até se saber qual
/// falta.
fn pedir(mut de: Lsn, ate: Lsn, trazer: &mut Trazer<'_>, r: &mut Registos) -> V6Result<()> {
    let erro = loop {
        if de == ate {
            return Ok(());
        }
        match trazer(de, ate) {
            Ok(v) if !v.is_empty() && v.iter().map(|r| r.lsn).eq((de..ate).take(v.len())) => {
                de += v.len() as Lsn;
                r.extend(v.into_iter().map(|r| (r.lsn, (r.hlc, r.payload))));
            }
            Ok(_) => break "a outra cópia não os tem todos".to_string(),
            Err(e) => break e.to_string(),
        }
    };
    if ate - de <= 1 {
        return Err(corrupt(
            CTX,
            format!("não há quem dê o registro {de}: {erro}"),
        ));
    }
    let meio = de + (ate - de) / 2;
    pedir(de, meio, trazer, r)?;
    pedir(meio, ate, trazer, r)
}

/// Completa os que faltam. Devolve quantos vieram de fora.
fn completar(
    lsns: RangeInclusive<Lsn>,
    r: &mut Registos,
    trazer: &mut Trazer<'_>,
) -> V6Result<u64> {
    let mut trazidos = 0;
    let (mut de, ultimo) = (*lsns.start(), *lsns.end());
    while de <= ultimo {
        if r.contains_key(&de) {
            de += 1;
            continue;
        }
        let fim = r.range(de..).next().map_or(ultimo + 1, |(l, _)| *l);
        let ate = fim.min(de + PEDIDO);
        pedir(de, ate, trazer, r)?;
        trazidos += ate - de;
        de = ate;
    }
    Ok(trazidos)
}

/// Onde está, num segmento aberto, cada registo que ainda se lê.
type Posicoes = BTreeMap<Lsn, usize>;

/// Repõe os bytes estragados de um segmento aberto, que tem de ser este cabeçalho e
/// estes registos. O que já se escreveu num segmento nunca muda, por isso não é preciso
/// parar quem lhe está a acrescentar. Devolve quantos bytes eram outros.
///
/// Um registo e a casca dele têm a mesma folha e tamanhos diferentes: antes de escrever
/// confere-se que os que ainda se lêem não saem do sítio, nem o fim, se `fim` o disser.
fn remendar(
    path: &Path,
    cabecalho: &FileHeaderV6,
    registos: &Registos,
    onde: &Posicoes,
    fim: Option<u64>,
) -> V6Result<usize> {
    use std::io::{Seek, SeekFrom, Write};
    let mut certo = cabecalho.encode().to_vec();
    let mut no_sitio = true;
    for (lsn, (hlc, payload)) in registos {
        no_sitio &= onde.get(lsn).is_none_or(|p| *p == certo.len());
        encode_raw_record_into(&mut certo, *lsn, *hlc, payload);
    }
    if !no_sitio || fim.is_some_and(|f| f != certo.len() as u64) {
        return Err(corrupt(
            CTX,
            "a outra cópia já descartou o conteúdo de um dos registros que aqui faltam",
        ));
    }
    let no_disco = heraclitus_core::mundo::fs::read(path)?;
    let mut f = heraclitus_core::mundo::fs::OpenOptions::new()
        .write(true)
        .open(path)?;
    let mut trocados = 0;
    for (i, certo) in certo.chunks(4096).enumerate() {
        let de = i * 4096;
        let la = no_disco.get(de..).unwrap_or_default();
        if la.starts_with(certo) {
            continue;
        }
        trocados += certo.iter().zip(la).filter(|(a, b)| a != b).count();
        trocados += certo.len().saturating_sub(la.len());
        f.seek(SeekFrom::Start(de as u64))?;
        f.write_all(certo)?;
    }
    f.sync_data()?;
    Ok(trocados)
}

fn raiz_de(registos: &Registos) -> V6Result<[u8; 32]> {
    let mut acc = MerkleAccumulatorV1::new();
    for (lsn, (hlc, payload)) in registos {
        acc.push_record_hash(&persisted_hasher(*lsn, *hlc, payload)?);
    }
    Ok(acc.finalize())
}

/// Um segmento em obras.
struct Obra<'a> {
    root: &'a Path,
    segments_dir: &'a Path,
    namespace: [u8; 16],
    profile: PackingProfile,
    desc: &'a SegmentDescriptorV2,
    /// O que a retenção mandou sair.
    fora: &'a Intervalos,
    chaves: Option<&'a KeyStore>,
}

/// O que há a mudar no catálogo.
#[derive(Default)]
struct Feito {
    /// Gerações que não servem. Se não há nenhuma, o segmento está bom.
    mas: Vec<u32>,
    nova: Option<(PackReceipt, String)>,
    trazidos: u64,
    exame: Exame,
}

impl Obra<'_> {
    /// Diz o mesmo que o catálogo, e nenhum registo perdeu o conteúdo sem uma ordem?
    fn examinar(&self, g: &PhysicalGeneration) -> V6Result<Exame> {
        let mal = || corrupt(CTX, "a geração não diz o mesmo que o catálogo");
        let path = resolve_location(self.root, &g.location)?;
        if heraclitus_core::mundo::fs::metadata(&path)?.len() != g.physical_size {
            return Err(mal());
        }
        let h = read_v6_header(&path)?;
        check_header_identity(&h, self.desc.segment_id, self.namespace, g.layout)?;
        let exame = std::cell::RefCell::new(Exame::default());
        let hasher = |lsn: Lsn, hlc: u64, payload: &[u8]| {
            exame.borrow_mut().ver(lsn, payload, self.chaves);
            persisted_hasher(lsn, hlc, payload)
        };
        let nivel = IntegrityLevel::Logical;
        let r = verify_segment_file(&path, nivel, HARD_MAX_BLOCK_BYTES, Some(&hasher))?;
        let exame = exame.into_inner();
        let certa = r.is_ok() && r.recomputed_root == Some(self.desc.logical_root);
        if certa && exame.sem_ordem(self.fora).next().is_none() {
            Ok(exame)
        } else {
            Err(mal())
        }
    }

    /// Escreve o segmento de novo, e só o deixa ficar se a raiz for a do catálogo.
    fn escrever(
        &self,
        registos: &Registos,
        origem: u32,
    ) -> V6Result<((PackReceipt, String), Exame)> {
        let d = self.desc;
        let exame = Exame::de(registos, self.chaves);
        let tmp = self
            .segments_dir
            .join(format!("{:020}.repair.tmp", d.segment_id));
        if tmp.existe() {
            heraclitus_core::mundo::fs::remove_file(&tmp)?;
        }
        let init = SegmentInit {
            segment_id: d.segment_id,
            created_hlc: d.min_hlc,
            first_lsn: d.first_lsn,
            writer_epoch: 0,
            storage_namespace_id: self.namespace,
        };
        let feito = (|| {
            let mut w = RawSegmentWriter::create(&tmp, init)?;
            for (lsn, (hlc, payload)) in registos {
                let hash = &persisted_hasher(*lsn, *hlc, payload)?;
                let (lsn, hlc) = (*lsn, *hlc);
                w.append_lote(&[RegistoNovo {
                    lsn,
                    hlc,
                    payload,
                    hash,
                }])?;
            }
            if w.seal()?.logical_root != d.logical_root {
                return Err(corrupt(CTX, "os registros não são os que foram gravados"));
            }
            if let Some(lsn) = exame.sem_ordem(self.fora).next() {
                return Err(corrupt(
                    CTX,
                    format!(
                        "o registro {lsn} perdeu o conteúdo sem uma ordem da retenção que se \
                         consiga ler, e não há quem o dê inteiro"
                    ),
                ));
            }
            let geracao = next_physical_generation(self.root, self.segments_dir, d)?;
            let alvo = packed_path(self.segments_dir, d.segment_id, geracao);
            let options = PackOptions {
                profile: self.profile,
                ..PackOptions::default()
            };
            let o = pack_segment(&tmp, &alvo, options, origem, geracao, &persisted_hasher)?;
            persist_pack_receipt(&self.root.join("receipts"), &o.receipt)?;
            Ok((o.receipt, packed_location(d.segment_id, geracao)))
        })();
        let _ = heraclitus_core::mundo::fs::remove_file(&tmp);
        Ok((feito?, exame))
    }

    fn reparar(&self, trazer: &mut Trazer<'_>) -> V6Result<Feito> {
        let mut mas = Vec::new();
        let mut boa = None;
        for g in &self.desc.generations {
            if g.state == GenerationState::Quarantined {
                continue;
            }
            match self.examinar(g) {
                Err(_) => mas.push(g.generation),
                Ok(e) if g.is_canonical_authority() => boa = Some(e),
                Ok(_) => {}
            }
        }
        if boa.is_some() || mas.is_empty() {
            return Ok(Feito {
                mas,
                exame: boa.unwrap_or_default(),
                ..Feito::default()
            });
        }
        let origem = mas[0];
        let mut registos = salvar(self.root, self.desc, self.fora);
        // Uma casca que nada explica é um registo que falta.
        for lsn in Exame::de(&registos, self.chaves).sem_ordem(self.fora) {
            registos.remove(&lsn);
        }
        let salvos = registos.len();
        let mut trazidos = completar(
            self.desc.first_lsn..=self.desc.last_lsn,
            &mut registos,
            trazer,
        )?;
        let (nova, exame) = match self.escrever(&registos, origem) {
            // Algum dos que cá se liam mentia: vêm todos de fora.
            Err(_) if salvos > 0 && trazidos > 0 => {
                registos.clear();
                trazidos = completar(
                    self.desc.first_lsn..=self.desc.last_lsn,
                    &mut registos,
                    trazer,
                )?;
                self.escrever(&registos, origem)?
            }
            r => r?,
        };
        Ok(Feito {
            mas,
            nova: Some(nova),
            trazidos,
            exame,
        })
    }
}

impl Feito {
    fn publicar(self, m: &mut DatabaseManifest, id: SegmentId, agora: u64) -> V6Result<Reparo> {
        if let Some((recibo, location)) = &self.nova {
            record_pack(m, recibo, location, agora)?;
        }
        for g in self.mas {
            quarantine_manifest_generation(m, id, g, agora)?;
        }
        if !self.exame.cascas.is_empty() {
            // O ficheiro estragado pode ainda ter o conteúdo que saiu: a passagem
            // seguinte da retenção leva-o sem esperar o prazo de sempre.
            if let Some(d) = m.segment_mut(id) {
                d.retention.gc_grace_seconds = 0;
            }
        }
        let d = m
            .segment(id)
            .ok_or_else(|| corrupt(CTX, "o segmento desapareceu do catálogo"))?;
        Ok(Reparo {
            segmento: id,
            de: d.first_lsn,
            ate: d.last_lsn + 1,
            trazidos: self.trazidos,
            geracao: d.active_generation,
        })
    }
}

impl V6Log {
    /// Os registos `[de, ate)` como estão no disco, para os dar a quem perdeu os dele.
    /// Se forem muitos ou grandes, só os primeiros.
    pub fn registos_brutos(&self, de: Lsn, ate: Lsn) -> Result<Vec<RegistoBruto>, HeraclitusError> {
        let tecto = Tecto {
            registos: ate.saturating_sub(de).min(PEDIDO) as usize,
            bytes: MAX_RESPOSTA,
        };
        let (v, _) = self.varrer(de, ate, tecto, |lsn, hlc, payload| {
            Ok(RegistoBruto {
                lsn,
                hlc,
                payload: payload.to_vec(),
            })
        })?;
        Ok(v.into_iter().map(|(_, r)| r).collect())
    }

    /// Repara o segmento onde está `lsn`, sem parar as leituras nem a escrita dos
    /// outros. `fora` é o que a retenção mandou sair. `None`: o segmento está bom.
    ///
    /// Uma cópia que ainda não descartou pode trazer de volta o que já saiu; a
    /// passagem seguinte da retenção volta a tirá-lo.
    pub fn reparar_segmento(
        &self,
        lsn: Lsn,
        fora: &Intervalos,
        fontes: &mut Fontes<'_>,
    ) -> Result<Option<Reparo>, HeraclitusError> {
        let _obras = self
            .packing_lock
            .lock()
            .map_err(|_| HeraclitusError::StorageEngine("v6 packing lock poisoned".into()))?;
        let procurar = |m: &DatabaseManifest| {
            let mut s = m.segments_v2.iter();
            s.find(|s| (s.first_lsn..=s.last_lsn).contains(&lsn))
                .cloned()
        };
        let manifesto = self.manifest();
        let Some(desc) = procurar(&manifesto) else {
            return com_cada(fontes, |trazer| self.reparar_o_aberto(lsn, trazer));
        };
        let obra = Obra {
            root: &self.root,
            segments_dir: &self.segments_dir,
            namespace: manifesto.storage_namespace_id,
            profile: PackingProfile::Balanced,
            desc: &desc,
            fora,
            chaves: self.keystore.as_deref(),
        };
        let feito = com_cada(fontes, |trazer| obra.reparar(trazer))?;
        if feito.mas.is_empty() {
            return Ok(None);
        }
        let mut state = self.lock_state()?;
        let antes = state.manifest.clone();
        let r = feito
            .publicar(&mut state.manifest, desc.segment_id, self.hlc.now())
            .and_then(|r| {
                self.manifest_store.commit(&mut state.manifest)?;
                Ok(r)
            });
        if r.is_err() {
            state.manifest = antes;
        }
        r.map(Some)
    }

    /// O segmento aberto ainda não está no catálogo: a raiz que se foi calculando ao
    /// gravar é que diz se o reparo está certo.
    fn reparar_o_aberto(
        &self,
        lsn: Lsn,
        trazer: &mut Trazer<'_>,
    ) -> Result<Option<Reparo>, HeraclitusError> {
        let (segmento, path, cabecalho, ate, raiz, fim) = {
            let state = self.lock_state()?;
            let a = state.active.as_ref();
            let a = a.filter(|a| lsn >= a.writer.header().first_lsn && lsn < state.next_lsn);
            let a = a.ok_or_else(|| HeraclitusError::Query(format!("o LSN {lsn} não existe")))?;
            let w = &a.writer;
            let fim = w.bytes_written();
            let (id, path) = (a.id, a.path.clone());
            (id, path, *w.header(), state.next_lsn, w.raiz(), fim)
        };
        let de = cabecalho.first_lsn;
        let lsns = de..=ate - 1;
        let (mut registos, mut onde) = ler_aberto(&path, lsns.clone())?;
        let salvos = registos.len();
        let mut trazidos = completar(lsns.clone(), &mut registos, trazer)?;
        if raiz_de(&registos)? != raiz && salvos > 0 && trazidos > 0 {
            registos.clear();
            onde.clear();
            trazidos = completar(lsns, &mut registos, trazer)?;
        }
        if raiz_de(&registos)? != raiz {
            return Err(corrupt(CTX, "os registros não são os que foram gravados"));
        }
        let trocados = remendar(&path, &cabecalho, &registos, &onde, Some(fim))?;
        Ok((trocados > 0).then_some(Reparo {
            segmento,
            de,
            ate,
            trazidos,
            geracao: RAW_GENERATION,
        }))
    }
}

/// Os registos de um segmento aberto que ainda se lêem, e onde estão.
fn ler_aberto(path: &Path, lsns: RangeInclusive<Lsn>) -> V6Result<(Registos, Posicoes)> {
    let (mut r, mut onde) = (Registos::new(), Posicoes::new());
    ler_o_que_resta(
        path,
        PhysicalLayout::Raw,
        lsns.clone(),
        &mut |lsn, hlc, payload, pos| {
            if lsns.contains(&lsn) {
                r.insert(lsn, (hlc, payload.to_vec()));
                onde.insert(lsn, pos);
            }
        },
    )?;
    Ok((r, onde))
}

/// Outra cópia do mesmo histórico, em ficheiros: uma cópia de segurança, ou a pasta de
/// outro servidor do cluster.
struct Fonte {
    root: PathBuf,
    segmentos: Vec<SegmentDescriptorV2>,
    /// O segmento aberto e os selados que o catálogo ainda não tem.
    soltos: Vec<PathBuf>,
    /// O último segmento lido.
    lido: Option<(SegmentId, Registos)>,
}

impl Fonte {
    fn abrir(root: &Path) -> V6Result<Self> {
        let store = ManifestStore::open_read_only(root.join(MANIFESTS_DIR))?;
        let segmentos = store
            .load()?
            .map(|m| m.manifest.segments_v2)
            .unwrap_or_default();
        let inventario = discover(&root.join(SEGMENTS_DIR))?;
        let raw = inventario
            .raw
            .into_iter()
            .filter(|(id, _)| !segmentos.iter().any(|s| s.segment_id == *id));
        let soltos = inventario.active.into_iter().chain(raw);
        Ok(Self {
            root: root.into(),
            soltos: soltos.map(|(_, p)| p).collect(),
            segmentos,
            lido: None,
        })
    }

    fn ler(&mut self, de: Lsn, ate: Lsn) -> Vec<RegistoBruto> {
        let mut v = Vec::new();
        let mut juntar = |r: &Registos| {
            v.extend(r.range(de..ate).map(|(lsn, (hlc, payload))| RegistoBruto {
                lsn: *lsn,
                hlc: *hlc,
                payload: payload.clone(),
            }))
        };
        for s in &self.segmentos {
            if s.first_lsn >= ate || s.last_lsn < de {
                continue;
            }
            if self.lido.as_ref().is_none_or(|(id, _)| *id != s.segment_id) {
                // Se cá está o registo e a casca dele, dá-se o registo.
                self.lido = Some((s.segment_id, salvar(&self.root, s, &Intervalos::default())));
            }
            if let Some((_, r)) = &self.lido {
                juntar(r);
            }
        }
        if v.is_empty() {
            for p in &self.soltos {
                // O último registo de um segmento aberto não vem escrito em lado nenhum.
                if let Ok((r, _)) = ler_aberto(p, de.saturating_sub(1)..=ate) {
                    v.extend(r.range(de..ate).map(|(lsn, (hlc, payload))| RegistoBruto {
                        lsn: *lsn,
                        hlc: *hlc,
                        payload: payload.clone(),
                    }));
                }
            }
        }
        v
    }
}

/// O que se passou com um segmento estragado de uma base parada.
#[derive(Debug)]
pub struct Tentativa {
    pub segmento: SegmentId,
    pub de: Lsn,
    pub ate: Lsn,
    /// O erro diz que registo falta.
    pub resultado: Result<Reparo, HeraclitusError>,
}

/// Repara os segmentos do log em `root`, com o servidor parado. Serve
/// também quando ele já não arranca por lhe faltar um ficheiro. `copias` são raízes de
/// log de onde se podem trazer registos, por ordem de preferência. Só com as `chaves` da
/// cifra é que se lêem as ordens da retenção de uma base cifrada; sem elas, um segmento
/// de onde a retenção tenha tirado conteúdo não se repara.
pub fn reparar_parado(
    root: &Path,
    copias: &[PathBuf],
    chaves: Option<&KeyStore>,
) -> Result<Vec<Tentativa>, HeraclitusError> {
    let _trava = crate::trava::TravaDoLog::adquirir(root)?;
    let segments_dir = root.join(SEGMENTS_DIR);
    let store = ManifestStore::open(root.join(MANIFESTS_DIR))?;
    // Uma base nova ainda não tem catálogo, só o segmento aberto.
    let mut manifesto = match store.load()? {
        Some(m) => m.manifest,
        None => empty_manifest([0; 16]),
    };
    let mut fontes = copias
        .iter()
        .map(|c| Fonte::abrir(c))
        .collect::<V6Result<Vec<_>>>()?;
    // Do fim para o princípio: uma ordem está sempre depois do que manda sair. As mais
    // novas podem estar no segmento aberto.
    let mut tentativas = Vec::new();
    let mut fora = Intervalos::default();
    tentativas.extend(reparar_o_aberto_parado(root, &mut fontes)?);
    if tentativas.iter().all(|t: &Tentativa| t.resultado.is_ok()) {
        tentativas.extend(o_fim_por_reparar(root)?);
    }
    for (_, path) in discover(&segments_dir)?.active {
        let (registos, _) = ler_aberto(&path, 0..=Lsn::MAX)?;
        fora.unir(&Exame::de(&registos, chaves).ordens);
    }
    for desc in manifesto.segments_v2.clone().into_iter().rev() {
        let obra = Obra {
            root,
            segments_dir: &segments_dir,
            namespace: manifesto.storage_namespace_id,
            profile: PackingProfile::Balanced,
            desc: &desc,
            fora: &fora,
            chaves,
        };
        let mut de_ficheiros: Fontes<'_> = fontes
            .iter_mut()
            .map(|f| -> Box<Trazer<'_>> { Box::new(|de, ate| Ok(f.ler(de, ate))) })
            .collect();
        let resultado = com_cada(&mut de_ficheiros, |trazer| obra.reparar(trazer));
        let resultado = match resultado {
            Ok(feito) if feito.mas.is_empty() => {
                fora.unir(&feito.exame.ordens);
                continue;
            }
            Ok(feito) => {
                fora.unir(&feito.exame.ordens);
                let mut novo = manifesto.clone();
                // Sem relógio de servidor: a hora só serve para o prazo da limpeza.
                let agora = novo.segments_v2.iter().map(|s| s.max_hlc).max();
                let r = feito
                    .publicar(&mut novo, desc.segment_id, agora.unwrap_or(0))
                    .and_then(|r| store.commit(&mut novo).map(|_| r));
                if r.is_ok() {
                    manifesto = novo;
                }
                r
            }
            Err(e) => Err(e),
        };
        tentativas.push(Tentativa {
            segmento: desc.segment_id,
            de: desc.first_lsn,
            ate: desc.last_lsn + 1,
            resultado,
        });
    }
    tentativas.reverse();
    Ok(tentativas)
}

/// O segmento aberto de uma base parada. Não há raiz dele em lado nenhum; o que vem de
/// fora confere-se, registo a registo, com a árvore de histórico.
fn reparar_o_aberto_parado(root: &Path, fontes: &mut [Fonte]) -> V6Result<Option<Tentativa>> {
    let abertos = discover(&root.join(SEGMENTS_DIR))?.active;
    let [(segmento, path)] = &abertos[..] else {
        return Ok(None);
    };
    let cabecalho = read_v6_header(path)?;
    let de = cabecalho.first_lsn;
    let (mut registos, onde) = ler_aberto(path, de..=Lsn::MAX)?;
    let mut trazidos = 0;
    let mut trazer = |lsn: Lsn| -> V6Result<Option<(u64, Vec<u8>)>> {
        let Some(folha) = crate::v6::arvore::folha_no_disco(root, lsn)? else {
            return Ok(None);
        };
        for r in fontes.iter_mut().flat_map(|f| f.ler(lsn, lsn + 1)) {
            if crate::v6::arvore::folha(&persisted_hasher(lsn, r.hlc, &r.payload)?) == folha {
                trazidos += 1;
                return Ok(Some((r.hlc, r.payload)));
            }
        }
        Ok(None)
    };
    let mut ate = registos.keys().next_back().map_or(de, |l| l + 1);
    let mut falta = None;
    let faltam: Vec<Lsn> = (de..ate).filter(|l| !registos.contains_key(l)).collect();
    for lsn in faltam {
        match trazer(lsn)? {
            Some(r) => drop(registos.insert(lsn, r)),
            None => falta = falta.or(Some(lsn)),
        }
    }
    // Os últimos podem ser os estragados, e então nada no ficheiro diz que existiram.
    while let Some(r) = trazer(ate)? {
        registos.insert(ate, r);
        ate += 1;
    }
    let tentativa = |resultado| {
        Ok(Some(Tentativa {
            segmento: *segmento,
            de,
            ate,
            resultado,
        }))
    };
    if let Some(lsn) = falta {
        return tentativa(Err(corrupt(
            CTX,
            format!("não há quem dê o registro {lsn} do segmento aberto"),
        )));
    }
    if trazidos == 0 {
        return Ok(None);
    }
    match remendar(path, &cabecalho, &registos, &onde, None) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) => return tentativa(Err(e)),
    }
    tentativa(Ok(Reparo {
        segmento: *segmento,
        de,
        ate,
        trazidos,
        geracao: RAW_GENERATION,
    }))
}

/// O fim do segmento aberto que não se lê, e de que a árvore também não fala: a base não
/// abre, e não há como saber que registos lá estavam.
fn o_fim_por_reparar(root: &Path) -> V6Result<Option<Tentativa>> {
    let cauda = crate::v6::duravel::analisar_cauda(root)?;
    Ok(cauda.map(|c| Tentativa {
        segmento: c.segmento,
        de: c.primeiro_lsn_perdido,
        ate: c.primeiro_lsn_perdido + 1,
        resultado: Err(corrupt(
            CTX,
            format!(
                "o segmento aberto não se lê a partir do registro {}, e nada confirma o que lá \
                 estava; `heraclitus recover-tail` mostra o que se perde ao continuar sem ele",
                c.primeiro_lsn_perdido
            ),
        )),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v6::arvore;
    use heraclitus_core::EventKind;

    fn abrir(dir: &Path) -> V6Log {
        V6Log::open(dir, 4096, FsyncPolicy::Always).unwrap()
    }

    fn nada() -> Intervalos {
        Intervalos::default()
    }

    fn encher(log: &V6Log, n: usize) {
        for i in 0..n {
            let texto = format!("registro {i} {}", "x".repeat(i % 90));
            log.append(Episode::new("a", EventKind::Observation, texto.into()))
                .unwrap();
        }
    }

    fn tudo(log: &V6Log) -> Vec<RegistoBruto> {
        let v = log.registos_brutos(0, log.head()).unwrap();
        assert_eq!(v.len() as u64, log.head());
        v
    }

    /// Outro servidor com o mesmo histórico: os mesmos registos, noutros ficheiros.
    fn outro_servidor(dir: &Path, de: &V6Log) -> V6Log {
        let b = V6Log::open(dir, 9000, FsyncPolicy::Always).unwrap();
        for (lsn, e) in de.scan(0, de.head()).unwrap() {
            b.append_replicated(lsn, e).unwrap();
        }
        b
    }

    fn ficheiros(root: &Path, de: &SegmentDescriptorV2) -> Vec<PathBuf> {
        let g = de.generations.iter();
        g.map(|g| root.join(&g.location)).collect()
    }

    /// Troca um byte a `onde` (de 0 a 1) do ficheiro.
    fn estragar(f: &Path, onde: f64) {
        let mut b = std::fs::read(f).unwrap();
        let i = (b.len() as f64 * onde) as usize;
        b[i] ^= 0x10;
        std::fs::write(f, b).unwrap();
    }

    fn de(b: &V6Log) -> Fontes<'_> {
        vec![Box::new(|de, ate| b.registos_brutos(de, ate))]
    }

    /// Um ficheiro grande são registos de vários MiB, e não se levam todos de uma vez.
    #[test]
    fn registos_grandes_vem_aos_poucos() {
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let abrir = |d: &Path| V6Log::open(d, 64 << 20, FsyncPolicy::Always).unwrap();
        let (a, b) = (abrir(da.path()), abrir(db.path()));
        for i in 0..9u32 {
            let conteudo: Vec<u8> = (0..3 << 18)
                .flat_map(|k| (k * 7 + i).to_le_bytes())
                .collect();
            let e = Episode::new("a", EventKind::Observation, conteudo);
            a.append(e).unwrap();
        }
        for lsn in 0..9 {
            let (_, e) = a.read(lsn).unwrap().unwrap();
            b.append_replicated(lsn, e).unwrap();
        }
        a.seal_active().unwrap();
        assert_eq!(b.registos_brutos(0, 9).unwrap().len(), 3);
        let s = a.manifest().segments_v2[0].clone();
        for f in ficheiros(da.path(), &s) {
            std::fs::write(f, b"nada").unwrap();
        }
        let mut pedidos = 0;
        let mut fontes: Fontes<'_> = vec![Box::new(|de, ate| {
            pedidos += 1;
            b.registos_brutos(de, ate)
        })];
        let r = a.reparar_segmento(0, &nada(), &mut fontes).unwrap();
        drop(fontes);
        assert_eq!((r.unwrap().trazidos, pedidos), (9, 3));
        for lsn in 0..9 {
            let bruto = |l: &V6Log| l.registos_brutos(lsn, lsn + 1).unwrap();
            assert!(bruto(&a) == bruto(&b), "LSN {lsn}");
        }
    }

    #[test]
    fn um_segmento_estragado_refaz_se_com_o_de_outro_servidor() {
        for empacotado in [false, true] {
            let t = tempfile::tempdir().unwrap();
            let (da, db) = (t.path().join("a"), t.path().join("b"));
            let a = abrir(&da);
            encher(&a, 200);
            let certo = tudo(&a);
            let b = outro_servidor(&db, &a);
            if empacotado {
                a.pack_pending(PackingProfile::Balanced).unwrap();
            }
            assert_eq!(a.reparar_segmento(0, &nada(), &mut vec![]).unwrap(), None);
            let segmentos = a.manifest().segments_v2;
            assert!(segmentos.len() > 3);
            for (i, s) in segmentos.iter().enumerate() {
                for f in ficheiros(&da, s) {
                    estragar(&f, 0.1 + 0.8 * i as f64 / segmentos.len() as f64);
                }
                // Sem outra cópia diz-se o que falta, e nada muda.
                let antes = a.manifest();
                let e = a.reparar_segmento(s.first_lsn, &nada(), &mut vec![]);
                assert!(e.unwrap_err().to_string().contains("não há quem dê"));
                // Com uma que mente também não.
                let mente = |de, ate| {
                    let mut v = b.registos_brutos(de, ate)?;
                    for r in &mut v {
                        r.payload = b"mentira".to_vec();
                    }
                    Ok(v)
                };
                let mut fontes: Fontes<'_> = vec![Box::new(mente)];
                assert!(a
                    .reparar_segmento(s.first_lsn, &nada(), &mut fontes)
                    .is_err());
                assert_eq!(a.manifest(), antes);

                // Mas a que vem a seguir já serve.
                fontes.extend(de(&b));
                let r = a.reparar_segmento(s.last_lsn, &nada(), &mut fontes);
                let r = r.unwrap().unwrap();
                assert_eq!((r.de, r.ate), (s.first_lsn, s.last_lsn + 1));
                assert!(r.trazidos >= 1 && r.trazidos <= s.record_count);
                assert_eq!(
                    a.reparar_segmento(r.de, &nada(), &mut vec![]).unwrap(),
                    None
                );
            }
            assert_eq!(tudo(&a), certo);
            a.verify_sealed(IntegrityLevel::Logical).unwrap();
            drop(a);
            let a = abrir(&da);
            assert_eq!(tudo(&a), certo);
            assert!(!std::fs::read_dir(da.join("segments")).unwrap().any(|f| f
                .unwrap()
                .path()
                .extension()
                .is_some_and(|e| e == "tmp")));
        }
    }

    /// Os dois servidores perderam registos do mesmo segmento, mas não os mesmos.
    #[test]
    fn dois_estragos_diferentes_no_mesmo_segmento() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let a = abrir(&da);
        encher(&a, 120);
        let certo = tudo(&a);
        let s = a.manifest().segments_v2[1].clone();
        drop(a);
        super::super::super::copia::copiar(&da, &db, None).unwrap();
        for (raiz, onde) in [(&da, 0.2), (&db, 0.7)] {
            ficheiros(raiz, &s).iter().for_each(|f| estragar(f, onde));
        }
        let r = reparar_parado(&da, &[db], None).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].resultado.as_ref().unwrap().trazidos, 1);
        assert_eq!(tudo(&abrir(&da)), certo);
    }

    /// O segmento ainda aberto: a raiz que se foi calculando ao gravar decide.
    #[test]
    fn o_segmento_aberto() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let a = abrir(&da);
        encher(&a, 10);
        let certo = tudo(&a);
        let b = outro_servidor(&db, &a);
        let f = std::fs::read_dir(da.join("segments")).unwrap().next();
        estragar(&f.unwrap().unwrap().path(), 0.5);
        assert!(a.scan(0, 10).map_or(true, |v| v.len() < 10));
        let r = a.reparar_segmento(9, &nada(), &mut de(&b));
        assert_eq!(r.unwrap().unwrap().trazidos, 1);
        assert_eq!(tudo(&a), certo);
        assert_eq!(a.reparar_segmento(9, &nada(), &mut vec![]).unwrap(), None);
        encher(&a, 5);
        drop(a);
        // Parado: a árvore de histórico diz se o registo é o que foi gravado.
        let a = abrir(&da);
        let certo = tudo(&a);
        a.guardar_a_arvore().unwrap();
        let b = outro_servidor(&t.path().join("c"), &a);
        drop((a, b));
        let c = t.path().join("c");
        let f = std::fs::read_dir(da.join("segments")).unwrap().next();
        let f = f.unwrap().unwrap().path();
        let inteiro = std::fs::read(&f).unwrap();
        for onde in [0.3, 0.98] {
            std::fs::write(&f, &inteiro).unwrap();
            estragar(&f, onde);
            assert!(V6Log::open(&da, 4096, FsyncPolicy::Always).is_err());
            let r = reparar_parado(&da, std::slice::from_ref(&c), None).unwrap();
            assert_eq!(r[0].resultado.as_ref().unwrap().trazidos, 1);
            assert_eq!(std::fs::read(&f).unwrap(), inteiro);
            assert!(reparar_parado(&da, std::slice::from_ref(&c), None)
                .unwrap()
                .is_empty());
            assert_eq!(tudo(&abrir(&da)), certo);
        }
        // Uma cópia com outro registo no lugar não serve.
        let d = t.path().join("d");
        encher(&abrir(&d), 15);
        estragar(&f, 0.3);
        let r = reparar_parado(&da, &[d], None).unwrap();
        assert!(r[0].resultado.is_err());
    }

    /// Sem a árvore nada confirma o fim do segmento aberto. A base não abre, e quem repara
    /// tem de o saber: um relatório vazio dizia que não havia nada estragado.
    #[test]
    fn o_fim_que_nada_confirma_nao_passa_por_inteiro() {
        let t = tempfile::tempdir().unwrap();
        let (da, copia) = (t.path().join("a"), t.path().join("copia"));
        let a = abrir(&da);
        encher(&a, 10);
        drop(a);
        super::super::super::copia::copiar(&da, &copia, None).unwrap();
        std::fs::remove_file(da.join(arvore::FICHEIRO_CKPT)).unwrap();
        let f = std::fs::read_dir(da.join("segments")).unwrap().next();
        estragar(&f.unwrap().unwrap().path(), 0.98);
        assert!(V6Log::open(&da, 4096, FsyncPolicy::Always).is_err());
        let r = reparar_parado(&da, &[copia], None).unwrap();
        let [Tentativa {
            de: 9, resultado, ..
        }] = &r[..]
        else {
            panic!("{r:?}");
        };
        assert!(resultado.is_err());
    }

    /// Com o servidor parado, e sem ele sequer arrancar.
    #[test]
    fn uma_base_que_ja_nao_arranca() {
        let chaves = tempfile::tempdir().unwrap();
        let chaves = KeyStore::open(chaves.path().join("k")).unwrap();
        let t = tempfile::tempdir().unwrap();
        let (da, copia) = (t.path().join("a"), t.path().join("copia"));
        let abrir = || {
            V6Log::open_with_keystore(&da, 4096, FsyncPolicy::Always, Some(chaves.clone())).unwrap()
        };
        // Cifrada: os registos vêm da cópia como lá estão, sem precisar da chave.
        let a = abrir();
        encher(&a, 150);
        let certo = tudo(&a);
        super::super::super::copia::copiar(&da, &copia, None).unwrap();
        let segmentos = a.manifest().segments_v2;
        drop(a);
        std::fs::remove_file(&ficheiros(&da, &segmentos[0])[0]).unwrap();
        estragar(&ficheiros(&da, &segmentos[1])[0], 0.0);
        estragar(&ficheiros(&da, &segmentos[2])[0], 0.999);
        let r = V6Log::open(&da, 4096, FsyncPolicy::Always);
        assert!(r.is_err());

        // Sem cópia repara-se o que não perdeu registos: só o rodapé e o cabeçalho.
        let r = reparar_parado(&da, &[], None).unwrap();
        let bons =
            |r: &[Tentativa]| -> Vec<bool> { r.iter().map(|t| t.resultado.is_ok()).collect() };
        assert_eq!(bons(&r), [false, true, true], "{r:?}");
        let r = reparar_parado(&da, &[copia], None).unwrap();
        assert_eq!(bons(&r), [true]);
        assert!(reparar_parado(&da, &[], None).unwrap().is_empty());
        let a = abrir();
        assert_eq!(tudo(&a), certo);
        a.verify_sealed(IntegrityLevel::Logical).unwrap();
        // Com a base aberta não se mexe.
        assert!(reparar_parado(&da, &[], None).is_err());
    }

    /// Estragos ao acaso nas duas cópias: ou volta tudo tal e qual, ou diz-se que não.
    /// Nunca passa um registo que não seja o que foi gravado. Com a outra cópia inteira,
    /// volta sempre tudo, a não ser o cabeçalho do segmento aberto, que não está em nenhuma.
    #[test]
    fn estragos_ao_acaso_nas_duas_copias() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let a = abrir(&da);
        encher(&a, 90);
        a.pack_pending(PackingProfile::Balanced).unwrap();
        let certo = tudo(&a);
        a.guardar_a_arvore().unwrap();
        drop(a);
        super::super::super::copia::copiar(&da, &db, None).unwrap();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut acaso = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut perdidos = 0;
        for volta in 0..60 {
            let (va, vb) = (t.path().join("va"), t.path().join("vb"));
            let mut cabecalho = false;
            for (de, para, n) in [(&da, &va, 1 + volta / 6), (&db, &vb, volta / 6)] {
                let _ = std::fs::remove_dir_all(para);
                super::super::super::copia::copiar(de, para, None).unwrap();
                let f = std::fs::read_dir(para.join("segments")).unwrap();
                let mut f: Vec<_> = f.map(|f| f.unwrap().path()).collect();
                f.sort();
                for _ in 0..n {
                    let f = &f[acaso(f.len())];
                    let mut b = std::fs::read(f).unwrap();
                    let (de, quantos) = (acaso(b.len()), 1 + acaso(600));
                    cabecalho |= de < 64 && f.to_string_lossy().ends_with(".active.hrkl");
                    for i in 0..quantos.min(b.len() - de) {
                        b[de + i] = acaso(256) as u8;
                    }
                    std::fs::write(f, b).unwrap();
                }
            }
            // A árvore não vai nas cópias; a base estragada tem a dela.
            for f in [arvore::FICHEIRO_NOS, arvore::FICHEIRO_CKPT] {
                std::fs::copy(da.join(f), va.join(f)).unwrap();
            }
            let r = reparar_parado(&va, std::slice::from_ref(&vb), None);
            let disse = !matches!(&r, Ok(r) if r.iter().all(|t| t.resultado.is_ok()));
            let v = V6Log::open(&va, 4096, FsyncPolicy::Always)
                .and_then(|a| a.registos_brutos(0, certo.len() as u64));
            match v {
                Ok(v) if v.len() == certo.len() => assert!(v == certo, "volta {volta}: {r:?}"),
                _ => {
                    assert!(disse, "volta {volta}: {r:?}");
                    assert!(volta >= 6 || cabecalho, "a outra cópia está inteira: {r:?}");
                    perdidos += 1;
                }
            }
        }
        assert!(perdidos > 0);
    }

    /// Manda sair `quais` nos dois, e só o segundo é que já os tirou do disco.
    fn mandar_sair(logs: [&V6Log; 2], quais: std::ops::Range<Lsn>) -> Intervalos {
        let ordem = Ordem {
            regra: "teste".into(),
            antes_de_ms: 1,
            saem: vec![(quais.start, quais.end)].try_into().unwrap(),
        };
        let lsn = logs[0].append(ordem.episodio()).unwrap();
        let (_, e) = logs[0].read(lsn).unwrap().unwrap();
        logs[1].append_replicated(lsn, e).unwrap();
        logs[1].descartar(&ordem.saem).unwrap();
        ordem.saem
    }

    fn cascas(log: &V6Log) -> Vec<Lsn> {
        let v = tudo(log).into_iter();
        v.filter(|r| Casca::ler(&r.payload).is_some())
            .map(|r| r.lsn)
            .collect()
    }

    /// Uma casca dá a mesma raiz que o registo: só entra se a retenção a mandou fazer.
    #[test]
    fn uma_copia_nao_tira_conteudo_sem_uma_ordem() {
        let t = tempfile::tempdir().unwrap();
        let (da, db, dc) = (t.path().join("a"), t.path().join("b"), t.path().join("c"));
        let a = abrir(&da);
        encher(&a, 200);
        let certo = tudo(&a);
        let b = outro_servidor(&db, &a);
        let c = outro_servidor(&dc, &a);
        let s = a.manifest().segments_v2[1].clone();
        // b perdeu o conteúdo sem nada no log que o mande.
        let saem: Intervalos = vec![(s.first_lsn + 2, s.first_lsn + 6)].try_into().unwrap();
        b.descartar(&saem).unwrap();
        estragar(&ficheiros(&da, &s)[0], 0.2);
        estragar(&ficheiros(&da, &s)[0], 0.4);
        let antes = a.manifest();
        // Pede-se o segmento todo a b, como quem já não lê nada do seu.
        std::fs::write(&ficheiros(&da, &s)[0], b"nada").unwrap();
        let e = a.reparar_segmento(s.first_lsn, &nada(), &mut de(&b));
        assert!(e.unwrap_err().to_string().contains("sem uma ordem"));
        assert_eq!(a.manifest(), antes);
        let mut fontes = de(&b);
        fontes.extend(de(&c));
        a.reparar_segmento(s.first_lsn, &nada(), &mut fontes)
            .unwrap();
        assert_eq!(tudo(&a), certo);

        // E uma casca posta no próprio disco volta a ser o registo.
        a.descartar(&saem).unwrap();
        assert_eq!(cascas(&a).len(), 4);
        assert!(a
            .reparar_segmento(s.first_lsn, &nada(), &mut vec![])
            .is_err());
        a.reparar_segmento(s.first_lsn, &nada(), &mut de(&c))
            .unwrap();
        assert_eq!(tudo(&a), certo);
    }

    /// O que a retenção mandou sair pode vir sem conteúdo, e o que cá ficou dele no
    /// ficheiro estragado sai com a passagem seguinte.
    #[test]
    fn o_que_a_retencao_mandou_sair() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let a = abrir(&da);
        encher(&a, 200);
        let b = outro_servidor(&db, &a);
        let s = a.manifest().segments_v2[1].clone();
        let (de_, ate) = (s.first_lsn, s.first_lsn + 5);
        let fora = mandar_sair([&a, &b], de_..ate);
        let alvo = ficheiros(&da, &s)[0].clone();
        estragar(&alvo, 0.1);
        let r = a.reparar_segmento(s.first_lsn, &fora, &mut de(&b)).unwrap();
        let r = r.unwrap();
        assert!(r.trazidos > 0);
        assert_eq!(tudo(&a).len() as u64, a.head());
        // Os que cá se liam ainda têm conteúdo; a retenção acaba o trabalho.
        assert!(alvo.exists());
        a.descartar(&fora).unwrap();
        assert_eq!(cascas(&a), (de_..ate).collect::<Vec<_>>());
        assert!(!alvo.exists());
        assert_eq!(a.reparar_segmento(de_, &fora, &mut vec![]).unwrap(), None);
        drop(a);

        // Parado: as ordens lêem-se do próprio log.
        let e = &V6Log::open(&da, 4096, FsyncPolicy::Always).unwrap();
        let s = e.manifest().segments_v2[1].clone();
        for f in ficheiros(&da, &s) {
            if f.exists() {
                std::fs::write(f, b"nada").unwrap();
            }
        }
        let certo = tudo(&b);
        drop(b);
        let r = {
            // A trava é de quem tem o log aberto.
            let dd = t.path().join("d");
            super::super::super::copia::copiar(&da, &dd, None).unwrap();
            reparar_parado(&dd, &[db], None).unwrap();
            abrir(&dd)
        };
        assert_eq!(tudo(&r), certo);
    }

    /// No segmento aberto, uma casca no lugar de um registo empurrava os seguintes.
    #[test]
    fn no_segmento_aberto_nao_se_troca_um_registo_pela_casca() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let a = V6Log::open(&da, 1 << 20, FsyncPolicy::Always).unwrap();
        encher(&a, 30);
        let b = outro_servidor(&db, &a);
        let fora = mandar_sair([&a, &b], 3..25);
        let aberto = discover(&da.join(SEGMENTS_DIR)).unwrap().active[0]
            .1
            .clone();
        estragar(&aberto, 0.5);
        let estragado = std::fs::read(&aberto).unwrap();
        let e = a.reparar_segmento(15, &fora, &mut de(&b)).unwrap_err();
        assert!(e.to_string().contains("já descartou"), "{e}");
        assert_eq!(std::fs::read(&aberto).unwrap(), estragado);
    }

    /// Numa base cifrada as ordens só se lêem com as chaves.
    #[test]
    fn ordens_de_uma_base_cifrada() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let ks = KeyStore::open(t.path().join("keys")).unwrap();
        let abrir = |d: &Path| {
            V6Log::open_with_keystore(d, 4096, FsyncPolicy::Always, Some(ks.clone())).unwrap()
        };
        let a = abrir(&da);
        encher(&a, 120);
        super::super::super::copia::copiar(&da, &db, None).unwrap();
        let b = abrir(&db);
        let ordem = Ordem {
            regra: "teste".into(),
            antes_de_ms: 1,
            saem: vec![(2, 9)].try_into().unwrap(),
        };
        for l in [&a, &b] {
            l.append(ordem.episodio()).unwrap();
            l.descartar(&ordem.saem).unwrap();
            encher(l, 60);
        }
        let s = a.manifest().segments_v2[0].clone();
        let certo = cascas(&a);
        drop((a, b));
        for f in ficheiros(&da, &s).iter().filter(|f| f.exists()) {
            std::fs::write(f, b"nada").unwrap();
        }
        let r = reparar_parado(&da, std::slice::from_ref(&db), None).unwrap();
        let sem_chaves = r[0].resultado.as_ref().unwrap_err().to_string();
        assert!(sem_chaves.contains("se consiga ler"), "{sem_chaves}");
        let r = reparar_parado(&da, &[db], Some(&ks)).unwrap();
        assert!(r.iter().all(|t| t.resultado.is_ok()), "{r:?}");
        assert_eq!(cascas(&abrir(&da)), certo);
    }
}
