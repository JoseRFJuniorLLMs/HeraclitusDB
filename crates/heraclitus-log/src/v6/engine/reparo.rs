//! Refazer um segmento estragado com os registos de outra cópia.
//!
//! O catálogo guarda a raiz lógica de cada segmento, que resume todos os registos
//! dele. Um segmento refeito só entra se der essa raiz, venham os registos de onde
//! vierem: a outra cópia não precisa de ser de confiança. O ficheiro estragado não se
//! apaga, fica de quarentena.

use super::*;
use crate::v6::block::decode_block_records;
use crate::v6::header::FILE_HEADER_LEN;
use crate::v6::merkle::MerkleAccumulatorV1;
use crate::v6::raw::{decode_raw_record, encode_raw_record_into, RawDecoded, RegistoNovo};
use crate::v6::receipts::PackReceipt;
use heraclitus_core::runtime::{GenerationState, PhysicalGeneration};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::RangeInclusive;

const CTX: &str = "reparo HRKL v6";
/// Registos que se pedem de cada vez a outra cópia.
const PEDIDO: u64 = 1_000;
/// Bytes que uma resposta pode levar, se tiver mais do que um registo.
const MAX_RESPOSTA: usize = 8 << 20;

/// Um registo tal como está no disco de quem o tem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistoBruto {
    pub lsn: Lsn,
    pub hlc: u64,
    pub payload: Vec<u8>,
}

/// Vai buscar a outra cópia os registos `[de, ate)`. Tem de os trazer todos ou falhar.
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

/// Está inteira e diz o mesmo que o catálogo?
fn boa(root: &Path, desc: &SegmentDescriptorV2, g: &PhysicalGeneration, ns: [u8; 16]) -> bool {
    let conferir = || -> V6Result<bool> {
        let path = resolve_location(root, &g.location)?;
        if heraclitus_core::mundo::fs::metadata(&path)?.len() != g.physical_size {
            return Ok(false);
        }
        check_header_identity(&read_v6_header(&path)?, desc.segment_id, ns, g.layout)?;
        let hasher: crate::v6::packer::CanonicalHasher<'_> = &persisted_hasher;
        let nivel = IntegrityLevel::Logical;
        let r = verify_segment_file(&path, nivel, HARD_MAX_BLOCK_BYTES, Some(hasher))?;
        Ok(r.is_ok() && r.recomputed_root == Some(desc.logical_root))
    };
    conferir().unwrap_or(false)
}

/// O que ainda se consegue ler de um ficheiro com os registos `lsns`. Cada registo ou
/// bloco tem a sua soma, por isso o que vem depois de um estrago continua a servir.
fn ler_o_que_resta(
    path: &Path,
    layout: PhysicalLayout,
    lsns: RangeInclusive<Lsn>,
    para: &mut Registos,
) -> V6Result<()> {
    if layout == PhysicalLayout::Packed {
        let r = open_packed(path, HARD_MAX_BLOCK_BYTES)?;
        for i in 0..r.block_count() {
            let Ok((header, corpo)) = r.read_block(i, &mut ScanCounters::default()) else {
                continue;
            };
            for r in decode_block_records(&header, &corpo).unwrap_or_default() {
                para.insert(r.lsn, (r.hlc, r.payload.to_vec()));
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
                para.insert(lsn, (hlc, payload.to_vec()));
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

/// O que se lê de todas as gerações de um segmento.
fn salvar(root: &Path, desc: &SegmentDescriptorV2) -> Registos {
    let mut r = Registos::new();
    for g in &desc.generations {
        if let Ok(path) = resolve_location(root, &g.location) {
            let _ = ler_o_que_resta(&path, g.layout, desc.first_lsn..=desc.last_lsn, &mut r);
        }
    }
    r.retain(|lsn, _| (desc.first_lsn..=desc.last_lsn).contains(lsn));
    r
}

/// Traz `[de, ate)`. Se a outra cópia não os tem todos, parte ao meio até se saber qual
/// falta.
fn pedir(de: Lsn, ate: Lsn, trazer: &mut Trazer<'_>, r: &mut Registos) -> V6Result<()> {
    let erro = match trazer(de, ate) {
        Ok(v) if v.iter().map(|r| r.lsn).eq(de..ate) => {
            r.extend(v.into_iter().map(|r| (r.lsn, (r.hlc, r.payload))));
            return Ok(());
        }
        Ok(_) => "a outra cópia não os tem todos".to_string(),
        Err(e) => e.to_string(),
    };
    if ate - de <= 1 {
        return Err(corrupt(
            CTX,
            format!("não há quem dê o registo {de}: {erro}"),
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

/// Repõe os bytes estragados de um segmento aberto, que tem de ser este cabeçalho e
/// estes registos. O que já se escreveu num segmento nunca muda, por isso não é preciso
/// parar quem lhe está a acrescentar. Devolve quantos bytes eram outros.
fn remendar(path: &Path, cabecalho: &FileHeaderV6, registos: &Registos) -> V6Result<usize> {
    use std::io::{Seek, SeekFrom, Write};
    let mut certo = cabecalho.encode().to_vec();
    for (lsn, (hlc, payload)) in registos {
        encode_raw_record_into(&mut certo, *lsn, *hlc, payload);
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
}

/// O que há a mudar no catálogo.
struct Feito {
    /// Gerações que não servem.
    mas: Vec<u32>,
    nova: Option<(PackReceipt, String)>,
    trazidos: u64,
}

impl Obra<'_> {
    /// Escreve o segmento de novo, e só o deixa ficar se a raiz for a do catálogo.
    fn escrever(&self, registos: &Registos, origem: u32) -> V6Result<(PackReceipt, String)> {
        let d = self.desc;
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
                return Err(corrupt(CTX, "os registos não são os que foram gravados"));
            }
            let geracao = next_physical_generation(self.segments_dir, d)?;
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
        feito
    }

    /// `None`: o segmento está bom.
    fn reparar(&self, trazer: &mut Trazer<'_>) -> V6Result<Option<Feito>> {
        let (boas, mas): (Vec<_>, Vec<_>) = self
            .desc
            .generations
            .iter()
            .filter(|g| g.state != GenerationState::Quarantined)
            .partition(|g| boa(self.root, self.desc, g, self.namespace));
        let mas: Vec<u32> = mas.iter().map(|g| g.generation).collect();
        let Some(&origem) = mas.first() else {
            return Ok(None);
        };
        if boas.iter().any(|g| g.is_canonical_authority()) {
            return Ok(Some(Feito {
                mas,
                nova: None,
                trazidos: 0,
            }));
        }
        let mut registos = salvar(self.root, self.desc);
        let salvos = registos.len();
        let mut trazidos = completar(
            self.desc.first_lsn..=self.desc.last_lsn,
            &mut registos,
            trazer,
        )?;
        let nova = match self.escrever(&registos, origem) {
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
        Ok(Some(Feito {
            mas,
            nova: Some(nova),
            trazidos,
        }))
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
    pub fn registos_brutos(&self, de: Lsn, ate: Lsn) -> Result<Vec<RegistoBruto>, HeraclitusError> {
        let max = ate.saturating_sub(de).min(PEDIDO) as usize;
        let (v, _) = self.varrer(de, ate, max, |lsn, hlc, payload| {
            Ok(RegistoBruto {
                lsn,
                hlc,
                payload: payload.to_vec(),
            })
        })?;
        let v: Vec<RegistoBruto> = v.into_iter().map(|(_, r)| r).collect();
        if v.len() > 1 && v.iter().map(|r| r.payload.len()).sum::<usize>() > MAX_RESPOSTA {
            return Err(HeraclitusError::Query(
                "peça menos registos de cada vez".into(),
            ));
        }
        Ok(v)
    }

    /// Repara o segmento onde está `lsn`, sem parar as leituras nem a escrita dos
    /// outros. `None`: o segmento está bom.
    ///
    pub fn reparar_segmento(
        &self,
        lsn: Lsn,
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
        };
        let Some(feito) = com_cada(fontes, |trazer| obra.reparar(trazer))? else {
            return Ok(None);
        };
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
        let (segmento, path, cabecalho, ate, raiz) = {
            let state = self.lock_state()?;
            let a = state.active.as_ref();
            let a = a.filter(|a| lsn >= a.writer.header().first_lsn && lsn < state.next_lsn);
            let a = a.ok_or_else(|| HeraclitusError::Query(format!("o LSN {lsn} não existe")))?;
            let w = &a.writer;
            (a.id, a.path.clone(), *w.header(), state.next_lsn, w.raiz())
        };
        let de = cabecalho.first_lsn;
        let lsns = de..=ate - 1;
        let mut registos = Registos::new();
        ler_o_que_resta(&path, PhysicalLayout::Raw, lsns.clone(), &mut registos)?;
        registos.retain(|l, _| lsns.contains(l));
        let salvos = registos.len();
        let mut trazidos = completar(lsns.clone(), &mut registos, trazer)?;
        if raiz_de(&registos)? != raiz && salvos > 0 && trazidos > 0 {
            registos.clear();
            trazidos = completar(lsns, &mut registos, trazer)?;
        }
        if raiz_de(&registos)? != raiz {
            return Err(corrupt(CTX, "os registos não são os que foram gravados"));
        }
        let trocados = remendar(&path, &cabecalho, &registos)?;
        Ok((trocados > 0).then_some(Reparo {
            segmento,
            de,
            ate,
            trazidos,
            geracao: RAW_GENERATION,
        }))
    }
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
                self.lido = Some((s.segment_id, salvar(&self.root, s)));
            }
            if let Some((_, r)) = &self.lido {
                juntar(r);
            }
        }
        if v.is_empty() {
            for p in &self.soltos {
                let mut r = Registos::new();
                // O último registo de um segmento aberto não vem escrito em lado nenhum.
                let lsns = de.saturating_sub(1)..=ate;
                if ler_o_que_resta(p, PhysicalLayout::Raw, lsns, &mut r).is_ok() {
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
/// log de onde se podem trazer registos, por ordem de preferência.
pub fn reparar_parado(root: &Path, copias: &[PathBuf]) -> Result<Vec<Tentativa>, HeraclitusError> {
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
    let mut tentativas = Vec::new();
    for desc in manifesto.segments_v2.clone() {
        let obra = Obra {
            root,
            segments_dir: &segments_dir,
            namespace: manifesto.storage_namespace_id,
            profile: PackingProfile::Balanced,
            desc: &desc,
        };
        let mut de_ficheiros: Fontes<'_> = fontes
            .iter_mut()
            .map(|f| -> Box<Trazer<'_>> { Box::new(|de, ate| Ok(f.ler(de, ate))) })
            .collect();
        let resultado = com_cada(&mut de_ficheiros, |trazer| obra.reparar(trazer));
        let resultado = match resultado {
            Ok(None) => continue,
            Ok(Some(feito)) => {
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
    tentativas.extend(reparar_o_aberto_parado(root, &mut fontes)?);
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
    let mut registos = Registos::new();
    ler_o_que_resta(path, PhysicalLayout::Raw, de..=Lsn::MAX, &mut registos)?;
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
            format!("não há quem dê o registo {lsn} do segmento aberto"),
        )));
    }
    if trazidos == 0 || remendar(path, &cabecalho, &registos)? == 0 {
        return Ok(None);
    }
    tentativa(Ok(Reparo {
        segmento: *segmento,
        de,
        ate,
        trazidos,
        geracao: RAW_GENERATION,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_core::EventKind;

    fn abrir(dir: &Path) -> V6Log {
        V6Log::open(dir, 4096, FsyncPolicy::Always).unwrap()
    }

    fn encher(log: &V6Log, n: usize) {
        for i in 0..n {
            let texto = format!("registo {i} {}", "x".repeat(i % 90));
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
            assert_eq!(a.reparar_segmento(0, &mut vec![]).unwrap(), None);
            let segmentos = a.manifest().segments_v2;
            assert!(segmentos.len() > 3);
            for (i, s) in segmentos.iter().enumerate() {
                for f in ficheiros(&da, s) {
                    estragar(&f, 0.1 + 0.8 * i as f64 / segmentos.len() as f64);
                }
                // Sem outra cópia diz-se o que falta, e nada muda.
                let antes = a.manifest();
                let e = a.reparar_segmento(s.first_lsn, &mut vec![]);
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
                assert!(a.reparar_segmento(s.first_lsn, &mut fontes).is_err());
                assert_eq!(a.manifest(), antes);

                // Mas a que vem a seguir já serve.
                fontes.extend(de(&b));
                let r = a.reparar_segmento(s.last_lsn, &mut fontes);
                let r = r.unwrap().unwrap();
                assert_eq!((r.de, r.ate), (s.first_lsn, s.last_lsn + 1));
                assert!(r.trazidos >= 1 && r.trazidos <= s.record_count);
                assert_eq!(a.reparar_segmento(r.de, &mut vec![]).unwrap(), None);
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
        let r = reparar_parado(&da, &[db]).unwrap();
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
        let r = a.reparar_segmento(9, &mut de(&b));
        assert_eq!(r.unwrap().unwrap().trazidos, 1);
        assert_eq!(tudo(&a), certo);
        assert_eq!(a.reparar_segmento(9, &mut vec![]).unwrap(), None);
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
            let r = reparar_parado(&da, std::slice::from_ref(&c)).unwrap();
            assert_eq!(r[0].resultado.as_ref().unwrap().trazidos, 1);
            assert_eq!(std::fs::read(&f).unwrap(), inteiro);
            assert!(reparar_parado(&da, std::slice::from_ref(&c))
                .unwrap()
                .is_empty());
            assert_eq!(tudo(&abrir(&da)), certo);
        }
        // Uma cópia com outro registo no lugar não serve.
        let d = t.path().join("d");
        encher(&abrir(&d), 15);
        estragar(&f, 0.3);
        let r = reparar_parado(&da, &[d]).unwrap();
        assert!(r[0].resultado.is_err());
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
        let r = reparar_parado(&da, &[]).unwrap();
        let bons =
            |r: &[Tentativa]| -> Vec<bool> { r.iter().map(|t| t.resultado.is_ok()).collect() };
        assert_eq!(bons(&r), [false, true, true], "{r:?}");
        let r = reparar_parado(&da, &[copia]).unwrap();
        assert_eq!(bons(&r), [true]);
        assert!(reparar_parado(&da, &[]).unwrap().is_empty());
        let a = abrir();
        assert_eq!(tudo(&a), certo);
        a.verify_sealed(IntegrityLevel::Logical).unwrap();
        // Com a base aberta não se mexe.
        assert!(reparar_parado(&da, &[]).is_err());
    }

    /// Estragos ao acaso nas duas cópias: ou volta tudo tal e qual, ou diz-se que não.
    /// Nunca passa um registo que não seja o que foi gravado.
    #[test]
    fn estragos_ao_acaso_nas_duas_copias() {
        let t = tempfile::tempdir().unwrap();
        let (da, db) = (t.path().join("a"), t.path().join("b"));
        let a = abrir(&da);
        encher(&a, 90);
        a.pack_pending(PackingProfile::Balanced).unwrap();
        let certo = tudo(&a);
        drop(a);
        super::super::super::copia::copiar(&da, &db, None).unwrap();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut acaso = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let (mut inteiros, mut perdidos) = (0, 0);
        for volta in 0..60 {
            let (va, vb) = (t.path().join("va"), t.path().join("vb"));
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
                    for i in 0..quantos.min(b.len() - de) {
                        b[de + i] = acaso(256) as u8;
                    }
                    std::fs::write(f, b).unwrap();
                }
            }
            let r = reparar_parado(&va, std::slice::from_ref(&vb)).unwrap_or_default();
            let Ok(a) = V6Log::open(&va, 4096, FsyncPolicy::Always) else {
                perdidos += 1;
                continue;
            };
            let v = a.registos_brutos(0, certo.len() as u64);
            match v {
                Ok(v) if v.len() == certo.len() => {
                    assert!(v == certo, "volta {volta}: {r:?}");
                    inteiros += 1;
                }
                _ => {
                    assert!(
                        r.iter().any(|t| t.resultado.is_err()),
                        "volta {volta}: {r:?}"
                    );
                    perdidos += 1;
                }
            }
        }
        assert!(inteiros > 20 && perdidos > 0, "{inteiros} {perdidos}");
    }
}
