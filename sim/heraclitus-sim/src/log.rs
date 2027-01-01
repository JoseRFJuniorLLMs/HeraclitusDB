//! Uma máquina, um log, e tudo o que lhe pode acontecer.
//!
//! O modelo guarda o que se pediu ao log e o que ele respondeu. A regra é a que
//! um cliente espera:
//!
//! * o que foi confirmado como estando no disco está lá, no mesmo LSN, igual;
//! * o que não chegou a ser confirmado pode faltar, mas só do fim para trás, e um
//!   lote nunca fica a meio;
//! * nada aparece que ninguém tenha pedido;
//! * a raiz de um estado que já se podia ter assinado nunca muda;
//! * o que se mandou descartar deixa de se ler e continua a provar-se; nada mais
//!   perde o conteúdo;
//! * o banco volta a abrir. Só pode recusar se o disco estragou história que já
//!   estava confirmada, e nesse caso di-lo; nunca responde com outra coisa.

use heraclitus_core::mundo::acaso::Acaso;
use heraclitus_core::mundo::disco::{Disco, Falhas, Podridao, Queda};
use heraclitus_core::mundo::relogio::Relogio;
use heraclitus_core::mundo::{entrar, Maquina};
use heraclitus_core::{Episode, EventId, EventKind, FsyncPolicy, HeraclitusError, Lsn};
use heraclitus_crypto::KeyStore;
use heraclitus_log::casca::{descartado, Intervalos};
use heraclitus_log::v6::hrki::IndexPolicySet;
use heraclitus_log::v6::{copia, EstadoDaArvore, IntegrityLevel, PackingProfile, V6Log};
use heraclitus_proof::arvore as provas;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// O que aconteceu numa simulação.
#[derive(Debug, Default, Clone)]
pub struct Relatorio {
    pub confirmados: u64,
    pub quedas: u64,
    pub recusas_justas: u64,
    pub operacoes: u64,
    pub mensagens: u64,
    pub descartados: u64,
    /// Igual em duas voltas da mesma semente.
    pub rasto: u64,
}

/// Um defeito: o que se esperava e o que se viu.
#[derive(Debug, Clone)]
pub struct Defeito(pub String);

type R<T = ()> = Result<T, Defeito>;

macro_rules! exigir {
    ($c:expr, $($t:tt)*) => { if !$c { return Err(Defeito(format!($($t)*))); } };
}

/// O que se pediu ao log, por ordem.
#[derive(Clone)]
struct Pedido {
    /// Um lote tem vários; sozinho tem um.
    registos: Vec<(EventId, [u8; 32])>,
    /// O log respondeu que sim, com este primeiro LSN.
    lsn: Option<Lsn>,
}

struct Modelo {
    /// O que está no log, por LSN, e se já se sabe que chegou ao disco.
    certo: Vec<(EventId, [u8; 32])>,
    /// Os primeiros `duravel` registos de `certo` não podem faltar nunca mais.
    duravel: u64,
    /// O que foi pedido desde o último instante em que se soube tudo.
    pendentes: Vec<Pedido>,
    /// Estados que alguém podia ter guardado, assinados.
    estados: Vec<EstadoDaArvore>,
    ultimo_hlc: u64,
    /// O que já se pediu para descartar: pode estar em casca.
    pedidos: Intervalos,
    /// O que o log disse que descartou: tem de estar em casca.
    fora: Intervalos,
}

#[derive(Debug, Clone)]
struct Plano {
    segmento: u64,
    fsync: FsyncPolicy,
    cifra: bool,
    falhas: Falhas,
    /// Operações entre quedas, em média. 0: não cai.
    quedas: u64,
    podridao: bool,
    relogio_louco: bool,
    pesos: [u64; 16],
}

impl Plano {
    /// Cada semente escolhe a sua mistura: umas só gravam e caem, outras passam a
    /// vida a selar e a empacotar. Uma mistura igual para todas nunca chega aos
    /// cantos.
    fn sortear(a: &mut Acaso) -> Self {
        let mut pesos = std::array::from_fn(|_| if a.chance(0.3) { 0 } else { a.entre(1, 10) });
        pesos[0] = a.entre(5, 60);
        let mut falhas = Falhas::default();
        if a.chance(0.5) {
            falhas.curtas = a.entre(1, 30) as f64 / 100.0;
        }
        match a.ate(6) {
            0 => falhas.escrita = 0.005,
            1 => falhas.sincronizar = 0.005,
            2 => falhas.capacidade = Some(a.entre(20, 400) * 1024),
            3 => falhas.leitura = 0.002,
            _ => {}
        }
        Self {
            segmento: *a
                .escolher(&[600, 1024, 4096, 16 * 1024, 64 * 1024])
                .unwrap_or(&4096),
            fsync: match a.ate(3) {
                0 => FsyncPolicy::Always,
                1 => FsyncPolicy::GroupCommit { interval_ms: 5 },
                _ => FsyncPolicy::Shared,
            },
            cifra: a.chance(0.3),
            falhas,
            quedas: if a.chance(0.9) { a.entre(20, 600) } else { 0 },
            podridao: a.chance(0.15),
            relogio_louco: a.chance(0.3),
            pesos,
        }
    }
}

struct Simulacao {
    acaso: Acaso,
    maquina: Maquina,
    disco: Disco,
    raiz: PathBuf,
    plano: Plano,
    modelo: Modelo,
    estragos: Vec<Podridao>,
    log: Option<V6Log>,
    n: u64,
    rel: Relatorio,
    /// Conta o que se passa, para quem está a olhar para uma semente.
    contar: bool,
}

/// Corre `passos` operações com a `semente`.
pub fn correr(semente: u64, passos: u64, contar: bool) -> Result<Relatorio, Defeito> {
    let mut acaso = Acaso::novo(semente);
    let maquina = Maquina {
        relogio: Arc::new(Relogio::default()),
        acaso: Arc::new(Mutex::new(acaso.ramo())),
    };
    let _dentro = entrar(&maquina);
    let disco = Disco::novo(acaso.ramo());
    let plano = Plano::sortear(&mut acaso);
    if contar {
        println!("plano: {plano:?}");
    }
    let mut s = Simulacao {
        raiz: disco.raiz().join("base"),
        acaso,
        maquina: maquina.clone(),
        disco,
        plano,
        modelo: Modelo {
            certo: Vec::new(),
            duravel: 0,
            pendentes: Vec::new(),
            estados: Vec::new(),
            ultimo_hlc: 0,
            pedidos: Intervalos::default(),
            fora: Intervalos::default(),
        },
        estragos: Vec::new(),
        log: None,
        n: 0,
        rel: Relatorio::default(),
        contar,
    };
    s.tudo(passos)?;
    s.rel.rasto = s.disco.rasto() ^ s.acaso.u64() ^ s.modelo.certo.len() as u64;
    s.rel.operacoes = s.disco.operacoes();
    s.rel.confirmados = s.modelo.duravel;
    Ok(s.rel)
}

fn resumo(e: &Episode) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for (k, v) in &e.attrs {
        // Quem grava em lote acrescenta a marca dele.
        if !k.starts_with("__heraclitus") {
            h.update(k.as_bytes()).update(&[0]).update(v.as_bytes());
        }
    }
    h.update(e.agent_id.as_bytes())
        .update(e.session_id.as_bytes())
        .update(e.kind.label().as_bytes())
        .update(&e.content)
        .update(&e.valid_from.unwrap_or(0).to_le_bytes());
    *h.finalize().as_bytes()
}

impl Simulacao {
    fn dizer(&self, texto: impl FnOnce() -> String) {
        if self.contar {
            println!("{:>6} {}", self.disco.operacoes(), texto());
        }
    }

    fn tudo(&mut self, passos: u64) -> R {
        heraclitus_core::ficheiros::criar_pastas(&self.raiz).map_err(|e| Defeito(e.to_string()))?;
        self.ligar()?;
        for _ in 0..passos {
            if self.log.is_none() {
                // O disco perdeu história confirmada e o banco recusou-se a
                // abrir: é a resposta certa, e a história acaba aqui.
                return Ok(());
            }
            self.passo()?;
            if self.disco.caido() {
                self.reiniciar(true)?;
            }
        }
        // No fim, tudo o que se confirmou tem de lá estar e conferir.
        if self.log.is_some() {
            self.plano.quedas = 0;
            self.sem_falhas();
            self.reiniciar(false)?;
            if self.log.is_some() {
                self.conferir_tudo()?;
            }
        }
        Ok(())
    }

    fn sem_falhas(&mut self) {
        self.plano.falhas = Falhas {
            curtas: self.plano.falhas.curtas,
            ..Falhas::default()
        };
        self.disco.falhar(self.plano.falhas);
    }

    fn abrir(&self) -> Result<V6Log, HeraclitusError> {
        let chaves = if self.plano.cifra {
            Some(KeyStore::open(self.raiz.join("keys")).map_err(HeraclitusError::from)?)
        } else {
            None
        };
        V6Log::open_with_keystore(
            self.raiz.join("log"),
            self.plano.segmento,
            self.plano.fsync.clone(),
            chaves,
        )
    }

    fn historia_estragada(&self) -> bool {
        // O que se reconstrói do log não conta: estragar isso não é desculpa.
        self.estragos.iter().any(|p| {
            let n = p.ficheiro.to_string_lossy().into_owned();
            !(n.contains("tree.") || n.ends_with(".hrki") || n.contains("copia"))
        })
    }

    fn ligar(&mut self) -> R {
        // Arrancar também pode falhar a meio. O que não pode é ficar sem arrancar.
        for tentativa in 0..12u64 {
            if tentativa >= 5 {
                self.disco.falhar(Falhas::default());
                self.disco.nao_cair();
            } else {
                self.disco.falhar(self.plano.falhas);
                self.marcar_queda();
            }
            let r = self.abrir();
            if self.disco.caido() {
                drop(r);
                self.queda();
                continue;
            }
            match r {
                Ok(log) => {
                    self.log = Some(log);
                    return self.depois_de_abrir();
                }
                Err(e) if self.historia_estragada() && e_corrupcao(&e) => {
                    self.dizer(|| format!("recusa abrir, com razão: {e}"));
                    self.rel.recusas_justas += 1;
                    return Ok(());
                }
                Err(e) if tentativa < 5 && self.plano.falhas_de_disco() => {
                    self.dizer(|| format!("não abriu: {e}\n{:?}", self.disco.listar()));
                }
                Err(e) => {
                    self.dizer(|| format!("não abriu: {e}\n{:?}", self.disco.listar()));
                    return Err(Defeito(format!("o banco não volta a abrir: {e}")));
                }
            }
        }
        Err(Defeito("o banco não volta a abrir em 12 tentativas".into()))
    }

    fn marcar_queda(&mut self) {
        self.disco.nao_cair();
        if self.plano.quedas > 0 {
            self.disco
                .cair_daqui_a(self.acaso.entre(1, 2 * self.plano.quedas));
        }
    }

    fn queda(&mut self) {
        let como = if self.acaso.chance(0.7) {
            Queda::Energia
        } else {
            Queda::Processo
        };
        self.rel.quedas += 1;
        self.dizer(|| format!("── queda: {como:?}"));
        self.disco.religar(como);
        self.maquina
            .relogio
            .avancar(Duration::from_millis(self.acaso.entre(1, 5_000)));
        self.mexer_no_relogio();
    }

    fn mexer_no_relogio(&mut self) {
        if self.plano.relogio_louco && self.acaso.chance(0.5) {
            let ms = self.acaso.entre(0, 7_200_000) as i64 - 3_600_000;
            self.maquina.relogio.desviar(ms);
        }
    }

    /// `forcado`: a máquina já caiu sozinha.
    fn reiniciar(&mut self, forcado: bool) -> R {
        if forcado {
            self.log = None;
            self.queda();
        } else {
            // Paragem limpa: larga-se o log com a máquina ligada.
            self.log = None;
            self.disco.religar(Queda::Processo);
        }
        self.ligar()
    }

    /// Compara o que o log tem com o que lhe foi pedido, e o modelo passa a ser o
    /// que lá está.
    fn depois_de_abrir(&mut self) -> R {
        self.disco.falhar(Falhas::default());
        let armada = self.plano.quedas > 0;
        self.disco.nao_cair();
        let r = self.comparar();
        self.disco.falhar(self.plano.falhas);
        if armada {
            self.marcar_queda();
        }
        r
    }

    fn comparar(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        let head = log.head();
        let m = &mut self.modelo;
        exigir!(
            head >= m.duravel || !self.estragos.is_empty(),
            "o log voltou com {head} registos e {} estavam confirmados no disco",
            m.duravel
        );
        exigir!(
            head >= m.duravel || self.disco_estragou_a_cauda(),
            "o log voltou com {head} registos, {} estavam confirmados, e o dano não foi na cauda",
            self.modelo.duravel
        );
        let lidos = match log.scan(0, u64::MAX) {
            Ok(v) => v,
            Err(e) if !self.estragos.is_empty() && e_corrupcao(&e) => {
                self.dizer(|| format!("recusa ler, com razão: {e}"));
                self.rel.recusas_justas += 1;
                self.log = None;
                return Ok(());
            }
            Err(e) => return Err(Defeito(format!("o log abriu e não se lê: {e}"))),
        };
        exigir!(
            lidos.len() as u64 == head,
            "a varredura deu {} registos e o log diz ter {head}",
            lidos.len()
        );
        for (i, (lsn, _)) in lidos.iter().enumerate() {
            exigir!(*lsn == i as u64, "LSN {lsn} na posição {i}");
        }
        let lidos: Vec<_> = lidos
            .into_iter()
            .map(|(lsn, e)| Ok((e.id, self.resumo_do_lido(lsn, &e, "arranque")?, e.ts_hlc)))
            .collect::<R<_>>()?;
        let m = &mut self.modelo;
        // O que se perdeu por dano no disco leva consigo o que se sabia dele.
        m.pedidos = cortar(&m.pedidos, head);
        m.fora = cortar(&m.fora, head);
        for w in lidos.windows(2) {
            exigir!(w[0].2 < w[1].2, "o carimbo de hora não cresce com o LSN");
        }

        // 1. O que já se sabia certo.
        let comum = m.certo.len().min(lidos.len());
        for (i, (a, b)) in m.certo.iter().zip(&lidos).enumerate() {
            exigir!(
                a.0 == b.0 && a.1 == b.1,
                "o registo {i} já não é o mesmo: era {}, é {}",
                a.0,
                b.0
            );
        }
        // 2. O resto só pode ser o que se pediu a seguir, por ordem.
        let mut pos = comum;
        let mut perdido_confirmado = lidos.len() < m.certo.len();
        for p in &m.pendentes {
            let n = p.registos.len();
            let aqui = lidos.get(pos).is_some_and(|r| r.0 == p.registos[0].0);
            if !aqui {
                perdido_confirmado |= p.lsn.is_some();
                // Meio lote deixava o segundo registo dele sem o primeiro.
                continue;
            }
            exigir!(
                !perdido_confirmado,
                "o registo {} sobreviveu, mas perdeu-se um anterior a ele que já tinha LSN",
                p.registos[0].0
            );
            exigir!(
                pos + n <= lidos.len(),
                "um lote de {n} ficou com {}",
                lidos.len() - pos
            );
            for (a, b) in p.registos.iter().zip(&lidos[pos..]) {
                exigir!(
                    a.0 == b.0 && a.1 == b.1,
                    "registo trocado dentro de um pedido"
                );
            }
            if let Some(lsn) = p.lsn {
                exigir!(
                    lsn == pos as u64,
                    "o registo confirmado no LSN {lsn} voltou no {pos}"
                );
            }
            pos += n;
        }
        exigir!(
            pos == lidos.len(),
            "o registo {pos} apareceu sem ninguém o pedir"
        );
        m.certo = lidos.iter().map(|r| (r.0, r.1)).collect();
        m.pendentes.clear();
        // Depois de abrir, o que se lê já foi sincronizado pelo arranque.
        m.duravel = head;
        m.ultimo_hlc = lidos.last().map_or(0, |r| r.2);
        // Estados que incluíam registos perdidos por dano no disco já não valem.
        m.estados.retain(|e| e.tamanho <= head);
        self.conferir_estados()
    }

    /// Só um dano no segmento aberto (ou no que diz até onde ele está confirmado)
    /// pode encurtar a história.
    fn disco_estragou_a_cauda(&self) -> bool {
        self.estragos.iter().any(|p| {
            let n = p.ficheiro.to_string_lossy();
            n.contains(".active.") || n.contains("durable")
        })
    }

    /// As raízes que alguém já guardou continuam a ser as do log.
    fn conferir_estados(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        match log.adiantar_arvore(usize::MAX) {
            Ok(_) => {}
            Err(e) if !self.estragos.is_empty() => {
                self.dizer(|| format!("árvore: {e}"));
                return Ok(());
            }
            Err(e) => return Err(Defeito(format!("a árvore não se refaz: {e}"))),
        }
        let agora = match log.estado_duravel() {
            Ok(e) => e,
            Err(e) if !self.estragos.is_empty() => {
                self.dizer(|| format!("árvore: {e}"));
                return Ok(());
            }
            Err(e) => return Err(Defeito(format!("não há estado para assinar: {e}"))),
        };
        for velho in &self.modelo.estados {
            let prova = match log.prova_de_consistencia(velho.tamanho, agora.tamanho) {
                Ok(p) => p,
                Err(_) if !self.estragos.is_empty() => return Ok(()),
                Err(e) => return Err(Defeito(format!("sem prova de continuidade: {e}"))),
            };
            exigir!(
                provas::verificar_consistencia(
                    velho.tamanho,
                    agora.tamanho,
                    &velho.raiz,
                    &agora.raiz,
                    &prova
                ),
                "um auditor daria alarme: o estado de {} não continua no de {}",
                velho.tamanho,
                agora.tamanho
            );
        }
        self.modelo.estados.push(agora);
        if self.modelo.estados.len() > 12 {
            let fora = self.acaso.ate(11) as usize;
            self.modelo.estados.remove(fora);
        }
        Ok(())
    }

    fn episodio(&mut self) -> Episode {
        self.n += 1;
        let a = &mut self.acaso;
        let tamanho = match a.ate(10) {
            0 => 0,
            1 => a.entre(1, 9000),
            _ => a.entre(1, 200),
        };
        let mut conteudo = vec![0u8; tamanho as usize];
        if a.chance(0.5) {
            a.encher(&mut conteudo);
        }
        let mut e = Episode::new(
            format!("agente-{}", a.ate(5)),
            EventKind::Custom(format!("Tipo{}", a.ate(3))),
            conteudo,
        );
        e.session_id = format!("sessao-{}", a.ate(4));
        e.attrs.insert("n".into(), self.n.to_string());
        if a.chance(0.2) {
            e.valid_from = Some(a.u64() >> 20);
        }
        e
    }

    /// Um erro é aceitável se houve uma falha que o explique.
    fn desculpa(&self, _e: &HeraclitusError) -> bool {
        self.disco.caido() || self.plano.falhas_de_disco() || !self.estragos.is_empty()
    }

    fn passo(&mut self) -> R {
        let total: u64 = self.plano.pesos.iter().sum();
        let mut x = self.acaso.ate(total);
        let qual = self
            .plano
            .pesos
            .iter()
            .position(|p| {
                if x < *p {
                    true
                } else {
                    x -= p;
                    false
                }
            })
            .unwrap_or(0);
        self.maquina
            .relogio
            .avancar(Duration::from_micros(self.acaso.entre(1, 20_000)));
        match qual {
            0 => self.gravar(1),
            1 => {
                let n = self.acaso.entre(2, 12);
                self.gravar(n)
            }
            2 => self.manutencao("flush", |l, _| l.flush()),
            3 => self.manutencao("selar", |l, _| l.seal_active()),
            4 => self.manutencao("empacotar", |l, a| {
                let perfis = [PackingProfile::Fast, PackingProfile::Balanced];
                l.pack_pending(perfis[a.ate(2) as usize]).map(drop)
            }),
            5 => self.manutencao("índices", |l, _| {
                l.build_pending_hrki(&IndexPolicySet::default(), None, 0.01)
                    .map(drop)
            }),
            6 => self.manutencao("recolher", |l, a| {
                l.collect_garbage(heraclitus_log::v6::GcRunOptions {
                    keep_manifests: a.entre(1, 4) as usize,
                    collect_quarantined: false,
                })
                .map(drop)
            }),
            7 => self.manutencao("árvore", |l, _| l.guardar_a_arvore()),
            8 => self.ler_um(),
            9 => self.varrer(),
            10 => self.provar(),
            11 => {
                self.mexer_no_relogio();
                self.manutencao("selar por idade", |l, a| {
                    l.selar_se_mais_antigo(Duration::from_millis(a.ate(5_000)))
                        .map(drop)
                })
            }
            12 => self.copiar(),
            13 => self.descartar(),
            14 => self.manutencao("suspensão", |l, a| {
                let de = a.ate(l.head() + 1);
                let ate = de + a.ate(300);
                l.set_legal_hold_range(de, ate, a.chance(0.3)).map(drop)
            }),
            _ => self.apodrecer(),
        }
    }

    fn gravar(&mut self, quantos: u64) -> R {
        let eps: Vec<_> = (0..quantos).map(|_| self.episodio()).collect();
        let registos: Vec<_> = eps.iter().map(|e| (e.id, resumo(e))).collect();
        let Some(log) = &self.log else {
            return Ok(());
        };
        let antes = log.head();
        let r = if quantos == 1 {
            log.append(eps.into_iter().next().unwrap_or_else(|| unreachable!()))
        } else {
            log.append_lote(eps)
                .map(|v| v.first().map_or(antes, |(l, _)| *l))
        };
        let lsn = match r {
            Ok(lsn) => {
                let esperado = self.modelo.certo.len() as u64
                    + self
                        .modelo
                        .pendentes
                        .iter()
                        .filter(|p| p.lsn.is_some())
                        .map(|p| p.registos.len() as u64)
                        .sum::<u64>();
                exigir!(
                    lsn == antes && lsn == esperado,
                    "a gravação ficou no LSN {lsn}; esperava-se {esperado}"
                );
                Some(lsn)
            }
            Err(e) => {
                exigir!(self.desculpa(&e), "a gravação falhou sem razão: {e}");
                None
            }
        };
        self.dizer(|| format!("gravar {quantos} -> {lsn:?}"));
        self.modelo.pendentes.push(Pedido { registos, lsn });
        if lsn.is_some() && !matches!(self.plano.fsync, FsyncPolicy::GroupCommit { .. }) {
            // O `Ok` promete que está no disco, mesmo que a máquina tenha caído logo
            // a seguir: o próximo arranque é que diz se a promessa valia.
            self.tudo_duravel();
        }
        if lsn.is_none() {
            self.depois_de_erro();
        }
        Ok(())
    }

    /// Tudo o que o log confirmou até agora está no disco.
    fn tudo_duravel(&mut self) {
        let m = &mut self.modelo;
        // Um pedido que falhou pode estar no ficheiro: enquanto houver um, não se
        // sabe em que LSN fica o que vem depois do próximo arranque.
        if m.pendentes.iter().all(|p| p.lsn.is_some()) {
            for p in m.pendentes.drain(..) {
                m.certo.extend(p.registos);
            }
            m.duravel = m.certo.len() as u64;
        } else {
            // Mesmo assim, os confirmados não podem faltar.
            let ate = m
                .pendentes
                .iter()
                .filter(|p| p.lsn.is_some())
                .map(|p| p.registos.len() as u64)
                .sum::<u64>();
            m.duravel = m.duravel.max(m.certo.len() as u64 + ate);
        }
    }

    /// Depois de um erro de disco o log pode ficar parado até reiniciar. É o que
    /// um operador faria.
    fn depois_de_erro(&mut self) {
        if !self.disco.caido() && self.acaso.chance(0.5) {
            self.disco.desligar();
        }
    }

    fn manutencao(
        &mut self,
        nome: &str,
        f: impl FnOnce(&V6Log, &mut Acaso) -> Result<(), HeraclitusError>,
    ) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        let antes = log.head();
        let r = f(log, &mut self.acaso);
        self.dizer(|| format!("{nome}: {r:?}"));
        match r {
            Ok(()) => {
                exigir!(
                    log.head() == antes,
                    "{nome} mudou o número de registos de {antes} para {}",
                    log.head()
                );
                if nome == "flush" {
                    self.tudo_duravel();
                }
            }
            Err(e) => {
                exigir!(self.desculpa(&e), "{nome} falhou sem razão: {e}");
                self.depois_de_erro();
            }
        }
        Ok(())
    }

    /// Os registos confirmados, por LSN, enquanto o processo está vivo.
    fn esperado(&self, lsn: Lsn) -> Option<(EventId, [u8; 32])> {
        let m = &self.modelo;
        if let Some(r) = m.certo.get(lsn as usize) {
            return Some(*r);
        }
        m.pendentes.iter().find_map(|p| {
            let i = lsn.checked_sub(p.lsn?)?;
            p.registos.get(i as usize).copied()
        })
    }

    /// O resumo do que está em `lsn`. O de um registo descartado é o que ele tinha,
    /// se havia ordem para o descartar.
    fn resumo_do_lido(&self, lsn: Lsn, e: &Episode, onde: &str) -> R<[u8; 32]> {
        if !descartado(e) {
            exigir!(
                !self.modelo.fora.contem(lsn),
                "{onde}: o LSN {lsn} foi descartado e o conteúdo voltou"
            );
            return Ok(resumo(e));
        }
        exigir!(
            self.modelo.pedidos.contem(lsn),
            "{onde}: o LSN {lsn} perdeu o conteúdo sem ninguém o mandar"
        );
        exigir!(
            e.content.is_empty() && e.agent_id.is_empty() && e.attrs.len() == 1,
            "{onde}: o LSN {lsn} foi descartado e ainda traz conteúdo"
        );
        match self.esperado(lsn) {
            Some((id, r)) if id == e.id => Ok(r),
            _ => Err(Defeito(format!(
                "{onde}: a casca do LSN {lsn} é de outro registo"
            ))),
        }
    }

    fn igual(&self, lsn: Lsn, e: &Episode, onde: &str) -> R {
        let este = (e.id, self.resumo_do_lido(lsn, e, onde)?);
        let Some(certo) = self.esperado(lsn) else {
            // Uma gravação que deu erro pode ter ficado, e ver-se.
            let falhadas = self.modelo.pendentes.iter().filter(|p| p.lsn.is_none());
            if falhadas.flat_map(|p| &p.registos).any(|r| *r == este) {
                return Ok(());
            }
            return Err(Defeito(format!("{onde}: o LSN {lsn} não devia existir")));
        };
        exigir!(certo == este, "{onde}: o LSN {lsn} devolveu outro registo");
        Ok(())
    }

    fn ler_um(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        let head = log.head();
        let lsn = self.acaso.ate(head + 2);
        match log.read(lsn) {
            Ok(Some((l, e))) => {
                exigir!(l == lsn, "pediu-se o LSN {lsn} e veio o {l}");
                self.igual(lsn, &e, "leitura")
            }
            Ok(None) => {
                exigir!(lsn >= head, "o LSN {lsn} existe e a leitura diz que não");
                Ok(())
            }
            Err(e) => {
                exigir!(self.desculpa(&e), "a leitura falhou sem razão: {e}");
                Ok(())
            }
        }
    }

    fn varrer(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        let head = log.head();
        let de = self.acaso.ate(head + 1);
        let ate = de + self.acaso.ate(200);
        let max = if self.acaso.chance(0.5) {
            usize::MAX
        } else {
            self.acaso.ate(20) as usize
        };
        if self.acaso.chance(0.3) {
            let agente = format!("agente-{}", self.acaso.ate(6));
            return match log.scan_builtin_eq_capped("agent_id", &agente, 0, u64::MAX, usize::MAX) {
                Ok(Some((v, _))) => {
                    let todos = match log.scan(0, u64::MAX) {
                        Ok(t) => t.iter().filter(|(_, e)| e.agent_id == agente).count(),
                        Err(_) if self.disco.caido() || !self.estragos.is_empty() => return Ok(()),
                        Err(e) if self.desculpa(&e) => return Ok(()),
                        Err(e) => return Err(Defeito(format!("varredura: {e}"))),
                    };
                    exigir!(
                        v.len() == todos,
                        "a procura por {agente} deu {} registos e são {todos}",
                        v.len()
                    );
                    v.iter()
                        .try_for_each(|(l, e)| self.igual(*l, e, "procura por agente"))
                }
                Ok(None) => Ok(()),
                Err(e) => {
                    exigir!(self.desculpa(&e), "a procura falhou sem razão: {e}");
                    Ok(())
                }
            };
        }
        match log.scan_capped(de, ate, max) {
            Ok(v) => {
                let esperados = (ate.min(head).saturating_sub(de)).min(max as u64);
                exigir!(
                    v.len() as u64 == esperados,
                    "a varredura de {de} a {ate} deu {} registos em vez de {esperados}",
                    v.len()
                );
                for (i, (l, e)) in v.iter().enumerate() {
                    exigir!(*l == de + i as u64, "varredura fora de ordem");
                    self.igual(*l, e, "varredura")?;
                }
                Ok(())
            }
            Err(e) => {
                exigir!(self.desculpa(&e), "a varredura falhou sem razão: {e}");
                Ok(())
            }
        }
    }

    fn provar(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        let estado = match log.estado_duravel() {
            Ok(e) => e,
            Err(e) => {
                exigir!(self.desculpa(&e), "sem estado para assinar: {e}");
                return Ok(());
            }
        };
        let promete = estado.tamanho;
        exigir!(
            promete <= log.head(),
            "o estado assinado vai à frente do log"
        );
        if promete > 0 {
            let lsn = self.acaso.ate(promete);
            match log.provar(&[lsn], &estado) {
                Ok(v) => {
                    let p = &v[0];
                    let folha = p.registo.descartado.unwrap_or_else(|| {
                        let mut h = blake3::Hasher::new();
                        h.update(heraclitus_log::v6::DOMAIN_CANONICAL_RECORD);
                        h.update(&p.registo.canonico);
                        *h.finalize().as_bytes()
                    });
                    exigir!(
                        provas::verificar_inclusao(&folha, lsn, promete, &p.caminho, &estado.raiz),
                        "a prova do LSN {lsn} não confere"
                    );
                }
                Err(e) => exigir!(self.desculpa(&e), "sem prova: {e}"),
            }
        }
        // Alguém guarda este estado: a partir daqui o que ele cobre não pode mudar.
        self.modelo.estados.push(estado);
        let m = &mut self.modelo;
        if m.pendentes.iter().all(|p| p.lsn.is_some()) {
            while m.duravel < promete {
                if m.duravel < m.certo.len() as u64 {
                    m.duravel = promete.min(m.certo.len() as u64);
                } else if !m.pendentes.is_empty() {
                    let p = m.pendentes.remove(0);
                    m.certo.extend(p.registos);
                } else {
                    return Err(Defeito(
                        "o estado assinado cobre registos por gravar".into(),
                    ));
                }
            }
        } else {
            m.duravel = m.duravel.max(promete);
        }
        Ok(())
    }

    fn descartar(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        // Só se manda descartar o que se sabe o que é.
        let limite = self.modelo.certo.len() as u64;
        if limite == 0 {
            return Ok(());
        }
        let mut saem = Intervalos::default();
        let (mut lsn, fim) = (self.acaso.ate(limite), self.acaso.ate(limite) + 1);
        while lsn < fim {
            saem.acrescentar(lsn);
            lsn += if self.acaso.chance(0.8) {
                1
            } else {
                self.acaso.entre(2, 40)
            };
        }
        if self.acaso.chance(0.4) {
            // O que o servidor faz: a cada passagem, tudo o que já mandou sair.
            saem.unir(&self.modelo.pedidos);
        }
        self.modelo.pedidos.unir(&saem);
        let r = log.descartar(&saem);
        self.dizer(|| format!("descartar {saem:?}: {r:?}"));
        let feito = match r {
            Ok(f) => f,
            Err(e) => {
                exigir!(self.desculpa(&e), "o descarte falhou sem razão: {e}");
                self.depois_de_erro();
                return Ok(());
            }
        };
        self.rel.descartados += feito.registos;
        exigir!(
            feito.fora_do_disco.is_empty(),
            "não há armazenamento frio nesta máquina"
        );
        exigir!(
            feito.por_apagar == 0,
            "ficaram {} ficheiros por apagar sem ninguém os ler",
            feito.por_apagar
        );
        if !feito.suspensos.is_empty() || self.disco.caido() {
            return Ok(());
        }
        self.modelo.fora.unir(&saem);
        // De cada segmento por onde passou só pode ficar um ficheiro com registos.
        let mut quantos = std::collections::BTreeMap::<String, usize>::new();
        for (p, _) in self.disco.listar() {
            let n = p.file_name().unwrap_or_default().to_string_lossy();
            if n.ends_with(".hrkl") && !p.to_string_lossy().contains("copia") {
                if let Some((segmento, _)) = n.split_once('.') {
                    *quantos.entry(segmento.into()).or_default() += 1;
                }
            }
        }
        for d in log.manifest().segments_v2 {
            if saem.toca(d.first_lsn, d.first_lsn + d.record_count) {
                let nome = format!("{:020}", d.segment_id);
                exigir!(
                    quantos.get(&nome) == Some(&1),
                    "o segmento {nome} tem {:?} ficheiros depois do descarte: {d:?}",
                    quantos.get(&nome)
                );
            }
        }
        Ok(())
    }

    fn copiar(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        if self.plano.cifra {
            return Ok(());
        }
        let destino = self.raiz.join("copia");
        let _ = heraclitus_core::mundo::fs::remove_dir_all(&destino);
        let head = log.head();
        let c = match copia::copiar(log.dir(), &destino, None) {
            Ok(c) => c,
            Err(e) => {
                exigir!(self.desculpa(&e), "a cópia falhou sem razão: {e}");
                return Ok(());
            }
        };
        // Uma gravação que falhou pode ter ficado no ficheiro: a cópia leva-a, como
        // o arranque a levaria.
        let por_saber = self.modelo.pendentes.iter().any(|p| p.lsn.is_none());
        exigir!(c.head <= head || por_saber, "a cópia tem registos a mais");
        // A cópia só se faz do que está no ficheiro, que é tudo.
        exigir!(
            c.head >= head || self.disco.caido() || !self.estragos.is_empty(),
            "a cópia tem {} registos e o log {head}",
            c.head
        );
        match V6Log::open(&destino, self.plano.segmento, FsyncPolicy::Shared) {
            Ok(copia) => match copia.scan(0, u64::MAX) {
                Ok(v) => {
                    exigir!(v.len() as u64 == c.head, "a cópia abriu com {}", v.len());
                    v.iter()
                        .take(head as usize)
                        .try_for_each(|(l, e)| self.igual(*l, e, "cópia"))?;
                }
                Err(e) => exigir!(self.desculpa(&e), "a cópia não se lê: {e}"),
            },
            Err(e) => exigir!(self.desculpa(&e), "a cópia não abre: {e}"),
        }
        let _ = heraclitus_core::mundo::fs::remove_dir_all(&destino);
        Ok(())
    }

    fn apodrecer(&mut self) -> R {
        if !self.plano.podridao {
            return Ok(());
        }
        let so_derivado = self.acaso.chance(0.6);
        let estrago = self.disco.apodrecer(|p: &Path| {
            let n = p.to_string_lossy();
            let derivado = n.contains("tree.") || n.ends_with(".hrki");
            !n.contains("keys") && derivado == so_derivado
        });
        if let Some(e) = estrago {
            self.dizer(|| format!("estragou-se {e:?}"));
            self.estragos.push(e);
            // Com o processo parado, que é quando o arranque decide.
            if self.acaso.chance(0.5) {
                self.disco.desligar();
            }
        }
        Ok(())
    }

    fn conferir_tudo(&mut self) -> R {
        let Some(log) = &self.log else {
            return Ok(());
        };
        for nivel in [IntegrityLevel::Physical, IntegrityLevel::Logical] {
            match log.verify_sealed(nivel) {
                Ok(_) => {}
                Err(e) if self.historia_estragada() => {
                    self.dizer(|| format!("verify viu o dano: {e}"));
                }
                Err(e) => return Err(Defeito(format!("verify falha numa base sã: {e}"))),
            }
        }
        match log.verify_active_tail() {
            Err(e) if !self.historia_estragada() => Err(Defeito(format!("cauda: {e}"))),
            _ => Ok(()),
        }
    }
}

impl Plano {
    fn falhas_de_disco(&self) -> bool {
        self.falhas.leitura > 0.0
            || self.falhas.escrita > 0.0
            || self.falhas.sincronizar > 0.0
            || self.falhas.capacidade.is_some()
    }
}

/// Os de `i` abaixo de `ate`.
fn cortar(i: &Intervalos, ate: Lsn) -> Intervalos {
    let dentro: Vec<_> = i
        .iter()
        .filter(|(de, _)| *de < ate)
        .map(|(de, a)| (de, a.min(ate)))
        .collect();
    dentro.try_into().unwrap_or_default()
}

fn e_corrupcao(e: &HeraclitusError) -> bool {
    matches!(e, HeraclitusError::Corruption { .. })
        || e.to_string().to_lowercase().contains("corrup")
}
