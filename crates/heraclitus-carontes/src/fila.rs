//! Uma fila em disco: o que se aceitou não se perde, com a base parada ou com
//! este programa a cair.
//!
//! Ficheiros `<n>.jsonl`, um grupo por linha, e um `cursor` com o que a base já
//! confirmou. Uma linha só conta depois do `fsync`; a última, se ficou a meio, é de
//! um pedido que nunca teve resposta.

use crate::envio::{Falha, Grupo, Origem};
use heraclitus_proto::json::Evento;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

const MAX_FICHEIRO: u64 = 64 << 20;
const POR_VOLTA: usize = 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cursor {
    ficheiro: u64,
    byte: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Linha {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    atomic: bool,
    events: Vec<Evento>,
}

#[derive(Debug)]
struct Escrita {
    f: File,
    fim: Cursor,
}

/// O lado que aceita. Partilhado por quem atende os pedidos.
#[derive(Debug)]
pub struct Fila {
    dir: PathBuf,
    escrita: Mutex<Escrita>,
    pendentes: AtomicU64,
    rejeitados: AtomicU64,
    limite: u64,
    bytes: AtomicU64,
    chegou: Notify,
    _trava: File,
}

#[derive(Debug)]
pub enum Cheia {
    /// Passou do espaço que lhe deram.
    Limite,
    Disco(std::io::Error),
}

fn caminho(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("{n:012}.jsonl"))
}

fn sincronizar(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

impl Fila {
    pub fn abrir(dir: &Path, limite: u64) -> Result<(Arc<Self>, Leitor), String> {
        let em = |e: std::io::Error| format!("fila em {}: {e}", dir.display());
        std::fs::create_dir_all(dir).map_err(em)?;
        let trava = File::create(dir.join("lock")).map_err(em)?;
        trava
            .try_lock()
            .map_err(|_| format!("a fila em {} já está em uso", dir.display()))?;
        let mut numeros = Vec::new();
        for e in std::fs::read_dir(dir).map_err(em)? {
            let nome = e.map_err(em)?.file_name();
            let n = nome.to_str().and_then(|n| n.strip_suffix(".jsonl"));
            numeros.extend(n.and_then(|n| n.parse::<u64>().ok()));
        }
        numeros.sort_unstable();
        let cursor = match std::fs::read(dir.join("cursor")) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("cursor da fila: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Cursor {
                ficheiro: numeros.first().copied().unwrap_or(0),
                byte: 0,
            },
            Err(e) => return Err(em(e)),
        };
        let ultimo = numeros.last().copied().unwrap_or(0).max(cursor.ficheiro);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(caminho(dir, ultimo))
            .map_err(em)?;
        let fim = cortar_linha_a_meio(&mut f).map_err(em)?;
        sincronizar(dir).map_err(em)?;
        let fila = Arc::new(Self {
            dir: dir.into(),
            escrita: Mutex::new(Escrita {
                f,
                fim: Cursor {
                    ficheiro: ultimo,
                    byte: fim,
                },
            }),
            pendentes: AtomicU64::new(0),
            rejeitados: AtomicU64::new(0),
            limite,
            bytes: AtomicU64::new(0),
            chegou: Notify::new(),
            _trava: trava,
        });
        let mut leitor = Leitor {
            fila: fila.clone(),
            cursor,
            lido: cursor,
            quarentenadas: HashSet::new(),
        };
        // Conta o que ficou de trás.
        let (mut n, mut bytes) = (0, 0);
        loop {
            let v = leitor.ler(POR_VOLTA).map_err(em)?;
            if v.is_empty() {
                break;
            }
            for g in v {
                n += g.eventos.len() as u64;
                bytes += g.marca.1;
            }
        }
        leitor.lido = cursor;
        fila.pendentes.store(n, Ordering::Relaxed);
        fila.bytes.store(bytes, Ordering::Relaxed);
        Ok((fila, leitor))
    }

    pub fn pendentes(&self) -> u64 {
        self.pendentes.load(Ordering::Relaxed)
    }

    pub fn rejeitados(&self) -> u64 {
        self.rejeitados.load(Ordering::Relaxed)
    }

    /// Põe um grupo na fila. Quando volta, está no disco.
    pub fn acrescentar(&self, events: Vec<Evento>, atomic: bool) -> Result<(), Cheia> {
        let n = events.len() as u64;
        let mut linha =
            serde_json::to_vec(&Linha { atomic, events }).map_err(|e| Cheia::Disco(e.into()))?;
        linha.push(b'\n');
        let peso = linha.len() as u64;
        let mut e = self.escrita.lock().unwrap_or_else(|e| e.into_inner());
        if self.bytes.load(Ordering::Relaxed) + peso > self.limite {
            return Err(Cheia::Limite);
        }
        if e.fim.byte >= MAX_FICHEIRO {
            let ficheiro = e.fim.ficheiro + 1;
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(caminho(&self.dir, ficheiro))
                .map_err(Cheia::Disco)?;
            sincronizar(&self.dir).map_err(Cheia::Disco)?;
            *e = Escrita {
                f,
                fim: Cursor { ficheiro, byte: 0 },
            };
        }
        let antes = e.fim.byte;
        let r =
            e.f.seek(SeekFrom::Start(antes))
                .and_then(|_| e.f.write_all(&linha))
                .and_then(|()| e.f.sync_data());
        if let Err(erro) = r {
            // O que se escreveu a mais será escrito por cima, ou cortado ao abrir.
            let _ = e.f.set_len(antes);
            return Err(Cheia::Disco(erro));
        }
        self.pendentes.fetch_add(n, Ordering::Relaxed);
        self.bytes.fetch_add(peso, Ordering::Relaxed);
        e.fim.byte += peso;
        drop(e);
        self.chegou.notify_one();
        Ok(())
    }

    fn fim(&self) -> Cursor {
        self.escrita.lock().unwrap_or_else(|e| e.into_inner()).fim
    }

    fn sairam(&self, eventos: u64, bytes: u64) {
        self.pendentes.fetch_sub(eventos, Ordering::Relaxed);
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// Tira os bytes depois da última linha inteira e devolve onde ela acaba.
fn cortar_linha_a_meio(f: &mut File) -> std::io::Result<u64> {
    let mut b = Vec::new();
    f.seek(SeekFrom::Start(0))?;
    f.read_to_end(&mut b)?;
    let fim = b.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1) as u64;
    if fim < b.len() as u64 {
        f.set_len(fim)?;
        f.sync_all()?;
    }
    Ok(fim)
}

/// O lado que envia. Há um só.
#[derive(Debug)]
pub struct Leitor {
    fila: Arc<Fila>,
    /// Até aqui, a base confirmou.
    cursor: Cursor,
    /// Até aqui, já se entregou a quem envia.
    lido: Cursor,
    /// Linhas veneno já postas em quarentena neste processo, por
    /// (ficheiro, byte inicial): reler a fila não as duplica em
    /// `rejeitados.jsonl`.
    quarentenadas: HashSet<(u64, u64)>,
}

/// Fim do grupo, bytes que ocupa e eventos que tem.
pub type Marca = (Cursor, u64, u64);

impl Leitor {
    fn ler(&mut self, max: usize) -> std::io::Result<Vec<Grupo<Marca>>> {
        let fim = self.fila.fim();
        let mut v = Vec::new();
        let mut eventos = 0;
        while self.lido < fim && eventos < max {
            let mut r = BufReader::new(File::open(caminho(&self.fila.dir, self.lido.ficheiro))?);
            r.seek(SeekFrom::Start(self.lido.byte))?;
            while self.lido < fim && eventos < max {
                let inicio = self.lido;
                let mut linha = Vec::new();
                let n = r.read_until(b'\n', &mut linha)? as u64;
                if n == 0 {
                    break;
                }
                self.lido.byte += n;
                let l: Linha = match serde_json::from_slice(&linha) {
                    Ok(l) => l,
                    Err(e) => {
                        // Linha veneno: completa mas ilegível (corrupção,
                        // mudança de esquema). Falhar como Passageira
                        // encravava a fila para sempre atrás dela. Vai para
                        // quarentena com o motivo, como um grupo recusado, e
                        // segue-se para a linha seguinte.
                        if self.quarentenadas.insert((inicio.ficheiro, inicio.byte)) {
                            self.guardar_cru(&linha, &e.to_string())?;
                        }
                        if self.cursor == inicio {
                            // Nada por confirmar antes dela: o cursor pode
                            // passar já, para um reinício não a rever.
                            let marca = (self.lido, 0, 0);
                            self.avancar(&[marca])?;
                        }
                        continue;
                    }
                };
                eventos += l.events.len();
                v.push(Grupo {
                    marca: (self.lido, n, l.events.len() as u64),
                    eventos: l.events,
                    atomico: l.atomic,
                });
            }
            if self.lido.ficheiro < fim.ficheiro && eventos < max {
                self.lido = Cursor {
                    ficheiro: self.lido.ficheiro + 1,
                    byte: 0,
                };
            }
        }
        Ok(v)
    }

    fn avancar(&mut self, marcas: &[Marca]) -> std::io::Result<()> {
        let Some((novo, ..)) = marcas.last() else {
            return Ok(());
        };
        let dir = &self.fila.dir;
        let tmp = dir.join("cursor.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&serde_json::to_vec(novo)?)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join("cursor"))?;
        sincronizar(dir)?;
        for n in self.cursor.ficheiro..novo.ficheiro {
            // Idempotente: se uma tentativa anterior apagou este e falhou
            // no seguinte, a repetição não pode encravar no já apagado.
            match std::fs::remove_file(caminho(dir, n)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        // Só desconta uma vez: repetir um avanço já aplicado não pode
        // fazer os contadores dar a volta.
        if *novo > self.cursor {
            for (_, bytes, eventos) in marcas {
                self.fila.sairam(*eventos, *bytes);
            }
        }
        self.cursor = (*novo).max(self.cursor);
        Ok(())
    }

    fn guardar_recusado(&self, g: &Grupo<Marca>, motivo: &str) -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.fila.dir.join("rejeitados.jsonl"))?;
        let mut linha = serde_json::to_vec(&serde_json::json!({
            "error": motivo,
            "atomic": g.atomico,
            "events": g.eventos,
        }))?;
        linha.push(b'\n');
        f.write_all(&linha)?;
        f.sync_all()?;
        let n = g.eventos.len() as u64;
        self.fila.rejeitados.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }

    /// Uma linha ilegível, tal como estava, para `rejeitados.jsonl`.
    fn guardar_cru(&self, linha: &[u8], motivo: &str) -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.fila.dir.join("rejeitados.jsonl"))?;
        let mut registo = serde_json::to_vec(&serde_json::json!({
            "error": format!("linha ilegível na fila: {motivo}"),
            "raw": String::from_utf8_lossy(linha).trim_end(),
        }))?;
        registo.push(b'\n');
        f.write_all(&registo)?;
        f.sync_all()?;
        self.fila.rejeitados.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn passa(e: std::io::Error) -> Falha {
    Falha::Passageira(format!("fila: {e}"))
}

impl Origem for Leitor {
    type Marca = Marca;

    async fn proximos(&mut self) -> Result<Vec<Grupo<Marca>>, Falha> {
        // Uma volta que falhou a meio recomeça do que a base confirmou.
        self.lido = self.cursor;
        loop {
            let v = self.ler(POR_VOLTA).map_err(passa)?;
            if !v.is_empty() {
                return Ok(v);
            }
            self.fila.chegou.notified().await;
        }
    }

    async fn confirmar(&mut self, marcas: Vec<Marca>) -> Result<(), Falha> {
        self.avancar(&marcas).map_err(passa)
    }

    async fn rejeitar(&mut self, grupo: Grupo<Marca>, motivo: &str) -> Result<(), Falha> {
        self.guardar_recusado(&grupo, motivo).map_err(passa)?;
        self.avancar(&[grupo.marca]).map_err(passa)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: usize) -> Evento {
        Evento {
            agent_id: i.to_string(),
            ..Default::default()
        }
    }

    fn quem(v: &[Grupo<Marca>]) -> Vec<String> {
        let eventos = v.iter().flat_map(|g| &g.eventos);
        eventos.map(|e| e.agent_id.clone()).collect()
    }

    #[test]
    fn retoma_do_que_foi_confirmado_e_corta_a_linha_a_meio() {
        let d = tempfile::tempdir().unwrap();
        let (f, mut l) = Fila::abrir(d.path(), 1 << 20).unwrap();
        assert!(Fila::abrir(d.path(), 1).unwrap_err().contains("em uso"));
        f.acrescentar(vec![ev(0), ev(1)], true).unwrap();
        f.acrescentar(vec![ev(2)], false).unwrap();
        f.acrescentar(vec![ev(3)], false).unwrap();
        let v = l.ler(100).unwrap();
        assert_eq!(quem(&v), ["0", "1", "2", "3"]);
        assert!(v[0].atomico && !v[1].atomico);
        l.avancar(&[v[0].marca, v[1].marca]).unwrap();
        assert_eq!(f.pendentes(), 1);
        drop((f, l));
        // Caiu a meio de escrever a linha seguinte.
        let mut c = OpenOptions::new()
            .append(true)
            .open(caminho(d.path(), 0))
            .unwrap();
        c.write_all(br#"{"events":[{"agent_id":"me"#).unwrap();
        let (f, mut l) = Fila::abrir(d.path(), 1 << 20).unwrap();
        assert_eq!(f.pendentes(), 1);
        f.acrescentar(vec![ev(4)], false).unwrap();
        assert_eq!(quem(&l.ler(100).unwrap()), ["3", "4"]);
    }

    #[test]
    fn muda_de_ficheiro_apaga_os_gastos_e_respeita_o_limite() {
        let d = tempfile::tempdir().unwrap();
        let (f, mut l) = Fila::abrir(d.path(), 150 << 20).unwrap();
        let grande = || Evento {
            content: Some("x".repeat(20 << 20).into()),
            ..ev(1)
        };
        for _ in 0..7 {
            f.acrescentar(vec![grande()], false).unwrap();
        }
        assert!(matches!(
            f.acrescentar(vec![grande()], false),
            Err(Cheia::Limite)
        ));
        assert!(caminho(d.path(), 1).exists());
        let mut n = 0;
        loop {
            let v = l.ler(1).unwrap();
            let Some(g) = v.first() else { break };
            n += 1;
            l.avancar(&[g.marca]).unwrap();
        }
        assert_eq!((n, f.pendentes()), (7, 0));
        assert!(!caminho(d.path(), 0).exists());
        f.acrescentar(vec![grande()], false).unwrap();
    }

    #[test]
    fn avancar_repetido_nao_encrava_nos_ficheiros_ja_apagados() {
        // Auditoria 2027-01-01: `avancar` apagava os ficheiros gastos sem
        // tolerar NotFound. Se apagar o segundo falhasse depois de apagar o
        // primeiro, a repetição (Falha::Passageira) esbarrava para sempre no
        // primeiro, já apagado, e a fila encravava.
        let d = tempfile::tempdir().unwrap();
        let (_f, mut l) = Fila::abrir(d.path(), 1 << 20).unwrap();
        // Estado a meio de uma repetição: o ficheiro 0 já foi apagado, o 1
        // ainda está lá, e o cursor em memória ainda aponta para o 0.
        std::fs::remove_file(caminho(d.path(), 0)).unwrap();
        std::fs::write(caminho(d.path(), 1), b"").unwrap();
        let marca = (
            Cursor {
                ficheiro: 2,
                byte: 0,
            },
            0,
            0,
        );
        l.avancar(&[marca]).unwrap();
        assert!(!caminho(d.path(), 1).exists());
        // Repetir o mesmo avanço também tem de ser inofensivo.
        l.avancar(&[marca]).unwrap();
    }

    #[test]
    fn linha_veneno_vai_para_quarentena_e_nao_encrava_a_fila() {
        // Auditoria 2027-01-01: uma linha completa mas ilegível (corrupção,
        // mudança de esquema) fazia `ler` falhar como Passageira para
        // sempre, bloqueando tudo o que vinha atrás dela.
        let d = tempfile::tempdir().unwrap();
        {
            let (f, _l) = Fila::abrir(d.path(), 1 << 20).unwrap();
            f.acrescentar(vec![ev(0)], false).unwrap();
        }
        let mut c = OpenOptions::new()
            .append(true)
            .open(caminho(d.path(), 0))
            .unwrap();
        c.write_all(b"isto nao e json\n").unwrap();
        let boa = serde_json::to_vec(&Linha {
            atomic: false,
            events: vec![ev(1)],
        })
        .unwrap();
        c.write_all(&boa).unwrap();
        c.write_all(b"\n").unwrap();
        drop(c);

        let (f, mut l) = Fila::abrir(d.path(), 1 << 20).unwrap();
        assert_eq!(f.pendentes(), 2);
        assert_eq!(quem(&l.ler(100).unwrap()), ["0", "1"]);
        let rejeitados = std::fs::read_to_string(d.path().join("rejeitados.jsonl")).unwrap();
        assert!(rejeitados.contains("isto nao e json"), "{rejeitados}");
        assert_eq!(f.rejeitados(), 1);
    }
}
