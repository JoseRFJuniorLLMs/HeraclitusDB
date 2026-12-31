//! A posição num ficheiro, para um destino que não a sabe guardar.

use crate::levar::Falha;
use crate::registo::{Marca, Registo};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Pasta {
    dir: PathBuf,
    _trava: File,
}

fn em(p: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", p.display())
}

/// Lê a posição sem abrir a pasta: serve com a entrega a correr.
pub fn ler(dir: &Path) -> Result<Option<Marca>, String> {
    let p = dir.join("cursor.json");
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| em(&p, e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(em(&p, e)),
    }
}

impl Pasta {
    pub fn abrir(dir: &Path) -> Result<Self, String> {
        heraclitus_core::ficheiros::criar_pastas(dir).map_err(|e| em(dir, e))?;
        let trava = File::create(dir.join("lock")).map_err(|e| em(dir, e))?;
        trava
            .try_lock()
            .map_err(|_| em(dir, "outra entrega já usa esta pasta"))?;
        ler(dir)?;
        Ok(Self {
            dir: dir.into(),
            _trava: trava,
        })
    }

    pub fn ultima(&self) -> Result<Option<Marca>, Falha> {
        ler(&self.dir).map_err(Falha::Fatal)
    }

    /// Fica no disco antes de devolver. Falhar só faz repetir a última entrega.
    pub fn guardar(&self, m: &Marca) -> Result<(), Falha> {
        let p = self.dir.join("cursor.json");
        serde_json::to_vec(m)
            .map_err(std::io::Error::from)
            .and_then(|b| heraclitus_core::ficheiros::trocar(&p, &b))
            .map_err(|e| Falha::Passageira(em(&p, e), None))
    }

    /// Um registo recusado fica em `refused.jsonl`, com o motivo.
    pub fn recusar(&self, r: &Registo, motivo: &str) -> Result<(), Falha> {
        let p = self.dir.join("refused.jsonl");
        let linha = serde_json::json!({"reason": motivo, "record": r});
        File::options()
            .create(true)
            .append(true)
            .open(&p)
            .and_then(|mut f| {
                f.write_all(format!("{linha}\n").as_bytes())?;
                f.sync_all()
            })
            .map_err(|e| Falha::Passageira(em(&p, e), None))
    }
}
