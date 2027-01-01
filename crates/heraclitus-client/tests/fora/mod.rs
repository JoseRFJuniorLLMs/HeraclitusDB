//! O que está à volta do servidor num teste: a rede que cai e um PostgreSQL.
#![allow(dead_code)]

use crate::comum::Servidor;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};

pub async fn ate<F: std::future::Future<Output = bool>>(o_que: &str, f: impl Fn() -> F) {
    let prazo = Instant::now() + Duration::from_secs(60);
    while !f().await {
        assert!(Instant::now() < prazo, "não aconteceu: {o_que}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Põe à frente do servidor um porto que não muda quando ele reinicia.
pub struct Repetidor {
    pub addr: String,
    destino: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl Repetidor {
    pub async fn novo() -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        let destino = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let d = destino.clone();
        tokio::spawn(async move {
            while let Ok((mut de, _)) = l.accept().await {
                let Some(para) = d.lock().unwrap().clone() else {
                    continue;
                };
                tokio::spawn(async move {
                    if let Ok(mut para) = tokio::net::TcpStream::connect(para).await {
                        let _ = tokio::io::copy_bidirectional(&mut de, &mut para).await;
                    }
                });
            }
        });
        Self { addr, destino }
    }

    pub fn para(&self, s: Option<&Servidor>) {
        *self.destino.lock().unwrap() = s.map(|s| s.addr.clone());
    }
}

/// Um PostgreSQL só deste teste. `None` se a máquina não o tem.
pub struct Pg {
    dir: tempfile::TempDir,
    bin: PathBuf,
    pub porto: u16,
    _p: Child,
}

impl Pg {
    fn comando(bin: &Path, programa: &str) -> Command {
        let programa = bin.join(programa);
        // O initdb recusa-se a correr como root.
        let root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|o| o.stdout == b"0\n");
        let mut c = if root {
            let mut c = Command::new("runuser");
            c.args(["-u", "postgres", "--"]).arg(programa);
            c
        } else {
            Command::new(programa)
        };
        c.current_dir("/tmp").kill_on_drop(true);
        c
    }

    pub async fn novo() -> Option<Self> {
        let bin = std::fs::read_dir("/usr/lib/postgresql")
            .ok()?
            .filter_map(|e| Some(e.ok()?.path().join("bin")))
            .filter(|b| b.join("initdb").exists())
            .max()?;
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let todos = std::fs::Permissions::from_mode(0o777);
            std::fs::set_permissions(dir.path(), todos).unwrap();
        }
        let dados = dir.path().join("pg");
        let o = Self::comando(&bin, "initdb")
            .args(["-A", "trust", "-U", "dono", "-D"])
            .arg(&dados)
            .output()
            .await
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let porto = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let p = Self::comando(&bin, "postgres")
            .arg("-D")
            .arg(&dados)
            .args(["-h", "127.0.0.1", "-p", &porto.to_string(), "-k"])
            .arg(dir.path())
            .args(["-c", "fsync=off"])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pg = Self {
            dir,
            bin,
            porto,
            _p: p,
        };
        ate("o PostgreSQL arranca", || async {
            pg.tentar("select 1").await.is_ok()
        })
        .await;
        Some(pg)
    }

    pub async fn tentar(&self, sql: &str) -> Result<String, String> {
        let f = self.dir.path().join(format!("{:p}.sql", sql));
        std::fs::write(&f, sql).unwrap();
        let o = Self::comando(&self.bin, "psql")
            .args([
                "-X",
                "-q",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
                "-h",
                "127.0.0.1",
            ])
            .args([
                "-U",
                "dono",
                "-d",
                "postgres",
                "-p",
                &self.porto.to_string(),
                "-f",
            ])
            .arg(&f)
            .output()
            .await
            .unwrap();
        if o.status.success() {
            Ok(String::from_utf8(o.stdout).unwrap().trim().into())
        } else {
            Err(String::from_utf8_lossy(&o.stderr).into_owned())
        }
    }

    pub async fn sql(&self, sql: &str) -> String {
        self.tentar(sql).await.unwrap()
    }

    pub fn dsn(&self, conta: &str) -> String {
        format!("postgresql://{conta}@127.0.0.1:{}/postgres", self.porto)
    }
}
