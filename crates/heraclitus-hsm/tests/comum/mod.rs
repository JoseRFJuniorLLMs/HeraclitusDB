//! Um SoftHSM só para os testes.
#![allow(dead_code)]

use heraclitus_hsm::{Acesso, Hsm};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub const PIN: &str = "1234";

pub fn modulo() -> PathBuf {
    std::env::var_os("HERACLITUS_TEST_PKCS11_MODULE")
        .map_or_else(|| "/usr/lib/softhsm/libsofthsm2.so".into(), Into::into)
}

/// Uma pasta só para estes testes: nunca toca nos tokens de quem os corre.
fn ambiente() -> &'static Path {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        let conf = d.path().join("softhsm2.conf");
        std::fs::create_dir(d.path().join("tokens")).unwrap();
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nlog.level = ERROR\n",
                d.path().join("tokens").display()
            ),
        )
        .unwrap();
        std::env::set_var("SOFTHSM2_CONF", &conf);
        for t in ["um", "dois", "igual", "igual"] {
            util(&[
                "--init-token",
                "--free",
                "--label",
                t,
                "--so-pin",
                "0000",
                "--pin",
                PIN,
            ]);
        }
        d
    })
    .path()
}

fn util(args: &[&str]) {
    let s = Command::new("softhsm2-util")
        .args(args)
        .output()
        .expect("instale o softhsm2 para correr estes testes");
    assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
}

pub fn acesso(token: &str, pin: &str) -> Acesso {
    ambiente();
    Acesso {
        modulo: modulo(),
        token: token.into(),
        pin: pin.to_string().into(),
    }
}

pub fn hsm(token: &str) -> Hsm {
    Hsm::abrir(acesso(token, PIN)).unwrap()
}
