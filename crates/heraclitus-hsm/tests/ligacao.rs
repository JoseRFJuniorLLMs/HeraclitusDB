//! O equipamento desaparece com o servidor a correr, e volta.
#![cfg(target_os = "linux")]

mod comum;

use comum::{acesso, modulo};
use heraclitus_crypto::assinatura::Cofre;
use heraclitus_hsm::{Acesso, Hsm};
use std::process::Command;

#[test]
fn volta_a_assinar_quando_o_hsm_volta() {
    let d = tempfile::tempdir().unwrap();
    let so = d.path().join("falha.so");
    let s = Command::new("cc")
        .args(["-shared", "-fPIC", "-Wall", "-Werror", "-o"])
        .arg(&so)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/hsm_que_falha.c"
        ))
        .status()
        .unwrap();
    assert!(s.success());
    let falha = d.path().join("falha");
    std::env::set_var("HSM_REAL", modulo());
    std::env::set_var("HSM_FALHA", &falha);
    let h = Hsm::abrir(Acesso {
        modulo: so,
        ..acesso("um", comum::PIN)
    })
    .unwrap();
    let (r, k) = h.criar("x").unwrap();
    let certa = k.assinar(b"a").unwrap();
    // DEVICE_ERROR, DEVICE_REMOVED, SESSION_HANDLE_INVALID, USER_NOT_LOGGED_IN
    for codigo in [0x30, 0x32, 0xB3, 0x101] {
        std::fs::write(&falha, format!("{codigo}")).unwrap();
        for _ in 0..3 {
            assert!(k.assinar(b"a").is_err());
        }
        assert!(Cofre::abrir(&h, &r).is_err());
        std::fs::remove_file(&falha).unwrap();
        // Ed25519 dá sempre a mesma assinatura: é a mesma chave.
        assert_eq!(k.assinar(b"a").unwrap(), certa, "{codigo:#x}");
    }
    // Uma recusa que não é da ligação não a refaz nem se esconde.
    std::fs::write(&falha, format!("{}", 0x68)).unwrap();
    let e = k.assinar(b"a").unwrap_err().to_string();
    std::fs::remove_file(&falha).unwrap();
    assert_eq!(e, "HSM: C_SignInit: KeyFunctionNotPermitted");
    assert_eq!(k.assinar(b"a").unwrap(), certa);
}
