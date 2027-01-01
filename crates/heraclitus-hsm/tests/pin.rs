//! À parte dos outros: a sessão é do processo inteiro, e com ela já aberta o HSM
//! nem olha para o PIN.

mod comum;

use comum::{acesso, hsm, PIN};
use heraclitus_crypto::assinatura::Cofre;
use heraclitus_hsm::Hsm;

#[test]
fn um_pin_errado_so_se_tenta_uma_vez() {
    let e = Hsm::abrir(acesso("um", "errado"))
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("PIN foi recusado"), "{e}");
    assert!(!e.contains("errado") && !e.contains(PIN), "{e}");
    // O token não ficou bloqueado, e com o PIN certo assina.
    hsm("um").criar("x").unwrap();
}
