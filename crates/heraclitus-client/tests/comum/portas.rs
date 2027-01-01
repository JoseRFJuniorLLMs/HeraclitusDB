//! Portos livres para os servidores dos testes.

use std::sync::atomic::{AtomicU16, Ordering};

/// Abaixo dos que o sistema dá às ligações que saem, e nunca o mesmo duas vezes neste
/// processo: um teste que pedisse um porto ao sistema e o largasse antes de o usar podia
/// acabar a falar com o servidor de outro.
pub fn livres<const N: usize>() -> [String; N] {
    static QUANTOS: AtomicU16 = AtomicU16::new(0);
    let inicio = (std::process::id() % 220) as u16 * 100;
    std::array::from_fn(|_| loop {
        let n = QUANTOS.fetch_add(1, Ordering::Relaxed);
        let porto = 10_000 + inicio.wrapping_add(n) % 22_000;
        let addr = format!("127.0.0.1:{porto}");
        if std::net::TcpListener::bind(&addr).is_ok() {
            return addr;
        }
    })
}
