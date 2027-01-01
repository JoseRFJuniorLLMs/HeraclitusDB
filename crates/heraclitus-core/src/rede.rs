//! De onde vem um endereço: desta máquina ou de fora.

use std::net::{IpAddr, SocketAddr};

/// Se `addr` (um endereço de escuta ou um cabeçalho `Host`, com ou sem porta) é o
/// desta máquina.
///
/// Só `localhost` e um endereço IP de loopback o são. Um nome não basta começar por
/// `127.`: `127.exemplo.com` é um domínio, e quem o tem aponta-o para onde quiser.
#[must_use]
pub fn e_loopback(addr: &str) -> bool {
    let addr = addr.trim();
    if let Ok(s) = addr.parse::<SocketAddr>() {
        return s.ip().to_canonical().is_loopback();
    }
    let sem_porta = match addr.rsplit_once(':') {
        Some((h, porta))
            if !h.contains(':')
                && !porta.is_empty()
                && porta.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => addr,
    };
    let host = sem_porta
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(sem_porta);
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

#[cfg(test)]
mod tests {
    use super::e_loopback;

    #[test]
    fn so_um_endereco_de_loopback_e_desta_maquina() {
        for sim in [
            "127.0.0.1",
            "127.0.0.1:7474",
            "127.9.9.9",
            "localhost",
            "LocalHost:80",
            "::1",
            "[::1]",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:80",
        ] {
            assert!(e_loopback(sim), "{sim}");
        }
        for nao in [
            "",
            "127.evil.example",
            "127.0.0.1.evil.example:80",
            "127.1.evil.example",
            "localhost.evil.example",
            "0.0.0.0:4318",
            "10.0.0.5",
            "[::]:80",
            "[2001:db8::1]:80",
            "evil.example",
        ] {
            assert!(!e_loopback(nao), "{nao}");
        }
    }
}
