//! O painel só existe quando é ligado, e a página não mostra nada sem credencial.

mod comum;
use comum::*;

async fn pedir(addr: &str, caminho: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let p = format!("GET {caminho} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n");
    c.write_all(p.as_bytes()).await.unwrap();
    let mut r = String::new();
    c.read_to_string(&mut r).await.unwrap();
    (r[9..12].parse().unwrap(), r)
}

#[tokio::test(flavor = "multi_thread")]
async fn so_abre_quando_ligado_e_a_pagina_nao_traz_dados() {
    let tmp = tempfile::tempdir().unwrap();
    for ligado in [false, true] {
        let c = heraclitus_core::HeraclitusConfig {
            panel: ligado,
            default_utc_offset: "-03:00".into(),
            auth_token: Some("segredo-de-teste-com-tamanho-que-chegue".into()),
            ..Default::default()
        };
        let s = Servidor::em(tmp.path(), c).await;
        for f in ["/painel", "/painel/painel.css", "/painel/painel.js"] {
            let (codigo, r) = pedir(&s.rest, f).await;
            if ligado {
                assert_eq!(codigo, 200, "{f}");
                assert!(r.contains("content-security-policy: default-src 'none'"));
            } else {
                assert_ne!(codigo, 200, "{f}");
            }
            if ligado && f == "/painel" {
                assert!(r.contains("data-fuso=\"-180\""), "{r}");
                // Nada que a política de conteúdo fosse bloquear.
                assert!(!r.contains("style=") && !r.contains("onclick="));
            }
        }
        // O que a página pede continua fechado.
        assert_eq!(pedir(&s.rest, "/v1/state").await.0, 401);
        assert_eq!(pedir(&s.rest, "/stats").await.0, 401);
        s.parar().await;
    }
}
