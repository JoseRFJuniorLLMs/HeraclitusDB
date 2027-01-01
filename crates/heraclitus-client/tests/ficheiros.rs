//! Ficheiros grandes em partes, de ponta a ponta: gRPC, HTTP, comprovante e leitura
//! de um pedaço.

mod comum;

use comum::{chave, cred, token, Servidor};
use heraclitus_client::{AppendOptions, FileOptions, PART_SIZE};
use heraclitus_core::{AccessRole, HeraclitusConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Um pedido HTTP; devolve o estado, os cabeçalhos e o corpo.
async fn http(
    addr: &str,
    quem: &str,
    pedido: &str,
    cabecalhos: &str,
    corpo: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let cabeca = format!(
        "{pedido} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\nauthorization: Bearer {}\r\n\
         content-length: {}\r\n{cabecalhos}\r\n",
        token(quem),
        corpo.len()
    );
    c.write_all(cabeca.as_bytes()).await.unwrap();
    c.write_all(corpo).await.unwrap();
    let mut r = Vec::new();
    c.read_to_end(&mut r).await.unwrap();
    let fim = r.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let cabeca = String::from_utf8_lossy(&r[..fim]).to_lowercase();
    (cabeca[9..12].parse().unwrap(), cabeca, r[fim + 4..].into())
}

#[tokio::test(flavor = "multi_thread")]
async fn um_ficheiro_em_partes_de_ponta_a_ponta() {
    let dir = tempfile::tempdir().unwrap();
    let config = || HeraclitusConfig {
        access_credentials: vec![
            cred("ana", AccessRole::Writer, None),
            cred("leitor", AccessRole::Reader, None),
        ],
        ..Default::default()
    };
    let s = Servidor::em(dir.path(), config()).await;
    let tudo: Vec<u8> = (0..(PART_SIZE as u32 * 2 + 700_000) / 4)
        .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let opcoes = || FileOptions {
        upload_id: "envio-1".into(),
        name: "vídeo da sessão.mp4".into(),
        media_type: "video/mp4".into(),
        record: AppendOptions {
            attrs: [("doc_id".to_string(), "of-12".to_string())].into(),
            receipt: true,
            ..Default::default()
        },
    };

    // Interrompido a meio, e continuado depois de o servidor reiniciar.
    struct Cai<'a>(&'a [u8], usize);
    impl std::io::Read for Cai<'_> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            if self.1 == 0 {
                return Err(std::io::Error::other("caiu a rede"));
            }
            let n = b.len().min(self.1).min(self.0.len());
            b[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            self.1 -= n;
            Ok(n)
        }
    }
    let mut c = s.como("ana").await;
    let meio = Cai(&tudo, PART_SIZE + 10);
    assert!(c.put_file("titular", meio, opcoes()).await.is_err());
    let (_, _, r) = http(&s.rest, "ana", "GET /v1/files/envio-1/parts", "", b"").await;
    assert_eq!(r, br#"{"parts":[1]}"#);
    s.parar().await;
    let s = Servidor::em(dir.path(), config()).await;
    let mut c = s.como("ana").await;
    let g = c.put_file("titular", &tudo[..], opcoes()).await.unwrap();
    assert!(!g.deduplicated);
    let outra = c.put_file("titular", &tudo[..], opcoes()).await.unwrap();
    assert!(outra.deduplicated && outra.lsn == g.lsn);

    // O comprovante, que não passou pela base outra vez, prova o ficheiro inteiro.
    let recibo = g.receipt.unwrap();
    let (_, registos) = heraclitus_proof::conferir(&recibo, &chave(dir.path())).unwrap();
    let r = registos[0].legivel().unwrap();
    let d: serde_json::Value = serde_json::from_slice(&r.conteudo).unwrap();
    assert_eq!(d["sha256"], hex(&Sha256::digest(&tudo)));
    assert_eq!(d["parts"].as_array().unwrap().len(), 3);

    let mut l = s.como("leitor").await;
    let mut f = l.read_file(g.lsn, 0, 0).await.unwrap();
    assert_eq!(f.info.name, "vídeo da sessão.mp4");
    let mut lido = Vec::new();
    while let Some(p) = f.chunk().await.unwrap() {
        lido.extend(p);
    }
    assert!(lido == tudo);
    let (de, n) = (PART_SIZE - 5, 11);
    let mut f = l.read_file(g.lsn, de as u64, n as u64).await.unwrap();
    let mut lido = Vec::new();
    while let Some(p) = f.chunk().await.unwrap() {
        lido.extend(p);
    }
    assert_eq!(lido, tudo[de..de + n]);
    // Quem consulta e quem subscreve vê o registo, e nunca as partes.
    let v = l.query("MATCH (e) RETURN e.lsn").await.unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    let mut sub = l.subscribe(0).await.unwrap();
    let primeiro = sub.message().await.unwrap().unwrap();
    assert_eq!(primeiro.lsn, g.lsn);

    // Por HTTP, com um pedaço.
    let caminho = format!("GET /v1/files/{}/content", g.lsn);
    let (codigo, cab, corpo) = http(&s.rest, "leitor", &caminho, "", b"").await;
    assert_eq!(codigo, 200);
    assert!(cab.contains("content-type: video/mp4") && cab.contains("attachment;"));
    assert!(corpo == tudo);
    let pedaco = "range: bytes=4194300-4194310\r\n";
    let (codigo, cab, corpo) = http(&s.rest, "leitor", &caminho, pedaco, b"").await;
    assert_eq!(codigo, 206, "{cab}");
    assert_eq!(corpo, tudo[4194300..=4194310]);

    let pequeno = b"ola mundo";
    let parte = "PUT /v1/files/w/parts/1?agent_id=titular";
    assert_eq!(http(&s.rest, "leitor", parte, "", pequeno).await.0, 403);
    assert_eq!(http(&s.rest, "ana", parte, "", pequeno).await.0, 200);
    let fechar = |sha: String| {
        serde_json::json!({
            "agent_id": "titular", "kind": "Anexo", "attrs": {"doc_id": "of-13"},
            "file": {"parts": 1, "size": 9, "sha256": sha, "name": "a.txt"},
        })
        .to_string()
    };
    let json = "content-type: application/json\r\n";
    let mau = fechar(hex(&Sha256::digest(b"outro")));
    let r = http(&s.rest, "ana", "POST /v1/files/w", json, mau.as_bytes()).await;
    assert_eq!(r.0, 400);
    let bom = fechar(hex(&Sha256::digest(pequeno)));
    let (codigo, _, r) = http(&s.rest, "ana", "POST /v1/files/w", json, bom.as_bytes()).await;
    assert_eq!(codigo, 201, "{}", String::from_utf8_lossy(&r));
    let r = http(&s.rest, "leitor", "GET /v1/files/0/content", "", b"").await;
    assert_eq!(r.0, 404, "uma parte não se lê por si");
    s.parar().await;
}
