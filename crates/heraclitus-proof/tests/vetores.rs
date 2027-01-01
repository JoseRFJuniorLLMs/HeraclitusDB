//! O programa, tal como se distribui, contra provas boas e estragadas em
//! ficheiro. Uma mudança de formato que as deixe de ler parte aqui.

use std::path::{Path, PathBuf};
use std::process::Command;

fn pasta() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vetores")
}

fn verify(chave: &str, antigo: Option<&str>, ficheiro: &str) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_heraclitus-verify"));
    c.current_dir(pasta());
    if let Some(a) = antigo {
        c.args(["continues", a]);
    }
    let s = c
        .args([ficheiro, "--key", &format!("@{chave}")])
        .output()
        .unwrap();
    let texto = [s.stdout, s.stderr].concat();
    (s.status.code().unwrap(), String::from_utf8(texto).unwrap())
}

#[test]
fn as_provas_boas_passam() {
    let a = Some("estado-antigo.txt");
    for (chave, antigo, ficheiro, diz) in [
        ("chave.txt", None, "comprovante.json", "solicita informação"),
        (
            "chave.txt",
            None,
            "pacote.json",
            "3 bytes que não são texto",
        ),
        (
            "chave-cifrado.txt",
            None,
            "comprovante-cifrado.json",
            "conteúdo reservado",
        ),
        (
            "chave-cifrado.txt",
            None,
            "comprovante-fechado.json",
            "prova-se que existe",
        ),
        ("chave.txt", a, "continuacao.json", "agora são 11"),
        ("chave.txt", a, "continuacao-com-troca.json", "agora são 12"),
    ] {
        let (codigo, texto) = verify(chave, antigo, ficheiro);
        assert_eq!(codigo, 0, "{ficheiro}: {texto}");
        assert!(texto.contains(diz), "{ficheiro}: {texto}");
    }
}

#[test]
fn nenhuma_prova_estragada_passa() {
    #[derive(serde::Deserialize)]
    struct Caso {
        ficheiro: String,
        chave: String,
        estado_antigo: Option<String>,
        saida: i32,
        diz: String,
    }
    let lista = std::fs::read_to_string(pasta().join("adulterados/esperado.json")).unwrap();
    let casos: Vec<Caso> = serde_json::from_str(&lista).unwrap();
    assert!(casos.len() >= 28);
    for c in casos {
        let (codigo, texto) = verify(&c.chave, c.estado_antigo.as_deref(), &c.ficheiro);
        assert_eq!(codigo, c.saida, "{}: {texto}", c.ficheiro);
        assert!(texto.contains(&c.diz), "{}: {texto}", c.ficheiro);
    }
}

/// Qualquer byte trocado, em qualquer sítio de um comprovante, ou deixa de se ler
/// ou deixa de conferir.
#[test]
fn nenhum_byte_se_troca() {
    let ler = |f: &str| std::fs::read_to_string(pasta().join(f)).unwrap();
    for (chave, ficheiro) in [
        ("chave.txt", "comprovante.json"),
        ("chave-cifrado.txt", "comprovante-cifrado.json"),
    ] {
        let chave = heraclitus_proof::ChavePublica::ler(&ler(chave)).unwrap();
        let bom = ler(ficheiro);
        let certo = heraclitus_proof::conferir(&bom, &chave).unwrap();
        for i in 0..bom.len() {
            for troca in [1u8, 0x20] {
                let mut b = bom.clone().into_bytes();
                b[i] ^= troca;
                let Ok(mau) = String::from_utf8(b) else {
                    continue;
                };
                // Hexadecimal em maiúsculas diz o mesmo.
                if let Ok(r) = heraclitus_proof::conferir(&mau, &chave) {
                    assert_eq!(r, certo, "byte {i} de {ficheiro}");
                }
            }
        }
    }
}
