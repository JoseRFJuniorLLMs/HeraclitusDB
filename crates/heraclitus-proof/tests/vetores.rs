//! O programa, tal como se distribui, contra provas boas e estragadas em
//! ficheiro. Uma mudança de formato que as deixe de ler parte aqui.

use std::path::{Path, PathBuf};
use std::process::Command;

fn pasta() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vetores")
}

fn verify(chave: &str, antigo: Option<&str>, ficheiro: &str) -> (i32, String) {
    verify_com(chave, antigo, ficheiro, &[])
}

fn verify_com(chave: &str, antigo: Option<&str>, ficheiro: &str, mais: &[&str]) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_heraclitus-verify"));
    c.current_dir(pasta()).args(mais);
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
fn quem_assinou_o_registo() {
    let verify = |f, mais: &[&str]| verify_com("chave-assinado.txt", None, f, mais);
    let registo = ["--registrar", "@registadores.txt"];
    for (ficheiro, duvidoso) in [("assinado.json", false), ("assinado-duvidoso.json", true)] {
        let (codigo, t) = verify(ficheiro, &registo);
        assert_eq!(codigo, 0, "{t}");
        assert!(t.contains("assinado por maria.silva em 2026"), "{t}");
        assert!(t.contains("inscrita por orgao.exemplo/registro"), "{t}");
        assert_eq!(t.contains("DUVIDOSO"), duvidoso, "{t}");
        // Sem dizer em quem se confia, confere-se a assinatura e avisa-se.
        let (codigo, t) = verify(ficheiro, &[]);
        assert_eq!(codigo, 0, "{t}");
        assert!(t.contains("ninguém confirmou de quem é a chave"), "{t}");
        let (codigo, t) = verify(ficheiro, &["--author-database", "outra/base"]);
        assert_eq!(codigo, 1, "{t}");
        assert!(t.contains("é para a base"), "{t}");
    }
    let (_, t) = verify("assinado.json", &["--json", registo[0], registo[1]]);
    let j: serde_json::Value = serde_json::from_str(&t).unwrap();
    assert_eq!(j["records"][0]["author"]["name"], "maria.silva");
    assert_eq!(
        j["records"][0]["author"]["enrolled_by"],
        "orgao.exemplo/registro"
    );
}

#[test]
fn as_testemunhas_exigidas_tem_de_la_estar() {
    let verify =
        |mais: &[&str]| verify_com("chave-testemunhado.txt", None, "testemunhado.json", mais);
    let lista = std::fs::read_to_string(pasta().join("testemunhas.txt")).unwrap();
    let chaves: Vec<&str> = lista
        .split_whitespace()
        .filter(|c| c.contains('+'))
        .collect();
    let [a, b] = chaves[..] else { panic!() };
    let (codigo, t) = verify(&["--witness", "@testemunhas.txt"]);
    assert_eq!(codigo, 0, "{t}");
    assert_eq!(t.matches("Visto por orgao-").count(), 2, "{t}");
    let (codigo, t) = verify(&["--witness", b]);
    assert_eq!((codigo, t.matches("Visto por").count()), (0, 1), "{t}");
    // Quem não as exige lê a mesma prova.
    let (codigo, t) = verify(&[]);
    assert_eq!((codigo, t.contains("Visto por")), (0, false), "{t}");
    // Uma que ninguém viu: com duas exigidas em três chega, com três não.
    let c = "orgao-c.exemplo/testemunha+b0e34326+BHC3z3DOIpoyQr0w8oKPxPnWS3G+HZnfKPVIXU3pt9w0";
    let c = &heraclitus_proof_vkey(c);
    let tres = ["--witness", a, "--witness", b, "--witness", c];
    assert_eq!(verify(&[&tres[..], &["--need", "2"]].concat()).0, 0);
    let (codigo, t) = verify(&tres);
    assert_eq!(codigo, 1, "{t}");
    assert!(t.contains("visto por 2 das 3"), "{t}");
    // A mesma testemunha não conta duas vezes, nem com outro nome.
    let (nome, resto) = b.split_once('+').unwrap();
    let outro = heraclitus_proof_vkey(&format!("x{nome}+{resto}"));
    for (args, diz) in [
        (
            vec!["--witness", b, "--witness", &outro],
            "a mesma testemunha",
        ),
        (vec!["--witness", b, "--need", "0"], "exigir 0"),
        (vec!["--witness", b, "--need", "2"], "exigir 2 de 1"),
        (vec!["--need", "1"], "argumentos"),
        (vec!["--witness", "@vazio-que-nao-existe.txt"], "vazio-que"),
        (vec!["--witness", "x+00000000+AQ=="], "testemunhas, linha 1"),
    ] {
        let (codigo, t) = verify(&args);
        assert_eq!(codigo, 2, "{t}");
        assert!(t.contains(diz), "{t}");
    }
    // Uma chave de base no lugar de uma de testemunha, e ao contrário.
    let base = std::fs::read_to_string(pasta().join("chave-testemunhado.txt")).unwrap();
    let (codigo, t) = verify(&["--witness", base.trim()]);
    assert_eq!(codigo, 2, "{t}");
    assert!(t.contains("é de uma base"), "{t}");
    assert!(heraclitus_proof::ChavePublica::ler(b).is_err());
}

/// Refaz a identificação de uma chave a que se mudou o nome.
fn heraclitus_proof_vkey(k: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    let mut p = k.splitn(3, '+');
    let (nome, dados) = (p.next().unwrap(), p.nth(1).unwrap());
    let h = Sha256::new()
        .chain_update(nome)
        .chain_update(b"\n")
        .chain_update(STANDARD.decode(dados).unwrap())
        .finalize();
    format!("{nome}+{}+{dados}", heraclitus_proof::hex(&h[..4]))
}

#[test]
fn nenhuma_prova_estragada_passa() {
    #[derive(serde::Deserialize)]
    struct Caso {
        ficheiro: String,
        chave: String,
        estado_antigo: Option<String>,
        testemunhas: Option<String>,
        registadores: Option<String>,
        saida: i32,
        diz: String,
    }
    let lista = std::fs::read_to_string(pasta().join("adulterados/esperado.json")).unwrap();
    let casos: Vec<Caso> = serde_json::from_str(&lista).unwrap();
    assert!(casos.len() >= 37);
    for c in casos {
        let exigidas = c.testemunhas.map(|t| format!("@{t}"));
        let registadores = c.registadores.map(|t| format!("@{t}"));
        let mais: Vec<&str> = (exigidas.iter().flat_map(|t| ["--witness", t]))
            .chain(registadores.iter().flat_map(|t| ["--registrar", t]))
            .collect();
        let (codigo, texto) = verify_com(&c.chave, c.estado_antigo.as_deref(), &c.ficheiro, &mais);
        assert_eq!(codigo, c.saida, "{}: {texto}", c.ficheiro);
        assert!(texto.contains(&c.diz), "{}: {texto}", c.ficheiro);
    }
}

/// Trocar qualquer byte da nota não acrescenta uma testemunha nem muda a hora de
/// nenhuma.
#[test]
fn nenhum_byte_dos_testemunhos_se_troca() {
    let ler = |f: &str| std::fs::read_to_string(pasta().join(f)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&ler("testemunhado.json")).unwrap();
    let nota = v["state"].as_str().unwrap();
    let lista = heraclitus_proof::nota::ler_testemunhas(&ler("testemunhas.txt")).unwrap();
    let chaves = lista.into_iter().map(|(_, k)| k).collect();
    let quem = heraclitus_proof::Testemunhas::novas(chaves, Some(1)).unwrap();
    let certo = quem.conferir(nota).unwrap();
    assert_eq!(certo.len(), 2);
    for i in 0..nota.len() {
        for bit in 0..8 {
            let mut b = nota.as_bytes().to_vec();
            b[i] ^= 1 << bit;
            let Ok(mau) = String::from_utf8(b) else {
                continue;
            };
            if let Ok(r) = quem.conferir(&mau) {
                assert!(r.iter().all(|t| certo.contains(t)), "byte {i}, bit {bit}");
            }
        }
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
