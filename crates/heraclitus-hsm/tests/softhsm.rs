//! Contra o SoftHSM, um HSM em programa. Um equipamento a sério tem manias que
//! ele não tem: antes de o usar, corra estes testes com o módulo do fabricante em
//! HERACLITUS_TEST_PKCS11_MODULE.

mod comum;

use comum::{acesso, hsm, modulo, PIN};
use heraclitus_crypto::assinatura::{ChaveDeEstado, Cofre, Guarda};
use heraclitus_hsm::{Acesso, Hsm};
use heraclitus_proof::nota::seguir_troca;
use heraclitus_proof::{ChavePublica, Estado};
use std::process::Command;

#[test]
fn a_base_assina_com_a_chave_do_hsm() {
    let _vez = comum::vez();
    let h = hsm("um");
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let k = ChaveDeEstado::abrir_ou_criar_em(dir, "heraclitusdb/x", Some(&h)).unwrap();
    assert!(!dir.join("state.key").exists());
    let publica = ChavePublica::ler(&k.publica()).unwrap();
    let nota = k
        .assinar_estado(3, &[7; 32], 0, "2026-01-01T00:00:00Z")
        .unwrap();
    assert_eq!(Estado::abrir(&nota, &publica).unwrap().tamanho, 3);

    // Outro arranque, outra ligação: a mesma chave.
    let outra = ChaveDeEstado::abrir_ou_criar_em(dir, "heraclitusdb/x", Some(&hsm("um"))).unwrap();
    assert_eq!(outra.publica(), k.publica());
    // A mesma pasta sem HSM, ou com outro token: recusa, e não cria outra chave.
    let e = ChaveDeEstado::abrir_ou_criar(dir, "heraclitusdb/x")
        .err()
        .unwrap();
    assert!(e.to_string().contains("[signing_hsm]"), "{e}");
    let e = ChaveDeEstado::abrir_ou_criar_em(dir, "heraclitusdb/x", Some(&hsm("dois")));
    let e = e.err().unwrap().to_string();
    assert!(e.contains("não está neste token"), "{e}");
    assert!(!dir.join("state.key").exists());
}

/// Ficheiro -> HSM -> HSM -> ficheiro, e um auditor que só recebeu a primeira
/// chave segue as três.
#[test]
fn os_auditores_seguem_a_chave_para_dentro_e_para_fora_do_hsm() {
    let _vez = comum::vez();
    let h = hsm("um");
    let d = tempfile::tempdir().unwrap();
    let dir = d.path();
    let k = ChaveDeEstado::abrir_ou_criar(dir, "n").unwrap();
    let mut conhecida = ChavePublica::ler(&k.publica()).unwrap();
    // Ligar o HSM numa base que já tem chave não a troca às escondidas.
    let e = ChaveDeEstado::abrir_ou_criar_em(dir, "n", Some(&h))
        .err()
        .unwrap();
    assert!(e.to_string().contains("signing rotate"), "{e}");
    let trocar = |para, cofre: Option<&dyn Cofre>| {
        ChaveDeEstado::trocar_para(dir, "n", "2026-01-01T00:00:00Z", para, cofre).unwrap()
    };
    trocar(Some(Guarda::Cofre), Some(&h));
    assert!(dir.join("state.ref").exists() && !dir.join("state.key").exists());
    // Sem dizer para onde, fica onde está.
    trocar(None, Some(&h));
    assert!(dir.join("state.ref").exists() && !dir.join("state.key").exists());
    trocar(Some(Guarda::Ficheiro), Some(&h));
    assert!(!dir.join("state.ref").exists() && dir.join("state.key").exists());
    let k = ChaveDeEstado::abrir_ou_criar(dir, "n").unwrap();
    assert_eq!(k.trocas().len(), 3);
    for t in k.trocas() {
        conhecida = seguir_troca(t, &conhecida).unwrap();
    }
    assert_eq!(conhecida.texto(), k.publica());

    // Um corte depois de a referência ficar escrita, com a chave antiga por apagar.
    let antiga = std::fs::read(dir.join("state.key")).unwrap();
    let (_, nova) = trocar(Some(Guarda::Cofre), Some(&h));
    std::fs::write(dir.join("state.key"), antiga).unwrap();
    let k = ChaveDeEstado::abrir_ou_criar_em(dir, "n", Some(&h)).unwrap();
    assert_eq!((k.publica(), k.trocas().len()), (nova, 4));
    assert!(!dir.join("state.key").exists());
}

#[test]
fn a_chave_nao_sai_do_token() {
    let _vez = comum::vez();
    let h = hsm("dois");
    let (r, k) = h.criar("fica-aqui").unwrap();
    let hex: String = k.publica().iter().map(|b| format!("{b:02x}")).collect();
    // Outro programa, que não partilha nada com este, vê a chave e as marcas dela.
    let o = Command::new("pkcs11-tool")
        .arg("--module")
        .arg(modulo())
        .args(["--token-label", "dois", "--login", "--pin", PIN, "-O"])
        .output()
        .expect("instale o opensc para correr estes testes");
    let texto = String::from_utf8_lossy(&o.stdout).to_lowercase();
    let id: String = r.trim_start_matches("pkcs11:id=").replace('%', "");
    assert!(texto.contains(&id), "{texto}");
    assert!(texto.contains(&hex), "{texto}");
    assert!(texto.contains("never extractable"), "{texto}");
    let mensagem = b"ola";
    assert_ne!(k.assinar(mensagem).unwrap(), [0; 64]);
    assert_eq!(Cofre::abrir(&h, &r).unwrap().publica(), k.publica());
}

/// A chave de uma instituição, criada por outro programa.
#[test]
fn a_chave_p256_que_ja_la_estava() {
    let _vez = comum::vez();
    let h = hsm("dois");
    let criar = |rotulo: &str, id: &str| {
        let o = Command::new("pkcs11-tool")
            .arg("--module")
            .arg(modulo())
            .args(["--token-label", "dois", "--login", "--pin", PIN])
            .args(["--keypairgen", "--key-type", "EC:prime256v1"])
            .args(["--label", rotulo, "--id", id])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    criar("instituicao", "01");
    let k = h.p256("instituicao").unwrap();
    let s = k.assinar(b"ola").unwrap();
    let conferir = |m: &[u8], s: &[u8]| {
        use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, k.publica()).verify(m, s)
    };
    assert!(conferir(b"ola", &s).is_ok() && conferir(b"outra", &s).is_err());
    // Pela interface que assina os pacotes institucionais.
    use heraclitus_compliance::{InstitutionalSigner, Pkcs11Signer};
    let a = Pkcs11Signer::abrir(&h, "instituicao", "Órgão").unwrap();
    let a = a.sign_snapshot(b"pacote").unwrap();
    assert_eq!((&*a.subject, &*a.public_key_sec1), ("Órgão", k.publica()));
    assert!(conferir(b"pacote", &a.signature).is_ok());
    let falha = |r: &str| h.p256(r).err().unwrap().to_string();
    assert!(falha("nenhuma").contains("há 0 chaves"));
    criar("repetida", "02");
    criar("repetida", "03");
    assert!(falha("repetida").contains("há 2 chaves"));
}

#[test]
fn configuracao_errada_diz_o_que_esta_errado() {
    let _vez = comum::vez();
    let falha = |a: Acesso| Hsm::abrir(a).err().unwrap().to_string();
    let e = falha(acesso("tres", PIN));
    assert!(
        e.contains("não há nenhum token 'tres'") && e.contains("um (série"),
        "{e}"
    );
    let e = falha(acesso("igual", PIN));
    assert!(e.contains("mais do que um token"), "{e}");
    let e = falha(Acesso {
        modulo: "/nao/existe.so".into(),
        ..acesso("um", PIN)
    });
    assert!(e.contains("/nao/existe.so"), "{e}");
    assert!(!format!("{:?}", acesso("um", "segredo")).contains("segredo"));

    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("pin");
    std::fs::write(&f, format!("{PIN}\n")).unwrap();
    let a = Acesso::com_pin_em(&modulo(), "um", &f).unwrap();
    assert!(Hsm::abrir(a).is_ok());
    std::fs::write(&f, "\n").unwrap();
    assert!(Acesso::com_pin_em(&modulo(), "um", &f).is_err());
}

#[test]
fn muitos_a_assinar_ao_mesmo_tempo() {
    let _vez = comum::vez();
    let h = hsm("um");
    let (_, k) = h.criar("carga").unwrap();
    let publica = k.publica();
    std::thread::scope(|s| {
        for t in 0..8u8 {
            let k = k.clone();
            s.spawn(move || {
                for i in 0..200u8 {
                    let m = [t, i];
                    let a = k.assinar(&m).unwrap();
                    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, publica)
                        .verify(&m, &a)
                        .unwrap();
                }
            });
        }
    });
}
