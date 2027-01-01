//! `init-credentials` só com o nome cria a pasta onde se está.

#[test]
fn o_nome_sozinho_cria_na_pasta_atual() {
    let tmp = tempfile::tempdir().unwrap();
    let r = std::process::Command::new(env!("CARGO_BIN_EXE_heraclitus"))
        .args(["init-credentials", "segredos"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(tmp.path().join("segredos/admin.token").is_file());
}
