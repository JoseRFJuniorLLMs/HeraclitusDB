//! Gravar cifrado num servidor de verdade, procurar, e o que acontece quando alguém mexe.

#[path = "../../heraclitus-client/tests/comum/mod.rs"]
mod comum;

use comum::{cred, token, Servidor};
use heraclitus_client::{AppendOptions, Client, Expect};
use heraclitus_core::{AccessRole, AccessScope, HeraclitusConfig};
use heraclitus_private::procura::{procurar, Pedido};
use heraclitus_private::{Chaveiro, Indice, Privado};
use std::path::Path;
use std::process::Stdio;

fn indice() -> Indice {
    Indice {
        campos: vec!["cpf".into(), "doc_id".into()],
        palavras: true,
    }
}

async fn gravar(c: &mut Client, k: &Chaveiro, agente: &str, cpf: &str, texto: &str) -> u64 {
    let p = Privado {
        content: texto.into(),
        attrs: [
            ("cpf".into(), cpf.into()),
            ("doc_id".into(), format!("ficha {cpf}")),
        ]
        .into(),
    };
    let f = k.fechar(agente, &p, &indice()).unwrap();
    let o = AppendOptions {
        kind: "Ficha".into(),
        attrs: f.attrs.into_iter().collect(),
        ..Default::default()
    };
    let r = c.append_with_result(agente, f.content.as_bytes(), o).await;
    r.unwrap().lsn
}

fn por_cpf(cpf: &str, palavras: &[&str]) -> Pedido {
    Pedido {
        campos: match cpf {
            "" => vec![],
            _ => vec![("cpf".into(), cpf.into())],
        },
        palavras: palavras.iter().map(|p| p.to_string()).collect(),
        kind: None,
        limite: 10_000,
    }
}

/// Tudo o que há numa pasta, para ver se lá está alguma coisa que não devia.
fn tudo(dir: &Path) -> Vec<u8> {
    let mut r = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            r.extend(tudo(&p));
        } else {
            r.extend(std::fs::read(&p).unwrap());
        }
    }
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn procura_se_sem_o_servidor_ver() {
    let tmp = tempfile::tempdir().unwrap();
    let k = Chaveiro::ler(&Chaveiro::nova_chave().unwrap()).unwrap();
    // Uma credencial que só vê os registos com a marca de um CPF.
    let marca = k.marcas("cpf", "11111111111").unwrap().remove(0);
    let alcance: AccessScope = serde_json::from_value(serde_json::json!({ "cpf": marca })).unwrap();
    let config = HeraclitusConfig {
        // As consultas também ficam escritas, e também não podem dizer o que se procura.
        audit_queries: true,
        access_credentials: vec![
            cred("chefe", AccessRole::Admin, None),
            cred("um", AccessRole::Reader, Some(vec![alcance])),
        ],
        ..Default::default()
    };
    let s = Servidor::em(tmp.path(), config).await;
    let mut c = s.como("chefe").await;
    // Mais do que uma página de respostas.
    let mut do_um = Vec::new();
    for i in 0..450 {
        let (cpf, texto) = match i % 2 {
            0 => (
                "111.111.111-11",
                format!("Vacinação número {i} em Eirunepé"),
            ),
            _ => ("22222222222", format!("Consulta marcada {i}")),
        };
        let lsn = gravar(&mut c, &k, &format!("t{}", i % 2), cpf, &texto).await;
        if i % 2 == 0 {
            do_um.push(lsn);
        }
    }
    let lsns = |r: &heraclitus_private::procura::Resultado| -> Vec<u64> {
        assert!(r.suspeitos.is_empty(), "{:?}", r.suspeitos);
        r.achados.iter().map(|a| a.registo.lsn).collect()
    };
    let r = procurar(&mut c, &k, &por_cpf("11111111111", &[])).await;
    let r = r.unwrap();
    assert_eq!(lsns(&r), do_um);
    assert_eq!(
        r.achados[1].privado.content,
        "Vacinação número 2 em Eirunepé".as_bytes()
    );
    let r = procurar(&mut c, &k, &por_cpf("", &["EIRUNEPE vacinacao"])).await;
    assert_eq!(lsns(&r.unwrap()), do_um);
    let r = procurar(&mut c, &k, &por_cpf("", &["número", "448"])).await;
    assert_eq!(lsns(&r.unwrap()), [do_um[224]]);
    for (cpf, palavra) in [("111.111.111-11", "consulta"), ("33333333333", "vacinação")] {
        let r = procurar(&mut c, &k, &por_cpf(cpf, &[palavra])).await;
        assert!(lsns(&r.unwrap()).is_empty());
    }
    let mut poucos = por_cpf("", &["consulta"]);
    poucos.limite = 3;
    poucos.kind = Some("Ficha".into());
    let r = procurar(&mut c, &k, &poucos).await.unwrap();
    assert_eq!(lsns(&r), [do_um[0] + 1, do_um[1] + 1, do_um[2] + 1]);
    assert!(procurar(&mut c, &k, &por_cpf("", &["de"])).await.is_err());

    // O que o banco faz com um atributo, faz com a marca.
    let doc = k.marcas("doc_id", "ficha 22222222222").unwrap().remove(0);
    let h = c.query(&format!("HISTORY(\"{doc}\")")).await.unwrap();
    assert_eq!(h["versions"].as_array().unwrap().len(), 225);
    let ultima = h["versions"][224]["lsn"].as_u64().unwrap();
    let condicionada = |lsn| AppendOptions {
        expect: Some(Expect::document(doc.clone(), Some(lsn))),
        attrs: [("doc_id".to_string(), doc.clone())].into(),
        ..Default::default()
    };
    assert!(c
        .append("t1", b"x", condicionada(ultima - 2))
        .await
        .is_err());
    c.append("t1", b"x", condicionada(ultima)).await.unwrap();
    // E o plano usa o índice, em vez de ler a base toda.
    let q = format!("EXPLAIN MATCH (n) WHERE n.cpf = \"{marca}\" AND n.lsn >= 5 RETURN n ORDER BY n.lsn LIMIT 9");
    let plano = c.query(&q).await.unwrap().to_string();
    assert!(plano.to_lowercase().contains("ind"), "{plano}");
    // A credencial com alcance só chega ao que é dela.
    let mut um = s.como("um").await;
    let r = procurar(&mut um, &k, &por_cpf("", &["vacinação"])).await;
    assert_eq!(lsns(&r.unwrap()).len(), 225);
    let r = procurar(&mut um, &k, &por_cpf("22222222222", &[])).await;
    assert!(lsns(&r.unwrap()).is_empty());

    s.parar().await;
    let disco = tudo(&tmp.path().join("data"));
    let tem = |t: &str| disco.windows(t.len()).any(|w| w == t.as_bytes());
    assert!(tem(&marca), "o teste procura no sítio certo");
    for segredo in [
        "11111111111",
        "111.111",
        "2222222",
        "Vacina",
        "vacina",
        "irunep",
        "ficha 2",
    ] {
        assert!(!tem(segredo), "{segredo} está no disco");
    }
}

/// Quem controla o servidor, ou tem uma credencial de escrita, não passa um registo por
/// outro.
#[tokio::test(flavor = "multi_thread")]
async fn o_que_foi_mexido_nota_se() {
    let tmp = tempfile::tempdir().unwrap();
    let s = Servidor::em(tmp.path(), HeraclitusConfig::default()).await;
    let mut c = s.cliente().await;
    let velha = Chaveiro::nova_chave().unwrap();
    let k = Chaveiro::ler(&velha).unwrap();
    let certo = gravar(&mut c, &k, "ana", "1", "o relatório da Ana").await;
    gravar(&mut c, &k, "bia", "2", "o relatório da Bia").await;
    let v = c.query("MATCH (n:Ficha) RETURN n").await.unwrap();
    let (ana, bia) = (&v[0], &v[1]);
    let repor = |de: &serde_json::Value, attrs: &serde_json::Value| {
        let o = AppendOptions {
            kind: "Ficha".into(),
            attrs: attrs
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| !k.starts_with("__"))
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
                .collect(),
            ..Default::default()
        };
        (de["content"].as_str().unwrap().as_bytes().to_vec(), o)
    };
    // O envelope da Ana no registo da Bia, o da Bia com as marcas da Ana, e um à vista.
    let (e, o) = repor(ana, &ana["attrs"]);
    c.append("bia", &e, o).await.unwrap();
    let (e, o) = repor(bia, &ana["attrs"]);
    c.append("bia", &e, o.clone()).await.unwrap();
    c.append("ana", b"inventado", o).await.unwrap();
    // O segundo não se nota pela palavra: o texto da Bia também fala de um relatório.
    for (pedido, suspeitos) in [(por_cpf("1", &[]), 3), (por_cpf("", &["relatório Ana"]), 2)] {
        let r = procurar(&mut c, &k, &pedido).await.unwrap();
        assert_eq!(r.achados.len(), 1);
        assert_eq!(r.achados[0].registo.lsn, certo);
        assert_eq!(r.suspeitos.len(), suspeitos, "{:?}", r.suspeitos);
    }

    // Com uma chave nova à frente acha-se o velho e o novo; sem a velha, diz-se.
    let nova = Chaveiro::nova_chave().unwrap();
    let k2 = Chaveiro::ler(&format!("{nova}\n{velha}")).unwrap();
    gravar(&mut c, &k2, "caio", "3", "outro relatório").await;
    let r = procurar(&mut c, &k2, &por_cpf("", &["relatório"])).await;
    let quem = |r: heraclitus_private::procura::Resultado| -> Vec<String> {
        r.achados.into_iter().map(|a| a.registo.agent_id).collect()
    };
    // O segundo da Bia é o envelope dela repetido: é verdadeiro, e só quem assina o que
    // envia o distingue.
    assert_eq!(quem(r.unwrap()), ["ana", "bia", "bia", "caio"]);
    let so_nova = Chaveiro::ler(&nova).unwrap();
    let r = procurar(&mut c, &so_nova, &por_cpf("", &["relatório"])).await;
    assert_eq!(quem(r.unwrap()), ["caio"]);
    s.parar().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn o_programa() {
    let tmp = tempfile::tempdir().unwrap();
    let config = HeraclitusConfig {
        access_credentials: vec![cred("chefe", AccessRole::Admin, None)],
        ..Default::default()
    };
    let s = Servidor::em(tmp.path(), config).await;
    let server = format!("http://{}", s.addr);
    let k = tmp.path().join("k");
    let k = k.to_str().unwrap();
    let correr = |args: &[&str], entrada: &str| {
        let mut c = tokio::process::Command::new(env!("CARGO_BIN_EXE_heraclitus-private"));
        c.args(args)
            .args(["--key", k])
            .env("HERACLITUS_TOKEN", token("chefe"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let entrada = entrada.to_string();
        async move {
            use tokio::io::AsyncWriteExt;
            let mut p = c.spawn().unwrap();
            let _ = p.stdin.take().unwrap().write_all(entrada.as_bytes()).await;
            let o = p.wait_with_output().await.unwrap();
            let t = |b: Vec<u8>| String::from_utf8(b).unwrap().trim().to_string();
            (o.status.code().unwrap(), t(o.stdout), t(o.stderr))
        }
    };
    assert_eq!(correr(&["new-key"], "").await.0, 0);
    let antes = std::fs::read(k).unwrap();
    let (c, _, e) = correr(&["new-key"], "").await;
    assert!(c == 2 && std::fs::read(k).unwrap() == antes, "{e}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modo = || std::fs::metadata(k).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo(), 0o600);
        assert_eq!(correr(&["rotate"], "").await.0, 0);
        assert_eq!(modo(), 0o600);
        assert_eq!(std::fs::read_to_string(k).unwrap().lines().count(), 2);
    }
    let mut a = vec![
        "append", "--server", &server, "--agent", "t-1", "--kind", "Nota",
    ];
    a.extend([
        "--attr",
        "cpf=1.2",
        "--index",
        "cpf",
        "--words",
        "--public-attr",
        "orgao=saude",
    ]);
    let (c, lsn, e) = correr(&a, "a obra da escola").await;
    assert_eq!((c, &*lsn), (0, "0"), "{e}");
    a.extend(["--public-attr", "cpf=1"]);
    assert_eq!(correr(&a, "x").await.0, 2);
    let procurar = [
        "search", "--server", &server, "--field", "cpf=12", "--words", "ESCOLA",
    ];
    let (c, v, e) = correr(&procurar, "").await;
    assert_eq!(c, 0, "{e}");
    let v: serde_json::Value = serde_json::from_str(&v).unwrap();
    assert_eq!(v["content"], "a obra da escola");
    assert_eq!(
        v["attrs"],
        serde_json::json!({"cpf": "1.2", "orgao": "saude"})
    );
    assert!(v["recorded_at"].is_string());

    // O que sai de uma consulta abre-se à parte; o que não é privado passa.
    let mut cliente = s.como("chefe").await;
    let r = cliente.query("MATCH (n:Nota) RETURN n").await.unwrap();
    let (c, v, e) = correr(&["open"], &r[0].to_string()).await;
    assert!(c == 0 && v.contains("a obra da escola"), "{e}");
    let mut outro = r[0].clone();
    outro["agent_id"] = "t-2".into();
    assert_eq!(correr(&["open"], &outro.to_string()).await.0, 1);
    let (c, v, _) = correr(&["tag", "cpf=12"], "").await;
    assert!(
        c == 0 && v.lines().any(|m| r[0]["attrs"]["cpf"] == m),
        "{v}"
    );
    s.parar().await;
}
