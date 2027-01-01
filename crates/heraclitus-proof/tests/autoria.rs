//! Um servidor desonesto, com a chave dele e todo o log na mão, tenta fazer passar por
//! assinado o que ninguém assinou. O estado e a árvore estão sempre certos: só a
//! autoria o pode denunciar.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use heraclitus_proof::registo::{ler, resumo};
use heraclitus_proof::{conferir, conferir_autoria, hex, Autoria, ChavePublica, Erro};
use sha2::{Digest, Sha256};

const BASE: &str = "heraclitusdb/00112233445566778899aabbccddeeff";
const HORA: u64 = 1_800_000_000_000;

struct Chave(String, SigningKey);

fn chave(nome: &str, semente: u8) -> Chave {
    Chave(nome.into(), SigningKey::from_bytes(&[semente; 32]))
}

impl Chave {
    fn dados(&self) -> Vec<u8> {
        [&[1][..], self.1.verifying_key().as_bytes()].concat()
    }
    fn id(&self) -> [u8; 4] {
        let h = Sha256::digest([self.0.as_bytes(), b"\n", &self.dados()].concat());
        h[..4].try_into().unwrap()
    }
    fn publica(&self) -> String {
        format!(
            "{}+{}+{}",
            self.0,
            hex(&self.id()),
            STANDARD.encode(self.dados())
        )
    }
    fn lida(&self) -> ChavePublica {
        ChavePublica::ler(&self.publica()).unwrap()
    }
    fn linha(&self, texto: &str) -> String {
        let s = [&self.id()[..], &self.1.sign(texto.as_bytes()).to_bytes()].concat();
        format!("— {} {}\n", self.0, STANDARD.encode(s))
    }
}

fn nota(corpo: &str, assinam: &[&Chave]) -> String {
    let linhas: String = assinam.iter().map(|k| k.linha(corpo)).collect();
    format!("{corpo}\n{linhas}")
}

/// O log do servidor desonesto: um registo canónico por LSN.
#[derive(Default, Clone)]
struct Log(Vec<Vec<u8>>);

fn varint(mut n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    while n > 127 {
        v.push(n as u8 | 128);
        n >>= 7;
    }
    v.push(n as u8);
    v
}
fn blob(b: &[u8]) -> Vec<u8> {
    [varint(b.len()), b.to_vec()].concat()
}

fn no(folhas: &[[u8; 32]]) -> [u8; 32] {
    match folhas {
        [so] => Sha256::digest([&[0][..], so].concat()).into(),
        v => {
            let k = v.len().next_power_of_two() / 2;
            let partes = [&[1][..], &no(&v[..k]), &no(&v[k..])].concat();
            Sha256::digest(partes).into()
        }
    }
}
fn caminho(i: usize, v: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if v.len() < 2 {
        return Vec::new();
    }
    let k = v.len().next_power_of_two() / 2;
    let (mut c, irmao) = match i < k {
        true => (caminho(i, &v[..k]), no(&v[k..])),
        false => (caminho(i - k, &v[k..]), no(&v[..k])),
    };
    c.push(irmao);
    c
}

impl Log {
    fn juntar(&mut self, agente: &str, tipo: &str, texto: &str, attrs: &[(&str, &str)]) -> u64 {
        let lsn = self.0.len() as u64;
        let mut r = Vec::new();
        r.extend(lsn.to_le_bytes());
        r.extend(((HORA + lsn * 1000) << 16).to_le_bytes());
        r.extend([0; 16]);
        r.extend([lsn as u8; 16]);
        r.extend(0u64.to_le_bytes());
        r.extend(blob(agente.as_bytes()));
        r.extend(blob(b""));
        r.push(7);
        r.extend(blob(tipo.as_bytes()));
        r.extend(blob(texto.as_bytes()));
        r.push(0);
        let mut attrs = attrs.to_vec();
        attrs.sort();
        r.extend(varint(attrs.len()));
        for (k, v) in attrs {
            r.extend(blob(k.as_bytes()));
            r.extend(blob(v.as_bytes()));
        }
        r.extend([0, 0, 0]);
        self.0.push(r);
        lsn
    }
    fn declarar(&mut self, nota: &str) -> u64 {
        self.juntar("heraclitus-authors", "AuthorKey", nota, &[])
    }
    fn inscrever(&mut self, k: &Chave, registo: &Chave, depois: &str) -> u64 {
        self.declarar(&nota(&inscricao(BASE, k, depois), &[k, registo]))
    }
    /// Um registo assinado por `k`, que diz que a chave vem da declaração `decl`.
    fn assinado(&mut self, autor: &str, k: &Chave, base: &str, texto: &str, decl: u64) -> u64 {
        let mut so = Log::default();
        so.juntar("titular", "Despacho", texto, &[("doc_id", "7")]);
        let r = heraclitus_proof::autoria::resumo_do_envio(&ler(&so.0[0]).unwrap());
        let r = STANDARD.encode(r);
        let hora = HORA - 5;
        let que = format!(
            "heraclitusdb authorship v1\n{base}\nauthor {autor}\nsubmission e1\nsha256 {r}\ntime {hora}\n"
        );
        let s = STANDARD.encode(k.1.sign(que.as_bytes()).to_bytes());
        let prova = format!("e1 {hora} {decl} {s}");
        let attrs = [
            ("doc_id", "7"),
            ("__heraclitus_author", autor),
            ("__heraclitus_author_proof", &prova),
        ];
        self.juntar("titular", "Despacho", texto, &attrs)
    }
    fn pacote(&self, lsns: &[u64]) -> String {
        let folhas: Vec<_> = self.0.iter().map(|r| resumo(r)).collect();
        let raiz = STANDARD.encode(no(&folhas));
        let corpo = format!("{BASE}\n{}\n{raiz}\nbase-lsn 0\ntime x\n", folhas.len());
        let registos: Vec<_> = lsns
            .iter()
            .map(|&l| {
                let nos: Vec<_> = caminho(l as usize, &folhas)
                    .iter()
                    .map(|n| hex(n))
                    .collect();
                serde_json::json!({"record": STANDARD.encode(&self.0[l as usize]), "path": nos})
            })
            .collect();
        serde_json::json!({
            "format": "heraclitusdb/evidence/v1",
            "state": nota(&corpo, &[&chave(BASE, 1)]),
            "records": registos,
        })
        .to_string()
    }
    /// O que diz, do registo `lsn`, quem recebe um pacote com tudo menos `sem`.
    fn sem(&self, lsn: u64, sem: &[u64], registos: &[&Chave]) -> Result<Option<Autoria>, Erro> {
        let mut lsns: Vec<u64> = (0..self.0.len() as u64)
            .filter(|l| *l != lsn && !sem.contains(l))
            .collect();
        lsns.insert(0, lsn);
        let (estado, v) = conferir(&self.pacote(&lsns), &chave(BASE, 1).lida()).unwrap();
        let quem: Vec<_> = registos.iter().map(|k| k.lida()).collect();
        // Os outros registos do log não interessam: só este e as declarações.
        let v: Vec<_> = v
            .into_iter()
            .filter(|c| c.registo.lsn == lsn || c.registo.agente == "heraclitus-authors")
            .collect();
        conferir_autoria(&v, &estado.origem, &quem).map(|mut v| v.remove(0))
    }
}

fn inscricao(base: &str, k: &Chave, depois: &str) -> String {
    let k = k.publica();
    format!("heraclitusdb author key v1\n{base}\nenroll\nafter {depois}\nkey {k}\ntime 1\n")
}
fn troca(de: &Chave, para: &Chave, depois: u64) -> String {
    let (de, para) = (de.publica(), para.publica());
    format!(
        "heraclitusdb author key v1\n{BASE}\nrotate\nafter {depois}\nold {de}\nkey {para}\ntime 1\n"
    )
}
fn cancelamento(k: &Chave, depois: u64, desde: u64) -> String {
    let k = k.publica();
    format!(
        "heraclitusdb author key v1\n{BASE}\nrevoke\nafter {depois}\nkey {k}\nsince {desde}\ntime 1\n"
    )
}

#[test]
fn o_que_e_verdade_passa() {
    let (reg, k1, k2) = (chave("registo", 2), chave("maria", 3), chave("maria", 4));
    let mut l = Log::default();
    let i = l.inscrever(&k1, &reg, "none");
    let a = l.assinado("maria", &k1, BASE, "um", i);
    let t = l.declarar(&nota(&troca(&k1, &k2, i), &[&k1, &k2]));
    let b = l.assinado("maria", &k2, BASE, "dois", t);
    let c = l.declarar(&nota(&cancelamento(&k2, t, HORA + 2000), &[&reg]));
    let i2 = l.inscrever(&k1, &reg, &c.to_string());
    let d = l.assinado("maria", &k1, BASE, "três", i2);
    let solto = l.juntar("titular", "Nota", "x", &[]);

    let ver = |lsn| l.sem(lsn, &[], &[&reg]).unwrap();
    let de = |lsn| ver(lsn).unwrap();
    assert_eq!((de(a).chave, de(a).duvidosa_desde), (k1.lida(), None));
    assert_eq!(de(a).inscrita_por.as_deref(), Some("registo"));
    assert_eq!(
        (de(b).chave, de(b).duvidosa_desde),
        (k2.lida(), Some(HORA + 2000))
    );
    assert_eq!((de(d).chave, de(d).assinado_em), (k1.lida(), HORA - 5));
    assert_eq!(ver(solto), None);
    // Sem a chave de quem inscreve confere-se a assinatura, e diz-se o que falta.
    let sem = l.sem(b, &[], &[]).unwrap().unwrap();
    assert_eq!(
        (sem.inscrita_por, sem.duvidosa_desde),
        (None, Some(HORA + 2000))
    );
    // A própria chave não conta como a de quem inscreve.
    assert!(l.sem(a, &[], &[&k1]).is_err());
    // Basta um de quem se confia.
    assert!(l.sem(a, &[], &[&chave("registo", 9), &reg]).is_ok());
}

#[test]
fn nenhuma_autoria_forjada_passa() {
    let (reg, maria, falsa) = (chave("registo", 2), chave("maria", 3), chave("maria", 66));
    let joana = chave("joana", 5);
    let reg_falso = chave("registo", 67);
    let mut casos: Vec<(&str, Log, u64, Vec<u64>, &str)> = Vec::new();
    let mut caso = |nome, diz, f: &dyn Fn(&mut Log) -> (u64, Vec<u64>)| {
        let mut l = Log::default();
        let (lsn, sem) = f(&mut l);
        casos.push((nome, l, lsn, sem, diz));
    };

    caso("inscrita por outro", "ninguém em quem confie", &|l| {
        let i = l.inscrever(&falsa, &reg_falso, "none");
        (l.assinado("maria", &falsa, BASE, "x", i), vec![])
    });
    caso(
        "inscrita sem quem inscreve",
        "ninguém em quem confie",
        &|l| {
            let i = l.declarar(&nota(&inscricao(BASE, &falsa, "none"), &[&falsa]));
            (l.assinado("maria", &falsa, BASE, "x", i), vec![])
        },
    );
    caso(
        "inscrita sem a própria",
        "não assinou a declaração",
        &|l| {
            let i = l.declarar(&nota(&inscricao(BASE, &maria, "none"), &[&reg]));
            (l.assinado("maria", &maria, BASE, "x", i), vec![])
        },
    );
    caso(
        "assinada por outra chave",
        "não é da chave de maria",
        &|l| {
            let i = l.inscrever(&maria, &reg, "none");
            (l.assinado("maria", &falsa, BASE, "x", i), vec![])
        },
    );
    caso(
        "com a chave de outra pessoa",
        "não dá nenhuma chave a maria",
        &|l| {
            let i = l.inscrever(&joana, &reg, "none");
            (l.assinado("maria", &joana, BASE, "x", i), vec![])
        },
    );
    caso(
        "a assinatura de outro registo",
        "não é da chave de maria",
        &|l| {
            let i = l.inscrever(&maria, &reg, "none");
            let bom = l.assinado("maria", &maria, BASE, "x", i);
            let r = ler(&l.0[bom as usize]).unwrap();
            let attrs: Vec<_> = r.atributos.iter().map(|(k, v)| (&**k, &**v)).collect();
            (l.juntar("titular", "Despacho", "y", &attrs), vec![])
        },
    );
    caso(
        "assinado para outra base",
        "não é da chave de maria",
        &|l| {
            let i = l.inscrever(&maria, &reg, "none");
            (
                l.assinado("maria", &maria, "heraclitusdb/ff", "x", i),
                vec![],
            )
        },
    );
    caso("a inscrição veio de outra base", "é para a base", &|l| {
        let i = l.declarar(&nota(
            &inscricao("heraclitusdb/ff", &maria, "none"),
            &[&maria, &reg],
        ));
        (
            l.assinado("maria", &maria, "heraclitusdb/ff", "x", i),
            vec![],
        )
    });
    caso("depois de cancelada", "já não era a de maria", &|l| {
        let i = l.inscrever(&maria, &reg, "none");
        l.declarar(&nota(&cancelamento(&maria, i, 0), &[&reg]));
        (l.assinado("maria", &maria, BASE, "x", i), vec![])
    });
    caso(
        "com o cancelamento por chave",
        "não dá nenhuma chave",
        &|l| {
            let i = l.inscrever(&maria, &reg, "none");
            let c = l.declarar(&nota(&cancelamento(&maria, i, 0), &[&reg]));
            (l.assinado("maria", &maria, BASE, "x", c), vec![])
        },
    );
    caso("antes de inscrita", "não dá nenhuma chave", &|l| {
        let a = l.assinado("maria", &maria, BASE, "x", 1);
        l.inscrever(&maria, &reg, "none");
        (a, vec![])
    });
    caso("a declaração não vem", "falta no pacote", &|l| {
        let i = l.inscrever(&maria, &reg, "none");
        (l.assinado("maria", &maria, BASE, "x", i), vec![i])
    });
    caso(
        "a inscrição de que a troca descende não vem",
        "falta no pacote",
        &|l| {
            let i = l.inscrever(&maria, &reg, "none");
            let t = l.declarar(&nota(&troca(&maria, &falsa, i), &[&maria, &falsa]));
            (l.assinado("maria", &falsa, BASE, "x", t), vec![i])
        },
    );
    caso("troca sem a antiga", "a chave antiga não assinou", &|l| {
        let i = l.inscrever(&maria, &reg, "none");
        let t = l.declarar(&nota(&troca(&maria, &falsa, i), &[&falsa, &reg_falso]));
        (l.assinado("maria", &falsa, BASE, "x", t), vec![])
    });
    caso(
        "troca que não parte da chave dela",
        "não era a de maria",
        &|l| {
            let outra = chave("maria", 68);
            let i = l.inscrever(&maria, &reg, "none");
            let t = l.declarar(&nota(&troca(&outra, &falsa, i), &[&outra, &falsa]));
            (l.assinado("maria", &falsa, BASE, "x", t), vec![])
        },
    );
    caso(
        "troca de uma chave cancelada",
        "não era a de maria",
        &|l| {
            let i = l.inscrever(&maria, &reg, "none");
            let c = l.declarar(&nota(&cancelamento(&maria, i, 0), &[&reg]));
            let t = l.declarar(&nota(&troca(&maria, &falsa, c), &[&maria, &falsa]));
            (l.assinado("maria", &falsa, BASE, "x", t), vec![])
        },
    );
    caso("trocas em círculo", "não vem depois de nada", &|l| {
        let t = l.declarar(&nota(&troca(&maria, &falsa, 1), &[&maria, &falsa]));
        l.declarar(&nota(&troca(&falsa, &maria, 0), &[&maria, &falsa]));
        (l.assinado("maria", &falsa, BASE, "x", t), vec![1])
    });
    caso("sem a assinatura", "não traz a assinatura", &|l| {
        l.inscrever(&maria, &reg, "none");
        let a = [("__heraclitus_author", "maria")];
        (l.juntar("titular", "Despacho", "x", &a), vec![])
    });
    caso("sem o nome", "não traz a assinatura", &|l| {
        l.inscrever(&maria, &reg, "none");
        let a = [("__heraclitus_author_proof", "e1 1 0 AA==")];
        (l.juntar("titular", "Despacho", "x", &a), vec![])
    });
    for (i, prova) in ["", "e1 1 0", "e1 um 0 AA==", "e1 1 0 !", "e1 1 0 AA== a"]
        .iter()
        .enumerate()
    {
        caso(["p0", "p1", "p2", "p3", "p4"][i], "mal escrita", &|l| {
            l.inscrever(&maria, &reg, "none");
            let a = [
                ("__heraclitus_author", "maria"),
                ("__heraclitus_author_proof", *prova),
            ];
            (l.juntar("titular", "Despacho", "x", &a), vec![])
        });
    }
    let boa = inscricao(BASE, &maria, "none");
    for (i, (de, para)) in [
        ("after none", "after 00"),
        ("time 1", "time 01"),
        ("time 1\n", "time 1\nextra 2\n"),
        ("author key v1", "author key v2"),
        ("enroll", "admit"),
        ("key ", "chave "),
    ]
    .iter()
    .enumerate()
    {
        caso(
            ["d0", "d1", "d2", "d3", "d4", "d5"][i],
            "mal escrita",
            &|l| {
                let i = l.declarar(&nota(&boa.replace(de, para), &[&maria, &reg]));
                (l.assinado("maria", &maria, BASE, "x", i), vec![])
            },
        );
    }

    for (nome, l, lsn, sem, diz) in casos {
        match l.sem(lsn, &sem, &[&reg]) {
            Err(Erro::Falso(m)) => assert!(m.contains(diz), "{nome}: {m}"),
            r => panic!("{nome}: {r:?}"),
        }
    }
}

#[test]
fn um_cancelamento_forjado_nao_poe_nada_em_duvida() {
    let (reg, maria, estranho) = (chave("registo", 2), chave("maria", 3), chave("registo", 8));
    let mut l = Log::default();
    let i = l.inscrever(&maria, &reg, "none");
    let a = l.assinado("maria", &maria, BASE, "x", i);
    l.declarar(&nota(&cancelamento(&maria, i, 0), &[&estranho]));
    assert_eq!(
        l.sem(a, &[], &[&reg]).unwrap().unwrap().duvidosa_desde,
        None
    );
}

/// O mesmo número está em `heraclitus-crypto`, que o calcula com outro código.
#[test]
fn resumo_conhecido() {
    let r = heraclitus_proof::registo::Registo {
        agente: "protocolo".into(),
        tipo: "Observation".into(),
        conteudo: "olá".into(),
        atributos: [
            ("doc_id".to_string(), "7".to_string()),
            ("__heraclitus_author".to_string(), "maria".to_string()),
        ]
        .into(),
        valido_de: Some(1_773_100_800_000),
        ..ler(&{
            let mut l = Log::default();
            l.juntar("", "", "", &[]);
            l.0.remove(0)
        })
        .unwrap()
    };
    let r = heraclitus_proof::autoria::resumo_do_envio(&r);
    assert_eq!(
        STANDARD.encode(r),
        "WjbSRWFpl8maYZp0kWF7eVe8xHKiIwE34Pa5fho1HbY="
    );
}
