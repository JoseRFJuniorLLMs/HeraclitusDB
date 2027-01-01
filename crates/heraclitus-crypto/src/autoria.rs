//! Quem enviou assina o que enviou.
//!
//! O desenho das chaves está em `docs/md/ASSINATURA_DE_AUTORIA.md` e o formato em
//! `docs/md/FORMATO_DAS_PROVAS.md`. O resumo: um autor tem um nome e uma chave ativa
//! de cada vez; cada mudança é uma declaração assinada, gravada no próprio log; e a
//! ordem do log diz de quem era cada chave em cada altura.

use crate::assinatura::{base64, ChaveComNome, Papel, Publica};
use heraclitus_core::{Episode, EventKind};
use std::collections::BTreeMap;
use std::io;

/// O nome do autor, num registo assinado.
pub const ATRIBUTO_AUTOR: &str = "__heraclitus_author";
/// O envio, a hora, o LSN da declaração que dá a chave e a assinatura.
pub const ATRIBUTO_PROVA: &str = "__heraclitus_author_proof";
/// O nome do autor de quem uma declaração fala.
pub const ATRIBUTO_CHAVE: &str = "__heraclitus_author_key";
/// O tipo e o agente dos registos que são declarações.
pub const TIPO_DECLARACAO: &str = "AuthorKey";
pub const AGENTE_DECLARACAO: &str = "heraclitus-authors";

const DOMINIO_ENVIO: &[u8] = b"HRKL6:SUBMISSION:V1";
const AUTORIA: &str = "heraclitusdb authorship v1";
const DECLARACAO: &str = "heraclitusdb author key v1";
/// Os atributos que o servidor acrescenta, e que o autor não assina.
const RESERVADO: &str = "__heraclitus_";
/// O que o índice de atributos guarda.
const NOME_MAXIMO: usize = 80;

fn mau(m: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("autoria: {m}"))
}

/// Um nome de autor fica para sempre num sítio onde se procura por ele: só letras
/// sem acentos, que não se confundem com outras parecidas.
pub fn validar_nome(nome: &str) -> io::Result<()> {
    let aceite = |b: u8| b.is_ascii_alphanumeric() || b"._-@/:".contains(&b);
    if nome.is_empty() || nome.len() > NOME_MAXIMO || !nome.bytes().all(aceite) {
        return Err(mau(format!(
            "o nome de um autor tem de 1 a {NOME_MAXIMO} letras sem acentos, algarismos ou . _ - @ / :"
        )));
    }
    Ok(())
}

/// O que o autor envia e assina: tudo menos o que o servidor acrescenta.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Envio<'a> {
    pub agente: &'a str,
    pub sessao: &'a str,
    pub tipo: &'a str,
    pub conteudo: &'a [u8],
    /// Hiperbólico, esférico, euclidiano.
    pub vetor: Option<[&'a [f32]; 3]>,
    pub atributos: BTreeMap<&'a str, &'a str>,
    pub pais: Vec<[u8; 16]>,
    /// Milissegundos desde 1970.
    pub valido_de: Option<u64>,
    pub valido_ate: Option<u64>,
}

struct Resumo(ring::digest::Context);

impl Resumo {
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.update(&[v as u8 | 0x80]);
            v >>= 7;
        }
        self.0.update(&[v as u8]);
    }
    fn blob(&mut self, b: &[u8]) {
        self.varint(b.len() as u64);
        self.0.update(b);
    }
    fn reais(&mut self, v: &[f32]) {
        self.varint(v.len() as u64);
        for x in v {
            // Como o registo os guarda: um só zero e um só NaN.
            let bits = match *x {
                x if x.is_nan() => 0x7fc0_0000,
                0.0 => 0,
                x => x.to_bits(),
            };
            self.0.update(&bits.to_le_bytes());
        }
    }
    fn opcional(&mut self, v: Option<u64>) {
        match v {
            None => self.0.update(&[0]),
            Some(v) => {
                self.0.update(&[1]);
                self.0.update(&v.to_le_bytes());
            }
        }
    }
}

impl<'a> Envio<'a> {
    /// O envio de que resultou, ou vai resultar, este registo.
    pub fn de(e: &'a Episode) -> Self {
        Self {
            agente: &e.agent_id,
            sessao: &e.session_id,
            tipo: match &e.kind {
                EventKind::Observation => "Observation",
                EventKind::Action => "Action",
                EventKind::Message => "Message",
                EventKind::RetrievalFeedback => "RetrievalFeedback",
                EventKind::FactDerived => "FactDerived",
                EventKind::DemotionReceipt => "DemotionReceipt",
                EventKind::SystemMetric => "SystemMetric",
                EventKind::Custom(t) => t,
            },
            conteudo: &e.content,
            vetor: e
                .embedding
                .as_ref()
                .map(|v| [&v.hyp[..], &v.sph[..], &v.euc[..]]),
            atributos: e
                .attrs
                .iter()
                .filter(|(k, _)| !k.starts_with(RESERVADO))
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
            pais: e.parents.iter().map(|p| p.0.to_bytes()).collect(),
            valido_de: e.valid_from,
            valido_ate: e.valid_to,
        }
    }

    pub fn resumo(&self) -> [u8; 32] {
        let mut r = Resumo(ring::digest::Context::new(&ring::digest::SHA256));
        r.0.update(DOMINIO_ENVIO);
        r.blob(self.agente.as_bytes());
        r.blob(self.sessao.as_bytes());
        r.blob(self.tipo.as_bytes());
        r.blob(self.conteudo);
        match &self.vetor {
            None => r.0.update(&[0]),
            Some(partes) => {
                r.0.update(&[1]);
                partes.iter().for_each(|p| r.reais(p));
            }
        }
        r.varint(self.atributos.len() as u64);
        for (k, v) in &self.atributos {
            r.blob(k.as_bytes());
            r.blob(v.as_bytes());
        }
        r.varint(self.pais.len() as u64);
        self.pais.iter().for_each(|p| r.0.update(p));
        r.opcional(self.valido_de);
        r.opcional(self.valido_ate);
        let mut h = [0; 32];
        h.copy_from_slice(r.0.finish().as_ref());
        h
    }
}

/// A assinatura de um autor sobre um envio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Autoria {
    pub autor: String,
    /// A chave de idempotência: o mesmo envio não entra duas vezes.
    pub envio: String,
    /// Milissegundos desde 1970, no relógio do autor.
    pub hora: u64,
    pub assinatura: [u8; 64],
}

fn texto_da_autoria(base: &str, autor: &str, envio: &str, resumo: &[u8; 32], hora: u64) -> String {
    format!(
        "{AUTORIA}\n{base}\nauthor {autor}\nsubmission {envio}\nsha256 {}\ntime {hora}\n",
        base64(resumo)
    )
}

impl Autoria {
    /// Assina um envio para a base com este nome (`heraclitusdb/...`), que tem de ter
    /// vindo de quem se confia: uma assinatura feita para outra base servia lá.
    pub fn assinar(
        chave: &ChaveComNome,
        base: &str,
        envio: &str,
        o_que: &Envio<'_>,
        hora: u64,
    ) -> io::Result<Self> {
        let autor = chave.publica().nome();
        validar_nome(autor)?;
        if envio.is_empty() || envio.contains(char::is_whitespace) || base.contains('\n') {
            return Err(mau("o envio tem de ter um identificador, sem espaços"));
        }
        let texto = texto_da_autoria(base, autor, envio, &o_que.resumo(), hora);
        Ok(Self {
            autor: autor.into(),
            envio: envio.into(),
            hora,
            assinatura: chave.assinar_bytes(texto.as_bytes())?,
        })
    }

    pub fn conferir(&self, base: &str, o_que: &Envio<'_>, chave: &Publica) -> bool {
        let texto = texto_da_autoria(base, &self.autor, &self.envio, &o_que.resumo(), self.hora);
        chave.nome() == self.autor && chave.conferir(texto.as_bytes(), &self.assinatura)
    }

    /// O que fica em [`ATRIBUTO_PROVA`]. `declaracao` é o LSN da que deu a chave.
    pub fn prova(&self, declaracao: u64) -> String {
        let assinatura = base64(&self.assinatura);
        format!("{} {} {declaracao} {assinatura}", self.envio, self.hora)
    }
}

/// O que muda na chave de um autor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acto {
    /// O autor passa a ter esta chave. Não podia ter nenhuma ativa.
    Inscrever,
    /// O autor passa da chave antiga, que era a ativa, para esta.
    Trocar { antiga: Publica },
    /// A chave, que era a ativa, deixa de valer. Com `desde` (milissegundos desde
    /// 1970), desconfia-se do que foi assinado desde aí.
    Cancelar { desde: Option<u64> },
}

/// Uma mudança na chave de um autor. Diz qual foi a anterior desse autor: assim
/// ninguém repete uma antiga, nem entram duas ao mesmo tempo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaracao {
    pub base: String,
    pub acto: Acto,
    /// O LSN da declaração anterior deste autor.
    pub depois: Option<u64>,
    /// A chave que fica ativa ou, num cancelamento, a que deixa de o estar.
    pub chave: Publica,
    pub hora: u64,
}

impl Declaracao {
    pub fn autor(&self) -> &str {
        self.chave.nome()
    }

    /// A chave com que o autor fica depois desta declaração.
    pub fn activa(&self) -> Option<&Publica> {
        (!matches!(self.acto, Acto::Cancelar { .. })).then_some(&self.chave)
    }

    pub fn texto(&self) -> String {
        let acto = match self.acto {
            Acto::Inscrever => "enroll",
            Acto::Trocar { .. } => "rotate",
            Acto::Cancelar { .. } => "revoke",
        };
        let depois = self.depois.map_or("none".into(), |l| l.to_string());
        let mut t = format!("{DECLARACAO}\n{}\n{acto}\nafter {depois}\n", self.base);
        if let Acto::Trocar { antiga } = &self.acto {
            t.push_str(&format!("old {antiga}\n"));
        }
        t.push_str(&format!("key {}\n", self.chave));
        if let Acto::Cancelar { desde: Some(d) } = self.acto {
            t.push_str(&format!("since {d}\n"));
        }
        t.push_str(&format!("time {}\n", self.hora));
        t
    }

    /// Lê uma nota e devolve também as linhas de assinatura, por conferir.
    pub fn ler(nota: &str) -> io::Result<(Self, &str)> {
        let (corpo, assinaturas) = nota
            .rsplit_once("\n\n")
            .ok_or_else(|| mau("a declaração não está assinada"))?;
        let ilegivel = || mau("declaração ilegível");
        fn campo<'a>(l: Option<&'a str>, nome: &str) -> Option<&'a str> {
            l?.strip_prefix(nome)?.strip_prefix(' ')
        }
        fn numero(s: Option<&str>) -> Option<u64> {
            s?.parse().ok()
        }
        let chave = |l| Publica::ler(campo(l, "key").ok_or_else(ilegivel)?, Papel::Nota);
        let mut l = corpo.lines();
        if l.next() != Some(DECLARACAO) {
            return Err(ilegivel());
        }
        let base = l.next().ok_or_else(ilegivel)?.to_string();
        let acto = l.next().ok_or_else(ilegivel)?;
        let depois = match campo(l.next(), "after").ok_or_else(ilegivel)? {
            "none" => None,
            n => Some(numero(Some(n)).ok_or_else(ilegivel)?),
        };
        let (acto, chave, seguinte) = match acto {
            "enroll" => (Acto::Inscrever, chave(l.next())?, l.next()),
            "rotate" => {
                let antiga = campo(l.next(), "old").ok_or_else(ilegivel)?;
                let antiga = Publica::ler(antiga, Papel::Nota)?;
                (Acto::Trocar { antiga }, chave(l.next())?, l.next())
            }
            "revoke" => {
                let k = chave(l.next())?;
                let seguinte = l.next();
                match campo(seguinte, "since") {
                    None => (Acto::Cancelar { desde: None }, k, seguinte),
                    Some(d) => {
                        let desde = Some(numero(Some(d)).ok_or_else(ilegivel)?);
                        (Acto::Cancelar { desde }, k, l.next())
                    }
                }
            }
            _ => return Err(ilegivel()),
        };
        let d = Self {
            base,
            acto,
            depois,
            chave,
            hora: numero(campo(seguinte, "time")).ok_or_else(ilegivel)?,
        };
        validar_nome(d.autor())?;
        // Uma só maneira de escrever cada declaração: o que se assinou é isto.
        if format!("{corpo}\n") != d.texto() {
            return Err(ilegivel());
        }
        Ok((d, assinaturas))
    }

    /// A nota com as assinaturas destas chaves.
    pub fn assinar(&self, chaves: &[&ChaveComNome]) -> io::Result<String> {
        let texto = self.texto();
        let mut nota = format!("{texto}\n");
        for c in chaves {
            nota.push_str(&c.assinar(&texto)?);
        }
        Ok(nota)
    }

    /// Junta uma assinatura a uma nota que já tem outras.
    pub fn co_assinar(nota: &str, chave: &ChaveComNome) -> io::Result<String> {
        let (d, _) = Self::ler(nota)?;
        Ok(format!("{nota}{}", chave.assinar(&d.texto())?))
    }

    /// Lê uma nota e confere que a assinou quem a podia assinar. Não diz se ela vem
    /// na ordem certa: isso é com quem tem o log.
    pub fn conferir(nota: &str, base: &str, registadores: &[Publica]) -> io::Result<Self> {
        let (d, linhas) = Self::ler(nota)?;
        let texto = d.texto();
        if d.base != base {
            return Err(mau(format!("a declaração é para a base {}", d.base)));
        }
        let da_propria = d.chave.assinou(&texto, linhas);
        // Ninguém se inscreve a si próprio.
        let de_quem_inscreve = || {
            registadores
                .iter()
                .any(|r| *r != d.chave && r.assinou(&texto, linhas))
        };
        let falta = match &d.acto {
            _ if !da_propria && !matches!(d.acto, Acto::Cancelar { .. }) => {
                "falta a assinatura da chave nova"
            }
            Acto::Inscrever if !de_quem_inscreve() => "falta a assinatura de quem inscreve",
            Acto::Trocar { antiga } if antiga.nome() != d.autor() => {
                "a chave antiga e a nova têm nomes diferentes"
            }
            Acto::Trocar { antiga } if *antiga == d.chave => "a chave nova é a antiga",
            Acto::Trocar { antiga } if !antiga.assinou(&texto, linhas) => {
                "falta a assinatura da chave antiga"
            }
            Acto::Cancelar { .. } if !da_propria && !de_quem_inscreve() => {
                "falta a assinatura de quem inscreve, ou da própria chave"
            }
            _ => return Ok(d),
        };
        Err(mau(falta))
    }

    /// Porque é que esta declaração não pode vir a seguir a `anterior`, a última
    /// deste autor, se não pode.
    pub fn recusa(&self, anterior: Option<(u64, &Declaracao)>) -> Option<String> {
        let autor = self.autor();
        if self.depois != anterior.map(|(lsn, _)| lsn) {
            let qual = |l: Option<u64>| l.map_or("nenhuma".into(), |l| format!("a do LSN {l}"));
            return Some(format!(
                "a última declaração de {autor} é {}, e esta foi feita a seguir a {}",
                qual(anterior.map(|(lsn, _)| lsn)),
                qual(self.depois)
            ));
        }
        let activa = anterior.and_then(|(_, d)| d.activa());
        match (&self.acto, activa) {
            (Acto::Inscrever, None) => None,
            (Acto::Inscrever, Some(k)) => Some(format!(
                "{autor} já tem a chave {} ativa; cancele-a primeiro, ou troque-a",
                k.identificacao()
            )),
            (Acto::Trocar { antiga }, Some(k)) if antiga == k => None,
            (Acto::Cancelar { .. }, Some(k)) if self.chave == *k => None,
            (_, Some(k)) => Some(format!(
                "a chave ativa de {autor} é outra, a {}",
                k.identificacao()
            )),
            (_, None) => Some(format!("{autor} não tem nenhuma chave ativa")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assinatura::criar_ficheiro;
    use heraclitus_core::ProductPoint;

    const BASE: &str = "heraclitusdb/00112233445566778899aabbccddeeff";

    fn chave(d: &tempfile::TempDir, ficheiro: &str, nome: &str) -> ChaveComNome {
        let k = criar_ficheiro(&d.path().join(ficheiro)).unwrap();
        ChaveComNome::nova(nome, Papel::Nota, k).unwrap()
    }

    fn decl(acto: Acto, depois: Option<u64>, chave: &ChaveComNome) -> Declaracao {
        Declaracao {
            base: BASE.into(),
            acto,
            depois,
            chave: chave.publica().clone(),
            hora: 1_800_000_000_000,
        }
    }

    #[test]
    fn a_vida_de_uma_chave() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (chave(&d, "a", "maria"), chave(&d, "b", "maria"));
        let (reg, estranho) = (chave(&d, "r", "registo"), chave(&d, "x", "registo"));
        let quem = [reg.publica().clone()];
        let ok = |n: &str| Declaracao::conferir(n, BASE, &quem);
        let erro = |n: &str| ok(n).unwrap_err().to_string();

        let inscrever = decl(Acto::Inscrever, None, &a);
        let pedido = inscrever.assinar(&[&a]).unwrap();
        assert!(erro(&pedido).contains("quem inscreve"));
        assert!(erro(&inscrever.assinar(&[&reg]).unwrap()).contains("chave nova"));
        assert!(erro(&Declaracao::co_assinar(&pedido, &estranho).unwrap()).contains("inscreve"));
        assert!(Declaracao::conferir(&pedido, BASE, &[a.publica().clone()]).is_err());
        let nota = Declaracao::co_assinar(&pedido, &reg).unwrap();
        assert_eq!(ok(&nota).unwrap(), inscrever);
        assert!(Declaracao::conferir(&nota, "heraclitusdb/outra", &quem).is_err());

        let antiga = a.publica().clone();
        let trocar = decl(Acto::Trocar { antiga }, Some(5), &b);
        assert!(ok(&trocar.assinar(&[&a, &b]).unwrap()).is_ok());
        assert!(erro(&trocar.assinar(&[&b, &reg]).unwrap()).contains("chave antiga"));
        assert!(erro(&trocar.assinar(&[&a, &reg]).unwrap()).contains("chave nova"));

        let desde = Some(7);
        let cancelar = decl(Acto::Cancelar { desde }, Some(9), &b);
        assert!(ok(&cancelar.assinar(&[&reg]).unwrap()).is_ok());
        assert!(ok(&cancelar.assinar(&[&b]).unwrap()).is_ok());
        assert!(erro(&cancelar.assinar(&[&a]).unwrap()).contains("da própria"));

        // A ordem: inscrever, trocar, cancelar, e outra vez do princípio.
        assert_eq!(inscrever.recusa(None), None);
        assert_eq!(trocar.recusa(Some((5, &inscrever))), None);
        assert_eq!(cancelar.recusa(Some((9, &trocar))), None);
        let de_novo = decl(Acto::Inscrever, Some(12), &a);
        assert_eq!(de_novo.recusa(Some((12, &cancelar))), None);
        // Repetir a primeira inscrição não ressuscita a chave.
        assert!(inscrever.recusa(Some((12, &cancelar))).is_some());
        assert!(de_novo.recusa(Some((12, &trocar))).is_some());
        assert!(trocar.recusa(Some((5, &cancelar))).is_some());
        assert!(cancelar.recusa(Some((9, &inscrever))).is_some());
        assert!(trocar.recusa(None).is_some());
    }

    #[test]
    fn uma_declaracao_so_se_escreve_de_uma_maneira() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (chave(&d, "a", "maria"), chave(&d, "b", "maria"));
        let antiga = b.publica().clone();
        for (acto, depois) in [
            (Acto::Inscrever, None),
            (Acto::Trocar { antiga }, Some(3)),
            (Acto::Cancelar { desde: None }, Some(3)),
            (Acto::Cancelar { desde: Some(1) }, Some(0)),
        ] {
            let original = decl(acto, depois, &a);
            let nota = original.assinar(&[&a]).unwrap();
            assert_eq!(Declaracao::ler(&nota).unwrap().0, original);
            for (de, para) in [
                ("time 1800000000000", "time 01800000000000"),
                ("time 1800000000000\n", "time 1800000000000\nmais 1\n"),
                ("author key v1\n", "author key v1\r\n"),
                ("after ", "after +"),
                ("key maria", "key joana"),
            ] {
                let outra = nota.replacen(de, para, 1);
                assert_ne!(outra, nota);
                assert!(Declaracao::ler(&outra).is_err(), "{outra}");
            }
        }
    }

    #[test]
    fn a_assinatura_cobre_tudo_o_que_se_enviou() {
        let d = tempfile::tempdir().unwrap();
        let k = chave(&d, "a", "maria");
        let mut e = Episode::new(
            "titular",
            EventKind::Custom("Despacho".into()),
            b"x".to_vec(),
        );
        e.session_id = "s".into();
        e.attrs.insert("doc_id".into(), "7".into());
        e.embedding = Some(ProductPoint {
            hyp: vec![0.5],
            sph: vec![],
            euc: vec![-0.0],
        });
        e.parents.push(heraclitus_core::EventId::new());
        e.valid_from = Some(1);
        let a = Autoria::assinar(&k, BASE, "envio-1", &Envio::de(&e), 9).unwrap();
        let vale = |a: &Autoria, e: &Episode| a.conferir(BASE, &Envio::de(e), k.publica());
        assert!(vale(&a, &e));

        // O que o servidor acrescenta não conta, nem o sinal do zero.
        let mut igual = e.clone();
        igual.id = heraclitus_core::EventId::new();
        igual.ts_hlc = 77;
        igual.attrs.insert(ATRIBUTO_AUTOR.into(), "maria".into());
        igual.embedding.as_mut().unwrap().euc = vec![0.0];
        assert!(vale(&a, &igual));

        type Mexer = fn(&mut Episode);
        let mexidas: [Mexer; 13] = [
            |e| e.agent_id.push('x'),
            |e| e.session_id.clear(),
            |e| e.kind = EventKind::Observation,
            |e| e.content.push(0),
            |e| e.embedding.as_mut().unwrap().hyp[0] = 0.25,
            |e| e.embedding.as_mut().unwrap().sph.push(0.0),
            |e| e.embedding = None,
            |e| drop(e.attrs.insert("doc_id".into(), "8".into())),
            |e| drop(e.attrs.insert("outro".into(), "8".into())),
            |e| e.parents.clear(),
            |e| e.valid_from = None,
            |e| e.valid_to = Some(1),
            // Os mesmos bytes, com a fronteira entre dois campos noutro sítio.
            |e| (e.agent_id, e.session_id) = ("titula".into(), "rs".into()),
        ];
        for (i, f) in mexidas.iter().enumerate() {
            let mut outro = e.clone();
            f(&mut outro);
            assert!(!vale(&a, &outro), "{i}");
        }
        let outra = |f: fn(&mut Autoria)| {
            let mut a = a.clone();
            f(&mut a);
            vale(&a, &e)
        };
        assert!(!outra(|a| a.envio.push('0')));
        assert!(!outra(|a| a.hora += 1));
        assert!(!outra(|a| a.autor = "joana".into()));
        assert!(!outra(|a| a.assinatura[5] ^= 1));
        assert!(!a.conferir("heraclitusdb/outra", &Envio::de(&e), k.publica()));
        assert!(!a.conferir(BASE, &Envio::de(&e), chave(&d, "b", "maria").publica()));
    }

    #[test]
    fn nomes_que_se_confundem_ficam_de_fora() {
        for bom in ["maria.silva", "SIAPE:123", "orgao.exemplo/ana-2", "a@b"] {
            validar_nome(bom).unwrap();
        }
        let comprido = "a".repeat(81);
        for m in ["", "maria silva", "joão", "mаria", "a+b", "a\n", &comprido] {
            assert!(validar_nome(m).is_err(), "{m}");
        }
    }

    /// O mesmo número está no conferidor, que o calcula com outro código.
    #[test]
    fn resumo_conhecido() {
        let e = Envio {
            agente: "protocolo",
            tipo: "Observation",
            conteudo: "olá".as_bytes(),
            atributos: [("doc_id", "7")].into(),
            valido_de: Some(1_773_100_800_000),
            ..Default::default()
        };
        assert_eq!(
            base64(&e.resumo()),
            "WjbSRWFpl8maYZp0kWF7eVe8xHKiIwE34Pa5fho1HbY="
        );
    }
}
