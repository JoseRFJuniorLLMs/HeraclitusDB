//! Ficheiros grandes, enviados em partes.
//!
//! Cada parte grava-se à medida que chega e fica no disco: um envio interrompido
//! continua onde ia. Concluir relê tudo, confere o SHA-256 e grava o registo do
//! ficheiro. Até lá não há ficheiro nenhum para quem consulta.

use super::*;
use crate::auth::Principal;
use heraclitus_core::partes::{Ficheiro, FICHEIRO_ATTR, PARTE_ATTR, PARTE_KIND};
use heraclitus_core::retencao::descartado;
use sha2::{Digest, Sha256};

/// O tamanho máximo de uma parte. Os clientes mandam-nas de 4 MiB.
pub const MAX_PARTE: usize = 8 << 20;
pub const MAX_PARTES: u32 = 50_000;
const NUMERO_ATTR: &str = "__heraclitus_part_number";
/// O tipo do registo de um ficheiro, se quem o envia não disser outro.
pub const FICHEIRO_KIND: &str = "File";

/// O que o cliente diz do ficheiro ao concluir.
pub struct Conclusao {
    /// O registo a gravar, sem conteúdo.
    pub registo: Pedido,
    pub envio: String,
    pub partes: u32,
    pub tamanho: u64,
    pub sha256: String,
    pub nome: String,
    pub tipo: String,
}

fn mau(m: String) -> HeraclitusError {
    HeraclitusError::Query(m)
}

/// O envio é de quem o fez: com o mesmo nome, outra credencial tem outro.
fn envio_de(quem: &Principal, envio: &str) -> Result<String, HeraclitusError> {
    if envio.is_empty() || envio.len() > 128 {
        return Err(mau(
            "o identificador do envio tem de ter 1 a 128 bytes".into()
        ));
    }
    let mut h = blake3::Hasher::new_derive_key("heraclitus 2026 envio de ficheiro v1");
    h.update(&(quem.name.len() as u64).to_le_bytes());
    h.update(quem.name.as_bytes());
    h.update(envio.as_bytes());
    Ok(h.finalize().to_hex()[..32].to_string())
}

/// Sem a chave do titular, um registo já não diz sequer se é de um ficheiro.
fn legivel(e: &Episode) -> Result<(), HeraclitusError> {
    if e.content == heraclitus_crypto::SHREDDED {
        return Err(mau("o conteúdo foi apagado com a chave do titular".into()));
    }
    if e.content == heraclitus_crypto::KEY_MISSING {
        return Err(mau("falta neste servidor a chave do titular".into()));
    }
    Ok(())
}

fn chave_da_parte(envio: &str, n: u32) -> String {
    format!("parte:{envio}:{n}")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Engine {
    /// Guarda a parte `numero` (a partir de 1) de um envio. Repeti-la é inofensivo;
    /// mudar-lhe o conteúdo é um conflito.
    pub fn gravar_parte(
        &self,
        quem: &Principal,
        envio: &str,
        agente: &str,
        numero: u32,
        dados: Vec<u8>,
    ) -> Result<Gravado, HeraclitusError> {
        self.verificar_teto_de_memoria()?;
        self.log.so_v6()?;
        let envio = envio_de(quem, envio)?;
        if !(1..=MAX_PARTES).contains(&numero) {
            return Err(mau(format!("as partes numeram-se de 1 a {MAX_PARTES}")));
        }
        if dados.is_empty() || dados.len() > MAX_PARTE {
            return Err(mau(format!(
                "uma parte tem de 1 a {MAX_PARTE} bytes, e esta tem {}",
                dados.len()
            )));
        }
        // As regras de quem pode ser o titular são as de um registo qualquer.
        let vazio = Episode::new(agente, EventKind::Observation, Vec::new());
        self.validar_append(&vazio, "")?;
        // O registo do ficheiro é o servidor que o escreve, e não há como o assinar:
        // onde tudo tem de vir assinado, recusa-se já, e não depois do envio todo.
        self.exigir_autoria(&EventKind::Custom(PARTE_KIND.into()))?;
        let mut e = Episode::new(agente, EventKind::Custom(PARTE_KIND.into()), dados);
        let chave = chave_da_parte(&envio, numero);
        e.attrs.insert(PARTE_ATTR.into(), envio);
        e.attrs.insert(NUMERO_ATTR.into(), numero.to_string());
        e.attrs.insert(PRINCIPAL_ATTR.into(), quem.name.clone());
        self.append_idempotent_validated(e, &chave, false)
            .map(|(lsn, repetido, id)| Gravado { lsn, repetido, id })
            .map_err(|e| match e {
                HeraclitusError::IdempotencyConflict { .. } => {
                    HeraclitusError::IdempotencyConflict {
                        key: format!("parte {numero}"),
                    }
                }
                e => e,
            })
    }

    /// Que partes de um envio já cá estão.
    pub fn partes_gravadas(
        &self,
        quem: &Principal,
        envio: &str,
    ) -> Result<Vec<u32>, HeraclitusError> {
        if self.attr_incompleto() {
            return Err(HeraclitusError::Config(IDEMPOTENCIA_SEM_INDICE.into()));
        }
        let envio = envio_de(quem, envio)?;
        let attr = self.attr.read().unwrap_or_else(|e| e.into_inner());
        let mut faltam = attr.lookup(PARTE_ATTR, &envio).len();
        Ok((1..=MAX_PARTES)
            .take_while(|n| {
                let procurar = faltam > 0;
                let ha = !attr
                    .lookup(IDEMPOTENCY_KEY_ATTR, &chave_da_parte(&envio, *n))
                    .is_empty();
                faltam -= usize::from(ha && procurar);
                procurar
            })
            .filter(|n| {
                !attr
                    .lookup(IDEMPOTENCY_KEY_ATTR, &chave_da_parte(&envio, *n))
                    .is_empty()
            })
            .collect())
    }

    /// Confere as partes e grava o registo do ficheiro.
    pub fn concluir_ficheiro(
        &self,
        quem: &Principal,
        c: Conclusao,
    ) -> Result<Gravado, HeraclitusError> {
        let mut p = c.registo;
        if !p.chave.is_empty() {
            return Err(mau(
                "o envio já é a chave de idempotência de um ficheiro; não indique outra".into(),
            ));
        }
        if !p.episodio.content.is_empty() {
            return Err(mau("o conteúdo de um ficheiro vai nas partes".into()));
        }
        let gravadas = self.partes_gravadas(quem, &c.envio)?;
        if let Some(n) = (1..=c.partes).find(|n| gravadas.binary_search(n).is_err()) {
            return Err(mau(format!("falta a parte {n} de {}", c.partes)));
        }
        if gravadas.len() != c.partes as usize {
            return Err(mau(format!(
                "o envio tem {} partes, e não {}",
                gravadas.len(),
                c.partes
            )));
        }
        let envio = envio_de(quem, &c.envio)?;
        let mut resumo = Sha256::new();
        let mut partes = Vec::with_capacity(gravadas.len());
        for n in gravadas {
            let lsn = {
                let attr = self.attr.read().unwrap_or_else(|e| e.into_inner());
                let lsns = attr.lookup(IDEMPOTENCY_KEY_ATTR, &chave_da_parte(&envio, n));
                lsns.last().copied()
            };
            let lsn = lsn.ok_or_else(|| mau(format!("a parte {n} já não existe")))?;
            let dados = self.conteudo_da_parte(lsn, &envio, &p.episodio.agent_id)?;
            resumo.update(&dados);
            partes.push((lsn, dados.len() as u64));
        }
        let ficheiro = Ficheiro {
            name: c.nome,
            media_type: c.tipo,
            size: partes.iter().map(|(_, n)| n).sum(),
            sha256: hex(&resumo.finalize()),
            parts: partes,
        };
        if ficheiro.size != c.tamanho || !ficheiro.sha256.eq_ignore_ascii_case(&c.sha256) {
            return Err(mau(format!(
                "o que chegou não é o que foi enviado: {} bytes com o SHA-256 {}, e não {} bytes \
                 com {}",
                ficheiro.size, ficheiro.sha256, c.tamanho, c.sha256
            )));
        }
        p.episodio.content = serde_json::to_vec(&ficheiro)
            .map_err(|e| HeraclitusError::Serialization(e.to_string()))?;
        p.chave = format!("ficheiro:{envio}");
        p.ficheiro = Some(envio);
        self.gravar(quem, p)
    }

    fn conteudo_da_parte(
        &self,
        lsn: Lsn,
        envio: &str,
        agente: &str,
    ) -> Result<Vec<u8>, HeraclitusError> {
        let lida = self.log.read(lsn)?.map(|(_, e)| e);
        let e = lida.filter(|e| !self.descartado(lsn) && !descartado(e));
        let e = e.ok_or_else(|| {
            mau(
                "a retenção já descartou o conteúdo deste ficheiro; a prova dele continua a valer"
                    .into(),
            )
        })?;
        legivel(&e)?;
        if !parte(&e) || e.attrs.get(PARTE_ATTR).is_none_or(|x| x != envio) {
            return Err(HeraclitusError::Corruption {
                context: "ficheiro em partes".into(),
                detail: format!("o LSN {lsn} não é uma parte deste ficheiro"),
            });
        }
        if e.agent_id != agente {
            return Err(mau(format!(
                "as partes são do titular '{}', e o registo é de '{agente}'",
                e.agent_id
            )));
        }
        Ok(e.content)
    }

    /// O ficheiro do registo `lsn`, se `quem` o pode ver.
    pub fn ficheiro(&self, quem: &Principal, lsn: Lsn) -> Result<Option<Aberto>, HeraclitusError> {
        use heraclitus_query::alcance::Alcance;
        let Some((_, e)) = self.log.read(lsn)? else {
            return Ok(None);
        };
        if self.descartado(lsn) || descartado(&e) || !quem.ve(&e) {
            return Ok(None);
        }
        legivel(&e)?;
        let Some(envio) = e.attrs.get(FICHEIRO_ATTR).cloned() else {
            return Ok(None);
        };
        let ficheiro = Ficheiro::ler(&e).ok_or_else(|| HeraclitusError::Corruption {
            context: "ficheiro em partes".into(),
            detail: format!("o registo {lsn} não descreve um ficheiro"),
        })?;
        Ok(Some(Aberto {
            ficheiro,
            envio,
            agente: e.agent_id,
        }))
    }

    /// O conteúdo de uma das partes de um ficheiro.
    pub fn ler_parte(&self, f: &Aberto, indice: usize) -> Result<Vec<u8>, HeraclitusError> {
        let (lsn, tamanho) = f.ficheiro.parts[indice];
        let dados = self.conteudo_da_parte(lsn, &f.envio, &f.agente)?;
        if dados.len() as u64 != tamanho {
            return Err(HeraclitusError::Corruption {
                context: "ficheiro em partes".into(),
                detail: format!("a parte no LSN {lsn} não tem {tamanho} bytes"),
            });
        }
        Ok(dados)
    }

    /// As partes que não chegaram a ser ficheiro.
    pub(super) fn partes_soltas(&self, antes_de: Lsn) -> Vec<Lsn> {
        let attr = self.attr.read().unwrap_or_else(|e| e.into_inner());
        let mut soltas: Vec<Lsn> = attr
            .field_values(PARTE_ATTR)
            .into_iter()
            .filter(|(envio, _)| attr.lookup(FICHEIRO_ATTR, envio).is_empty())
            .flat_map(|(envio, _)| attr.lookup(PARTE_ATTR, &envio).to_vec())
            .filter(|lsn| *lsn < antes_de)
            .collect();
        soltas.sort_unstable();
        soltas
    }
}

/// Um ficheiro pronto a ler.
pub struct Aberto {
    pub ficheiro: Ficheiro,
    envio: String,
    agente: String,
}

impl Aberto {
    /// O titular a quem o ficheiro pertence.
    pub fn agente(&self) -> &str {
        &self.agente
    }

    /// A parte em que está o byte `posicao`, e quantos bytes dela ficam para trás.
    pub fn onde(&self, posicao: u64) -> (usize, usize) {
        let mut resta = posicao;
        for (i, (_, n)) in self.ficheiro.parts.iter().enumerate() {
            if resta < *n {
                return (i, resta as usize);
            }
            resta -= n;
        }
        (self.ficheiro.parts.len(), 0)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::engine::retencao::Regra;
    use heraclitus_core::{AccessRole, AccessScope, HeraclitusConfig};

    pub(crate) fn quem(nome: &str, scopes: Vec<AccessScope>) -> Principal {
        Principal {
            name: nome.into(),
            roles: Arc::new(vec![AccessRole::Writer]),
            credencial: None,
            scopes: Arc::new(scopes),
            databases: Default::default(),
        }
    }

    fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    pub(crate) fn conclusao(envio: &str, partes: u32, tudo: &[u8]) -> Conclusao {
        let kind = EventKind::Custom(FICHEIRO_KIND.into());
        Conclusao {
            registo: Pedido::novo(
                Episode::new("titular", kind, Vec::new()),
                String::new(),
                None,
            ),
            envio: envio.into(),
            partes,
            tamanho: tudo.len() as u64,
            sha256: sha(tudo),
            nome: "processo.pdf".into(),
            tipo: "application/pdf".into(),
        }
    }

    fn config(dir: &std::path::Path) -> HeraclitusConfig {
        HeraclitusConfig {
            data_dir: dir.into(),
            encryption_at_rest: true,
            ..Default::default()
        }
    }

    #[test]
    fn o_ficheiro_so_existe_depois_de_conferido_e_nao_se_ve_as_partes() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::open(&config(dir.path())).unwrap();
        let ana = quem("ana", vec![]);
        let tudo: Vec<u8> = (0..5000u32).flat_map(|i| i.to_le_bytes()).collect();
        let partes: Vec<_> = tudo.chunks(8000).map(<[u8]>::to_vec).collect();
        // Fora de ordem, com uma repetida e uma trocada.
        for i in [2, 0, 0] {
            e.gravar_parte(&ana, "e1", "titular", i as u32 + 1, partes[i].clone())
                .unwrap();
        }
        assert!(matches!(
            e.gravar_parte(&ana, "e1", "titular", 1, vec![1]),
            Err(HeraclitusError::IdempotencyConflict { .. })
        ));
        assert_eq!(e.partes_gravadas(&ana, "e1").unwrap(), [1, 3]);
        // O envio de outra pessoa é outro, ainda que lhe chame o mesmo.
        assert!(e
            .partes_gravadas(&quem("rui", vec![]), "e1")
            .unwrap()
            .is_empty());
        let falta = e.concluir_ficheiro(&ana, conclusao("e1", 3, &tudo));
        assert!(falta.unwrap_err().to_string().contains("falta a parte 2"));
        // Um reinício a meio não perde o que chegou.
        drop(e);
        let e = Engine::open(&config(dir.path())).unwrap();
        assert_eq!(e.partes_gravadas(&ana, "e1").unwrap(), [1, 3]);
        e.gravar_parte(&ana, "e1", "titular", 2, partes[1].clone())
            .unwrap();
        assert!(e
            .concluir_ficheiro(&ana, conclusao("e1", 2, &tudo))
            .is_err());
        assert!(e
            .concluir_ficheiro(&ana, conclusao("e1", 3, &tudo[1..]))
            .is_err());
        let ver = |e: &Engine| {
            let r = heraclitus_query::execute("MATCH (n) RETURN n.kind", e).unwrap();
            r.to_string()
        };
        assert_eq!(ver(&e), "[]");
        let g = e
            .concluir_ficheiro(&ana, conclusao("e1", 3, &tudo))
            .unwrap();
        assert!(!g.repetido);
        let outra = e
            .concluir_ficheiro(&ana, conclusao("e1", 3, &tudo))
            .unwrap();
        assert!(outra.repetido && outra.lsn == g.lsn);
        assert!(ver(&e).contains("File") && !ver(&e).contains(PARTE_KIND));
        for q in [
            "MATCH (n:FilePart) RETURN n.lsn",
            "MATCH (n) WHERE n.agent_id = \"titular\" AND n.kind = \"FilePart\" RETURN n.lsn",
        ] {
            let r = heraclitus_query::execute(q, &e).unwrap();
            assert_eq!(r.to_string(), "[]", "{q}");
        }

        let f = e.ficheiro(&ana, g.lsn).unwrap().unwrap();
        assert_eq!(f.ficheiro.sha256, sha(&tudo));
        let lido: Vec<u8> = (0..3).flat_map(|i| e.ler_parte(&f, i).unwrap()).collect();
        assert_eq!(lido, tudo);
        assert_eq!(f.onde(8001), (1, 1));
        assert_eq!(f.onde(tudo.len() as u64).0, 3);
        assert!(
            e.ficheiro(&ana, 0).unwrap().is_none(),
            "uma parte não é um ficheiro"
        );

        // Ninguém escreve à mão um registo que aponte para partes de outro.
        for (kind, attr) in [
            (PARTE_KIND, "x"),
            ("File", FICHEIRO_ATTR),
            ("x", PARTE_ATTR),
        ] {
            let mut falso = Episode::new("a", EventKind::Custom(kind.into()), vec![]);
            falso.attrs.insert(attr.into(), "y".into());
            assert!(e.append(falso.clone()).is_err());
            assert!(e.append_idempotent(falso.clone(), "k").is_err());
            assert!(e.validar_append(&falso, "").is_err());
        }

        // Apagar a chave do titular leva o ficheiro todo.
        e.shred("titular").unwrap();
        assert!(e.ficheiro(&ana, g.lsn).is_err());
        assert!(e
            .ler_parte(&f, 0)
            .unwrap_err()
            .to_string()
            .contains("apagado"));
    }

    #[test]
    fn um_ficheiro_respeita_o_alcance_e_sai_inteiro_com_a_retencao() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        cfg.encryption_at_rest = false;
        cfg.segment_max_bytes = 4096;
        let e = Engine::open(&cfg).unwrap();
        let ana = quem("ana", vec![AccessScope::new([("caso", vec!["1"])])]);
        let rui = quem("rui", vec![AccessScope::new([("caso", vec!["2"])])]);
        let tudo = vec![7u8; 9000];
        for (i, p) in tudo.chunks(3000).enumerate() {
            e.gravar_parte(&ana, "e", "titular", i as u32 + 1, p.to_vec())
                .unwrap();
        }
        let fora = e.concluir_ficheiro(&ana, conclusao("e", 3, &tudo));
        assert!(matches!(fora, Err(HeraclitusError::Forbidden(_))));
        let mut c = conclusao("e", 3, &tudo);
        c.registo.episodio.attrs.insert("caso".into(), "1".into());
        let g = e.concluir_ficheiro(&ana, c).unwrap();
        assert!(e.ficheiro(&rui, g.lsn).unwrap().is_none());
        assert!(e.ficheiro(&ana, g.lsn).unwrap().is_some());

        // Um envio que ficou a meio, e um registo que não tem nada com isto.
        e.gravar_parte(&ana, "meio", "titular", 1, vec![1; 100])
            .unwrap();
        let nota = Episode::new("a", EventKind::Observation, vec![0; 5000]);
        e.append(nota.clone()).unwrap();
        e.append(nota).unwrap();
        for (nome, kind) in [("ficheiros", "File"), ("restos", PARTE_KIND)] {
            let r = Regra {
                name: nome.into(),
                kind: Some(kind.into()),
                attr: None,
                days: 1,
            };
            e.definir_retencao("jose", &r).unwrap();
        }
        let feito = e
            .passar_retencao_em(agora_ms() + 3 * 86_400_000, false)
            .unwrap();
        let contas: Vec<_> = feito.iter().map(|a| (&a.rule[..], a.records)).collect();
        assert_eq!(contas, [("ficheiros", 4), ("restos", 1)]);
        let f = e.apagar_descartados().unwrap().unwrap();
        assert_eq!(f.registos, 5);
        assert!(e.ficheiro(&ana, g.lsn).unwrap().is_none());
        assert_eq!(e.partes_gravadas(&ana, "meio").unwrap(), [0u32; 0]);
    }
}
