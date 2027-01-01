//! A árvore de histórico: uma só árvore de Merkle sobre o log inteiro.
//!
//! As raízes por segmento provam um registo quando o segmento fecha. Esta prova
//! qualquer registo logo que é gravado, e prova que um estado do log é a
//! continuação de outro. A forma é a da RFC 6962 (a mesma da RFC 9162), escrita
//! a partir do texto delas: folha `SHA-256(0x00 || d)`, nó interno
//! `SHA-256(0x01 || esquerda || direita)`, com a divisão na maior potência de
//! dois. O dado `d` de cada folha é o `canonical_record_hash` do registo tal
//! como foi persistido. Com cifra isso é o texto cifrado: destruir uma chave não
//! mexe em nenhuma prova.
//!
//! # O ficheiro
//!
//! `tree.hrkt` guarda os nós completos em pós-ordem, 32 bytes cada, só a
//! acrescentar. Depois de `n` folhas há `2n - popcount(n)` nós (perto de 64
//! bytes por registo), e os de um tamanho menor são sempre um prefixo dos de um
//! maior: recuar a árvore é cortar o ficheiro.
//!
//! # É estado derivado
//!
//! Tudo aqui se reconstrói do log. `tree.ckpt` diz até que tamanho os nós estão
//! no disco e com que raiz; só avança depois de o próprio log estar
//! sincronizado até lá. No arranque confia-se até ao checkpoint, e só se a raiz
//! recalculada for a dele. O resto vem do log outra vez.
//!
//! O que se confia é aos picos que estão em memória. Um nó estragado no disco só
//! se nota quando alguém precisa dele, e uma prova feita com ele seria um alarme
//! falso para quem a conferisse: por isso cada raiz e cada prova se confere aqui
//! contra os picos antes de sair. Se não conferir, refazem-se os nós a partir do
//! log ([`super::V6Log::reparar_a_arvore`]).

use super::error::{corrupt, V6Result};
use heraclitus_core::mundo::fs::{File, OpenOptions};
use heraclitus_core::Lsn;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub type Hash = [u8; 32];

pub const FICHEIRO_NOS: &str = "tree.hrkt";
pub const FICHEIRO_CKPT: &str = "tree.ckpt";
const MAGIC: [u8; 8] = *b"HRKTREE1";
const MAGIC_CKPT: [u8; 8] = *b"HRKTCKP1";
const CABECALHO: u64 = 64;
/// Nós em memória antes de irem ao ficheiro (64 KiB).
const LOTE_DE_ESCRITA: usize = 2048;

/// `SHA-256(0x00 || dado)`.
pub fn folha(dado: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(dado);
    h.finalize().into()
}

/// `SHA-256(0x01 || esquerda || direita)`.
pub fn no(esquerda: &Hash, direita: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(esquerda);
    h.update(direita);
    h.finalize().into()
}

/// A raiz da árvore vazia, `SHA-256("")`.
pub fn raiz_vazia() -> Hash {
    Sha256::digest([]).into()
}

/// Quantos nós completos há depois de `n` folhas.
fn nos_de(n: u64) -> u64 {
    2 * n - u64::from(n.count_ones())
}

/// A maior potência de dois estritamente menor do que `n` (`n > 1`).
fn divisao(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

/// O tamanho e a raiz de um estado da árvore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estado {
    /// LSN da primeira folha.
    pub base: Lsn,
    /// Número de folhas; a última é o LSN `base + tamanho - 1`.
    pub tamanho: u64,
    pub raiz: Hash,
}

pub struct Arvore {
    dir: PathBuf,
    ficheiro: File,
    base: Lsn,
    namespace: [u8; 16],
    folhas: u64,
    /// Raízes das subárvores completas, da maior para a menor.
    picos: Vec<Hash>,
    /// Nós já escritos no ficheiro.
    escritos: u64,
    pendentes: Vec<Hash>,
    ckpt_folhas: u64,
    /// Um erro de escrita: a árvore deixa de responder até ao arranque, que a
    /// reconstrói. Nunca impede o log de gravar.
    avaria: Option<String>,
    /// Uma conferência falhou: há nós estragados no ficheiro.
    estragada: std::sync::atomic::AtomicBool,
}

/// A raiz a que `prova` leva a folha `m` numa árvore de `n`.
fn raiz_pela_inclusao(folha: Hash, m: u64, n: u64, prova: &[Hash]) -> Option<Hash> {
    if n <= 1 {
        return prova.is_empty().then_some(folha);
    }
    let (irmao, resto) = prova.split_last()?;
    let k = divisao(n);
    Some(if m < k {
        no(&raiz_pela_inclusao(folha, m, k, resto)?, irmao)
    } else {
        no(irmao, &raiz_pela_inclusao(folha, m - k, n - k, resto)?)
    })
}

/// As raízes de `m` e de `n` a que uma prova de continuidade leva.
fn raizes_pela_consistencia(
    m: u64,
    n: u64,
    completo: Option<Hash>,
    prova: &[Hash],
) -> Option<(Hash, Hash)> {
    if m == n {
        return match (completo, prova) {
            (Some(raiz), []) => Some((raiz, raiz)),
            (None, [h]) => Some((*h, *h)),
            _ => None,
        };
    }
    let (irmao, resto) = prova.split_last()?;
    let k = divisao(n);
    if m <= k {
        let (a, b) = raizes_pela_consistencia(m, k, completo, resto)?;
        Some((a, no(&b, irmao)))
    } else {
        let (a, b) = raizes_pela_consistencia(m - k, n - k, None, resto)?;
        Some((no(irmao, &a), no(irmao, &b)))
    }
}

impl Arvore {
    /// Abre a árvore do log em `dir`, cuja primeira folha é `base` e que vai até
    /// `head` (exclusivo). O que faltar entre [`Self::proximo_lsn`] e `head` é
    /// de quem chama acrescentar, por ordem, com [`Self::acrescentar`].
    pub fn abrir(dir: &Path, base: Lsn, head: Lsn, namespace: [u8; 16]) -> V6Result<Self> {
        let caminho = dir.join(FICHEIRO_NOS);
        let ficheiro = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&caminho)?;
        let mut a = Self {
            dir: dir.to_path_buf(),
            ficheiro,
            base,
            namespace,
            folhas: 0,
            picos: Vec::new(),
            escritos: 0,
            pendentes: Vec::new(),
            ckpt_folhas: 0,
            avaria: None,
            estragada: Default::default(),
        };
        if !a.retomar(head)? {
            a.recomecar()?;
        }
        Ok(a)
    }

    fn cabecalho(&self) -> [u8; CABECALHO as usize] {
        let mut b = [0u8; CABECALHO as usize];
        b[..8].copy_from_slice(&MAGIC);
        b[8..16].copy_from_slice(&self.base.to_le_bytes());
        b[16..32].copy_from_slice(&self.namespace);
        let crc = super::crc32c_of(&b[..60]);
        b[60..].copy_from_slice(&crc.to_le_bytes());
        b
    }

    /// `false` se não há nada de confiança a retomar.
    fn retomar(&mut self, head: Lsn) -> V6Result<bool> {
        let Some((base, folhas, raiz)) = ler_ckpt(&self.dir)? else {
            return Ok(false);
        };
        // Uma árvore que começa antes do primeiro registo legível continua a
        // valer, se chegar até ele: os nós não precisam dos registos.
        let pedida = std::mem::replace(&mut self.base, base);
        if self.retomar_de(folhas, raiz, pedida, head)? {
            return Ok(true);
        }
        self.base = pedida;
        Ok(false)
    }

    fn retomar_de(&mut self, folhas: u64, raiz: Hash, pedida: Lsn, head: Lsn) -> V6Result<bool> {
        let mut cab = [0u8; CABECALHO as usize];
        self.ficheiro.seek(SeekFrom::Start(0))?;
        if self.ficheiro.read_exact(&mut cab).is_err() || cab != self.cabecalho() {
            return Ok(false);
        }
        let disponivel = self.ficheiro.metadata()?.len().saturating_sub(CABECALHO) / 32;
        if self.base > pedida || self.base + folhas < pedida || nos_de(folhas) > disponivel {
            return Ok(false);
        }
        self.escritos = nos_de(folhas);
        self.folhas = folhas;
        let no_disco = match folhas {
            0 => raiz_vazia(),
            n => self.subraiz(0, n)?,
        };
        if no_disco != raiz {
            tracing::warn!(
                "a árvore de histórico não confere com o seu checkpoint; vai ser refeita"
            );
            return Ok(false);
        }
        // O log pode ter perdido o fim não confirmado: a árvore recua com ele.
        self.recuar(folhas.min(head.saturating_sub(self.base)))?;
        self.ckpt_folhas = self.folhas;
        Ok(true)
    }

    fn recomecar(&mut self) -> V6Result<()> {
        match heraclitus_core::mundo::fs::remove_file(self.dir.join(FICHEIRO_CKPT)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        self.ficheiro.set_len(0)?;
        self.ficheiro.seek(SeekFrom::Start(0))?;
        let cab = self.cabecalho();
        self.ficheiro.write_all(&cab)?;
        self.folhas = 0;
        self.escritos = 0;
        self.pendentes.clear();
        self.picos.clear();
        self.ckpt_folhas = 0;
        Ok(())
    }

    /// Corta a árvore para `n` folhas (`n` não maior do que o tamanho actual).
    fn recuar(&mut self, n: u64) -> V6Result<()> {
        self.pendentes.clear();
        self.escritos = nos_de(n);
        self.folhas = n;
        self.ficheiro.set_len(CABECALHO + self.escritos * 32)?;
        self.picos = self.picos_de(n)?;
        Ok(())
    }

    /// O LSN da próxima folha.
    pub fn proximo_lsn(&self) -> Lsn {
        self.base + self.folhas
    }

    pub fn tamanho(&self) -> u64 {
        self.folhas
    }

    pub fn base(&self) -> Lsn {
        self.base
    }

    /// Acrescenta o registo `lsn`. Um LSN fora de ordem ou uma falha de escrita
    /// avaria a árvore em vez de falhar a gravação que a causou.
    pub fn acrescentar(&mut self, lsn: Lsn, record_hash: &Hash) {
        if self.avaria.is_some() {
            return;
        }
        if lsn != self.proximo_lsn() {
            self.avariar(format!(
                "esperava o LSN {}, veio o {lsn}",
                self.proximo_lsn()
            ));
            return;
        }
        let mut h = folha(record_hash);
        self.pendentes.push(h);
        // Cada bit a um no fim do índice é uma subárvore que esta folha fecha.
        let mut i = self.folhas;
        while i & 1 == 1 {
            let Some(esquerda) = self.picos.pop() else {
                self.avariar("picos em falta".into());
                return;
            };
            h = no(&esquerda, &h);
            self.pendentes.push(h);
            i >>= 1;
        }
        self.picos.push(h);
        self.folhas += 1;
        if self.pendentes.len() >= LOTE_DE_ESCRITA {
            if let Err(e) = self.descarregar() {
                self.avariar(e.to_string());
            }
        }
    }

    fn avariar(&mut self, motivo: String) {
        tracing::error!(%motivo, "árvore de histórico parada; reconstrói-se no próximo arranque");
        self.avaria = Some(motivo);
        // Sem checkpoint, o arranque não confia em nada do que ficou no ficheiro.
        let _ = heraclitus_core::mundo::fs::remove_file(self.dir.join(FICHEIRO_CKPT));
    }

    fn sa(&self) -> V6Result<()> {
        match &self.avaria {
            None => Ok(()),
            Some(m) => Err(heraclitus_core::HeraclitusError::StorageEngine(format!(
                "a árvore de histórico está parada ({m}); reinicie o servidor para a reconstruir"
            ))),
        }
    }

    fn descarregar(&mut self) -> std::io::Result<()> {
        if self.pendentes.is_empty() {
            return Ok(());
        }
        self.ficheiro
            .seek(SeekFrom::Start(CABECALHO + self.escritos * 32))?;
        self.ficheiro.write_all(self.pendentes.as_flattened())?;
        self.escritos += self.pendentes.len() as u64;
        self.pendentes.clear();
        Ok(())
    }

    /// Primeira metade de um checkpoint: entrega os nós ao sistema e devolve o
    /// que falta fazer, que é lento e não precisa da árvore trancada (os nós já
    /// escritos nunca mudam). `None` se nada mudou desde o último.
    ///
    /// # Pré-condição
    /// O log está sincronizado até à última folha. Um checkpoint à frente do log
    /// seria um estado que um corte de energia desmente.
    pub fn preparar_checkpoint(&mut self) -> V6Result<Option<Checkpoint>> {
        self.sa()?;
        if self.folhas == self.ckpt_folhas {
            return Ok(None);
        }
        self.descarregar()?;
        let c = Checkpoint {
            nos: self.ficheiro.try_clone()?,
            dir: self.dir.clone(),
            base: self.base,
            folhas: self.folhas,
            raiz: self.raiz(self.folhas)?,
        };
        self.ckpt_folhas = self.folhas;
        Ok(Some(c))
    }

    /// As duas metades seguidas.
    pub fn guardar(&mut self) -> V6Result<()> {
        match self.preparar_checkpoint()? {
            Some(c) => c.gravar(),
            None => Ok(()),
        }
    }

    /// O nó de nível `l` (0 = folha) que cobre as folhas `[k·2^l, (k+1)·2^l)`.
    fn ler(&self, l: u32, k: u64) -> V6Result<Hash> {
        // Ele nasce com a última folha que cobre, `l` nós depois dela.
        let ultima = ((k + 1) << l) - 1;
        let pos = nos_de(ultima) + u64::from(l);
        if pos >= self.escritos {
            return self
                .pendentes
                .get((pos - self.escritos) as usize)
                .copied()
                .ok_or_else(|| corrupt("árvore de histórico", "nó fora da árvore"));
        }
        let mut h = [0u8; 32];
        ler_em(&self.ficheiro, CABECALHO + pos * 32, &mut h)?;
        Ok(h)
    }

    fn picos_de(&self, n: u64) -> V6Result<Vec<Hash>> {
        let mut inicio = 0;
        let mut v = Vec::new();
        for l in (0..64).rev() {
            if n >> l & 1 == 1 {
                v.push(self.ler(l, inicio >> l)?);
                inicio += 1 << l;
            }
        }
        Ok(v)
    }

    /// `MTH(D[a:b])`, para os intervalos que as definições da RFC produzem.
    fn subraiz(&self, a: u64, b: u64) -> V6Result<Hash> {
        let n = b - a;
        if n.is_power_of_two() {
            let l = n.trailing_zeros();
            return self.ler(l, a >> l);
        }
        let k = divisao(n);
        Ok(no(&self.subraiz(a, a + k)?, &self.subraiz(a + k, b)?))
    }

    /// A raiz quando a árvore tinha `n` folhas.
    pub fn raiz(&self, n: u64) -> V6Result<Hash> {
        self.sa()?;
        self.caber(n)?;
        if n == 0 {
            return Ok(raiz_vazia());
        }
        let actual = raiz_dos_picos(&self.picos);
        if n == self.folhas {
            return Ok(actual);
        }
        let raiz = self.subraiz(0, n)?;
        let prova = self.caminho_de_consistencia(n, self.folhas)?;
        self.exigir(
            raizes_pela_consistencia(n, self.folhas, Some(raiz), &prova) == Some((raiz, actual)),
        )?;
        Ok(raiz)
    }

    fn exigir(&self, confere: bool) -> V6Result<()> {
        if confere {
            return Ok(());
        }
        self.estragada
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Err(corrupt(
            "árvore de histórico",
            "o ficheiro da árvore tem nós estragados; os registros não são afectados e a \
             árvore refaz-se a partir deles",
        ))
    }

    /// Há nós estragados por refazer.
    pub fn estragada(&self) -> bool {
        self.estragada.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn estado(&self) -> V6Result<Estado> {
        Ok(Estado {
            base: self.base,
            tamanho: self.folhas,
            raiz: self.raiz(self.folhas)?,
        })
    }

    fn caber(&self, n: u64) -> V6Result<()> {
        if n > self.folhas {
            return Err(heraclitus_core::HeraclitusError::Query(format!(
                "a árvore de histórico tem {} registros; não há estado de {n}",
                self.folhas
            )));
        }
        Ok(())
    }

    /// `PATH(m, D[n])`: a prova de que a folha `m` está na árvore de `n`.
    pub fn inclusao(&self, m: u64, n: u64) -> V6Result<Vec<Hash>> {
        let prova = self.caminho_de_inclusao(m, n)?;
        let raiz = self.raiz(n)?;
        self.exigir(raiz_pela_inclusao(self.ler(0, m)?, m, n, &prova) == Some(raiz))?;
        Ok(prova)
    }

    fn caminho_de_inclusao(&self, m: u64, n: u64) -> V6Result<Vec<Hash>> {
        self.sa()?;
        self.caber(n)?;
        if m >= n {
            return Err(heraclitus_core::HeraclitusError::Query(format!(
                "o registro {} não está na árvore de {n}",
                self.base + m
            )));
        }
        let (mut a, mut b) = (0, n);
        let mut v = Vec::new();
        while b - a > 1 {
            let k = divisao(b - a);
            if m < a + k {
                v.push(self.subraiz(a + k, b)?);
                b = a + k;
            } else {
                v.push(self.subraiz(a, a + k)?);
                a += k;
            }
        }
        v.reverse();
        Ok(v)
    }

    /// `PROOF(m, D[n])`: a prova de que a árvore de `n` começa pela de `m`.
    pub fn consistencia(&self, m: u64, n: u64) -> V6Result<Vec<Hash>> {
        let prova = self.caminho_de_consistencia(m, n)?;
        if !prova.is_empty() {
            let (antes, agora) = (self.raiz(m)?, self.raiz(n)?);
            self.exigir(
                raizes_pela_consistencia(m, n, Some(antes), &prova) == Some((antes, agora)),
            )?;
        }
        Ok(prova)
    }

    fn caminho_de_consistencia(&self, m: u64, n: u64) -> V6Result<Vec<Hash>> {
        self.sa()?;
        self.caber(n)?;
        if m > n {
            return Err(heraclitus_core::HeraclitusError::Query(format!(
                "o estado pedido ({m}) é maior do que o actual ({n})"
            )));
        }
        // O estado vazio e o próprio estado não precisam de prova.
        if m == 0 || m == n {
            return Ok(Vec::new());
        }
        let (mut a, mut b, mut completo) = (0, n, true);
        let mut v = Vec::new();
        while a + (m - a) != b {
            let k = divisao(b - a);
            if m <= a + k {
                v.push(self.subraiz(a + k, b)?);
                b = a + k;
            } else {
                v.push(self.subraiz(a, a + k)?);
                a += k;
                completo = false;
            }
        }
        if !completo {
            v.push(self.subraiz(a, b)?);
        }
        v.reverse();
        Ok(v)
    }

    /// Compara a folha `lsn` com o registo que está no log.
    pub fn confere(&self, lsn: Lsn, record_hash: &Hash) -> V6Result<bool> {
        self.sa()?;
        Ok(match lsn.checked_sub(self.base) {
            Some(m) if m < self.folhas => self.ler(0, m)? == folha(record_hash),
            _ => false,
        })
    }

    /// Junta uma folha relida do log a `picos` e guarda em `trocas` os nós, dela
    /// para cima, que no ficheiro são outros.
    pub(super) fn comparar_nos(
        &self,
        picos: &mut Picos,
        record_hash: &Hash,
        trocas: &mut Vec<(u64, Hash)>,
    ) -> V6Result<()> {
        self.sa()?;
        let mut ver = |l: u32, k: u64, h: &Hash| {
            if self.ler(l, k)? != *h {
                let ultima = ((k + 1) << l) - 1;
                trocas.push((nos_de(ultima) + u64::from(l), *h));
            }
            Ok(())
        };
        ver(0, picos.n, &folha(record_hash))?;
        picos.acrescentar(record_hash, ver)
    }

    /// Põe os nós certos no lugar dos estragados. `picos` são os do log inteiro:
    /// se a raiz deles não for a que está em memória, é o log que mudou, e não há
    /// nada para refazer.
    pub(super) fn corrigir(&mut self, picos: &Picos, trocas: &[(u64, Hash)]) -> V6Result<bool> {
        self.sa()?;
        if picos.n != self.folhas || picos.raiz() != raiz_dos_picos(&self.picos) {
            return Ok(false);
        }
        for (pos, h) in trocas {
            match pos.checked_sub(self.escritos) {
                Some(i) => self.pendentes[i as usize] = *h,
                None => {
                    self.ficheiro.seek(SeekFrom::Start(CABECALHO + pos * 32))?;
                    self.ficheiro.write_all(h)?;
                }
            }
        }
        self.ficheiro.sync_data()?;
        self.estragada
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(true)
    }

    /// Junta uma folha relida do log a `picos` e diz se os nós que ela fecha são
    /// os que estão no ficheiro.
    pub fn conferir_nos(&self, picos: &mut Picos, record_hash: &Hash) -> V6Result<bool> {
        self.sa()?;
        let mut iguais = true;
        picos.acrescentar(record_hash, |l, k, h| {
            iguais &= self.ler(l, k)? == *h;
            Ok(())
        })?;
        Ok(iguais)
    }
}

/// A raiz de uma sequência de folhas que se vão lendo, sem guardar os nós.
#[derive(Debug, Default)]
pub struct Picos {
    n: u64,
    picos: Vec<Hash>,
}

impl Picos {
    /// `no_fechado` recebe `(nível, índice, hash)` de cada nó que a folha fecha.
    fn acrescentar(
        &mut self,
        record_hash: &Hash,
        mut no_fechado: impl FnMut(u32, u64, &Hash) -> V6Result<()>,
    ) -> V6Result<()> {
        let mut h = folha(record_hash);
        for l in 1..=self.n.trailing_ones() {
            if let Some(esquerda) = self.picos.pop() {
                h = no(&esquerda, &h);
                no_fechado(l, self.n >> l, &h)?;
            }
        }
        self.picos.push(h);
        self.n += 1;
        Ok(())
    }

    pub fn raiz(&self) -> Hash {
        raiz_dos_picos(&self.picos)
    }
}

fn raiz_dos_picos(picos: &[Hash]) -> Hash {
    let juntar = |direita: Hash, esquerda: &Hash| no(esquerda, &direita);
    let mut v = picos.iter().rev();
    match v.next() {
        Some(ultimo) => v.fold(*ultimo, juntar),
        None => raiz_vazia(),
    }
}

/// Um checkpoint preparado, por gravar.
pub struct Checkpoint {
    nos: File,
    dir: PathBuf,
    base: Lsn,
    folhas: u64,
    raiz: Hash,
}

impl Checkpoint {
    /// Sincroniza os nós e só depois troca o checkpoint.
    pub fn gravar(self) -> V6Result<()> {
        self.nos.sync_data()?;
        let mut b = Vec::with_capacity(60);
        b.extend_from_slice(&MAGIC_CKPT);
        b.extend_from_slice(&self.base.to_le_bytes());
        b.extend_from_slice(&self.folhas.to_le_bytes());
        b.extend_from_slice(&self.raiz);
        b.extend_from_slice(&super::crc32c_of(&b).to_le_bytes());
        let destino = self.dir.join(FICHEIRO_CKPT);
        let tmp = self.dir.join("tree.ckpt.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&b)?;
        f.sync_all()?;
        heraclitus_core::ficheiros::substituir(&tmp, &destino)?;
        super::raw::sync_parent_dir(&destino)
    }
}

fn ler_ckpt(dir: &Path) -> V6Result<Option<(Lsn, u64, Hash)>> {
    let b = match heraclitus_core::mundo::fs::read(dir.join(FICHEIRO_CKPT)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if b.len() != 60 || b[..8] != MAGIC_CKPT {
        return Ok(None);
    }
    let (corpo, crc) = b.split_at(56);
    if super::crc32c_of(corpo).to_le_bytes() != crc {
        return Ok(None);
    }
    let u = |i: usize| u64::from_le_bytes(corpo[i..i + 8].try_into().unwrap_or_default());
    let mut raiz = [0u8; 32];
    raiz.copy_from_slice(&corpo[24..56]);
    Ok(Some((u(8), u(16), raiz)))
}

/// A folha de `lsn` numa árvore parada, sem a abrir nem corrigir. `None` se ela não
/// chega lá.
pub(super) fn folha_no_disco(dir: &Path, lsn: Lsn) -> V6Result<Option<Hash>> {
    let Some((base, folhas, _)) = ler_ckpt(dir)? else {
        return Ok(None);
    };
    let Some(m) = lsn.checked_sub(base).filter(|m| *m < folhas) else {
        return Ok(None);
    };
    let f = File::open(dir.join(FICHEIRO_NOS))?;
    let mut h = [0; 32];
    ler_em(&f, CABECALHO + nos_de(m) * 32, &mut h)?;
    Ok(Some(h))
}

#[cfg(unix)]
fn ler_em(f: &File, pos: u64, destino: &mut [u8]) -> std::io::Result<()> {
    #[allow(unused_imports)]
    use std::os::unix::fs::FileExt;
    f.read_exact_at(destino, pos)
}

#[cfg(windows)]
fn ler_em(f: &File, pos: u64, destino: &mut [u8]) -> std::io::Result<()> {
    #[allow(unused_imports)]
    use std::os::windows::fs::FileExt;
    let mut lido = 0;
    while lido < destino.len() {
        // Mexe no cursor do ficheiro; `descarregar` posiciona-se sempre antes.
        match f.seek_read(&mut destino[lido..], pos + lido as u64)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => lido += n,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use heraclitus_proof::arvore::{verificar_consistencia, verificar_inclusao};

    fn h(i: u64) -> Hash {
        *blake3::hash(&i.to_le_bytes()).as_bytes()
    }

    /// As definições da RFC 6962, secção 2.1, à letra. São o oráculo.
    fn mth(d: &[Hash]) -> Hash {
        match d.len() {
            0 => raiz_vazia(),
            1 => d[0],
            n => {
                let k = divisao(n as u64) as usize;
                no(&mth(&d[..k]), &mth(&d[k..]))
            }
        }
    }
    fn path(m: usize, d: &[Hash]) -> Vec<Hash> {
        if d.len() == 1 {
            return vec![];
        }
        let k = divisao(d.len() as u64) as usize;
        let (mut p, irmao) = if m < k {
            (path(m, &d[..k]), mth(&d[k..]))
        } else {
            (path(m - k, &d[k..]), mth(&d[..k]))
        };
        p.push(irmao);
        p
    }
    fn subproof(m: usize, d: &[Hash], b: bool) -> Vec<Hash> {
        if m == d.len() {
            return if b { vec![] } else { vec![mth(d)] };
        }
        let k = divisao(d.len() as u64) as usize;
        let (mut p, irmao) = if m <= k {
            (subproof(m, &d[..k], b), mth(&d[k..]))
        } else {
            (subproof(m - k, &d[k..], false), mth(&d[..k]))
        };
        p.push(irmao);
        p
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Os vectores do Certificate Transparency para as oito folhas de
    /// referência: a nossa árvore é a mesma que toda a gente calcula.
    #[test]
    fn vectores_conhecidos_da_rfc6962() {
        let dados: [&[u8]; 8] = [
            &[],
            &[0x00],
            &[0x10],
            &[0x20, 0x21],
            &[0x30, 0x31],
            &[0x40, 0x41, 0x42, 0x43],
            &[0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
            &[
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
                0x6e, 0x6f,
            ],
        ];
        let raizes = [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
        ];
        let folhas: Vec<Hash> = dados.iter().map(|d| folha(d)).collect();
        for (n, raiz) in raizes.iter().enumerate() {
            assert_eq!(hex(&mth(&folhas[..n])), *raiz, "n = {n}");
        }
    }

    #[test]
    fn igual_as_definicoes_da_rfc_e_as_provas_fecham() {
        const N: u64 = 70;
        let dir = tempfile::tempdir().unwrap();
        let mut a = Arvore::abrir(dir.path(), 5, 5, [1; 16]).unwrap();
        let folhas: Vec<Hash> = (0..N).map(|i| folha(&h(i))).collect();
        for i in 0..N {
            a.acrescentar(5 + i, &h(i));
            // Metade dos nós no ficheiro, metade em memória.
            if i == N / 2 {
                a.descarregar().unwrap();
            }
        }
        for n in 0..=N as usize {
            let raiz = a.raiz(n as u64).unwrap();
            assert_eq!(raiz, mth(&folhas[..n]));
            for m in 0..n {
                let p = a.inclusao(m as u64, n as u64).unwrap();
                assert_eq!(p, path(m, &folhas[..n]), "inclusão {m}/{n}");
                let (m, n) = (m as u64, n as u64);
                assert!(verificar_inclusao(&h(m), m, n, &p, &raiz));
                assert!(!verificar_inclusao(&h(m + 1), m, n, &p, &raiz));
                assert!(n == 1 || !verificar_inclusao(&h(m), (m + 1) % n, n, &p, &raiz));
                let mut maior = p.clone();
                maior.push(h(9));
                assert!(!verificar_inclusao(&h(m), m, n, &maior, &raiz));
                if let Some((_, curto)) = p.split_last() {
                    assert!(!verificar_inclusao(&h(m), m, n, curto, &raiz));
                }
            }
            for m in 1..=n {
                let p = a.consistencia(m as u64, n as u64).unwrap();
                assert_eq!(p, subproof(m, &folhas[..n], true), "consistência {m}/{n}");
                let antiga = mth(&folhas[..m]);
                let (m, n) = (m as u64, n as u64);
                assert!(verificar_consistencia(m, n, &antiga, &raiz, &p));
                assert!(!verificar_consistencia(m, n, &h(1), &raiz, &p));
                assert!(!verificar_consistencia(m, n, &antiga, &h(1), &p));
                for i in 0..p.len() {
                    let mut torta = p.clone();
                    torta[i][0] ^= 1;
                    assert!(!verificar_consistencia(m, n, &antiga, &raiz, &torta));
                }
            }
        }
        assert!(a.inclusao(0, N + 1).is_err() && a.inclusao(3, 3).is_err());
        assert!(a.consistencia(4, 3).is_err());
        assert!(a.confere(5, &h(0)).unwrap() && !a.confere(5, &h(1)).unwrap());
        assert!(!a.confere(4, &h(0)).unwrap() && !a.confere(5 + N, &h(0)).unwrap());
    }

    #[test]
    fn retoma_recua_e_desconfia() {
        let dir = tempfile::tempdir().unwrap();
        let abrir = |head| Arvore::abrir(dir.path(), 0, head, [1; 16]).unwrap();
        let mut a = abrir(0);
        (0..5000).for_each(|i| a.acrescentar(i, &h(i)));
        a.guardar().unwrap();
        let (r3000, r5000) = (a.raiz(3000).unwrap(), a.raiz(5000).unwrap());
        // Escritos depois do checkpoint não contam.
        (5000..9000).for_each(|i| a.acrescentar(i, &h(i)));
        a.descarregar().unwrap();
        drop(a);
        let mut a = abrir(9000);
        assert_eq!(a.proximo_lsn(), 5000);
        assert_eq!(a.raiz(5000).unwrap(), r5000);
        (5000..5007).for_each(|i| a.acrescentar(i, &h(i)));
        let r5007 = a.raiz(5007).unwrap();
        drop(a);
        // O log encolheu: a árvore vai com ele, e volta a crescer igual.
        let mut a = abrir(3000);
        assert_eq!((a.tamanho(), a.raiz(3000).unwrap()), (3000, r3000));
        (3000..5007).for_each(|i| a.acrescentar(i, &h(i)));
        assert_eq!(a.raiz(5007).unwrap(), r5007);
        a.guardar().unwrap();
        drop(a);
        // Um nó trocado: a raiz do checkpoint não fecha e recomeça-se.
        let p = dir.path().join(FICHEIRO_NOS);
        let mut b = std::fs::read(&p).unwrap();
        // O último pico; é lido no arranque.
        let n = b.len();
        b[n - 1] ^= 1;
        std::fs::write(&p, &b).unwrap();
        assert_eq!(abrir(5007).tamanho(), 0);
        // Outra base: não se aproveita.
        let mut a = abrir(0);
        a.acrescentar(0, &h(0));
        a.guardar().unwrap();
        drop(a);
        assert_eq!(
            Arvore::abrir(dir.path(), 0, 1, [2; 16]).unwrap().tamanho(),
            0
        );
    }

    #[test]
    fn lsn_fora_de_ordem_para_a_arvore_e_nao_entra_em_panico() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = Arvore::abrir(dir.path(), 0, 0, [1; 16]).unwrap();
        a.acrescentar(0, &h(0));
        a.acrescentar(2, &h(2));
        assert!(a.estado().unwrap_err().to_string().contains("LSN 1"));
        assert!(a.guardar().is_err());
        drop(a);
        assert_eq!(
            Arvore::abrir(dir.path(), 0, 9, [1; 16]).unwrap().tamanho(),
            0
        );
    }
}
