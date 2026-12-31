//! O que o banco pede à máquina onde corre: disco, relógio e acaso.
//!
//! Numa compilação normal este módulo não acrescenta nada: [`fs`] é o `std::fs`,
//! [`relogio`] é o `std::time` e [`acaso`] manda quem pede usar o gerador do
//! sistema. Com a feature `simulacao`, usada só pelo `heraclitus-sim`, os mesmos
//! nomes passam a poder apontar para uma máquina inventada, em memória, que
//! obedece a uma semente: a mesma semente dá sempre as mesmas falhas, na mesma
//! ordem.
//!
//! O código de produção que o simulador exercita é este mesmo código, e não uma
//! cópia: por isso é aqui, e não por cima do `V6Log`, que a troca se faz.
//!
//! **Quem escreve código novo no núcleo** usa `mundo::fs` em vez de `std::fs`,
//! `mundo::relogio` em vez de `SystemTime::now()`/`Instant::now()`, e
//! [`fs::Caminho`] em vez de `Path::exists()`. O que não passar por aqui fica
//! fora do alcance do simulador.

pub mod acaso;
pub mod relogio;

#[cfg(feature = "simulacao")]
pub mod disco;
#[cfg(feature = "simulacao")]
pub mod fs;

/// `std::fs`, sem mais nada.
#[cfg(not(feature = "simulacao"))]
pub mod fs {
    pub use std::fs::*;
    use std::path::Path;

    /// O ficheiro do sistema por trás deste: aqui, sempre ele próprio.
    #[inline(always)]
    pub fn de_verdade(f: &File) -> Option<&File> {
        Some(f)
    }

    /// As perguntas de [`Path`] que vão ao disco.
    pub trait Caminho {
        fn existe(&self) -> bool;
        fn e_pasta(&self) -> bool;
        fn e_ficheiro(&self) -> bool;
    }

    impl Caminho for Path {
        #[inline]
        fn existe(&self) -> bool {
            self.exists()
        }
        #[inline]
        fn e_pasta(&self) -> bool {
            self.is_dir()
        }
        #[inline]
        fn e_ficheiro(&self) -> bool {
            self.is_file()
        }
    }
}

/// `true` se este fio está dentro de uma máquina simulada. Quem lança fios de
/// fundo não os lança nesse caso: o simulador chama o trabalho deles à mão, na
/// ordem que a semente manda.
#[cfg(not(feature = "simulacao"))]
#[inline(always)]
pub const fn simulado() -> bool {
    false
}

#[cfg(feature = "simulacao")]
pub use dentro::{entrar, simulado, Dentro, Maquina};

#[cfg(feature = "simulacao")]
mod dentro {
    use super::acaso::Acaso;
    use super::relogio::Relogio;
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    /// O relógio e o acaso de uma máquina simulada. O disco dela não está aqui:
    /// reconhece-se pelo caminho ([`super::disco::Disco::raiz`]).
    #[derive(Clone)]
    pub struct Maquina {
        pub relogio: Arc<Relogio>,
        pub acaso: Arc<Mutex<Acaso>>,
    }

    thread_local! {
        static ACTUAL: RefCell<Vec<Maquina>> = const { RefCell::new(Vec::new()) };
    }

    /// Enquanto este valor viver, o fio corre dentro da máquina.
    pub struct Dentro(std::marker::PhantomData<*const ()>);

    pub fn entrar(m: &Maquina) -> Dentro {
        ACTUAL.with(|a| a.borrow_mut().push(m.clone()));
        Dentro(std::marker::PhantomData)
    }

    impl Drop for Dentro {
        fn drop(&mut self) {
            ACTUAL.with(|a| a.borrow_mut().pop());
        }
    }

    pub fn simulado() -> bool {
        ACTUAL.with(|a| !a.borrow().is_empty())
    }

    pub(super) fn actual<R>(f: impl FnOnce(&Maquina) -> R) -> Option<R> {
        ACTUAL.with(|a| a.borrow().last().map(f))
    }
}
