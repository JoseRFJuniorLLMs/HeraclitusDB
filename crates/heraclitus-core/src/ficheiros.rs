//! Operações de ficheiros que não se comportam igual em todos os sistemas.

use std::io;
use std::path::Path;

/// `rename`, com paciência em Windows.
///
/// Lá, mudar o nome a um ficheiro, ou pô-lo no lugar de outro, falha enquanto um
/// antivírus, o indexador ou um leitor nosso o tiver aberto. Dura uns
/// milissegundos, e sem insistir chegava para o log deixar de aceitar gravações.
pub fn substituir(de: impl AsRef<Path>, para: impl AsRef<Path>) -> io::Result<()> {
    let (de, para) = (de.as_ref(), para.as_ref());
    #[cfg(windows)]
    for espera in [1, 2, 5, 10, 20, 50, 100, 200, 400, 800] {
        match std::fs::rename(de, para) {
            // ACCESS_DENIED, SHARING_VIOLATION, LOCK_VIOLATION
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(espera));
            }
            r => return r,
        }
    }
    std::fs::rename(de, para)
}
