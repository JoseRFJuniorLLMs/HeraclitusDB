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

/// Troca o conteúdo de `destino` por `corpo`: quem abrir o ficheiro, mesmo depois
/// de uma queda, encontra o antigo ou o novo, inteiros.
pub fn trocar(destino: &Path, corpo: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut nome = destino.file_name().unwrap_or_default().to_os_string();
    nome.push(".tmp");
    let tmp = destino.with_file_name(nome);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(corpo)?;
    f.sync_all()?;
    drop(f);
    substituir(&tmp, destino)?;
    #[cfg(unix)]
    {
        let pasta = destino.parent().filter(|p| !p.as_os_str().is_empty());
        std::fs::File::open(pasta.unwrap_or(Path::new(".")))?.sync_all()?;
    }
    Ok(())
}
