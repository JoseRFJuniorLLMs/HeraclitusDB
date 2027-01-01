//! Operações de ficheiros que não se comportam igual em todos os sistemas.

use std::io;
use std::path::Path;

/// `rename`, com paciência em Windows.
///
/// Lá, mudar o nome a um ficheiro, ou pô-lo no lugar de outro, falha enquanto um
/// antivírus, o indexador ou um leitor nosso o tiver aberto. Dura uns
/// milissegundos, e sem insistir chegava para o log deixar de aceitar gravações.
pub fn substituir(de: impl AsRef<Path>, para: impl AsRef<Path>) -> io::Result<()> {
    insistir(|| crate::mundo::fs::rename(&de, &para))
}

/// Faz `f`, e em Windows insiste enquanto o ficheiro estiver preso por outro
/// programa. Um ficheiro apagado que alguém ainda tem aberto também conta: lá,
/// abri-lo dá «acesso negado» até o último o fechar.
pub fn insistir<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    #[cfg(windows)]
    for espera in [1, 2, 5, 10, 20, 50, 100, 200, 400, 800] {
        match f() {
            // ACCESS_DENIED, SHARING_VIOLATION, LOCK_VIOLATION
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(espera));
            }
            r => return r,
        }
    }
    f()
}

/// Torna duráveis os nomes que uma pasta tem: ficheiros criados, apagados ou com
/// outro nome. Em Windows não se faz (não se abre uma pasta como ficheiro, e o
/// NTFS trata disso no diário dele).
pub fn sincronizar_pasta(pasta: &Path) -> io::Result<()> {
    #[cfg(unix)]
    crate::mundo::fs::File::open(pasta)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = pasta;
    Ok(())
}

/// `create_dir_all` que sobrevive a um corte de energia.
///
/// Uma pasta nova só existe de certeza depois de a pasta de cima ser
/// sincronizada. Sem isso, um corte logo a seguir à primeira gravação podia levar
/// a base inteira, com registos que já tinham sido confirmados: os ficheiros
/// estavam no disco, e o caminho até eles não.
pub fn criar_pastas(pasta: impl AsRef<Path>) -> io::Result<()> {
    use crate::mundo::fs::Caminho as _;
    let pasta = pasta.as_ref();
    let novas: Vec<&Path> = pasta
        .ancestors()
        .take_while(|p| !p.as_os_str().is_empty() && !p.existe())
        .collect();
    crate::mundo::fs::create_dir_all(pasta)?;
    // A própria também, se já cá estava: quem a criou pode ter morrido antes.
    for p in novas.into_iter().chain([pasta]) {
        let de_cima = match p.parent() {
            Some(c) if c.as_os_str().is_empty() => Path::new("."),
            Some(c) => c,
            None => continue,
        };
        match sincronizar_pasta(de_cima) {
            // Uma pasta de cima que não é nossa pode não se deixar abrir.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
            r => r?,
        }
    }
    Ok(())
}

/// Troca o conteúdo de `destino` por `corpo`: quem abrir o ficheiro, mesmo depois
/// de uma queda, encontra o antigo ou o novo, inteiros.
pub fn trocar(destino: &Path, corpo: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut nome = destino.file_name().unwrap_or_default().to_os_string();
    nome.push(".tmp");
    let tmp = destino.with_file_name(nome);
    let mut f = crate::mundo::fs::File::create(&tmp)?;
    f.write_all(corpo)?;
    f.sync_all()?;
    drop(f);
    substituir(&tmp, destino)?;
    let pasta = destino.parent().filter(|p| !p.as_os_str().is_empty());
    sincronizar_pasta(pasta.unwrap_or(Path::new(".")))
}
