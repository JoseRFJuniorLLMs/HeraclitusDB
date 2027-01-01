//! A trava do directório entre PROCESSOS, com o binário real do servidor: a
//! prova que interessa é a do sistema operativo, não a de dois objectos no
//! mesmo processo.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn porta() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Servidor {
    processo: Child,
    rest: u16,
}

impl Drop for Servidor {
    fn drop(&mut self) {
        let _ = self.processo.kill();
        let _ = self.processo.wait();
    }
}

fn arrancar(dados: &Path) -> Servidor {
    let rest = porta();
    let processo = Command::new(env!("CARGO_BIN_EXE_heraclitus-server"))
        .env("HERACLITUS_DATA_DIR", dados)
        .env("HERACLITUS_GRPC_ADDR", format!("127.0.0.1:{}", porta()))
        .env("HERACLITUS_REST_ADDR", format!("127.0.0.1:{rest}"))
        .env(
            "HERACLITUS_AGENT_CONSOLE_ADDR",
            format!("127.0.0.1:{}", porta()),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Servidor { processo, rest }
}

fn esperar_de_pe(s: &mut Servidor) {
    let limite = Instant::now() + Duration::from_secs(60);
    while TcpStream::connect(("127.0.0.1", s.rest)).is_err() {
        assert!(s.processo.try_wait().unwrap().is_none(), "saiu ao arrancar");
        assert!(Instant::now() < limite, "não arrancou a tempo");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn o_segundo_servidor_e_recusado_e_a_morte_do_primeiro_liberta_o_directorio() {
    let dados = tempfile::tempdir().unwrap();
    let mut primeiro = arrancar(dados.path());
    esperar_de_pe(&mut primeiro);

    let mut segundo = arrancar(dados.path());
    let limite = Instant::now() + Duration::from_secs(30);
    let estado = loop {
        if let Some(estado) = segundo.processo.try_wait().unwrap() {
            break estado;
        }
        assert!(
            Instant::now() < limite,
            "o segundo servidor ficou de pé no mesmo directório"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!estado.success());
    let mut erro = String::new();
    segundo
        .processo
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut erro)
        .unwrap();
    assert!(erro.contains("já está aberto por outro processo"), "{erro}");

    // Morte súbita (SIGKILL / TerminateProcess), sem encerramento limpo.
    primeiro.processo.kill().unwrap();
    primeiro.processo.wait().unwrap();
    let mut terceiro = arrancar(dados.path());
    esperar_de_pe(&mut terceiro);
}
