//! `VerkomVPN-Service.exe` — servico do Windows (LocalSystem) que inicia o
//! OpenConnect por conta do app, que roda como usuario comum.
//!
//! Equivalente a `windows/service.py` (RUST-PORT 3.3): o app pede a conexao
//! por um named pipe (`\\.\pipe\VerkomVPN`); o servico valida os 4 valores
//! (host, porta, usuario, certificado), monta sempre o MESMO comando e roda
//! o OpenConnect, repassando saida e senha/token. O nucleo testavel
//! (protocolo, uma conexao por vez, logout/kill) vive em
//! `verkomvpn_core::servicecore`/`protocol`; aqui fica o Win32.
//!
//! Linha de comando (o instalador usa):
//!     VerkomVPN-Service.exe --install     registra (inicio automatico) e inicia
//!     VerkomVPN-Service.exe --stop        para (antes de atualizar)
//!     VerkomVPN-Service.exe --uninstall   para e remove
//!     VerkomVPN-Service.exe --selftest    usado pelo CI
//!     VerkomVPN-Service.exe               (sem args) roda como servico

mod args;
// no Windows, o corpo do servico usa o log e o pipe; no Linux, so' a
// logica pura do pipe (SDDL, codigos EOF) e testada
#[cfg_attr(not(windows), allow(dead_code))]
mod log;
#[cfg_attr(not(windows), allow(dead_code))]
mod pipe;
#[cfg_attr(not(windows), allow(dead_code))]
mod runner;
// o corpo do servico (3c) so' existe no Windows
#[cfg(windows)]
mod scm;
#[cfg(windows)]
#[allow(dead_code)] // 3c-2b liga o main aqui
mod server;

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match args::parse(&argv) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("VerkomVPN-Service: {e}");
            std::process::exit(2);
        }
    };
    #[cfg(windows)]
    match cmd {
        args::Command::Install => match scm::install() {
            Ok(()) => {
                // Python: print("Serviço VerkomVPN instalado e iniciado.")
                println!("Serviço VerkomVPN instalado e iniciado.");
            }
            Err(e) => {
                eprintln!("VerkomVPN-Service: erro ao instalar: {e}");
                std::process::exit(1);
            }
        },
        args::Command::Stop => match scm::stop(false) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("VerkomVPN-Service: erro ao parar: {e}");
                std::process::exit(1);
            }
        },
        args::Command::Uninstall => match scm::stop(true) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("VerkomVPN-Service: erro ao desinstalar: {e}");
                std::process::exit(1);
            }
        },
        // 3c-2b: selftest e o proprio servico
        _ => {
            eprintln!("VerkomVPN-Service: corpo do servico ainda nao portado");
            std::process::exit(3);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
        eprintln!("VerkomVPN-Service existe só no Windows (serviço LocalSystem).");
        std::process::exit(2);
    }
}
