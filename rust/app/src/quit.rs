//! Encerrar o processo de verdade ("Sair").
//!
//! Antes o "Sair" dependia do runtime do iced terminar sozinho; no Windows
//! o processo ficava vivo (sem bandeja e sem janela) e abrir o app de novo
//! so' cutucava esse processo. Agora o app sai com `process::exit` e um
//! vigia mata o processo se a saida travar (driver de video, thread presa).

#[cfg(not(windows))]
use std::time::Duration;

/// Sai do processo. Config e senhas ja' foram gravadas quando mudaram,
/// entao nao ha' nada a "salvar na saida".
///
/// - Windows: `TerminateProcess` direto. O `ExitProcess` (do
///   `process::exit`) mata as outras threads ANTES de descarregar as DLLs;
///   se a descarga travar (driver de video), nem um vigia sobraria.
/// - Linux: `process::exit`, com um vigia que mata o processo em 3 s.
#[cfg(windows)]
pub fn now() -> ! {
    force();
    std::process::exit(0)
}

/// Sai do processo; se em 3 s ainda estiver vivo, mata sem cerimonia.
#[cfg(not(windows))]
pub fn now() -> ! {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(3));
        force();
    });
    std::process::exit(0)
}

#[cfg(windows)]
fn force() {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
    // SAFETY: encerra o proprio processo (pseudo-handle, nao precisa fechar)
    unsafe {
        TerminateProcess(GetCurrentProcess(), 0);
    }
}

#[cfg(not(windows))]
fn force() {
    use nix::sys::signal::{kill, Signal};
    let _ = kill(nix::unistd::getpid(), Signal::SIGKILL);
}
