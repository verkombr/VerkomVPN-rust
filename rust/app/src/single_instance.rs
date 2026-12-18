//! Instancia unica: segundo `verkomvpn` aberto => a primeira mostra a
//! janela (mesmo comportamento do Python).
//!
//! - **Linux**: socket unix por usuario (`XDG_RUNTIME_DIR` ou /tmp como
//!   ultima opcao): quem ja' esta' rodando aceita a conexao; o
//!   recem-chegado constata e sai sem duplicar sessao/pty/bandeja.
//! - **Windows** (Python `QLocalServer` com `VerkomVPN-{user}`): named
//!   pipe `\\.\pipe\VerkomVPN-<user>` — o mesmo "ping" do socket
//!   unix: o servidor responde um byte e o recem-chegado le' esse
//!   byte para decidir se sai.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Handle Win32 trafegando para a thread do acceptor: o `HANDLE` do crate
/// `windows` nao e' `Send` — la dentro so' a thread usa e e' ela que fecha
/// (no app a thread morre com o processo; nos testes, `stop` chega antes).
#[cfg(windows)]
#[derive(Clone, Copy)]
struct SendHandle(windows::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for SendHandle {}

#[cfg(windows)]
impl SendHandle {
    /// Acesso por metodo: a captura do closure (edicao 2021) pegaria so' o
    /// campo `0` (um `HANDLE`, nao `Send`) se usassemos `x.0` la dentro.
    fn get(&self) -> windows::Win32::Foundation::HANDLE {
        self.0
    }
}

/// Cabos do acceptor: `stop` encerra a thread (testes; no app ela morre
/// com o processo — o `Drop` e' propositalmente inerte, para o app
/// nunca perder o acceptor ao descartar o handle).
/// `#[allow(dead_code)]`: so' os testes usam `stop` por ora (o app nunca
/// o descarta — o acceptor mora ate' o fim do processo).
#[allow(dead_code)]
pub struct Acceptor {
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Windows: evento que desperta o connect pendente do acceptor.
    #[cfg(windows)]
    stop_event: Option<SendHandle>,
}

impl Acceptor {
    /// Sinaliza e espera a thread sair (granularidade ~20 ms).
    #[allow(dead_code)]
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        if let Some(ev) = self.stop_event {
            unsafe {
                let _ = windows::Win32::System::Threading::SetEvent(ev.0);
            }
        }
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

/// Garante a instancia unica: ja' tem um rodando => sai de uma vez
/// (antes de janela, bandeja ou chaveiro). O acceptor fica vivo ate' o
/// fim do processo (handle descartado de proposito: `Drop` e' inerte).
pub fn acquire(loop_: std::sync::Arc<crate::loop_::Loop>) {
    // disputa de arranque: quem nao conseguiu o socket pergunta de novo
    let second = move || loop_.post_message(crate::state::Message::TrayShow);
    #[cfg(not(windows))]
    {
        let path = unix::socket_path();
        if unix::is_running(&path) {
            std::process::exit(0);
        }
        if unix::listen(&path, second).is_err() && unix::is_running(&path) {
            std::process::exit(0);
        }
    }
    #[cfg(windows)]
    {
        let name = pipe::pipe_name();
        if pipe::is_running(&name) {
            std::process::exit(0);
        }
        if pipe::listen(&name, second).is_err() && pipe::is_running(&name) {
            std::process::exit(0);
        }
    }
}

#[cfg(not(windows))]
mod unix {
    use super::Acceptor;
    use std::io::{Read, Write};
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// Onde o socket fica: `XDG_RUNTIME_DIR/verkomvpn-<uid>.sock` (ou em
    /// `/tmp`, quando a variavel nao existe — nunca um caminho relativo).
    pub fn socket_path() -> PathBuf {
        let base = match std::env::var("XDG_RUNTIME_DIR") {
            Ok(v) if Path::new(&v).is_absolute() => PathBuf::from(v),
            _ => std::env::temp_dir(),
        };
        let uid = nix::unistd::getuid().as_raw();
        let prefix = if cfg!(feature = "teste") {
            "verkomvpn-rust-teste"
        } else {
            "verkomvpn"
        };
        base.join(format!("{prefix}-{uid}.sock"))
    }

    /// Ja' existe uma instancia rodando? (connect num socket com listener
    /// responde; arquivo de execucao morta da ECONNREFUSED => false).
    pub fn is_running(path: &Path) -> bool {
        let mut stream = match UnixStream::connect(path) {
            Ok(s) => s,
            Err(_) => return false,
        };
        let mut b = [0u8; 1];
        stream.read(&mut b).is_ok()
    }

    /// Vira dono do socket: aceita conexoes e chama `on_second` em cada
    /// uma (thread propria, poll nao-bloqueante; o callback so' pode
    /// postar mensagem no loop, nunca bloquear). `Err` = caminho ainda
    /// ocupado por outra instancia que ganhou a disputa.
    pub fn listen(path: &Path, on_second: impl Fn() + Send + 'static) -> std::io::Result<Acceptor> {
        if std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.file_type().is_socket())
            .is_some()
        {
            let _ = std::fs::remove_file(path); // socket antigo de execucao morta
        }
        let listener = UnixListener::bind(path)?;
        // 0600: so' o dono conversa (mesmo criterio dos arquivos de config)
        let _ = nix::sys::stat::fchmod(
            &listener,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        );
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name("verkomvpn-single-instance".into())
            .spawn(move || {
                loop {
                    if stop2.load(Ordering::SeqCst) {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            // responde o "ping" (o is_running le' esse byte)
                            let _ = s.write_all(&[1]);
                            on_second();
                        }
                        // WouldBlock = ninguem chamou ainda (o normal)
                        Err(_) => {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                    }
                }
            })?;
        Ok(Acceptor {
            stop,
            thread: Mutex::new(Some(thread)),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Duration;

        #[test]
        fn is_running_false_without_listener() {
            let tmp = tempfile::tempdir().unwrap();
            assert!(!is_running(&tmp.path().join("x.sock")));
        }

        #[test]
        fn stale_socket_file_is_not_running() {
            // arquivo de execucao anterior (sem listener): connect falha
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("x.sock");
            std::fs::write(&path, b"").unwrap();
            assert!(!is_running(&path));
        }

        #[test]
        fn listen_notifies_second_instance() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("x.sock");
            let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let h = hits.clone();
            let acc = listen(&path, move || {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .unwrap();

            assert!(is_running(&path));
            // esse is_running ja' e' um ping (toda conexao notifica):
            // espera esse 1o hit antes de medir
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while hits.load(std::sync::atomic::Ordering::SeqCst) == 0
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let base = hits.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(base, 1);

            let mut c = UnixStream::connect(&path).unwrap();
            let mut b = [0u8; 1];
            let _ = c.read(&mut b); // o listener responde um byte
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while hits.load(std::sync::atomic::Ordering::SeqCst) <= base
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), base + 1);

            acc.stop(); // senao a thread do acceptor segura a saida dos testes
        }

        #[test]
        fn socket_path_is_per_user_and_absolute() {
            let p = socket_path();
            assert!(p.is_absolute());
            assert!(p
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("verkomvpn-"));
        }
    }
}

#[cfg(windows)]
mod pipe {
    //! Python `QLocalServer(_single_instance_name())`: no Windows a QLocal*
    //! e' um named pipe por usuario — `VerkomVPN-{user}`. Reusa do servico
    //! (3.3) o connect sobrenotificado com evento de parada
    //! (`wait_client`) e a liberacao da instancia (`disconnect_client`).

    use std::io;

    use verkomvpn_service::pipe::{disconnect_client, wait_client, ERROR_IO_PENDING};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, FALSE, HANDLE, TRUE, WAIT_OBJECT_0};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        CreateNamedPipeW, NAMED_PIPE_MODE, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObjectEx, INFINITE};
    use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

    // a crate `windows` 0.58 nao expoe GENERIC_* (mesmo do modulo do servico)
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;

    /// Erros do crate `windows` chegam como HRESULT `0x8007xxxx`; os 16
    /// bits baixos sao o codigo Win32.
    fn win32_code(e: &windows::core::Error) -> u32 {
        e.code().0 as u32 & 0xffff
    }

    fn io_err(e: &windows::core::Error) -> io::Error {
        io::Error::other(e.to_string())
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Python `f"VerkomVPN-{getpass.getuser()}"`.
    pub fn pipe_name() -> String {
        let user = std::env::var("USERNAME")
            .ok()
            .filter(|u| !u.is_empty())
            .unwrap_or_default();
        if cfg!(feature = "teste") {
            format!("VerkomVPN-Rust-Teste-{user}")
        } else {
            format!("VerkomVPN-{user}")
        }
    }

    /// Ja' existe uma instancia rodando? (connecta e le' o byte que o
    /// servidor responde; sem pipe, `CreateFileW` falha => false).
    pub fn is_running(name: &str) -> bool {
        let nome = to_wide(&format!(r"\\.\pipe\{}", name));
        let file = match unsafe {
            CreateFileW(
                PCWSTR::from_raw(nome.as_ptr()),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            )
        } {
            Ok(f) => f,
            Err(_) => return false,
        };
        let mut b = [0u8; 1];
        let ok = unsafe { ReadFile(file, Some(&mut b), None, None) }.is_ok();
        unsafe {
            let _ = CloseHandle(file);
        }
        ok
    }

    /// Escreve o byte de resposta ao cliente (sobrenotificado: o handle
    /// nasceu com `FILE_FLAG_OVERLAPPED`, como o pipe do servico). Se o
    /// cliente ja' foi embora, a escrita falha — nao importa: quem le' o
    /// byte ja' saiu.
    fn write_byte(h: HANDLE, b: u8) {
        let ev = match unsafe { CreateEventW(None, TRUE, FALSE, None) } {
            Ok(e) => e,
            Err(_) => return,
        };
        let mut ov = OVERLAPPED {
            hEvent: ev,
            ..Default::default()
        };
        let pendente = matches!(
            unsafe { WriteFile(h, Some(&[b]), None, Some(&mut ov)) },
            Err(e) if win32_code(&e) == ERROR_IO_PENDING
        );
        if !pendente {
            unsafe {
                let _ = CloseHandle(ev);
            }
            return;
        }
        let mut n = 0u32;
        if unsafe { WaitForSingleObjectEx(ev, INFINITE, FALSE) } == WAIT_OBJECT_0 {
            let _ = unsafe { GetOverlappedResult(h, &ov, &mut n, FALSE) };
        }
        unsafe {
            let _ = CloseHandle(ev);
        }
    }

    /// Vira dono do pipe: em cada conexao, responde um byte e chama
    /// `on_second` (o callback so' pode postar mensagem no loop, nunca
    /// bloquear). `Err` = pipe ainda ocupado por outra instancia que
    /// ganhou a disputa.
    pub fn listen(
        name: &str,
        on_second: impl Fn() + Send + 'static,
    ) -> io::Result<super::Acceptor> {
        let nome = to_wide(&format!(r"\\.\pipe\{}", name));
        let h = unsafe {
            CreateNamedPipeW(
                PCWSTR::from_raw(nome.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(
                    PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0 | FILE_FLAG_FIRST_PIPE_INSTANCE.0,
                ),
                NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0),
                1,
                0,
                0,
                0,
                None,
            )
        };
        if h.is_invalid() {
            return Err(io::Error::last_os_error());
        }
        let stop_event =
            unsafe { CreateEventW(None, FALSE, FALSE, None) }.map_err(|e| io_err(&e))?;
        let pipe = super::SendHandle(h);
        let ev = super::SendHandle(stop_event);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread = std::thread::Builder::new()
            .name("verkomvpn-single-instance".into())
            .spawn(move || {
                // false = parando (o stop_event foi setado em stop)
                while let Ok(true) = wait_client(pipe.get(), ev.get()) {
                    // responde o "ping" (o is_running le' esse byte)
                    write_byte(pipe.get(), 1);
                    disconnect_client(pipe.get());
                    on_second();
                }
                unsafe {
                    let _ = CloseHandle(pipe.get());
                    let _ = CloseHandle(ev.get());
                }
            })
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(super::Acceptor {
            stop,
            thread: std::sync::Mutex::new(Some(thread)),
            stop_event: Some(super::SendHandle(stop_event)),
        })
    }
}
