//! Instancia unica: segundo `verkomvpn` aberto => a primeira mostra a
//! janela (mesmo comportamento do Python, que usa um socket de usuario).
//!
//! Socket unix por usuario (`XDG_RUNTIME_DIR` ou /tmp como ultima
//! opcao): quem ja' esta' rodando aceita a conexao; o recem-chegado
//! constata e sai sem duplicar sessao/pty/bandeja.

use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Onde o socket fica: `XDG_RUNTIME_DIR/verkomvpn-<uid>.sock` (ou em
/// `/tmp`, quando a variavel nao existe — nunca um caminho relativo).
pub fn socket_path() -> PathBuf {
    let base = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(v) if Path::new(&v).is_absolute() => PathBuf::from(v),
        _ => std::env::temp_dir(),
    };
    let uid = nix::unistd::getuid().as_raw();
    base.join(format!("verkomvpn-{uid}.sock"))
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

/// Cabos do acceptor: `stop` encerra a thread (testes; no app ela morre
/// com o processo — o `Drop` e' propositalmente inerte, para o app
/// nunca perder o acceptor ao descartar o handle).
/// `#[allow(dead_code)]`: so' os testes usam `stop` por ora (o app nunca
/// o descarta — o acceptor mora ate' o fim do processo).
#[allow(dead_code)]
pub struct Acceptor {
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Acceptor {
    /// Sinaliza e espera a thread sair (granularidade ~20 ms).
    #[allow(dead_code)]
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

/// Vira dono do socket: aceita conexoes e chama `on_second` em cada uma
/// (thread propria, poll nao-bloqueante; o callback so' pode postar
/// mensagem no loop, nunca bloquear). `Err` = caminho ainda ocupado por
/// outra instancia que ganhou a disputa.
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

/// Garante a instancia unica: ja' tem um rodando => sai de uma vez
/// (antes de janela, bandeja ou chaveiro). O acceptor fica vivo ate' o
/// fim do processo (handle descartado de proposito: `Drop` e' inerte).
pub fn acquire(loop_: std::sync::Arc<crate::loop_::Loop>) {
    let path = socket_path();
    if is_running(&path) {
        std::process::exit(0);
    }
    // disputa de arranque: quem nao conseguiu o socket pergunta de novo
    let second = move || loop_.post_message(crate::state::Message::TrayShow);
    if listen(&path, second).is_err() && is_running(&path) {
        std::process::exit(0);
    }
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
