//! Como o tunel e iniciado com privilegios (port de `linux/backend.py`).
//!
//! Instalado pelo .deb: `pkexec` + `verkomvpn-helper`. O helper aceita so
//! motor, host, porta, usuario e certificado, e monta o comando do
//! OpenConnect (ou do openfortivpn) sempre igual. A regra do polkit libera
//! sem senha os membros do grupo `verkomvpn`.
//!
//! Rodando do codigo-fonte (sem o helper instalado): `sudo -n`, que exige uma
//! regra NOPASSWD para o binario do motor (modo de desenvolvimento).
//!
//! O cliente roda num pty: o Ctrl+C escrito no terminal vira SIGINT para o
//! processo (logout limpo), e o Ctrl+\\ entrega SIGQUIT ao helper, que
//! encerra o cliente. Isso funciona mesmo com o processo rodando como root.
//! O master do pty e fechado uma unica vez, no `Drop` do handle (na thread
//! principal); o reader so empresta o fd para ler.

use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nix::pty::openpty;
use nix::sys::termios::{tcgetattr, tcsetattr, LocalFlags, SetArg};

// TIOCSCTTY: torna o pty o terminal de controle do filho.
nix::ioctl_none_bad!(tiocsctty, 0x540E);

/// Helper root instalado pelo .deb (permanece em Python na fase 2).
pub const HELPER: &str = "/usr/lib/verkomvpn/verkomvpn-helper";
/// Binario do openfortivpn (motor opcional no Linux).
pub const OPENFORTIVPN: &str = "/usr/bin/openfortivpn";
/// Onde o openconnect pode estar (pacotes Debian/Ubuntu e builds manuais).
pub const OPENCONNECT_CANDIDATES: [&str; 2] = ["/usr/sbin/openconnect", "/usr/bin/openconnect"];

/// O helper instalado pelo .deb esta disponivel?
pub fn using_helper() -> bool {
    std::path::Path::new(HELPER).is_file()
}

/// O motor escolhido esta instalado?
#[allow(dead_code)] // usado pela tela (motor padrao) na próxima etapa
pub fn engine_installed(engine: &str) -> bool {
    if engine == verkomvpn_core::ENGINE_OPENCONNECT {
        OPENCONNECT_CANDIDATES
            .iter()
            .any(|p| std::path::Path::new(p).is_file())
    } else {
        std::path::Path::new(OPENFORTIVPN).is_file()
    }
}

/// Comando via helper (o certificado no formato de cada motor).
pub fn helper_argv(
    engine: &str,
    host: &str,
    port: u32,
    user: &str,
    cert_sha256: &str,
    cert_pin: &str,
    helper: &str,
) -> Vec<String> {
    let cert = if engine == verkomvpn_core::ENGINE_OPENCONNECT {
        cert_pin
    } else {
        cert_sha256
    };
    vec![
        "pkexec".to_string(),
        helper.to_string(),
        engine.to_string(),
        host.to_string(),
        port.to_string(),
        user.to_string(),
        cert.to_string(),
    ]
}

/// Comando no modo desenvolvimento (exige regra sudo NOPASSWD).
pub fn dev_argv(
    engine: &str,
    host: &str,
    port: u32,
    user: &str,
    cert_sha256: &str,
    cert_pin: &str,
) -> Vec<String> {
    let gw = format!("{host}:{port}");
    if engine == verkomvpn_core::ENGINE_OPENCONNECT {
        let exe = OPENCONNECT_CANDIDATES
            .iter()
            .find(|p| std::path::Path::new(p).is_file())
            .copied()
            .unwrap_or(OPENCONNECT_CANDIDATES[0]);
        vec![
            "sudo".to_string(),
            "-n".to_string(),
            exe.to_string(),
            "--protocol=fortinet".to_string(),
            gw,
            "--user".to_string(),
            user.to_string(),
            "--servercert".to_string(),
            cert_pin.to_string(),
            "--reconnect-timeout".to_string(),
            "30".to_string(),
        ]
    } else {
        vec![
            "sudo".to_string(),
            "-n".to_string(),
            OPENFORTIVPN.to_string(),
            gw,
            "-u".to_string(),
            user.to_string(),
            "--trusted-cert".to_string(),
            cert_sha256.to_string(),
            "--pppd-accept-remote".to_string(),
        ]
    }
}

/// Comando que inicia o tunel. O certificado vai no formato de cada motor.
pub fn build_command(
    engine: &str,
    host: &str,
    port: u32,
    user: &str,
    cert_sha256: &str,
    cert_pin: &str,
) -> Vec<String> {
    if using_helper() {
        helper_argv(engine, host, port, user, cert_sha256, cert_pin, HELPER)
    } else {
        dev_argv(engine, host, port, user, cert_sha256, cert_pin)
    }
}

/// Callbacks do reader (qualquer thread; a interface reposiciona).
type OutputFn = Box<dyn Fn(&str) + Send + 'static>;
type ExitFn = Box<dyn Fn(i64) + Send + 'static>;

/// O processo do cliente VPN + o lado master do pty (o handle dona do fd).
struct Proc {
    /// master do pty; `None` depois que o `Drop` o fecha.
    master: Mutex<Option<RawFd>>,
    /// O reader marca aqui quando o cliente termina: apos isso, escrever no
    /// master e descartado (evita tocar no fd depois do encerramento).
    closed: Arc<AtomicBool>,
}

impl Proc {
    fn write_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(ErrorKind::NotConnected, "terminal fechado"));
        }
        let fd = *self
            .master
            .lock()
            .unwrap()
            .as_ref()
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "terminal fechado"))?;
        // `closed` ainda e' falso => o Drop nao rodou => o fd e' valido.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        nix::unistd::write(fd, bytes)
            .map(|_| ())
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

impl Drop for Proc {
    /// Fecha o master uma unica vez, sempre na thread que solta o handle.
    fn drop(&mut self) {
        if let Some(fd) = self.master.lock().unwrap().take() {
            // o `OwnedFd` fecha o fd ao sair de escopo
            let _owned = unsafe { OwnedFd::from_raw_fd(fd) };
        }
    }
}

impl verkomvpn_core::session::TunnelHandle for Proc {
    fn write(&self, text: &str) -> io::Result<()> {
        self.write_bytes(text.as_bytes())
    }

    /// `force=false`: Ctrl+C (logout limpo). `force=true`: Ctrl+\\
    /// (o helper encerra o cliente, mesmo root).
    fn stop(&self, force: bool) {
        let byte = if force { 0x1c } else { 0x03 };
        let _ = self.write_bytes(&[byte]);
    }
}

/// Backend do Linux: pty + helper (pkexec) ou sudo em modo desenvolvimento.
#[derive(Default)]
pub struct Pty;

impl Pty {
    /// Mesmo caminho do `start`, mas roda um comando já pronto (teste/e2e:
    /// um cliente VPN falso), pulando `build_command` (helper/sudo).
    #[cfg(test)]
    pub fn start_cmd(
        &self,
        cmd: Vec<String>,
        on_output: impl Fn(&str) + Send + 'static,
        on_exit: impl Fn(i64) + Send + 'static,
    ) -> io::Result<Box<dyn verkomvpn_core::session::TunnelHandle>> {
        open_tunnel(&cmd, Box::new(on_output), Box::new(on_exit))
    }
}

impl verkomvpn_core::session::Backend for Pty {
    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        events: verkomvpn_core::session::SessionEvents,
        engine: &str,
        host: &str,
        port: u32,
        user: &str,
        cert_sha256: &str,
        cert_pin: Option<&str>,
    ) -> io::Result<Box<dyn verkomvpn_core::session::TunnelHandle>> {
        let cert_pin = cert_pin.unwrap_or(cert_sha256);
        let cmd = build_command(engine, host, port, user, cert_sha256, cert_pin);
        let ev = events.clone();
        open_tunnel(
            &cmd,
            Box::new(move |t| ev.on_output(t)),
            Box::new(move |c| events.on_exit(c)),
        )
    }
}

/// Abre o pty, sobe o comando no slave e devolve o handle (master + closed).
fn open_tunnel(
    cmd: &[String],
    on_output: OutputFn,
    on_exit: ExitFn,
) -> io::Result<Box<dyn verkomvpn_core::session::TunnelHandle>> {
    let pty = openpty(None, None).map_err(|e| io::Error::other(e.to_string()))?;
    // ECHO desligado: a senha nao volta para o log
    let mut t = tcgetattr(&pty.slave).map_err(|e| io::Error::other(e.to_string()))?;
    t.local_flags.remove(LocalFlags::ECHO);
    tcsetattr(&pty.slave, SetArg::TCSANOW, &t).map_err(|e| io::Error::other(e.to_string()))?;
    let slave = pty.slave.as_raw_fd();

    let child = unsafe {
        // `pre_exec` roda no filho antes do exec: nova sessao com o pty
        // como terminal de controle (mesmo com o processo rodando root).
        // `OwnedFd::from_raw_fd` + `forget`: o filho herda os fds 0/1/2,
        // que nao podem ser fechados por aqui.
        Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .pre_exec(move || {
                let _ = nix::unistd::setsid();
                let slave_owned = OwnedFd::from_raw_fd(slave);
                for target in 0..=2 {
                    let mut dst = OwnedFd::from_raw_fd(target);
                    let _ = nix::unistd::dup2(slave_owned.as_fd(), &mut dst);
                    std::mem::forget(dst);
                }
                std::mem::forget(slave_owned);
                let _ = tiocsctty(0);
                Ok(())
            })
            .spawn()?
    };

    // O handle assume o master: o `OwnedFd` e' "esquecido" (o fd segue
    // aberto, dono unico = o handle, que o fecha no `Drop`). So' o slave
    // e' fechado aqui — o filho tem o proprio.
    let master_owned = pty.master;
    let master = master_owned.as_raw_fd();
    std::mem::forget(master_owned);
    drop(pty.slave); // o filho tem o proprio
    let closed = Arc::new(AtomicBool::new(false));
    spawn_reader(master, closed.clone(), child, on_output, on_exit);
    Ok(Box::new(Proc {
        master: Mutex::new(Some(master)),
        closed,
    }))
}

/// Le o master ate o fim e reporta saida/exit pelos callbacks (de qualquer
/// thread; o loop da interface reposiciona). O fd nao e fechado aqui: o
/// `Drop` do handle e' o unico que fecha, para nao haver dois donos.
fn spawn_reader(
    master: RawFd,
    closed: Arc<AtomicBool>,
    mut child: Child,
    on_output: OutputFn,
    on_exit: ExitFn,
) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            // `BorrowedFd` nao fecha o fd ao sair do escopo
            let fd = unsafe { BorrowedFd::borrow_raw(master) };
            match nix::unistd::read(fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    on_output(&text);
                }
                Err(_) => break, // EIO quando o processo fecha o pty
            }
        }
        let code = match child.wait() {
            Ok(s) => s.code().map(i64::from).unwrap_or(1),
            Err(_) => 1,
        };
        closed.store(true, Ordering::SeqCst);
        on_exit(code);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use verkomvpn_core::{ENGINE_OPENCONNECT, ENGINE_OPENFORTIVPN};

    const SHA: &str = "2d00b989a21de1fa5bf8eff7a928656502f609220b10e00037888a15ba0a2bc7";
    const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn helper_gets_five_args_and_cert_per_engine() {
        let argv = helper_argv(
            ENGINE_OPENCONNECT,
            "vpn.exemplo.com",
            4443,
            "joao.silva",
            SHA,
            PIN,
            "/usr/lib/verkomvpn/verkomvpn-helper",
        );
        assert_eq!(
            argv,
            vec![
                "pkexec",
                "/usr/lib/verkomvpn/verkomvpn-helper",
                "openconnect",
                "vpn.exemplo.com",
                "4443",
                "joao.silva",
                PIN,
            ]
        );
        let argv = helper_argv(
            ENGINE_OPENFORTIVPN,
            "vpn.exemplo.com",
            4443,
            "joao.silva",
            SHA,
            PIN,
            "/usr/lib/verkomvpn/verkomvpn-helper",
        );
        assert_eq!(argv.last().unwrap(), SHA);
    }

    #[test]
    fn dev_openconnect_same_args_as_python() {
        let argv = dev_argv(
            ENGINE_OPENCONNECT,
            "vpn.exemplo.com",
            4443,
            "joao.silva",
            SHA,
            PIN,
        );
        let rest: Vec<&str> = argv.iter().skip(3).map(String::as_str).collect();
        assert_eq!(
            rest,
            vec![
                "--protocol=fortinet",
                "vpn.exemplo.com:4443",
                "--user",
                "joao.silva",
                "--servercert",
                PIN,
                "--reconnect-timeout",
                "30"
            ]
        );
        assert!(argv[2].starts_with("/usr/"), "{}", argv[2]);
        assert_eq!(&argv[0..2], ["sudo", "-n"]);
    }

    #[test]
    fn dev_openfortivpn_same_args_as_python() {
        let argv = dev_argv(
            ENGINE_OPENFORTIVPN,
            "vpn.exemplo.com",
            4443,
            "joao.silva",
            SHA,
            PIN,
        );
        assert_eq!(
            argv,
            vec![
                "sudo",
                "-n",
                OPENFORTIVPN,
                "vpn.exemplo.com:4443",
                "-u",
                "joao.silva",
                "--trusted-cert",
                SHA,
                "--pppd-accept-remote"
            ]
        );
    }
}

#[cfg(test)]
mod e2e {
    //! E2E do pty com um cliente VPN falso (equivalente do
    //! `tests/test_stop_flow.py` do Python: mesmo pty, mesmo "pare" por
    //! Ctrl+C/Ctrl+\; o helper em si permanece em Python, na fase 2).

    use super::*;
    use std::time::Duration;

    /// Cliente falso: pede a senha, grava a linha lida no arquivo e sai.
    const FAKE_LOGIN: &str = r#"
import sys
sys.stdout.write("Password: "); sys.stdout.flush()
line = sys.stdin.readline()
with open(sys.argv[1], "w") as f:
    f.write(line)
"#;

    /// Cliente falso: sai de 42 quando recebe SIGINT (Ctrl+C do terminal).
    const FAKE_CLEAN: &str = r#"
import signal, sys
signal.signal(signal.SIGINT, lambda *a: sys.exit(42))
sys.stdout.write("ready"); sys.stdout.flush()
sys.stdin.readline()
"#;

    /// Cliente falso preso: ignora SIGINT/SIGTERM (como um cliente VPN
    /// travado no token) e sai de 43 so com SIGQUIT (Ctrl+\\ do terminal).
    const FAKE_STUCK: &str = r#"
import signal, sys
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
signal.signal(signal.SIGQUIT, lambda *a: sys.exit(43))
sys.stdout.write("Code: "); sys.stdout.flush()
sys.stdin.readline()
"#;

    const FAKE_IMMEDIATE: &str = "import sys; sys.exit(0)\n";

    fn need_python() -> bool {
        match std::process::Command::new("python3")
            .arg("--version")
            .output()
        {
            Ok(_) => true,
            Err(e) => {
                eprintln!("e2e: python3 indisponivel, pulando ({e})");
                false
            }
        }
    }

    fn wait_for(rx: &std::sync::mpsc::Receiver<String>, needle: &str) -> Option<String> {
        let mut acc = String::new();
        let start = std::time::Instant::now();
        while !acc.contains(needle) {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(chunk) => acc.push_str(&chunk),
                Err(_) if start.elapsed() > Duration::from_secs(10) => return None,
                Err(_) => {}
            }
        }
        Some(acc)
    }

    #[test]
    fn pty_delivers_output_and_password_bytes() {
        if !need_python() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let saved = tmp.path().join("pw");
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let (etx, erx) = std::sync::mpsc::channel::<i64>();
        let handle = Pty
            .start_cmd(
                vec![
                    "python3".into(),
                    "-c".into(),
                    FAKE_LOGIN.into(),
                    saved.to_str().unwrap().to_string(),
                ],
                move |t| {
                    let _ = tx.send(t.to_string());
                },
                move |c| {
                    let _ = etx.send(c);
                },
            )
            .unwrap();

        assert!(
            wait_for(&rx, "Password: ").is_some(),
            "o prompt da senha nao chegou pela saida"
        );
        // a sessao escreve a senha com final "\n" (mesmo criterio do Python)
        handle.write("senha123\n").unwrap();
        assert_eq!(
            erx.recv_timeout(Duration::from_secs(10)).unwrap(),
            0,
            "cliente falso deveria sair de 0"
        );
        assert_eq!(
            std::fs::read_to_string(&saved).unwrap(),
            "senha123\n",
            "a senha nao chegou byte a byte ao cliente"
        );
    }

    #[test]
    fn clean_stop_delivers_sigint() {
        if !need_python() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let (etx, erx) = std::sync::mpsc::channel::<i64>();
        let handle = Pty
            .start_cmd(
                vec!["python3".into(), "-c".into(), FAKE_CLEAN.into()],
                move |t| {
                    let _ = tx.send(t.to_string());
                },
                move |c| {
                    let _ = etx.send(c);
                },
            )
            .unwrap();

        assert!(wait_for(&rx, "ready").is_some());
        handle.stop(false); // Ctrl+C: logout limpo
        assert_eq!(
            erx.recv_timeout(Duration::from_secs(10)).unwrap(),
            42,
            "Ctrl+C deveria chegar como SIGINT"
        );
    }

    #[test]
    fn stuck_client_ignores_clean_stop_and_dies_on_force() {
        if !need_python() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let (etx, erx) = std::sync::mpsc::channel::<i64>();
        let handle = Pty
            .start_cmd(
                vec!["python3".into(), "-c".into(), FAKE_STUCK.into()],
                move |t| {
                    let _ = tx.send(t.to_string());
                },
                move |c| {
                    let _ = etx.send(c);
                },
            )
            .unwrap();

        assert!(wait_for(&rx, "Code: ").is_some());
        // bug da 0.3.0: o "Cancelar" nunca pode travar a tela — um cliente
        // que ignora SIGINT precisa morrer com o Ctrl+\\ (SIGQUIT ao grupo).
        handle.stop(false);
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            erx.try_recv().is_err(),
            "cliente que ignora SIGINT nao pode morrer no stop normal"
        );
        handle.stop(true); // Ctrl+\
        assert_eq!(
            erx.recv_timeout(Duration::from_secs(10)).unwrap(),
            43,
            "o Ctrl+\\ deveria chegar como SIGQUIT"
        );
    }

    #[test]
    fn write_after_close_is_an_error() {
        if !need_python() {
            return;
        }
        let (_tx, _rx) = std::sync::mpsc::channel::<String>();
        let (etx, erx) = std::sync::mpsc::channel::<i64>();
        let handle = Pty
            .start_cmd(
                vec!["python3".into(), "-c".into(), FAKE_IMMEDIATE.into()],
                |_t| {},
                move |c| {
                    let _ = etx.send(c);
                },
            )
            .unwrap();
        assert_eq!(erx.recv_timeout(Duration::from_secs(10)).unwrap(), 0);
        let e = handle.write("x").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotConnected);
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|e| e.ok())
            .count()
    }

    /// Regressao do bug de dono do master (3e-1): o master do pty tem que
    /// ser fechado EXATAMENTE UMA vez — no `Drop` do handle (o reader usa
    /// `BorrowedFd`, que nao fecha). Se cada conexao vazar um descritor,
    /// o app chega em `EMFILE` apos umas centenas de conexoes.
    #[test]
    fn fifty_sessions_do_not_leak_fds() {
        if !need_python() {
            return;
        }
        let base = open_fds();
        for _ in 0..50 {
            let (etx, erx) = std::sync::mpsc::channel::<i64>();
            let handle = Pty
                .start_cmd(
                    vec!["python3".into(), "-c".into(), FAKE_IMMEDIATE.into()],
                    |_t| {},
                    move |c| {
                        let _ = etx.send(c);
                    },
                )
                .unwrap();
            assert_eq!(
                erx.recv_timeout(Duration::from_secs(10)).unwrap(),
                0,
                "cliente falso deveria sair de 0"
            );
            drop(handle); // fecha o master aqui — uma unica vez
        }
        // margem: outros testes rodam em paralelo no mesmo processo e podem
        // ter um pty aberto por um instante; o que o teste proibe e crescer
        // a cada sessao (50 vazamentos nao cabem em 8)
        let after = open_fds();
        assert!(
            after <= base + 8,
            "vazamento de fd: {base} na base, {after} apos 50 sessoes"
        );
    }
}
