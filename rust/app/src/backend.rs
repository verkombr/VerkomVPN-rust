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

        let master = pty.master.as_raw_fd();
        drop(pty); // fecha o slave (o filho tem o proprio); o master fica no handle
        let closed = Arc::new(AtomicBool::new(false));
        spawn_reader(master, closed.clone(), child, events);
        Ok(Box::new(Proc {
            master: Mutex::new(Some(master)),
            closed,
        }))
    }
}

/// Le o master ate o fim e reporta saida/exit para a sessao (de qualquer
/// thread; o loop da interface reposiciona). O fd nao e fechado aqui: o
/// `Drop` do handle e' o unico que fecha, para nao haver dois donos.
fn spawn_reader(
    master: RawFd,
    closed: Arc<AtomicBool>,
    mut child: Child,
    events: verkomvpn_core::session::SessionEvents,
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
                    events.on_output(&text);
                }
                Err(_) => break, // EIO quando o processo fecha o pty
            }
        }
        let code = match child.wait() {
            Ok(s) => s.code().map(i64::from).unwrap_or(1),
            Err(_) => 1,
        };
        closed.store(true, Ordering::SeqCst);
        events.on_exit(code);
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
