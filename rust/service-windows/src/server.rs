//! Servico do Windows: atende UM app por vez no named pipe (Python
//! `Server`, `windows/service.py`).
//!
//! O fluxo de cada cliente:
//!   1. esperar conexao (`pipe::wait_client`, despertavel pelo stop);
//!   2. criar o `ServiceCore` com `send` = escrever JSON-lines no pipe
//!      (erro de pipe so' e' ignorado: o app pode ter fechado);
//!   3. ler pedacos, completar linhas (`LineReader`) e despachar ao core;
//!   4. erro de protocolo => enviar `{"ev": "error", ...}` e encerrar;
//!   5. ao parar o servico, `stop(force=true)` nao deixa tunel sem dono.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use windows::Win32::Foundation::{CloseHandle, FALSE, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};
use windows::Win32::System::IO::CancelIoEx;

use crate::log::Log;
use crate::pipe::{self, OverlappedPipe, SendHandle};
use crate::runner::PipeRunner;
use verkomvpn_core::protocol::{encode, LineReader};
use verkomvpn_core::servicecore::{RfArgs, ServiceCore, StdTimerFactory};

/// Ponto do OpenConnect no instalador: `{app}\openconnect\openconnect.exe`
/// (Python `openconnect_exe()`; o exe fica em `{app}\service\`).
pub fn openconnect_exe() -> PathBuf {
    install_dir().join("openconnect").join("openconnect.exe")
}

/// `{app}` — dois niveis acima do proprio executavel do servico
/// (Python `install_dir()`).
pub fn install_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.to_path_buf()))
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_default()
}

/// Escreve uma mensagem no pipe do app (Python `Server._send`): erro so'
/// e' log — o app pode ter fechado.
fn pipe_send(conn: &OverlappedPipe, log: &Log, msg: &Value) {
    if let Err(e) = conn.write(&encode(msg)) {
        log.write(&format!("pipe: cliente foi embora: {e}"));
    }
}

/// Fabrica de processos do `ServiceCore` (Python `make_runner`): so' existe
/// o runner por pipes — RUST-PORT 3.3.
fn make_runner(argv: &[String], args: RfArgs, log: Arc<Log>) -> Result<PipeRunner, io::Error> {
    let amostra: Vec<String> = argv
        .get(1..3)
        .map(|v| v.iter().cloned().collect())
        .unwrap_or_default();
    log.write(&format!("runner=pipe argv={amostra:?} ..."));
    let log2 = log.clone();
    PipeRunner::new(
        argv,
        args.on_output,
        args.on_exit,
        Box::new(move |m| log2.write(m)),
    )
}

/// Atende clientes em sequencia ate o servico parar (Python `Server`).
pub struct Server {
    /// Manual-reset: uma vez setado, `stopping()` fica `true` para sempre.
    stop_event: SendHandle,
    /// Handle do pipe aberto pelo `run` (para `stop` destravar a leitura).
    handle: Mutex<Option<SendHandle>>,
    log: Arc<Log>,
}

impl Server {
    pub fn new(log: Arc<Log>) -> io::Result<Self> {
        // Python: win32event.CreateEvent(None, True, False, None)
        let stop_event = SendHandle(
            unsafe { CreateEventW(None, true, false, None) }
                .map_err(|_| io::Error::last_os_error())?,
        );
        Ok(Self {
            stop_event,
            handle: Mutex::new(None),
            log,
        })
    }

    /// Pede a parada e destrava a leitura atual (Python `Server.stop`).
    pub fn stop(&self) {
        let _ = unsafe { SetEvent(self.stop_event.0) };
        let h = *self.handle.lock().unwrap();
        if let Some(h) = h {
            let _ = unsafe { CancelIoEx(h.0, None) };
        }
    }

    /// O servico esta' parando? (Python `Server.stopping`).
    fn stopping(&self) -> bool {
        let which = unsafe { WaitForMultipleObjects(&[self.stop_event.0], FALSE, 0) };
        which == WAIT_OBJECT_0
    }

    /// La' principal: espera apps e atende um por vez (Python `Server.run`).
    pub fn run(&self) {
        let conn = match pipe::create_server(true) {
            Ok(c) => c,
            Err(e) => {
                self.log.write(&format!("erro criando o pipe: {e}"));
                return;
            }
        };
        let h = conn.handle();
        *self.handle.lock().unwrap() = Some(SendHandle(h));
        self.serve_loop(&conn, h);
        // Python `finally`: fecha o handle do pipe
        *self.handle.lock().unwrap() = None;
        unsafe {
            let _ = CloseHandle(h);
        }
    }

    fn serve_loop(&self, conn: &OverlappedPipe, h: HANDLE) {
        loop {
            if self.stopping() {
                break;
            }
            let client = match pipe::wait_client(h, self.stop_event.0) {
                Ok(true) => true,
                Ok(false) => break,
                Err(e) => {
                    self.log.write(&format!("erro esperando cliente: {e}"));
                    break;
                }
            };
            if !client {
                break;
            }
            self.serve_client(conn);
            pipe::disconnect_client(h);
        }
    }

    /// Um app conectado: protocolo JSON-lines no pipe (Python
    /// `Server._serve_client`).
    fn serve_client(&self, conn: &OverlappedPipe) {
        // o `ServiceCore` exige callbacks `'static`: clone do pipe (mesmo
        // handle, conte por referencia) e log em `Arc`
        let conn = conn.clone();
        let log = self.log.clone();
        let log_send = log.clone();
        let conn_send = conn.clone();
        let send = move |msg: &Value| pipe_send(&conn_send, &log_send, msg);
        let log_factory = log.clone();
        let log_core = log.clone();
        let core = ServiceCore::new(
            move |argv: &[String], args: RfArgs| make_runner(argv, args, log_factory.clone()),
            send,
            openconnect_exe().to_string_lossy().as_ref(),
            StdTimerFactory,
        )
        .with_log(move |m: &str| log_core.write(m));
        let mut reader = LineReader::new();
        loop {
            if self.stopping() {
                break;
            }
            let data = match conn.read() {
                Ok(d) => d,
                Err(e) => {
                    log.write(&format!("erro lendo o cliente: {e}"));
                    break;
                }
            };
            if data.is_empty() {
                break;
            }
            match reader.feed(&data) {
                Ok(msgs) => {
                    for msg in msgs {
                        core.handle(&msg);
                    }
                }
                Err(e) => {
                    // Python: envia o erro e encerra a conexao
                    pipe_send(&conn, &log, &json!({"ev": "error", "msg": e.to_string()}));
                    break;
                }
            }
        }
        // Python `finally`: ao parar, nao deixa tunel sem dono
        if self.stopping() {
            core.stop(true);
        }
    }
}
