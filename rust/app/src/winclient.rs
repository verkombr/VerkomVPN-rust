//! Backend da Session no Windows (port de `windows/client.py`): fala com o
//! servico VerkomVPN pelo named pipe.
//!
//! O app manda **so' JSON** pelo pipe: `{"op":"connect",...}`,
//! `{"op":"input","text":...}` e `{"op":"stop","force":...}`. E' o
//! SERVICo que codifica a senha (`encode_pipe_input`: `"\n"` vira
//! `"\r\r\n"` e os bytes vao na pagina ANSI) e que encerra a arvore do
//! OpenConnect (`kill_tree`): o app roda como usuario comum e nao tem
//! privilegio para encerrar o processo do SYSTEM, e codificar nos dois
//! lados mandaria a senha errada para o servidor (que bloqueia a conta).
//! Esses dois vivem na crate do servico e nao sao exportados para o app
//! (RUST-PORT 3.3).

// Fora do Windows o modulo so' existe para os testes (o backend de pipe
// do app nao e usado no Linux: la' e o helper via pkexec)
#![cfg_attr(not(windows), allow(dead_code))]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use serde_json::{json, Value};
use verkomvpn_core::protocol::{encode, LineReader};

/// Pipe ja' conectado (lado cliente). No Windows, e' o
/// `verkomvpn_service::pipe::OverlappedPipe`.
pub trait PipeConn: Send + Sync {
    fn write_all(&self, data: &[u8]) -> io::Result<()>;
    /// Bytes disponiveis; vazio quando o outro lado fechou.
    fn read(&self) -> io::Result<Vec<u8>>;
    fn close(&self);
}

struct ConnInner<C: PipeConn> {
    conn: C,
    on_output: Box<dyn Fn(&str) + Send + Sync>,
    on_exit: Box<dyn Fn(i64) + Send + Sync>,
    exited: AtomicBool,
}

/// Lado do app na sessao: envia o protocolo e repassa output/exit/error
/// para a sessao (Python `ServiceHandle`).
#[derive(Clone)]
pub struct ServiceHandle<C: PipeConn> {
    inner: Arc<ConnInner<C>>,
}

impl<C: PipeConn + 'static> ServiceHandle<C> {
    /// Cria o handle e ja' sobe a thread que le' o pipe (Python:
    /// `Thread(target=self._read_loop, daemon=True)` — no Rust a thread
    /// nao segura o fim do processo: quem decide e' a thread principal).
    pub fn new(
        conn: C,
        on_output: Box<dyn Fn(&str) + Send + Sync>,
        on_exit: Box<dyn Fn(i64) + Send + Sync>,
    ) -> Self {
        let inner = Arc::new(ConnInner {
            conn,
            on_output,
            on_exit,
            exited: AtomicBool::new(false),
        });
        let reader = inner.clone();
        thread::spawn(move || reader.read_loop());
        Self { inner }
    }

    /// Python `write`: `{"op": "input", "text": text}` — texto puro,
    /// sem nenhuma codificacao de final de linha.
    pub fn write(&self, text: &str) {
        self.send(json!({"op": "input", "text": text}));
    }

    /// Python `stop(force)`: quem encerra o processo e' o servico.
    pub fn stop(&self, force: bool) {
        self.send(json!({"op": "stop", "force": force}));
    }

    fn send(&self, msg: Value) {
        // Python: `except (PipeClosed, OSError): self._exit(-1)`
        if self.inner.conn.write_all(&encode(&msg)).is_err() {
            self.exit(-1);
        }
    }

    /// Python `_exit(code)`: uma vez so', sempre com o pipe fechado.
    fn exit(&self, code: i64) {
        self.inner.exit(code);
    }
}

impl<C: PipeConn> ConnInner<C> {
    /// Python `_exit(code)`: uma vez so', sempre com o pipe fechado.
    fn exit(&self, code: i64) {
        if self
            .exited
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        (self.on_exit)(code);
        self.conn.close();
    }

    /// Python `_read_loop`: ate' o fim do pipe, uma mensagem por linha.
    fn read_loop(&self) {
        let mut reader = LineReader::new();
        loop {
            // Python: `except OSError: data = b""`
            let data = self.conn.read().unwrap_or_default();
            if data.is_empty() {
                (self.on_output)("ERROR: conexão com o serviço VerkomVPN encerrada\n");
                self.exit(-1);
                return;
            }
            let msgs = match reader.feed(&data) {
                Ok(m) => m,
                Err(e) => {
                    (self.on_output)(&format!("ERROR: resposta inválida do serviço: {e}\n"));
                    self.exit(-1);
                    return;
                }
            };
            for msg in msgs {
                match msg.get("ev").and_then(Value::as_str) {
                    // Python: `str(msg.get("text", ""))`
                    Some("output") => {
                        let text = msg.get("text").and_then(Value::as_str).unwrap_or("");
                        (self.on_output)(text);
                    }
                    // Python: inteiro, senao -1
                    Some("exit") => {
                        let code = msg.get("code").and_then(Value::as_i64).unwrap_or(-1);
                        self.exit(code);
                        return;
                    }
                    Some("error") => {
                        let m = msg.get("msg").and_then(Value::as_str).unwrap_or("");
                        (self.on_output)(&format!("ERROR: {m}\n"));
                        self.exit(-1);
                        return;
                    }
                    // "pong" (e' o app quem manda o ping, nao espera) e
                    // qualquer outro: ignora, como no Python
                    _ => {}
                }
            }
        }
    }
}

/// Handle que a sessao segura (as chamadas vao para o pipe como JSON).
pub struct WinHandle<C: PipeConn>(ServiceHandle<C>);

impl<C: PipeConn + 'static> verkomvpn_core::session::TunnelHandle for WinHandle<C> {
    fn write(&self, text: &str) -> io::Result<()> {
        self.0.write(text);
        Ok(())
    }
    fn stop(&self, force: bool) {
        self.0.stop(force);
    }
}

/// Backend da Session no Windows: named pipe para o servico
/// (Python `ServiceBackend.start`).
#[derive(Default)]
pub struct Win;

/// Cria o handle ja' com o "connect" enviado (Python: `start` manda a
/// mensagem e devolve o handle). `cert_pin` vai no campo `cert`.
pub fn start_with<C: PipeConn + 'static>(
    conn: C,
    events: verkomvpn_core::session::SessionEvents,
    host: &str,
    port: u32,
    user: &str,
    cert_pin: &str,
) -> Box<dyn verkomvpn_core::session::TunnelHandle> {
    // `SessionEvents` e' Clone (arcano compartilhado): cada closure leva
    // a sua propria copia, como no Python
    let out_ev = events.clone();
    let handle = ServiceHandle::new(
        conn,
        Box::new(move |t: &str| out_ev.on_output(t)),
        Box::new(move |c: i64| events.on_exit(c)),
    );
    handle.send(json!({
        "op": "connect", "host": host, "port": port, "user": user, "cert": cert_pin
    }));
    Box::new(WinHandle(handle))
}

impl verkomvpn_core::session::Backend for Win {
    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        events: verkomvpn_core::session::SessionEvents,
        _engine: &str,
        host: &str,
        port: u32,
        user: &str,
        _cert_sha256: &str,
        cert_pin: Option<&str>,
    ) -> io::Result<Box<dyn verkomvpn_core::session::TunnelHandle>> {
        #[cfg(windows)]
        {
            // Python: `pipe.connect_client()` — timeout 3000 ms, 5 tentativas
            // (o pipe fica ocupado por um instante entre sessoes) e dono
            // SYSTEM exigido ANTES de qualquer byte (regra 6).
            use verkomvpn_service::pipe;
            let conn = pipe::connect_client(3000, 5, true)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            Ok(start_with(
                WinConn(conn),
                events,
                host,
                port,
                user,
                cert_pin.unwrap_or(""),
            ))
        }
        #[cfg(not(windows))]
        {
            let _ = (events, host, port, user, cert_pin);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "o backend de pipe só existe no Windows (o app usa o helper/pkexec)",
            ))
        }
    }
}

/// No Windows, o pipe do servico implementa o [`PipeConn`].
#[cfg(windows)]
pub struct WinConn(verkomvpn_service::pipe::OverlappedPipe);

#[cfg(windows)]
impl PipeConn for WinConn {
    fn write_all(&self, data: &[u8]) -> io::Result<()> {
        self.0.write(data)
    }
    fn read(&self) -> io::Result<Vec<u8>> {
        self.0.read()
    }
    fn close(&self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Pipe "conectado" a um servico roteirizado (a conexao falsa que o
    /// `tests/test_win_secrets.py` usa para o armazenamento). A leitura so'
    /// termina no EOF explicito (fila vazia + `finish`).
    struct FakeConn {
        written: Mutex<Vec<Vec<u8>>>,
        reads: Mutex<VecDeque<Vec<u8>>>,
        finish: AtomicBool,
        closed: AtomicBool,
    }

    use std::collections::VecDeque;

    impl FakeConn {
        fn new(reads: Vec<Vec<u8>>) -> Arc<Self> {
            Arc::new(Self {
                written: Mutex::new(Vec::new()),
                reads: Mutex::new(reads.into()),
                finish: AtomicBool::new(false),
                closed: AtomicBool::new(false),
            })
        }
        /// Libera o reader com EOF (fim do "servico").
        fn finish(&self) {
            self.finish.store(true, Ordering::SeqCst);
        }
        fn written(&self) -> Vec<Vec<u8>> {
            self.written.lock().unwrap().clone()
        }
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }
    }

    impl PipeConn for Arc<FakeConn> {
        fn write_all(&self, data: &[u8]) -> io::Result<()> {
            if self.is_closed() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe fechado"));
            }
            self.written.lock().unwrap().push(data.to_vec());
            Ok(())
        }
        fn read(&self) -> io::Result<Vec<u8>> {
            loop {
                if let Some(d) = self.reads.lock().unwrap().pop_front() {
                    return Ok(d);
                }
                if self.finish.load(Ordering::SeqCst) {
                    return Ok(Vec::new());
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    struct Cbs {
        out: Arc<Mutex<Vec<String>>>,
        ex: Arc<Mutex<Vec<i64>>>,
    }

    fn handle(conn: Arc<FakeConn>) -> (ServiceHandle<Arc<FakeConn>>, Cbs) {
        let out = Arc::new(Mutex::new(Vec::new()));
        let ex = Arc::new(Mutex::new(Vec::new()));
        let o = out.clone();
        let e = ex.clone();
        let h = ServiceHandle::new(
            conn,
            Box::new(move |t: &str| o.lock().unwrap().push(t.to_string())),
            Box::new(move |c: i64| e.lock().unwrap().push(c)),
        );
        (h, Cbs { out, ex })
    }

    /// Espera o predicado com prazo (a thread do reader e' assincrona).
    fn wait_for(f: impl Fn() -> bool) -> bool {
        let fim = Instant::now() + Duration::from_secs(2);
        while Instant::now() < fim {
            if f() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        f()
    }

    /// A senha sai do app como texto puro no JSON: nenhum `\r` (a troca
    /// para `"\r\r\n"` na pagina ANSI e' do servico — RUST-PORT 3.3).
    #[test]
    fn password_leaves_as_pure_json_without_cr() {
        let conn = FakeConn::new(vec![b"{\"ev\":\"pong\"}\n".to_vec()]);
        let (h, cbs) = handle(conn.clone());
        h.write("Senha123\n");
        conn.finish();
        wait_for(|| !cbs.ex.lock().unwrap().is_empty());
        let mut msgs = conn.written();
        assert_eq!(msgs.len(), 1);
        let line = msgs.remove(0);
        assert!(!line.contains(&b'\r'), "{line:?}");
        let text = String::from_utf8(line).unwrap();
        assert!(text.ends_with('\n'));
        let v: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(v["op"], "input");
        assert_eq!(v["text"], "Senha123\n");
        assert_eq!(*cbs.ex.lock().unwrap(), [-1]);
        assert!(conn.is_closed());
    }

    /// `stop(force)` vira `{"op":"stop","force":...}` sem mais nada.
    #[test]
    fn stop_sends_only_the_json_op() {
        let conn = FakeConn::new(vec![b"{\"ev\":\"pong\"}\n".to_vec()]);
        let (h, _cbs) = handle(conn.clone());
        h.stop(true);
        conn.finish();
        let v: Value = serde_json::from_str(
            String::from_utf8(conn.written()[0].clone())
                .unwrap()
                .trim_end(),
        )
        .unwrap();
        assert_eq!(v["op"], "stop");
        assert_eq!(v["force"], true);
    }

    /// `exit` encerra uma unica vez e fecha o pipe; escrita apos o fim
    /// descobre o pipe fechado e nao re-dispara o exit.
    #[test]
    fn exit_once_and_close() {
        let conn = FakeConn::new(vec![
            b"{\"ev\":\"output\",\"text\":\"ol\xc3\xa1\"}\n".to_vec(),
            b"{\"ev\":\"exit\",\"code\":0}\n".to_vec(),
        ]);
        let (h, cbs) = handle(conn.clone());
        wait_for(|| !cbs.ex.lock().unwrap().is_empty());
        assert_eq!(*cbs.out.lock().unwrap(), ["olá".to_string()]);
        assert!(conn.is_closed());
        // depois do exit, o pipe esta fechado: a escrita (sincronica)
        // falha na hora e o exit nao dispara de novo
        h.write("depois");
        assert_eq!(*cbs.ex.lock().unwrap(), [0]);
    }

    /// Resposta nao-JSON: relata e encerra (Python: ProtocolError no
    /// read loop).
    #[test]
    fn invalid_report_is_relayed_and_exits() {
        let conn = FakeConn::new(vec![b"nonsense\n".to_vec()]);
        let (_h, cbs) = handle(conn);
        wait_for(|| !cbs.ex.lock().unwrap().is_empty());
        let out = cbs.out.lock().unwrap();
        assert!(
            out.iter()
                .any(|m| m.contains("resposta inválida do serviço")),
            "{out:?}"
        );
        assert_eq!(*cbs.ex.lock().unwrap(), [-1]);
    }

    /// `{"ev":"error","msg":...}` vira `ERROR: <msg>` + exit -1.
    #[test]
    fn error_event_relayed_with_prefix() {
        let conn = FakeConn::new(vec![b"{\"ev\":\"error\",\"msg\":\"pipe cheio\"}\n".to_vec()]);
        let (_h, cbs) = handle(conn);
        wait_for(|| !cbs.ex.lock().unwrap().is_empty());
        assert!(cbs
            .out
            .lock()
            .unwrap()
            .iter()
            .any(|m| m == "ERROR: pipe cheio\n"));
        assert_eq!(*cbs.ex.lock().unwrap(), [-1]);
    }

    /// `pong` (e eventos desconhecidos) nao aparecem para a sessao.
    #[test]
    fn pong_and_unknown_events_are_ignored() {
        let conn = FakeConn::new(vec![
            b"{\"ev\":\"pong\",\"version\":\"0.1\",\"running\":false}\n".to_vec(),
            b"{\"ev\":\"algo-novo\"}\n".to_vec(),
        ]);
        let (_h, cbs) = handle(conn.clone());
        // sem "exit" o loop so' termina quando o "servico" fecha
        conn.finish();
        wait_for(|| !cbs.ex.lock().unwrap().is_empty());
        assert!(cbs.out.lock().unwrap().iter().all(|m| !m.contains("pong")));
        assert_eq!(*cbs.ex.lock().unwrap(), [-1]);
    }

    /// Regra 6: o app recusa o pipe cujo dono nao seja SYSTEM antes de
    /// mandar qualquer byte (o selftest do servico cobre o mesmo caso;
    /// aqui e' visto pelo lado do app).
    #[cfg(windows)]
    #[test]
    fn refuses_pipe_not_owned_by_system() {
        use verkomvpn_service::pipe;
        use windows::Win32::System::Threading::{CreateEventW, SetEvent};
        let stop = unsafe { CreateEventW(None, true, false, None) }.expect("evento de parada");
        let h = pipe::create_server(false).expect("servidor de teste");
        let h1 = h.clone();
        let stop1 = pipe::SendHandle(stop);
        // `into_raw` (com o wrapper inteiro) para o HANDLE chegar na
        // thread sem exigir `Send` do handle bruto
        let t = std::thread::spawn(move || {
            let stop_h = stop1.into_raw();
            let _ = pipe::wait_client(h1.handle(), stop_h);
        });
        // `expect_err` exigiria `OverlappedPipe: Debug`; o que interessa e'
        // o erro mesmo
        let err = match pipe::connect_client(3000, 1, true) {
            Ok(_) => panic!("dono nao-SYSTEM tem que cair"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains("segurança"), "{msg}");
        let _ = unsafe { SetEvent(stop) };
        pipe::disconnect_client(h.handle());
        let _ = t.join();
    }
}
