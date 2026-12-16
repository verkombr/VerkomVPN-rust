//! Nucleo do servico privilegiado, independente de plataforma.
//!
//! O servico do Windows liga isto a um named pipe e a um console virtual
//! (ConPTY). Aqui fica so a logica, testavel em qualquer sistema:
//! validar pedidos, iniciar um unico tunel, repassar entrada/saida e encerrar.
//!
//! `runner_factory(argv, on_output, on_exit)` deve devolver um objeto com:
//!     write(text)   - escreve no console do cliente VPN
//!     interrupt()   - Ctrl+C (logout limpo)
//!     kill()        - encerra o processo e os filhos

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::protocol::{openconnect_argv, validate_connect, validate_input, ProtocolError};
use crate::VERSION;

/// s entre Ctrl+C e encerramento forcado.
pub const LOGOUT_TIMEOUT: u64 = 6;

/// Um processo do cliente VPN (no teste, uma fake).
pub trait Runner: Send + Sync {
    fn write(&self, text: &str);
    fn interrupt(&self);
    fn kill(&self);
}

type TimerId = u64;

/// Cronometro injetavel (o teste usa um relogio virtual).
pub trait Timer: Send {
    fn start(&self);
    fn cancel(&self);
    fn fire(&self);
}

/// Fabrica de timers: `new(sec, fn)`.
pub trait TimerFactory: Send + Sync {
    fn make(&self, sec: u64, f: Box<dyn Fn() + Send>) -> Box<dyn Timer>;
}

/// Fabrica de timer de producao: uma thread por timer (Python
/// `threading.Timer` do `servicecore`). `cancel` so desanexa o handle; a
/// thread termina depois de `sec` segundos e o callback fica inofensivo
/// (o nucleo confere se o timer ainda esta instalado antes do `kill`).
pub struct StdTimerFactory;

struct StdTimer {
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl TimerFactory for StdTimerFactory {
    fn make(&self, sec: u64, f: Box<dyn Fn() + Send>) -> Box<dyn Timer> {
        Box::new(StdTimer {
            thread: Mutex::new(Some(std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(sec));
                f();
            }))),
        })
    }
}

impl Timer for StdTimer {
    fn start(&self) {
        // criado ja' disparado (a thread e o disparo)
    }
    fn cancel(&self) {
        let _ = self.thread.lock().unwrap().take();
    }
    fn fire(&self) {
        // no timer padrao o disparo e' automatico
    }
}

type SendFn = Arc<dyn Fn(&Value) + Send + Sync>;
type LogFn = Arc<dyn Fn(&str) + Send + Sync>;

pub struct ServiceCore<R, T> {
    runner_factory: R,
    send: SendFn,
    openconnect_exe: String,
    timer_factory: T,
    log: LogFn,
    state: Arc<Mutex<CoreState>>,
}

struct CoreState {
    runner: Option<Arc<dyn Runner>>,
    kill_timer: Option<(TimerId, Box<dyn Timer>)>,
    next_timer: TimerId,
}

/// Callbacks repassados ao fabrica de processos (saida e encerramento).
pub struct RfArgs {
    pub on_output: Box<dyn Fn(&str) + Send + Sync>,
    pub on_exit: Box<dyn Fn(i64) + Send + Sync>,
}

/// Encerra a vista interna de uma conexao (chamado do callback do processo,
/// de qualquer thread).
fn exit_core(send: &SendFn, state: &Arc<Mutex<CoreState>>, code: i64) {
    let mut st = state.lock().unwrap();
    st.runner = None;
    if let Some((_, timer)) = st.kill_timer.take() {
        timer.cancel();
    }
    drop(st);
    (send)(&json!({"ev": "exit", "code": code}));
}

impl<R, T, Run> ServiceCore<R, T>
where
    R: Fn(&[String], RfArgs) -> Result<Run, std::io::Error> + Send + Sync,
    Run: Runner + 'static,
    T: TimerFactory,
{
    pub fn new(
        runner_factory: R,
        send: impl Fn(&Value) + Send + Sync + 'static,
        openconnect_exe: &str,
        timer_factory: T,
    ) -> Self {
        Self {
            runner_factory,
            send: Arc::new(send),
            openconnect_exe: openconnect_exe.to_string(),
            timer_factory,
            log: Arc::new(|_| {}),
            state: Arc::new(Mutex::new(CoreState {
                runner: None,
                kill_timer: None,
                next_timer: 1,
            })),
        }
    }

    pub fn with_log(mut self, log: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.log = Arc::new(log);
        self
    }

    /// Processa uma mensagem do app.
    pub fn handle(&self, msg: &Value) {
        let op = msg.get("op").and_then(Value::as_str);
        let err = match op {
            Some("connect") => self.connect(msg).err(),
            Some("input") => {
                let text = match validate_input(msg) {
                    Ok(t) => t,
                    Err(e) => return self.error(&e),
                };
                let st = self.state.lock().unwrap();
                match &st.runner {
                    None => Some(ProtocolError("nenhuma conexão em andamento".into())),
                    Some(runner) => {
                        runner.write(&text);
                        None
                    }
                }
            }
            Some("stop") => {
                self.stop(msg.get("force").and_then(Value::as_bool).unwrap_or(false));
                None
            }
            Some("ping") => {
                let running = self.state.lock().unwrap().runner.is_some();
                (self.send)(&json!({"ev": "pong", "version": VERSION, "running": running}));
                None
            }
            _ => Some(ProtocolError("operação desconhecida".into())),
        };
        if let Some(e) = err {
            self.error(&e);
        }
    }

    fn connect(&self, msg: &Value) -> Result<(), ProtocolError> {
        let (host, port, user, cert) = validate_connect(msg)?;
        {
            let st = self.state.lock().unwrap();
            if st.runner.is_some() {
                return Err(ProtocolError("já existe uma conexão em andamento".into()));
            }
        }
        let argv = openconnect_argv(&self.openconnect_exe, &host, port, &user, &cert);
        (self.log)(&format!("conectando a {host}:{port} como {user}"));
        let send = Arc::clone(&self.send);
        let state = Arc::clone(&self.state);
        let send_out = Arc::clone(&send);
        let on_output: Box<dyn Fn(&str) + Send + Sync> =
            Box::new(move |text| (send_out)(&json!({"ev": "output", "text": text})));
        let on_exit: Box<dyn Fn(i64) + Send + Sync> =
            Box::new(move |code| exit_core(&send, &state, code));
        let runner: Run = (self.runner_factory)(&argv, RfArgs { on_output, on_exit })
            .map_err(|e| ProtocolError(format!("falha ao iniciar o OpenConnect: {e}")))?;
        self.state.lock().unwrap().runner = Some(Arc::new(runner));
        Ok(())
    }

    /// Encerra: forcado mata agora; senao Ctrl+C e, se demorar, forca.
    pub fn stop(&self, force: bool) {
        let mut st = self.state.lock().unwrap();
        let Some(runner) = st.runner.clone() else {
            return;
        };
        if force {
            if let Some((_, timer)) = st.kill_timer.take() {
                timer.cancel();
            }
            drop(st);
            runner.kill();
            return;
        }
        runner.interrupt();
        drop(st);
        if self.state.lock().unwrap().kill_timer.is_none() {
            let (id, timer) = self.new_kill_timer(runner);
            self.state.lock().unwrap().kill_timer = Some((id, timer));
        }
    }

    fn new_kill_timer(&self, runner: Arc<dyn Runner>) -> (TimerId, Box<dyn Timer>) {
        let id = {
            let mut st = self.state.lock().unwrap();
            st.next_timer += 1;
            st.next_timer
        };
        let state = Arc::clone(&self.state);
        let timer = self.timer_factory.make(
            LOGOUT_TIMEOUT,
            Box::new(move || {
                let mut st = state.lock().unwrap();
                if let Some((tid, _)) = st.kill_timer.take() {
                    if tid == id {
                        runner.kill();
                    }
                }
            }),
        );
        timer.start();
        (id, timer)
    }

    /// Ha um tunel ativo neste momento?
    pub fn running(&self) -> bool {
        self.state.lock().unwrap().runner.is_some()
    }

    /// O app fechou (ou caiu): nenhum tunel fica sem dono.
    pub fn client_gone(&self) {
        self.stop(false);
    }

    fn error(&self, e: &ProtocolError) {
        (self.send)(&json!({"ev": "error", "msg": e.to_string()}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn ok_msg() -> Value {
        json!({"op": "connect", "host": "vpn.exemplo.com", "port": 4443, "user": "joao.silva", "cert": PIN})
    }

    #[derive(Default)]
    struct Counters {
        written: Vec<String>,
        interrupts: u32,
        kills: u32,
    }

    struct FakeRunner {
        argv: Vec<String>,
        on_output: Box<dyn Fn(&str) + Send + Sync>,
        on_exit: Box<dyn Fn(i64) + Send + Sync>,
        c: Mutex<Counters>,
    }

    impl FakeRunner {
        fn call_output(&self, text: &str) {
            (self.on_output)(text);
        }
        fn call_exit(&self, code: i64) {
            (self.on_exit)(code);
        }
    }

    impl Runner for Arc<FakeRunner> {
        fn write(&self, text: &str) {
            self.c.lock().unwrap().written.push(text.to_string());
        }
        fn interrupt(&self) {
            self.c.lock().unwrap().interrupts += 1;
        }
        fn kill(&self) {
            self.c.lock().unwrap().kills += 1;
        }
    }

    impl Runner for FakeRunner {
        fn write(&self, text: &str) {
            self.c.lock().unwrap().written.push(text.to_string());
        }
        fn interrupt(&self) {
            self.c.lock().unwrap().interrupts += 1;
        }
        fn kill(&self) {
            self.c.lock().unwrap().kills += 1;
        }
    }

    struct FakeTimer {
        fn_: Mutex<Box<dyn Fn() + Send>>,
        cancelled: Mutex<bool>,
    }

    impl Timer for Arc<FakeTimer> {
        fn start(&self) {}
        fn cancel(&self) {
            *self.cancelled.lock().unwrap() = true;
        }
        fn fire(&self) {
            (self.fn_.lock().unwrap())();
        }
    }

    impl Timer for FakeTimer {
        fn start(&self) {}
        fn cancel(&self) {
            *self.cancelled.lock().unwrap() = true;
        }
        fn fire(&self) {
            (self.fn_.lock().unwrap())();
        }
    }

    struct Timers {
        created: Arc<Mutex<Vec<Arc<FakeTimer>>>>,
    }

    impl TimerFactory for Timers {
        fn make(&self, _sec: u64, f: Box<dyn Fn() + Send>) -> Box<dyn Timer> {
            let t = Arc::new(FakeTimer {
                fn_: Mutex::new(f),
                cancelled: Mutex::new(false),
            });
            self.created.lock().unwrap().push(t.clone());
            Box::new(t)
        }
    }

    type CoreFactory =
        Box<dyn Fn(&[String], RfArgs) -> Result<Arc<FakeRunner>, std::io::Error> + Send + Sync>;

    struct Ctx {
        core: ServiceCore<CoreFactory, Timers>,
        sent: Arc<Mutex<Vec<Value>>>,
        runners: Arc<Mutex<Vec<Arc<FakeRunner>>>>,
        timers: Arc<Mutex<Vec<Arc<FakeTimer>>>>,
    }

    fn ctx() -> Ctx {
        let sent: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let runners: Arc<Mutex<Vec<Arc<FakeRunner>>>> = Arc::new(Mutex::new(Vec::new()));
        let timers: Arc<Mutex<Vec<Arc<FakeTimer>>>> = Arc::new(Mutex::new(Vec::new()));
        let sent2 = sent.clone();
        let runners2 = runners.clone();
        let timers2 = timers.clone();
        let factory: CoreFactory = Box::new(
            move |argv: &[String], args: RfArgs| -> Result<Arc<FakeRunner>, std::io::Error> {
                let r = Arc::new(FakeRunner {
                    argv: argv.to_vec(),
                    on_output: args.on_output,
                    on_exit: args.on_exit,
                    c: Mutex::new(Counters::default()),
                });
                runners2.lock().unwrap().push(r.clone());
                Ok(r)
            },
        );
        let core = ServiceCore::new(
            factory,
            move |m: &Value| sent2.lock().unwrap().push(m.clone()),
            "C:\\oc\\openconnect.exe",
            Timers { created: timers2 },
        );
        Ctx {
            core,
            sent,
            runners,
            timers,
        }
    }

    fn errors(ctx: &Ctx) -> Vec<String> {
        ctx.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.get("ev") == Some(&json!("error")))
            .map(|m| m["msg"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn connect_input_output_exit() {
        let c = ctx();
        c.core.handle(&ok_msg());
        let r = c.runners.lock().unwrap()[0].clone();
        assert_eq!(r.argv[2], "vpn.exemplo.com:4443");
        r.call_output("Password: ");
        c.core.handle(&json!({"op": "input", "text": "segredo\n"}));
        assert_eq!(r.c.lock().unwrap().written, vec!["segredo\n".to_string()]);
        r.call_exit(0);
        assert_eq!(
            *c.sent.lock().unwrap(),
            vec![
                json!({"ev": "output", "text": "Password: "}),
                json!({"ev": "exit", "code": 0})
            ]
        );
        assert!(!c.core.running());
    }

    #[test]
    fn rejects_bad_requests() {
        let c = ctx();
        c.core.handle(&json!({"op": "connect", "host": "vpn.exemplo.com", "port": 4443, "user": "--script=calc.exe", "cert": PIN}));
        c.core.handle(&json!({"op": "input", "text": "x\n"}));
        c.core.handle(&json!({"op": "formatar_c"}));
        assert!(c.runners.lock().unwrap().is_empty());
        assert_eq!(errors(&c).len(), 3);
    }

    #[test]
    fn only_one_tunnel() {
        let c = ctx();
        c.core.handle(&ok_msg());
        c.core.handle(&ok_msg());
        assert_eq!(c.runners.lock().unwrap().len(), 1);
        assert!(errors(&c)[0].contains("já existe"));
    }

    #[test]
    fn stop_logout_then_kill() {
        let c = ctx();
        c.core.handle(&ok_msg());
        let r = c.runners.lock().unwrap()[0].clone();
        c.core.handle(&json!({"op": "stop", "force": false}));
        let cc = r.c.lock().unwrap();
        assert_eq!((cc.interrupts, cc.kills), (1, 0));
        drop(cc);
        c.timers.lock().unwrap()[0].fire();
        assert_eq!(r.c.lock().unwrap().kills, 1);
    }

    #[test]
    fn stop_force_kills_now() {
        let c = ctx();
        c.core.handle(&ok_msg());
        c.core.handle(&json!({"op": "stop", "force": true}));
        assert_eq!(c.runners.lock().unwrap()[0].c.lock().unwrap().kills, 1);
    }

    #[test]
    fn exit_cancels_pending_kill() {
        let c = ctx();
        c.core.handle(&ok_msg());
        let r = c.runners.lock().unwrap()[0].clone();
        c.core.handle(&json!({"op": "stop", "force": false}));
        r.call_exit(0);
        assert!(*c.timers.lock().unwrap()[0].cancelled.lock().unwrap());
    }

    #[test]
    fn client_gone_stops_tunnel() {
        let c = ctx();
        c.core.handle(&ok_msg());
        c.core.client_gone();
        assert_eq!(c.runners.lock().unwrap()[0].c.lock().unwrap().interrupts, 1);
    }

    #[test]
    fn std_timer_fires_after_delay() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;
        let fired = Arc::new(AtomicBool::new(false));
        let f = Arc::clone(&fired);
        let t = StdTimerFactory.make(0, Box::new(move || f.store(true, Ordering::SeqCst)));
        t.start();
        let fim = Instant::now() + std::time::Duration::from_secs(2);
        while !fired.load(Ordering::SeqCst) && Instant::now() < fim {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(fired.load(Ordering::SeqCst), "timer de 0s deveria disparar");
    }

    #[test]
    fn std_timer_cancel_prevents_fire() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fired = Arc::new(AtomicBool::new(false));
        let f = Arc::clone(&fired);
        let t = StdTimerFactory.make(1, Box::new(move || f.store(true, Ordering::SeqCst)));
        t.start();
        t.cancel();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !fired.load(Ordering::SeqCst),
            "cancelado, nao dispara no intervalo"
        );
    }

    #[test]
    fn ping() {
        let c = ctx();
        c.core.handle(&json!({"op": "ping"}));
        let sent = c.sent.lock().unwrap();
        assert_eq!(sent.last().unwrap()["ev"], "pong");
        assert_eq!(sent.last().unwrap()["running"], false);
    }
}
