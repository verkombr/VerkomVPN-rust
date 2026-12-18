//! Sessao de conexao, independente de interface e de plataforma.
//!
//! Testa os links em ordem (failover), confere o certificado fixado, responde
//! a senha, pede o token a interface, detecta a conexao, reconecta no modo
//! persistente e encerra sem travar.
//!
//! Quem usa fornece tres objetos ([`Ui`], [`Backend`], [`Loop`]). Os eventos
//! do backend podem chegar de qualquer thread: sao repostados na thread
//! principal pelo loop.

use std::error::Error;
use std::sync::{Arc, Mutex};

use crate::cert;
use crate::config::Config;
use crate::failover::{Decision, StopReason};
use crate::gateway::split_gw;
use crate::prompts::{self, Prompt};
use crate::{engine_label, OFFLINE_RETRY, PASSWORD_REJECTED};

/// s para o logout limpo antes de forcar.
pub const LOGOUT_TIMEOUT: u64 = 6;
/// s ate liberar a interface mesmo sem confirmacao.
pub const STOP_WATCHDOG: u64 = 15;

/// Interface (thread principal so).
pub trait Ui: Send + Sync {
    fn log(&self, text: &str);
    fn status(&self, text: &str);
    fn ask_token(&self, session: Arc<Session>);
    fn close_token(&self);
    fn notify(&self, title: &str, body: &str);
    fn confirm_cert(
        &self,
        key: &str,
        old: &str,
        new: &str,
        on_answer: Box<dyn FnOnce(bool) + Send>,
    );
    fn changed(&self, session: Arc<Session>);
    fn finished(&self, session: Arc<Session>, msg: &str);
}

/// Handle do processo do cliente VPN (OpenConnect/openfortivpn).
pub trait TunnelHandle: Send + Sync {
    fn write(&self, text: &str) -> Result<(), std::io::Error>;
    fn stop(&self, force: bool);
}

/// Backend: inicia o cliente VPN. O handle devolve saida/exit via
/// [`SessionEvents`], de qualquer thread.
pub trait Backend: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        events: SessionEvents,
        engine: &str,
        host: &str,
        port: u32,
        user: &str,
        cert_sha256: &str,
        cert_pin: Option<&str>,
    ) -> Result<Box<dyn TunnelHandle>, std::io::Error>;
}

/// Loop da thread principal (thread-safe).
pub trait Loop: Send + Sync {
    fn post(&self, f: Box<dyn FnOnce() + Send>);
    fn call_later(&self, sec: u64, f: Box<dyn FnOnce() + Send>) -> u64;
    fn cancel(&self, id: u64);
}

/// Teste de gateway: TLS + certificado (padrao: [`cert::get_server_cert`]).
pub type Probe = dyn Fn(&str, u32) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> + Send + Sync;

/// Ponte que o backend usa para reportar saida e saida do processo.
#[derive(Clone)]
pub struct SessionEvents(Arc<Session>);

impl SessionEvents {
    pub fn on_output(&self, text: &str) {
        self.0.on_output(text)
    }
    pub fn on_exit(&self, code: i64) {
        self.0.on_exit(code)
    }
}

struct Inner {
    idx: i32,
    connected: bool,
    ever_connected: bool,
    otp_prompted: bool,
    auth_failed: bool,
    pw_sent: bool,
    fail_msg: Option<String>,
    stopping: bool,
    stop_msg: Option<String>,
    done: bool,
    handle: Option<Arc<dyn TunnelHandle>>,
    timer: Option<u64>,
    buf: String,
}

/// Uma conexao: failover entre os links, certificado fixado e controle da
/// sessao (thread principal).
pub struct Session {
    name: String,
    gws: Vec<String>,
    user: String,
    pw: String,
    engine: String,
    persistent: bool,
    config: Mutex<Config>,
    ui: Arc<dyn Ui>,
    backend: Arc<dyn Backend>,
    loop_: Arc<dyn Loop>,
    probe: Arc<Probe>,
    inner: Mutex<Inner>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        gateways: Vec<String>,
        user: &str,
        password: &str,
        engine: &str,
        persistent: bool,
        config: Config,
        ui: Arc<dyn Ui>,
        backend: Arc<dyn Backend>,
        loop_: Arc<dyn Loop>,
        probe: Arc<Probe>,
    ) -> Arc<Session> {
        Arc::new(Session {
            name: name.to_string(),
            gws: gateways,
            user: user.to_string(),
            pw: password.to_string(),
            engine: engine.to_string(),
            persistent,
            config: Mutex::new(config),
            ui,
            backend,
            loop_,
            probe,
            inner: Mutex::new(Inner {
                idx: -1,
                connected: false,
                ever_connected: false,
                otp_prompted: false,
                auth_failed: false,
                pw_sent: false,
                fail_msg: None,
                stopping: false,
                stop_msg: None,
                done: false,
                handle: None,
                timer: None,
                buf: String::new(),
            }),
        })
    }

    pub fn start(self: &Arc<Session>) {
        self.probe_from(0);
    }

    pub fn connected(&self) -> bool {
        self.inner.lock().unwrap().connected
    }

    /// Nome do cliente (perfil) da sessao — a tela marca a linha ativa.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn idx(&self) -> i32 {
        self.inner.lock().unwrap().idx
    }

    pub fn timer_set(&self) -> bool {
        self.inner.lock().unwrap().timer.is_some()
    }

    pub fn send_token(self: &Arc<Session>, code: &str) {
        let (do_it, code) = {
            let st = self.inner.lock().unwrap();
            (!code.is_empty() && !st.stopping, code.to_string())
        };
        if !do_it {
            return;
        }
        self.write(&format!("{code}\n"));
        self.ui.status("Token enviado, aguardando túnel…");
    }

    // ------------------------------------------------------------ inicio --

    fn probe_from(self: &Arc<Session>, start: usize) {
        {
            let mut st = self.inner.lock().unwrap();
            st.timer = None;
            if st.stopping {
                return;
            }
        }
        self.ui.status("Procurando endereço online…");
        let s = self.clone();
        std::thread::Builder::new()
            .name("verkomvpn-probe".into())
            .spawn(move || s.probe_thread(start))
            .ok();
    }

    fn probe_thread(self: &Arc<Session>, start: usize) {
        let (gws, engine, loop_) = (
            self.gws.clone(),
            self.engine.clone(),
            Arc::clone(&self.loop_),
        );
        for (i, gw) in gws.iter().enumerate().skip(start) {
            if self.inner.lock().unwrap().stopping {
                return;
            }
            let Some((host, port)) = split_gw(gw).ok() else {
                continue;
            };
            let shown = host.clone();
            let s1 = self.clone();
            loop_.post(Box::new(move || {
                s1.ui
                    .log(&format!("Link {}: testando {shown}:{port}…", i + 1));
            }));
            match (self.probe)(&host, port) {
                Err(e) => {
                    let msg = e.to_string();
                    let s1 = self.clone();
                    loop_.post(Box::new(move || s1.ui.log(&format!("  offline ({msg})"))));
                    continue;
                }
                Ok(der) => {
                    let sha = cert::cert_sha256(&der);
                    let pin = cert::cert_spki_pin(&der).ok();
                    if engine == crate::ENGINE_OPENCONNECT && pin.is_none() {
                        let s1 = self.clone();
                        loop_.post(Box::new(move || {
                            s1.ui.log("  certificado ilegível para o OpenConnect")
                        }));
                        continue;
                    }
                    let s1 = self.clone();
                    loop_.post(Box::new(move || s1.ui.log("  online")));
                    let host2 = host.clone();
                    let pin2 = pin.clone();
                    let s2 = self.clone();
                    loop_.post(Box::new(move || {
                        s2.gateway_found(i, &host2, port, &sha, pin2.as_deref());
                    }));
                    return;
                }
            }
        }
        let s = self.clone();
        loop_.post(Box::new(move || s.no_gateway()));
    }

    fn no_gateway(self: &Arc<Session>) {
        let (stopping, persistent, ever, name) = {
            let st = self.inner.lock().unwrap();
            (
                st.stopping,
                self.persistent,
                st.ever_connected,
                self.name.clone(),
            )
        };
        if stopping {
            return;
        }
        if persistent && ever {
            self.ui.status(&format!(
                "Nenhum endereço online. Tentando de novo em {OFFLINE_RETRY}s…"
            ));
            let s = self.clone();
            self.inner.lock().unwrap().timer = Some(
                self.loop_
                    .call_later(OFFLINE_RETRY, Box::new(move || s.probe_from(0))),
            );
        } else {
            self.stop(&format!("Nenhum endereço online para {name}."));
        }
    }

    fn gateway_found(
        self: &Arc<Session>,
        idx: usize,
        host: &str,
        port: u32,
        sha: &str,
        pin: Option<&str>,
    ) {
        if self.inner.lock().unwrap().stopping {
            return;
        }
        let key = format!("{host}:{port}");
        // le do disco: o app pode ter salvo algo depois que a sessao comecou
        let state = {
            let mut cfg = self.config.lock().unwrap();
            cfg.refresh();
            cert::check_pin(&cfg.certs(), &key, sha)
        };
        if matches!(state, cert::PinState::New | cert::PinState::Ok) {
            if state == cert::PinState::New {
                if let Err(e) = self.config.lock().unwrap().record_cert(&key, sha) {
                    self.ui.log(&format!(
                        "Não foi possível salvar o certificado de {key}: {e}"
                    ));
                }
                self.ui
                    .log(&format!("Certificado de {key} registrado: {sha}"));
            }
            self.start_tunnel(idx, host, port, sha, pin);
            return;
        }
        let old = self.config.lock().unwrap().certs()[&key]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let s = self.clone();
        let (key2, sha2, host2, pin2) = (
            key.clone(),
            sha.to_string(),
            host.to_string(),
            pin.map(str::to_string),
        );
        self.ui.confirm_cert(
            &key,
            &old,
            sha,
            Box::new(move |trust| {
                if s.inner.lock().unwrap().stopping {
                    return;
                }
                if trust {
                    if let Err(e) = s.config.lock().unwrap().record_cert(&key2, &sha2) {
                        s.ui.log(&format!(
                            "Não foi possível salvar o certificado de {key2}: {e}"
                        ));
                    }
                    s.start_tunnel(idx, &host2, port, &sha2, pin2.as_deref());
                } else {
                    s.stop("Conexão cancelada (certificado alterado).");
                }
            }),
        );
    }

    fn start_tunnel(
        self: &Arc<Session>,
        idx: usize,
        host: &str,
        port: u32,
        sha: &str,
        pin: Option<&str>,
    ) {
        let mut st = self.inner.lock().unwrap();
        st.idx = idx as i32;
        st.connected = false;
        st.otp_prompted = false;
        st.auth_failed = false;
        st.pw_sent = false;
        st.fail_msg = None;
        st.buf.clear();
        drop(st);
        let label = engine_label(&self.engine);
        self.ui.log(&format!("Motor: {label}"));
        let events = SessionEvents(self.clone());
        let (res, name) = (
            self.backend
                .start(events, &self.engine, host, port, &self.user, sha, pin),
            self.name.clone(),
        );
        let label2 = engine_label(&self.engine);
        match res {
            Ok(handle) => {
                self.inner.lock().unwrap().handle = Some(Arc::from(handle));
                self.ui
                    .status(&format!("Autenticando — {name} (endereço {})…", idx + 1));
                self.ui.changed(self.clone());
            }
            Err(e) => {
                self.stop(&format!("Falha ao iniciar {label2}: {e}"));
            }
        }
    }

    // ------------------------------------------------ eventos do backend --

    pub fn on_output(self: &Arc<Session>, text: &str) {
        let s = self.clone();
        let text = text.to_string();
        self.loop_.post(Box::new(move || s.output(&text)));
    }

    pub fn on_exit(self: &Arc<Session>, code: i64) {
        let s = self.clone();
        self.loop_.post(Box::new(move || s.exit(code)));
    }

    fn output(self: &Arc<Session>, text: &str) {
        let mut st = self.inner.lock().unwrap();
        st.buf
            .push_str(&prompts::strip_ansi(text).replace('\r', ""));
        // linhas completas agora; o que sobra (sem '\n' final) fica no buf e
        // ainda passa pela classificacao de prompt (como no Python)
        let mut lines: Vec<String> = Vec::new();
        if let Some(pos) = st.buf.rfind('\n') {
            let pending = st.buf[..pos].to_string();
            st.buf.drain(..=pos);
            lines = pending
                .split('\n')
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string)
                .collect();
        }
        let buf = st.buf.clone();
        drop(st);
        for line in &lines {
            self.line(line);
        }
        let kind = prompts::classify_prompt(&buf);
        match kind {
            Some(Prompt::Otp) => {
                self.inner.lock().unwrap().otp_prompted = true;
                self.ui.log(&buf);
                self.inner.lock().unwrap().buf.clear();
                if !self.inner.lock().unwrap().stopping {
                    self.ui.ask_token(self.clone());
                }
            }
            Some(Prompt::Password) => {
                self.inner.lock().unwrap().buf.clear();
                let pw_sent = self.inner.lock().unwrap().pw_sent;
                if pw_sent {
                    // o servidor pediu a senha de novo: ela foi recusada. Nunca
                    // reenviar em loop (o FortiGate pode bloquear o usuario).
                    self.ui.log("Password: (pedida de novo — senha recusada)");
                    let mut st = self.inner.lock().unwrap();
                    st.auth_failed = true;
                    st.fail_msg = Some(PASSWORD_REJECTED.to_string());
                    drop(st);
                    self.stop(PASSWORD_REJECTED);
                    return;
                }
                self.inner.lock().unwrap().pw_sent = true;
                self.ui.log("Password: ********");
                self.write(&format!("{}\n", self.pw));
            }
            Some(Prompt::Cert) => {
                let buf = {
                    let mut st = self.inner.lock().unwrap();
                    std::mem::take(&mut st.buf)
                };
                self.ui.log(&format!("{buf} no"));
                let mut st = self.inner.lock().unwrap();
                st.auth_failed = true;
                st.fail_msg =
                    Some("O certificado do gateway mudou durante a conexão. Tente de novo.".into());
                drop(st);
                self.write("no\n");
            }
            None => {}
        }
    }

    fn line(self: &Arc<Session>, line: &str) {
        self.ui.log(line);
        let low = line.to_lowercase();
        let mut st = self.inner.lock().unwrap();
        if prompts::is_connected_line(line) && !st.connected {
            st.connected = true;
            st.ever_connected = true;
            let name = self.name.clone();
            let idx = st.idx;
            drop(st);
            self.ui.close_token();
            let extra = if self.persistent {
                " · persistente"
            } else {
                ""
            };
            self.ui.status(&format!(
                "✅ Conectado — {name} (endereço {idx}){extra}",
                idx = idx + 1
            ));
            self.ui.notify(
                "VPN conectada",
                &format!("{name} pelo endereço {}", idx + 1),
            );
            self.ui.changed(self.clone());
        } else if prompts::is_auth_failure(line) {
            st.auth_failed = true;
        } else if low.contains("error") && !st.connected && !st.stopping {
            drop(st);
            self.ui.status(line.trim());
        }
    }

    fn write(&self, text: &str) {
        let handle = self.inner.lock().unwrap().handle.clone();
        if let Some(h) = handle {
            if let Err(e) = h.write(text) {
                self.ui.log(&format!("Falha ao enviar ao cliente VPN: {e}"));
            }
        }
    }

    fn exit(self: &Arc<Session>, code: i64) {
        let mut st = self.inner.lock().unwrap();
        st.handle = None;
        drop(st);
        self.ui.close_token();
        let (done, stopping, stop_msg, was_up, idx, gws_len, persistent, ever, auth, otp, name) = {
            let st = self.inner.lock().unwrap();
            (
                st.done,
                st.stopping,
                st.stop_msg.clone(),
                st.connected,
                st.idx,
                self.gws.len(),
                self.persistent,
                st.ever_connected,
                st.auth_failed,
                st.otp_prompted,
                self.name.clone(),
            )
        };
        if done {
            return;
        }
        if stopping {
            self.finish(stop_msg.as_deref().unwrap_or("Desconectado"));
            return;
        }
        {
            let mut st = self.inner.lock().unwrap();
            st.connected = false;
        }
        self.ui.changed(self.clone());
        let decision = crate::failover::decide_after_exit(
            was_up,
            persistent,
            ever,
            auth,
            otp,
            idx + 1 < gws_len as i32,
        );
        match decision {
            Decision::Reconnect(secs) => {
                self.ui.log("Túnel caiu. Reconectando…");
                self.ui
                    .notify("VPN caiu", &format!("{name}: reconectando…"));
                self.ui
                    .status(&format!("Túnel caiu. Reconectando em {secs}s…"));
                let s = self.clone();
                self.inner.lock().unwrap().timer = Some(
                    self.loop_
                        .call_later(secs, Box::new(move || s.probe_from(0))),
                );
            }
            Decision::NextLink => {
                self.ui.log(&format!(
                    "Link {} falhou antes da autenticação; tentando o próximo.",
                    idx + 1
                ));
                self.probe_from(idx as usize + 1);
            }
            Decision::Retry(secs) => {
                self.ui.status(&format!(
                    "Nenhum endereço funcionou. Tentando de novo em {secs}s…"
                ));
                let s = self.clone();
                self.inner.lock().unwrap().timer = Some(
                    self.loop_
                        .call_later(secs, Box::new(move || s.probe_from(0))),
                );
            }
            Decision::Stop(reason) => {
                let msg = match reason {
                    StopReason::Dropped => {
                        self.ui.notify("VPN caiu", &name);
                        "Conexão caiu.".to_string()
                    }
                    StopReason::Auth => {
                        self.inner
                            .lock()
                            .unwrap()
                            .fail_msg
                            .clone()
                            .unwrap_or_else(|| {
                                "Autenticação recusada: confira usuário, senha ou token."
                                    .to_string()
                            })
                    }
                    StopReason::AfterOtp => {
                        format!("Conexão falhou após o token (código {code}). Veja o log.")
                    }
                    StopReason::Failed => {
                        format!("Conexão encerrada (código {code}). Veja o log.")
                    }
                };
                self.stop(&msg);
            }
        }
    }

    // --------------------------------------------------------- encerrar --

    /// Conectado: logout limpo e, se demorar, encerra. Senao: encerra ja.
    pub fn stop(self: &Arc<Session>, msg: &str) {
        let mut st = self.inner.lock().unwrap();
        if st.done {
            return;
        }
        if st.stopping {
            if st.stop_msg.is_none() {
                st.stop_msg = Some(msg.to_string());
            }
            return;
        }
        st.stopping = true;
        st.stop_msg = Some(msg.to_string());
        let timer = st.timer.take();
        let handle = st.handle.clone();
        let connected = st.connected;
        drop(st);
        if let Some(t) = timer {
            self.loop_.cancel(t);
        }
        self.ui.close_token();
        let Some(handle) = handle else {
            self.finish(msg);
            return;
        };
        if connected {
            self.ui.status("Desconectando…");
            handle.stop(false);
            let s = self.clone();
            self.loop_
                .call_later(LOGOUT_TIMEOUT, Box::new(move || s.force_stop()));
        } else {
            self.ui.status("Cancelando…");
            handle.stop(true);
        }
        let s = self.clone();
        self.loop_
            .call_later(STOP_WATCHDOG, Box::new(move || s.watchdog()));
        self.ui.changed(self.clone());
    }

    fn force_stop(&self) {
        let st = self.inner.lock().unwrap();
        if !st.done {
            if let Some(h) = st.handle.as_ref() {
                h.stop(true);
            }
        }
    }

    fn watchdog(self: &Arc<Session>) {
        if !self.inner.lock().unwrap().done {
            self.ui
                .log("O cliente VPN não confirmou o encerramento a tempo.");
            self.finish(
                "Encerramento não confirmado. Se a rede estiver estranha, \
                 desconecte e reconecte o Wi-Fi/cabo.",
            );
        }
    }

    fn finish(self: &Arc<Session>, msg: &str) {
        let mut st = self.inner.lock().unwrap();
        if st.done {
            return;
        }
        st.done = true;
        st.connected = false;
        drop(st);
        self.ui.finished(self.clone(), msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert;
    use crate::config::Config;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    static DER: &[u8] = include_bytes!("../tests/data/cert-rsa.der");
    static DER_OTHER: &[u8] = include_bytes!("../tests/data/cert-ec.der");

    fn sha() -> String {
        cert::cert_sha256(DER)
    }

    fn sha_other() -> String {
        cert::cert_sha256(DER_OTHER)
    }

    fn pin() -> String {
        cert::cert_spki_pin(DER).unwrap()
    }

    // ---------------------------------------------------------- loop fake --
    type Pending = (u64, Box<dyn FnOnce() + Send>);

    /// post/call_later com relogio virtual; a thread de probe posta na fila.
    struct VLoop {
        q: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
        now: Mutex<u64>,
        timers: Mutex<BTreeMap<u64, Pending>>,
        next_id: Mutex<u64>,
    }

    impl VLoop {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                q: Mutex::new(Vec::new()),
                now: Mutex::new(0),
                timers: Mutex::new(BTreeMap::new()),
                next_id: Mutex::new(0),
            })
        }

        fn pump(&self, until: impl Fn() -> bool, timeout_ms: u64) -> bool {
            let end = Instant::now() + Duration::from_millis(timeout_ms);
            loop {
                if let Some(f) = self.q.lock().unwrap().pop() {
                    f();
                    continue;
                }
                if until() {
                    return true;
                }
                if Instant::now() >= end {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            until()
        }

        fn advance(&self, sec: u64) {
            *self.now.lock().unwrap() += sec;
            let now = *self.now.lock().unwrap();
            let due = {
                let mut t = self.timers.lock().unwrap();
                let ids: Vec<u64> = t
                    .iter()
                    .filter(|(_, (at, _))| *at <= now)
                    .map(|(id, _)| *id)
                    .collect();
                let mut v = Vec::new();
                for id in ids {
                    if let Some((at, f)) = t.remove(&id) {
                        v.push((at, f));
                    }
                }
                v.sort_by_key(|(at, _)| *at);
                v
            };
            for (_, f) in due {
                f();
            }
            self.pump(|| false, 200);
        }
    }

    impl Loop for VLoop {
        fn post(&self, f: Box<dyn FnOnce() + Send>) {
            self.q.lock().unwrap().push(f);
        }

        fn call_later(&self, sec: u64, f: Box<dyn FnOnce() + Send>) -> u64 {
            let at = *self.now.lock().unwrap() + sec;
            let id = {
                let mut n = self.next_id.lock().unwrap();
                *n += 1;
                *n
            };
            self.timers.lock().unwrap().insert(id, (at, f));
            id
        }

        fn cancel(&self, id: u64) {
            self.timers.lock().unwrap().remove(&id);
        }
    }

    // --------------------------------------------------------------- ui fake --
    struct UI {
        statuses: Mutex<Vec<String>>,
        token_asks: AtomicU32,
        token_open: AtomicBool,
        finished_msg: Mutex<Option<String>>,
        cert_answer: AtomicBool,
        cert_asked: Mutex<Option<String>>,
    }

    impl UI {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                statuses: Mutex::new(Vec::new()),
                token_asks: AtomicU32::new(0),
                token_open: AtomicBool::new(false),
                finished_msg: Mutex::new(None),
                cert_answer: AtomicBool::new(true),
                cert_asked: Mutex::new(None),
            })
        }

        fn statuses(&self) -> Vec<String> {
            self.statuses.lock().unwrap().clone()
        }
        fn token_asks(&self) -> u32 {
            self.token_asks.load(Ordering::SeqCst)
        }
        fn token_open(&self) -> bool {
            self.token_open.load(Ordering::SeqCst)
        }
        fn finished(&self) -> Option<String> {
            self.finished_msg.lock().unwrap().clone()
        }
        fn cert_asked(&self) -> Option<String> {
            self.cert_asked.lock().unwrap().clone()
        }
    }

    impl Ui for UI {
        fn log(&self, _text: &str) {}
        fn status(&self, text: &str) {
            self.statuses.lock().unwrap().push(text.to_string());
        }
        fn ask_token(&self, _session: Arc<Session>) {
            self.token_asks.fetch_add(1, Ordering::SeqCst);
            self.token_open.store(true, Ordering::SeqCst);
        }
        fn close_token(&self) {
            self.token_open.store(false, Ordering::SeqCst);
        }
        fn notify(&self, _title: &str, _body: &str) {}
        fn confirm_cert(
            &self,
            key: &str,
            _old: &str,
            _new: &str,
            on_answer: Box<dyn FnOnce(bool) + Send>,
        ) {
            *self.cert_asked.lock().unwrap() = Some(key.to_string());
            on_answer(self.cert_answer.load(Ordering::SeqCst));
        }
        fn changed(&self, _session: Arc<Session>) {}
        fn finished(&self, _session: Arc<Session>, msg: &str) {
            *self.finished_msg.lock().unwrap() = Some(msg.to_string());
        }
    }

    // ---------------------------------------------------------- backend fake --
    struct Handle {
        events: SessionEvents,
        args: (String, String, u32, String, String, Option<String>),
        written: Mutex<Vec<String>>,
        stops: Mutex<Vec<bool>>,
    }

    impl Handle {
        fn written(&self) -> Vec<String> {
            self.written.lock().unwrap().clone()
        }
        fn stops(&self) -> Vec<bool> {
            self.stops.lock().unwrap().clone()
        }
        fn out(&self, text: &str) {
            self.events.on_output(text)
        }
        fn exit(&self, code: i64) {
            self.events.on_exit(code)
        }
    }

    impl TunnelHandle for Handle {
        fn write(&self, text: &str) -> Result<(), std::io::Error> {
            self.written.lock().unwrap().push(text.to_string());
            Ok(())
        }
        fn stop(&self, force: bool) {
            self.stops.lock().unwrap().push(force);
        }
    }

    impl TunnelHandle for Arc<Handle> {
        fn write(&self, text: &str) -> Result<(), std::io::Error> {
            TunnelHandle::write(&**self, text)
        }
        fn stop(&self, force: bool) {
            TunnelHandle::stop(&**self, force)
        }
    }

    struct FakeBackend {
        handles: Mutex<Vec<Arc<Handle>>>,
    }

    impl FakeBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                handles: Mutex::new(Vec::new()),
            })
        }
        fn count(&self) -> usize {
            self.handles.lock().unwrap().len()
        }
        fn handle(&self, i: usize) -> Arc<Handle> {
            self.handles.lock().unwrap()[i].clone()
        }
    }

    impl Backend for FakeBackend {
        fn start(
            &self,
            events: SessionEvents,
            engine: &str,
            host: &str,
            port: u32,
            user: &str,
            cert_sha256: &str,
            cert_pin: Option<&str>,
        ) -> Result<Box<dyn TunnelHandle>, std::io::Error> {
            let h = Arc::new(Handle {
                events,
                args: (
                    engine.to_string(),
                    host.to_string(),
                    port,
                    user.to_string(),
                    cert_sha256.to_string(),
                    cert_pin.map(str::to_string),
                ),
                written: Mutex::new(Vec::new()),
                stops: Mutex::new(Vec::new()),
            });
            self.handles.lock().unwrap().push(h.clone());
            Ok(Box::new(h))
        }
    }

    // ------------------------------------------------------------------ ctx --
    fn ok_probe() -> Arc<Probe> {
        Arc::new(
            |_host: &str, _port: u32| -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
                Ok(DER.to_vec())
            },
        )
    }

    fn flaky_probe() -> Arc<Probe> {
        Arc::new(
            |host: &str, _port: u32| -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
                if host == "down.com" {
                    Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timeout",
                    )))
                } else {
                    Ok(DER.to_vec())
                }
            },
        )
    }

    struct Ctx {
        tmp: tempfile::TempDir,
        lp: Arc<VLoop>,
        ui: Arc<UI>,
        backend: Arc<FakeBackend>,
    }

    impl Ctx {
        fn new() -> Self {
            Self {
                tmp: tempfile::tempdir().unwrap(),
                lp: VLoop::new(),
                ui: UI::new(),
                backend: FakeBackend::new(),
            }
        }

        fn config_path(&self) -> std::path::PathBuf {
            self.tmp.path().join("c.json")
        }

        fn seed_cert(&self, key: &str, sha: &str) {
            let mut cfg = Config::new(self.config_path());
            cfg.load();
            cfg.certs_mut()
                .insert(key.to_string(), serde_json::Value::String(sha.to_string()));
            cfg.save().unwrap();
        }

        fn read_cert(&self, key: &str) -> Option<String> {
            let mut cfg = Config::new(self.config_path());
            cfg.load();
            cfg.certs()
                .get(key)
                .and_then(|v| v.as_str().map(str::to_string))
        }

        fn make(&self, gws: &[&str], persistent: bool, probe: Option<Arc<Probe>>) -> Arc<Session> {
            let mut cfg = Config::new(self.config_path());
            cfg.load();
            let ui = self.ui.clone();
            let ui: Arc<dyn Ui> = ui;
            let backend = self.backend.clone();
            let backend: Arc<dyn Backend> = backend;
            let lp = self.lp.clone();
            let lp: Arc<dyn Loop> = lp;
            Session::new(
                "Cliente",
                gws.iter().map(|g| g.to_string()).collect(),
                "joao",
                "segredo",
                "openconnect",
                persistent,
                cfg,
                ui,
                backend,
                lp,
                probe.unwrap_or_else(ok_probe),
            )
        }

        fn started(&self, n: usize) -> Arc<Handle> {
            let b = self.backend.clone();
            assert!(
                self.lp.pump(move || b.count() >= n, 3000),
                "cliente VPN nao foi iniciado"
            );
            self.backend.handle(n - 1)
        }

        /// Conecta ate o "Configured as": senha pedida e respondida, token
        /// enviado, tunel estabelecido.
        fn connect_with_token(&self) -> (Arc<Session>, Arc<Handle>) {
            let s = self.make(&["a.com:4443"], false, None);
            s.start();
            let h = self.started(1);
            h.out("\x1b[?25lPOST https://a.com:4443/remote/login\r\nPassword: ");
            assert!(self.lp.pump(|| !h.written().is_empty(), 3000));
            assert_eq!(h.written(), vec!["segredo\n".to_string()]);
            h.out("\r\nCode: ");
            assert!(self.lp.pump(|| self.ui.token_asks() >= 1, 3000));
            assert_eq!(self.ui.token_asks(), 1);
            s.send_token("123456");
            assert_eq!(h.written().last().unwrap(), "123456\n");
            h.out("Configured as 10.0.0.9, with SSL disconnected and DTLS established\r\n");
            assert!(self.lp.pump(|| s.connected(), 3000));
            (s, h)
        }
    }

    impl Default for Ctx {
        fn default() -> Self {
            Self::new()
        }
    }

    #[test]
    fn backend_args_and_connected() {
        let c = Ctx::new();
        let (s, h) = c.connect_with_token();
        assert_eq!(
            h.args,
            (
                "openconnect".to_string(),
                "a.com".to_string(),
                4443,
                "joao".to_string(),
                sha(),
                Some(pin())
            )
        );
        assert!(s.connected());
        assert!(!c.ui.token_open());
        assert!(c
            .ui
            .statuses()
            .contains(&"✅ Conectado — Cliente (endereço 1)".to_string()));
        for st in c.ui.statuses() {
            assert!(!st.contains("a.com"));
        }
    }

    #[test]
    fn disconnect_clean() {
        let c = Ctx::new();
        let (s, h) = c.connect_with_token();
        s.stop("Desconectado");
        assert_eq!(h.stops(), vec![false]); // logout limpo primeiro
        h.exit(0);
        assert!(c.lp.pump(|| c.ui.finished().is_some(), 3000));
        assert_eq!(c.ui.finished().as_deref(), Some("Desconectado"));
    }

    #[test]
    fn disconnect_escalates_when_logout_hangs() {
        let c = Ctx::new();
        let (s, h) = c.connect_with_token();
        s.stop("Desconectado");
        c.lp.advance(LOGOUT_TIMEOUT);
        assert_eq!(h.stops(), vec![false, true]); // depois forca
    }

    #[test]
    fn cancel_token_is_immediate() {
        let c = Ctx::new();
        let s = c.make(&["a.com:4443"], false, None);
        s.start();
        let h = c.started(1);
        h.out("Password: ");
        h.out("\nCode: ");
        assert!(c.lp.pump(|| c.ui.token_asks() >= 1, 3000));
        s.stop("Cancelado.");
        assert_eq!(h.stops(), vec![true]); // sem esperar logout
        h.exit(1);
        assert!(c.lp.pump(|| c.ui.finished().is_some(), 3000));
        assert_eq!(c.ui.finished().as_deref(), Some("Cancelado."));
    }

    #[test]
    fn watchdog_frees_ui() {
        let c = Ctx::new();
        let s = c.make(&["a.com:4443"], false, None);
        s.start();
        c.started(1);
        s.stop("Cancelado.");
        c.lp.advance(STOP_WATCHDOG);
        assert!(c
            .ui
            .finished()
            .as_deref()
            .unwrap()
            .contains("Encerramento não confirmado"));
    }

    #[test]
    fn failover_skips_offline_link() {
        let c = Ctx::new();
        let s = c.make(&["down.com:443", "up.com:4443"], false, Some(flaky_probe()));
        s.start();
        let h = c.started(1);
        assert_eq!((h.args.1.as_str(), h.args.2), ("up.com", 4443));
        assert_eq!(s.idx(), 1);
    }

    #[test]
    fn next_link_when_first_fails_before_auth() {
        let c = Ctx::new();
        let s = c.make(&["a.com:443", "b.com:443"], false, None);
        s.start();
        c.started(1).exit(1);
        let h2 = c.started(2);
        assert_eq!(h2.args.1, "b.com");
    }

    #[test]
    fn no_next_link_after_token() {
        let c = Ctx::new();
        let s = c.make(&["a.com:443", "b.com:443"], false, None);
        s.start();
        let h = c.started(1);
        h.out("Code: ");
        assert!(c.lp.pump(|| c.ui.token_asks() >= 1, 3000));
        h.exit(1);
        assert!(c.lp.pump(|| c.ui.finished().is_some(), 3000));
        assert_eq!(c.backend.count(), 1);
        assert!(c.ui.finished().unwrap().contains("após o token"));
    }

    #[test]
    fn persistent_reconnects_after_drop() {
        let c = Ctx::new();
        let s = c.make(&["a.com:4443"], true, None);
        s.start();
        let h = c.started(1);
        h.out("Configured as 10.0.0.9\n");
        assert!(c.lp.pump(|| s.connected(), 3000));
        h.exit(0);
        assert!(c.lp.pump(|| s.timer_set(), 3000));
        c.lp.advance(crate::RECONNECT_DELAY);
        c.started(2);
    }

    #[test]
    fn changed_cert_asks_and_can_refuse() {
        let c = Ctx::new();
        c.seed_cert("a.com:4443", &sha_other());
        c.ui.cert_answer.store(false, Ordering::SeqCst);
        let s = c.make(&["a.com:4443"], false, None);
        s.start();
        assert!(c.lp.pump(|| c.ui.finished().is_some(), 3000));
        assert_eq!(c.ui.cert_asked().as_deref(), Some("a.com:4443"));
        assert_eq!(c.backend.count(), 0);
        assert!(c.ui.finished().unwrap().contains("certificado alterado"));
    }

    #[test]
    fn password_sent_once_never_in_loop() {
        let c = Ctx::new();
        let s = c.make(&["a.com:443", "b.com:443"], false, None);
        s.start();
        let h = c.started(1);
        h.out("Password: ");
        assert!(c.lp.pump(|| !h.written().is_empty(), 3000));
        h.out("POST https://a.com/remote/logincheck\nPassword: "); // recusada
        assert!(c.lp.pump(|| !h.stops().is_empty(), 3000));
        assert_eq!(h.written(), vec!["segredo\n".to_string()]); // uma vez so
        assert_eq!(h.stops(), vec![true]); // encerra na hora
        h.exit(1);
        assert!(c.lp.pump(|| c.ui.finished().is_some(), 3000));
        assert_eq!(c.ui.finished().as_deref(), Some(crate::PASSWORD_REJECTED));
        assert_eq!(c.backend.count(), 1); // nao tenta o link 2
    }

    #[test]
    fn new_cert_is_pinned() {
        let c = Ctx::new();
        let s = c.make(&["a.com:4443"], false, None);
        s.start();
        c.started(1);
        assert_eq!(c.read_cert("a.com:4443").as_deref(), Some(sha().as_str()));
    }
}
