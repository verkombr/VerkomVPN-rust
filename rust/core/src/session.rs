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
    fn ask_token(&self, session: &Session);
    fn close_token(&self);
    fn notify(&self, title: &str, body: &str);
    fn confirm_cert(
        &self,
        key: &str,
        old: &str,
        new: &str,
        on_answer: Box<dyn FnOnce(bool) + Send>,
    );
    fn changed(&self, session: &Session);
    fn finished(&self, session: &Session, msg: &str);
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
        self.ui.status("Procurando link online…");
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
                "Nenhum link online. Tentando de novo em {OFFLINE_RETRY}s…"
            ));
            let s = self.clone();
            self.inner.lock().unwrap().timer = Some(
                self.loop_
                    .call_later(OFFLINE_RETRY, Box::new(move || s.probe_from(0))),
            );
        } else {
            self.stop(&format!("Nenhum link online para {name}."));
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
        let state = cert::check_pin(&self.config.lock().unwrap().certs(), &key, sha);
        if matches!(state, cert::PinState::New | cert::PinState::Ok) {
            if state == cert::PinState::New {
                let mut cfg = self.config.lock().unwrap();
                cfg.certs_mut().insert(key.clone(), sha.into());
                let _ = cfg.save();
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
                    {
                        let mut cfg = s.config.lock().unwrap();
                        cfg.certs_mut().insert(key2.clone(), sha2.clone().into());
                        let _ = cfg.save();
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
                    .status(&format!("Autenticando — {name} (link {})…", idx + 1));
                self.ui.changed(self);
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
        let split_at = match st.buf.rfind('\n') {
            Some(pos) => pos,
            None => {
                drop(st);
                return;
            }
        };
        let pending = st.buf[..split_at].to_string();
        st.buf.drain(..=split_at);
        let mut lines: Vec<&str> = pending.split('\n').collect();
        let last = lines.pop();
        for line in lines.into_iter().chain(last) {
            if !line.trim().is_empty() {
                drop(st);
                self.line(line);
                st = self.inner.lock().unwrap();
            }
        }
        let buf = st.buf.clone();
        drop(st);
        let kind = prompts::classify_prompt(&buf);
        match kind {
            Some(Prompt::Otp) => {
                self.inner.lock().unwrap().otp_prompted = true;
                self.ui.log(&buf);
                self.inner.lock().unwrap().buf.clear();
                if !self.inner.lock().unwrap().stopping {
                    self.ui.ask_token(self);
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

    fn line(&self, line: &str) {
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
                "✅ Conectado — {name} (link {idx}){extra}",
                idx = idx + 1
            ));
            self.ui
                .notify("VPN conectada", &format!("{name} pelo link {}", idx + 1));
            self.ui.changed(self);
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
        self.ui.changed(self);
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
                    "Nenhum link funcionou. Tentando de novo em {secs}s…"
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
        self.ui.changed(self);
    }

    fn force_stop(&self) {
        let st = self.inner.lock().unwrap();
        if !st.done {
            if let Some(h) = st.handle.as_ref() {
                h.stop(true);
            }
        }
    }

    fn watchdog(&self) {
        if !self.inner.lock().unwrap().done {
            self.ui
                .log("O cliente VPN não confirmou o encerramento a tempo.");
            self.finish(
                "Encerramento não confirmado. Se a rede estiver estranha, \
                 desconecte e reconecte o Wi-Fi/cabo.",
            );
        }
    }

    fn finish(&self, msg: &str) {
        let mut st = self.inner.lock().unwrap();
        if st.done {
            return;
        }
        st.done = true;
        st.connected = false;
        drop(st);
        self.ui.finished(self, msg);
    }
}
