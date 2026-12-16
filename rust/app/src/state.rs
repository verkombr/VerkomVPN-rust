//! Estado da interface + a ponte `Ui` da sessao para a janela.
//!
//! A sessao (`verkomvpn_core::session::Session`) roda a maquina de estados
//! (failover, certificado, token, watchdog) e fala com a interface apenas
//! pelo trait `Ui` — que aqui e' implementado por `UiBridge`, que enfileira
//! `Message` na caixa de entrada do loop e a thread principal aplica.

use std::fmt;
use std::sync::{Arc, Mutex};

use verkomvpn_core::config::Config;
use verkomvpn_core::gateway;
use verkomvpn_core::session::{self, Backend, Session};
use verkomvpn_core::{engine_label, PROBE_TIMEOUT};

use crate::backend::{self, Pty};
use crate::loop_::Loop as UiLoop;
use crate::secrets::Passwords;

/// Resposta de aceito/recusou a uma pergunta de certificado.
pub type CertAnswer = Box<dyn FnOnce(bool) + Send>;

/// Pergunta pendente de certificado alterado (o app mostra o dialogo e
/// responde pela closure, que a sessao usa para decidir).
#[derive(Clone)]
pub struct CertPrompt {
    pub key: String,
    pub old: String,
    pub new: String,
    /// Responde uma unica vez (`None` depois); `Arc` para o `Message`
    /// ser `Clone` (exigencia do iced).
    // `#[allow(dead_code)]`: a tela do dialogo chega no proximo commit.
    #[allow(dead_code)]
    pub answer: Arc<Mutex<Option<CertAnswer>>>,
}

impl CertPrompt {
    /// Entrega a resposta (aceitar/recusar) a quem fez a pergunta.
    // `#[allow(dead_code)]`: chamada pela tela quando o dialogo existir.
    #[allow(dead_code)]
    pub fn respond(&self, accept: bool) {
        if let Some(f) = self.answer.lock().unwrap().take() {
            f(accept);
        }
    }
}

impl fmt::Debug for CertPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertPrompt")
            .field("key", &self.key)
            .finish()
    }
}

/// Tudo o que chega na thread principal (ticks, sessao, botoes da tela).
#[derive(Clone)]
pub enum Message {
    /// Tick do loop: drenar a fila e disparar os timers vencidos.
    Wake,
    /// Linha de log do cliente (ja' sem senha, filtrada na sessao).
    LogLine(String),
    /// Texto do status (nunca leva IP nem servidor — so nome e numero de link).
    Status(String),
    /// A sessao pediu o token: abrir a caixa "Insira o token".
    ShowToken(Arc<Session>),
    /// A caixa de token pode fechar (sessao ja' terminou ou respondeu).
    CloseToken,
    /// Notificacao de sistema (bandeja).
    Notify(String, String),
    /// O certificado de um link mudou: confirmar com o usuario.
    ConfirmCert(CertPrompt),
    /// Estado da sessao mudou (conectou, trocou de link…).
    SessionChanged(Arc<Session>),
    /// Sessao terminou; texto final para o status.
    Finished(String),
    /// A janela iced abriu (guardamos o id para mostrar/esconder/fechar).
    WindowOpened(iced::window::Id),
    /// Evento de janela (CloseRequested vira "esconder na bandeja").
    WindowEvent(iced::window::Id, iced::window::Event),
    /// O tema do sistema mudou (opcao "Sistema").
    SystemTheme(iced::theme::Mode),
    /// Bandeja "Mostrar": trazer a janela de volta.
    TrayShow,
    /// Bandeja "Conectar na última": ultima conexao da config.
    // `#[allow(dead_code)]`: o item do menu ja' cobre; chega na tela.
    #[allow(dead_code)]
    TrayConnectLast,
    /// Bandeja "Conectar em" <cliente>.
    TrayConnect(String),
    /// Bandeja "Desconectar".
    TrayDisconnect,
    /// Bandeja "Sair": encerra a sessao e fecha de verdade.
    TrayQuit,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Message::Wake => f.write_str("Wake"),
            Message::LogLine(t) => f.debug_tuple("LogLine").field(t).finish(),
            Message::Status(t) => f.debug_tuple("Status").field(t).finish(),
            Message::ShowToken(_) => f.write_str("ShowToken"),
            Message::CloseToken => f.write_str("CloseToken"),
            Message::Notify(t, b) => f.debug_tuple("Notify").field(t).field(b).finish(),
            Message::ConfirmCert(c) => f.debug_tuple("ConfirmCert").field(c).finish(),
            Message::SessionChanged(_) => f.write_str("SessionChanged"),
            Message::Finished(t) => f.debug_tuple("Finished").field(t).finish(),
            Message::WindowOpened(_) => f.write_str("WindowOpened"),
            Message::WindowEvent(id, ev) => {
                f.debug_tuple("WindowEvent").field(id).field(ev).finish()
            }
            Message::SystemTheme(_) => f.write_str("SystemTheme"),
            Message::TrayShow => f.write_str("TrayShow"),
            Message::TrayConnectLast => f.write_str("TrayConnectLast"),
            Message::TrayConnect(n) => f.debug_tuple("TrayConnect").field(n).finish(),
            Message::TrayDisconnect => f.write_str("TrayDisconnect"),
            Message::TrayQuit => f.write_str("TrayQuit"),
        }
    }
}

/// `Ui` da sessao: so' enfileira mensagens (thread de leitura do pty / probe).
#[derive(Clone)]
pub struct UiBridge {
    pub loop_: Arc<UiLoop>,
}

impl session::Ui for UiBridge {
    fn log(&self, text: &str) {
        self.loop_.post_message(Message::LogLine(text.to_string()));
    }

    fn status(&self, text: &str) {
        self.loop_.post_message(Message::Status(text.to_string()));
    }

    fn ask_token(&self, session: Arc<Session>) {
        self.loop_.post_message(Message::ShowToken(session));
    }

    fn close_token(&self) {
        self.loop_.post_message(Message::CloseToken);
    }

    fn notify(&self, title: &str, body: &str) {
        self.loop_
            .post_message(Message::Notify(title.to_string(), body.to_string()));
    }

    fn confirm_cert(&self, key: &str, old: &str, new: &str, on_answer: CertAnswer) {
        self.loop_.post_message(Message::ConfirmCert(CertPrompt {
            key: key.to_string(),
            old: old.to_string(),
            new: new.to_string(),
            answer: Arc::new(Mutex::new(Some(on_answer))),
        }));
    }

    fn changed(&self, session: Arc<Session>) {
        self.loop_.post_message(Message::SessionChanged(session));
    }

    fn finished(&self, _session: Arc<Session>, msg: &str) {
        self.loop_.post_message(Message::Finished(msg.to_string()));
    }
}

/// Erro do teste de link (o probe TLS falhou: porta fechada, DNS, timeout…).
#[derive(Debug)]
struct ProbeError(String);

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProbeError {}

type Probe = verkomvpn_core::session::Probe;

fn tls_probe() -> Arc<Probe> {
    Arc::new(
        |host, port| -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
            verkomvpn_core::cert::get_server_cert(host, port, PROBE_TIMEOUT).map_err(|e| {
                Box::new(ProbeError(e.to_string())) as Box<dyn std::error::Error + Send + Sync>
            })
        },
    )
}

/// Estado completo da interface (janela + bandeja).
pub struct AppState {
    pub loop_: Arc<UiLoop>,
    pub config: Config,
    pub pwds: Passwords,
    /// Sessao ativa (None quando desligada).
    pub session: Option<Arc<Session>>,
    /// Sessao aguardando token (caixa "Insira o token" aberta).
    pub token: Option<Arc<Session>>,
    /// Pergunta de certificado pendente (dialogo aberto).
    pub cert: Option<CertPrompt>,
    pub status: String,
    /// Log recente (janela "Detalhes da conexao").
    pub log: Vec<String>,
    /// Notificacao pendente para a bandeja (aplicada quando ela existir).
    pub pending_notify: Option<(String, String)>,
    /// Conferencia de motor instalado (semao de teste; no app e' a real).
    pub engine_available: fn(&str) -> bool,
    /// Id da janela iced (chega em `Message::WindowOpened`).
    pub window: Option<iced::window::Id>,
    /// Bandeja (ksni); `None` em teste ou quando o D-Bus nao aceitou.
    pub tray: Option<crate::tray::Tray>,
    /// Sair foi pedido: o `update` do main encerra o runtime iced.
    pub quitting: bool,
    /// `--hidden`: a bandeja mostra a janela quando o usuario pedir.
    pub pending_show: bool,
    /// Preferencia de tema da config (`theme`: light/dark/system).
    pub theme_choice: crate::theme::Choice,
    /// Modo do sistema (para `Choice::System`); via `theme_changes`.
    pub system_mode: iced::theme::Mode,
}

impl AppState {
    /// Estado inicial: config real (`~/.config/verkomvpn/config.json`,
    /// migrando `vpn-verkom` se existir), chaveiro, loop.
    pub fn new() -> Self {
        let dir = verkomvpn_core::config::config_dir();
        let mut config = Config::new_with_legacy(
            dir.join("config.json"),
            verkomvpn_core::config::legacy_config_dirs(),
        );
        config.load(); // ja' migra `vpn-verkom`, se existir
        if !config.path.exists() {
            let _ = config.save(); // cria o arquivo 0600 na primeira execucao
        }
        let status = format!("{} conexoes.", config.profiles().len());
        Self {
            loop_: UiLoop::new(),
            theme_choice: crate::theme::Choice::from_config(
                config.data.get("theme").and_then(|v| v.as_str()),
            ),
            config,
            pwds: Passwords,
            session: None,
            token: None,
            cert: None,
            status,
            log: Vec::new(),
            pending_notify: None,
            engine_available: backend::engine_installed,
            window: None,
            tray: None,
            quitting: false,
            pending_show: false,
            system_mode: iced::theme::Mode::default(),
        }
    }

    /// Estado com config controlada (testes).
    #[cfg(test)]
    pub fn with_config(config: Config) -> Self {
        let status = format!("{} conexoes.", config.profiles().len());
        Self {
            loop_: UiLoop::new(),
            theme_choice: crate::theme::Choice::from_config(
                config.data.get("theme").and_then(|v| v.as_str()),
            ),
            config,
            pwds: Passwords,
            session: None,
            token: None,
            cert: None,
            log: Vec::new(),
            pending_notify: None,
            status,
            // teste: o motor "esta' instalado" (o probe falha antes do pty)
            engine_available: |_| true,
            window: None,
            tray: None,
            quitting: false,
            pending_show: false,
            system_mode: iced::theme::Mode::default(),
        }
    }

    /// Aplica uma mensagem da sessao/loop (thread principal).
    pub fn apply(&mut self, m: Message) {
        match m {
            Message::Wake => {}
            Message::LogLine(line) => {
                self.log.push(line);
                if self.log.len() > 2000 {
                    let drop_n = self.log.len() - 2000;
                    self.log.drain(0..drop_n);
                }
            }
            Message::Status(text) => self.status = text,
            Message::ShowToken(s) => self.token = Some(s),
            Message::CloseToken => self.token = None,
            Message::Notify(t, b) => self.pending_notify = Some((t, b)),
            Message::ConfirmCert(p) => self.cert = Some(p),
            Message::SessionChanged(s) => self.session = Some(s),
            Message::Finished(msg) => {
                self.session = None;
                self.token = None;
                self.cert = None;
                self.status = msg;
                // a sessao pode ter salvo o certificado do link: recarrega
                self.config.load();
            }
            Message::WindowOpened(id) => self.window = Some(id),
            // `WindowEvent` e' lido no update do main (CloseRequested
            // vira set_mode Hidden); aqui so' as outras mensagens importam
            Message::WindowEvent(_, _) => {}
            Message::SystemTheme(mode) => self.system_mode = mode,
            Message::TrayShow => self.pending_show = true,
            Message::TrayConnectLast => self.tray_connect(self.last_profile().as_deref()),
            Message::TrayConnect(name) => self.tray_connect(Some(name.as_str())),
            Message::TrayDisconnect => self.disconnect(),
            Message::TrayQuit => self.teardown(),
        }
    }

    /// Tenta conectar na conexao `name` (mesmas validacoes do Python).
    pub fn connect(
        &mut self,
        name: &str,
        user: &str,
        pw: &str,
        remember: bool,
        persistent: bool,
    ) -> Result<(), String> {
        if self.session.is_some() {
            return Err("Já existe uma conexão em andamento.".into());
        }
        let profile = self
            .config
            .profiles()
            .get(name)
            .cloned()
            .ok_or_else(|| "Selecione um cliente.".to_string())?;
        if user.is_empty() || pw.is_empty() {
            return Err("Informe usuário e senha.".into());
        }
        if !gateway::user_re().is_match(user) {
            return Err("Usuário inválido.".into());
        }
        let engine = self.config.engine_for(&profile).to_string();
        if !(self.engine_available)(&engine) {
            let msg = format!(
                "{label} não está instalado: sudo apt install {engine}",
                label = engine_label(&engine)
            );
            self.status = msg.clone();
            self.log.push(msg.clone());
            return Err(msg);
        }

        // prefere o que o usuario digitou; grava de volta no perfil
        let gateways = profile
            .get("gateways")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|g| g.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        {
            let p = self.config.profiles_mut().get_mut(name).unwrap();
            p["user"] = serde_json::Value::String(user.to_string());
            p["persistent"] = serde_json::Value::Bool(persistent);
        }
        self.config.data["last"] = serde_json::Value::String(name.to_string());
        if remember && !self.pwds.set(name, pw) {
            self.log
                .push("Chaveiro indisponível: a senha não foi guardada.".into());
        }
        self.config.save().map_err(|e| e.to_string())?;

        let session = Session::new(
            name,
            gateways,
            user,
            pw,
            &engine,
            persistent,
            self.config.clone(),
            Arc::new(UiBridge {
                loop_: self.loop_.clone(),
            }),
            Arc::new(Pty) as Arc<dyn Backend>,
            self.loop_.clone(),
            tls_probe(),
        );
        self.session = Some(session.clone());
        self.log.clear();
        self.status = "Conectando…".into();
        session.start();
        Ok(())
    }

    /// "Desconectar": logout limpo (a sessao cuida do resto).
    pub fn disconnect(&mut self) {
        if let Some(s) = self.session.clone() {
            self.status = "Desconectando…".into();
            s.stop("Desconectando…");
        }
    }

    /// Envia o token digitado na caixa "Insira o token".
    // `#[allow(dead_code)]`: chamado pelo botao da caixa, proximo commit.
    #[allow(dead_code)]
    pub fn send_token(&mut self, code: &str) {
        if let Some(s) = self.token.clone() {
            self.token = None;
            self.status = "Token enviado, aguardando túnel…".into();
            s.send_token(code);
        }
    }

    /// "Cancelar" no token: encerra a conexao na hora (regra 4).
    // `#[allow(dead_code)]`: chamado pelo botao da caixa, proximo commit.
    #[allow(dead_code)]
    pub fn cancel_token(&mut self) {
        self.token = None;
        if let Some(s) = self.session.clone() {
            s.stop("Cancelado.");
        }
    }

    /// Responde a pergunta de certificado alterado (regra 3).
    // `#[allow(dead_code)]`: chamado pelo dialogo, proximo commit.
    #[allow(dead_code)]
    pub fn answer_cert(&mut self, accept: bool) {
        if let Some(p) = self.cert.clone() {
            self.cert = None;
            p.respond(accept);
        }
    }

    /// A paleta escura vale? (preferencia do usuario x modo do sistema).
    pub fn dark(&self) -> bool {
        self.theme_choice.is_dark(self.system_mode)
    }

    /// A "última" conexao da config (`last`).
    pub fn last_profile(&self) -> Option<String> {
        self.config
            .data
            .get("last")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    }

    /// Traz a janela de volta (bandeja "Mostrar" / instancia repetida).
    pub fn show_window_task(&self) -> iced::Task<Message> {
        match self.window {
            Some(id) => iced::Task::batch([
                iced::window::set_mode(id, iced::window::Mode::Windowed),
                iced::window::gain_focus(id),
            ]),
            None => iced::Task::none(),
        }
    }

    /// Publica o snapshot da bandeja (so' quando algo mudou — o `sync`
    /// compara antes de pedir update ao ksni).
    pub fn sync_tray(&self) {
        if let Some(t) = &self.tray {
            t.sync(crate::tray::snapshot(self));
        }
    }

    /// Sair de verdade: encerra a sessao, derruba o servico da bandeja e
    /// o `update` do main encerra o runtime iced (`quitting`).
    pub fn teardown(&mut self) {
        if let Some(s) = self.session.clone() {
            s.stop("Encerrado.");
        }
        if let Some(t) = self.tray.take() {
            t.handle.shutdown().wait();
        }
        self.session = None;
        self.token = None;
        self.cert = None;
        self.status = "Encerrado.".into();
        self.quitting = true;
    }

    /// Bandeja "Conectar na última" / "Conectar em <cliente>":
    /// mesmo fluxo do Python (`_connect_profile`): com sessao ativa ou nome
    /// desconhecido, **retorna em silencio**; sem senha guardada no
    /// chaveiro, abre a janela com a mensagem pedindo para informar; com
    /// senha, conecta direto usando o usuario do perfil.
    pub fn tray_connect(&mut self, name: Option<&str>) {
        if self.session.is_some() {
            return;
        }
        let Some(name) = name.map(str::to_string).or_else(|| self.last_profile()) else {
            self.status = "Nenhuma conexão para conectar.".into();
            return;
        };
        let Some(profile) = self.config.profiles().get(&name).cloned() else {
            return;
        };
        let user = profile.get("user").and_then(|v| v.as_str()).unwrap_or("");
        let Some(pw) = self.pwds.get(&name, user) else {
            self.status = format!("{name}: informe a senha e clique em Conectar.");
            self.pending_show = true;
            return;
        };
        let persistent = profile
            .get("persistent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let _ = self.connect(&name, user, &pw, false, persistent);
    }

    /// Roda um ciclo do loop (drain + timers + caixa de entrada), ate esvaziar.
    pub fn pump_once(&mut self, m: Message) {
        self.loop_.drain();
        self.loop_.due();
        let mut queue = self.loop_.next_messages();
        queue.push_back(m);
        while let Some(msg) = queue.pop_front() {
            self.apply(msg);
            queue.extend(self.loop_.next_messages());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;
    use verkomvpn_core::session::Ui;
    use verkomvpn_core::ENGINE_OPENCONNECT;

    fn config_with_profile(dir: &std::path::Path) -> Config {
        let mut cfg = Config::new(dir.join("config.json"));
        cfg.data = json!({
            "profiles": {
                "Cliente Exemplo": {
                    "gateways": ["127.0.0.1:1"],
                    "user": "",
                    "persistent": false
                }
            }
        });
        cfg.save().unwrap();
        cfg.load();
        cfg
    }

    fn state_in(dir: &std::path::Path) -> AppState {
        AppState::with_config(config_with_profile(dir))
    }

    #[test]
    fn connect_requires_a_known_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert_eq!(
            st.connect("Inexistente", "joao.silva", "segredo", false, false)
                .unwrap_err(),
            "Selecione um cliente."
        );
    }

    #[test]
    fn connect_requires_user_and_password() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert_eq!(
            st.connect("Cliente Exemplo", "", "segredo", false, false)
                .unwrap_err(),
            "Informe usuário e senha."
        );
        assert_eq!(
            st.connect("Cliente Exemplo", "joao.silva", "", false, false)
                .unwrap_err(),
            "Informe usuário e senha."
        );
    }

    #[test]
    fn connect_rejects_invalid_user() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert_eq!(
            st.connect("Cliente Exemplo", "us er!", "segredo", false, false)
                .unwrap_err(),
            "Usuário inválido."
        );
    }

    /// Regra 2/10: link que nao responde -> a sessao termina com
    /// "Nenhum link online", sem tocar no pty; `last` vai para a config.
    #[test]
    fn failed_probe_finishes_with_no_link_status() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert!(st
            .connect("Cliente Exemplo", "joao.silva", "segredo", false, false)
            .is_ok());
        assert!(st.session.is_some());

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while st.session.is_some() && std::time::Instant::now() < deadline {
            st.pump_once(Message::Wake);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(st.session.is_none(), "sessao deveria terminar");
        assert!(
            st.status.contains("Nenhum link online"),
            "status: {:#?}",
            st.status
        );
        assert!(!st.status.contains("127.0.0.1"), "status: {:#?}", st.status);

        // "last" persistiu
        let disk = serde_json::from_str::<serde_json::Value>(
            &std::fs::read_to_string(tmp.path().join("config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(disk["last"], "Cliente Exemplo");
        assert_eq!(disk["profiles"]["Cliente Exemplo"]["user"], "joao.silva");
        assert_eq!(disk["profiles"]["Cliente Exemplo"]["persistent"], false);
    }

    /// A sessao (outra thread) fala com a interface so' pela caixa de entrada.
    #[test]
    fn ui_bridge_reaches_state_from_other_thread() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let bridge = UiBridge {
            loop_: st.loop_.clone(),
        };
        let b = Arc::new(bridge);
        std::thread::spawn(move || {
            b.status("Conectando…");
            b.log("linha do log");
        })
        .join()
        .unwrap();
        st.pump_once(Message::Wake);
        assert_eq!(st.status, "Conectando…");
        assert_eq!(st.log, vec!["linha do log"]);
    }

    /// Mensagens postadas durante o `apply` tambem sao aplicadas no ciclo.
    #[test]
    fn messages_posted_while_applying_are_drained() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let loop_ = st.loop_.clone();
        std::thread::spawn(move || loop_.post_message(Message::Status("a".into())))
            .join()
            .unwrap();
        st.apply(Message::Status("inicio".into()));
        st.pump_once(Message::Wake);
        assert_eq!(st.status, "a");
    }

    /// Bandeja sem `last` na config: avisa e nao conecta.
    #[test]
    fn tray_connect_without_last_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::TrayConnectLast);
        assert_eq!(st.status, "Nenhuma conexão para conectar.");
        assert!(st.session.is_none());
    }

    /// Bandeja com `last` mas sem senha guardada no chaveiro: abre a
    /// janela (o usuario informa a senha na tela, como no Python).
    #[test]
    fn tray_connect_without_saved_password_shows_window() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.config.data["last"] = json!("Cliente Exemplo");
        st.apply(Message::TrayConnectLast);
        assert_eq!(
            st.status,
            "Cliente Exemplo: informe a senha e clique em Conectar."
        );
        assert!(st.pending_show);
        assert!(st.session.is_none());
    }

    /// "Conectar em <cliente>" com perfil inexistente: silencia (Python:
    /// `name not in self._profiles(): return`), status nao muda.
    #[test]
    fn tray_connect_unknown_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let antes = st.status.clone();
        st.apply(Message::TrayConnect("Inexistente".into()));
        assert_eq!(st.status, antes);
        assert!(st.session.is_none());
    }

    /// Sessao ativa: a bandeja ignora o pedido sem tocar no status
    /// (Python: `if self.sess is not None: return`).
    #[test]
    fn tray_connect_ignored_while_session_active() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.config.data["last"] = json!("Cliente Exemplo");
        st.session = Some(session_test::dummy_session());
        let antes = st.status.clone();
        st.apply(Message::TrayConnectLast);
        assert_eq!(st.status, antes);
        assert!(st.session.is_some());
    }

    /// Janela: eventos abertos/tema do sistema atualizam o estado.
    #[test]
    fn window_events_update_state() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let id = iced::window::Id::unique();
        st.apply(Message::WindowOpened(id));
        assert_eq!(st.window, Some(id));
        st.apply(Message::SystemTheme(iced::theme::Mode::Dark));
        assert!(st.dark());
        // opcao fixa vence o modo do sistema
        st.theme_choice = crate::theme::Choice::Light;
        assert!(!st.dark());
        // `--hidden`: a bandeja "Mostrar" pede a janela
        st.apply(Message::TrayShow);
        assert!(st.pending_show);
    }

    #[test]
    fn engine_gate_uses_real_check_when_not_overridden() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        // no ambiente de teste nenhum dos dois motores esta em /usr/
        let missing = if backend::engine_installed(ENGINE_OPENCONNECT) {
            verkomvpn_core::ENGINE_OPENFORTIVPN
        } else {
            ENGINE_OPENCONNECT
        };
        if !backend::engine_installed(missing) {
            st.engine_available = backend::engine_installed;
            let err = st
                .connect("Cliente Exemplo", "joao.silva", "segredo", false, false)
                .unwrap_err();
            assert!(err.contains("não está instalado"));
            assert!(st.session.is_none());
        }
    }

    #[test]
    fn finished_clears_token_and_cert_prompts() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.token = Some(session_test::dummy_session());
        st.cert = Some(CertPrompt {
            key: "k".into(),
            old: "o".into(),
            new: "n".into(),
            answer: Arc::new(Mutex::new(Some(Box::new(|_| {})))),
        });
        st.apply(Message::Finished("Pronto.".into()));
        assert!(st.session.is_none());
        assert!(st.token.is_none());
        assert!(st.cert.is_none());
        assert_eq!(st.status, "Pronto.");
    }

    /// Sessao minima so' para encher o campo `token` no teste acima.
    mod session_test {
        use super::*;
        use verkomvpn_core::ENGINE_OPENCONNECT;

        pub fn dummy_session() -> Arc<Session> {
            let cfg = Config::new(std::env::temp_dir().join("nunca-usado.json"));
            Session::new(
                "X",
                vec!["127.0.0.1:1".into()],
                "u",
                "p",
                ENGINE_OPENCONNECT,
                false,
                cfg,
                Arc::new(UiBridge {
                    loop_: UiLoop::new(),
                }),
                Arc::new(Pty) as Arc<dyn Backend>,
                UiLoop::new(),
                tls_probe(),
            )
        }
    }
}
