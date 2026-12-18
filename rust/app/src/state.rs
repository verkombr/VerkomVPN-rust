//! Estado da interface + a ponte `Ui` da sessao para a janela.
//!
//! A sessao (`verkomvpn_core::session::Session`) roda a maquina de estados
//! (failover, certificado, token, watchdog) e fala com a interface apenas
//! pelo trait `Ui` — que aqui e' implementado por `UiBridge`, que enfileira
//! `Message` na caixa de entrada do loop e a thread principal aplica.

use std::fmt;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value};
use verkomvpn_core::config::Config;
use verkomvpn_core::gateway;
use verkomvpn_core::session::{self, Session};
use verkomvpn_core::updates as core_updates;
use verkomvpn_core::PROBE_TIMEOUT;

use crate::backend;
use crate::loop_::Loop as UiLoop;
use crate::pw::{keyring_available, Passwords};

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
    pub answer: Arc<Mutex<Option<CertAnswer>>>,
}

impl CertPrompt {
    /// Entrega a resposta (aceitar/recusar) a quem fez a pergunta.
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
    /// Abrir/fechar "Detalhes da conexão (log)".
    LogToggled,
    /// Sessao terminou; texto final para o status.
    Finished(String),
    /// A janela iced abriu (guardamos o id para mostrar/esconder/fechar).
    WindowOpened(iced::window::Id),
    /// Evento de janela (CloseRequested vira "esconder na bandeja").
    WindowEvent(iced::window::Id, iced::window::Event),
    /// O tema do sistema mudou (opcao "Sistema").
    SystemTheme(iced::theme::Mode),
    /// Campo "Buscar cliente…" da lista de conexões.
    SearchChanged(String),
    /// Linha da lista clicada: preenche usuario/senha/persistente
    /// (Python `_on_row_selected`).
    ProfileSelected(String),
    /// Campo de usuário do cartão de acesso.
    UserField(String),
    /// Campo de senha do cartão de acesso.
    PwField(String),
    /// Checkbox "Salvar senha" (chaveiro do sistema).
    RememberToggled(bool),
    /// Checkbox "Reconectar se cair" (conexão persistente).
    PersistToggled(bool),
    /// Botão "Conectar/Desconectar" (Python `_on_connect_clicked`).
    ConnectClicked,
    /// Caixa "Insira o token": código digitado no campo.
    TokenChanged(String),
    /// Caixa "Insira o token": "Enviar" (ou Enter) — manda o código (regra 4).
    TokenSend,
    /// Caixa "Insira o token": "Cancelar" — encerra na hora (regra 4).
    TokenCancel,
    /// Diálogo de certificado: "Cancelar" (padrão) ou "Confiar e conectar".
    CertAnswer(bool),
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
    /// Botão "＋ Nova": editor de uma conexao nova (Python `_edit_profile(None)`).
    EditorNew,
    /// Botão "Editar": editor da conexao selecionada (Python `_edit_selected`).
    EditorEdit,
    /// Botão "Excluir": confirmacao (Python `_delete_selected`).
    EditorDelete,
    /// Confirmacao de exclusao: `true` = "Excluir", `false` = "Cancelar".
    DeleteConfirmed(bool),
    /// Editor: campo "Nome".
    EditorName(String),
    /// Editor: campo "Usuário".
    EditorUser(String),
    /// Editor: campo "Senha" (em branco: perguntar ao conectar).
    EditorPw(String),
    /// Editor: checkbox "Conexão persistente" (reconecta se cair).
    EditorPersist(bool),
    /// Editor: campo "Servidor" do link N.
    EditorRowHost(usize, String),
    /// Editor: campo "Porta" do link N (so' digitos, como o SpinButton).
    EditorRowPort(usize, String),
    /// Editor: Enter no campo "Servidor" separa `host:porta`/URL colados.
    EditorRowEnter(usize),
    /// Editor: "＋ Adicionar link de reserva" (max 10, como o Python).
    EditorRowAdd,
    /// Editor: ↑/↓ do link N (delta -1/+1, Python `move`).
    EditorRowMove(usize, isize),
    /// Editor: ✕ do link N (com 1 linha so' limpa, nao remove).
    EditorRowRemove(usize),
    /// Editor: "Salvar" (Python `on_save`).
    EditorSave,
    /// Editor: "Cancelar".
    EditorCancel,
    /// Menu ☰ do cabecalho: abrir/fechar (Python `MenuButton`).
    MenuToggled,
    /// Menu ☰: item do submenu "Tema" (system/light/dark).
    /// `--screenshots`: passo do roteiro ou captura pronta.
    Shots(crate::shots::Event),
    /// Aplica e grava o tema na hora (system/light/dark; `--screenshots`).
    ApplyTheme(String),
    /// Menu ☰: "Configurações…" (tela propria; os campos sao rascunho ate'
    /// "Salvar").
    MenuSettings,
    /// Configurações: tema (system/light/dark).
    SettingsTheme(String),
    /// Configurações: "Iniciar com o sistema".
    SettingsAutostart(bool),
    /// Configurações: "Esconder a janela ao conectar".
    SettingsHideOnConnect(bool),
    /// Configurações: "Verificar atualizações automaticamente".
    SettingsCheckUpdates(bool),
    /// Configurações: "Mostrar logs (depuração)".
    SettingsShowLog(bool),
    /// Configurações: aceitar sozinho quando o certificado mudar.
    SettingsCertAuto(bool),
    /// Configurações: usuário padrão das conexões novas.
    SettingsUser(String),
    /// Configurações: senha padrão das conexões novas (vai ao chaveiro).
    SettingsPw(String),
    /// Configurações: porta padrão dos endereços novos.
    SettingsPort(String),
    /// Configurações: "Salvar".
    SettingsSave,
    /// Configurações: "Cancelar" (descarta o rascunho).
    SettingsCancel,
    /// Quadro de animacao (so' chega enquanto algo anima).
    Frame(iced::time::Instant),
    /// Barra de titulo propria: arrastar, minimizar, maximizar, fechar,
    /// redimensionar pela borda (o `update` do main executa na janela).
    Win(WinAction),
    /// Menu ☰: "Copiar diagnóstico" (colagem; regra 7 — sem dados sensíveis).
    MenuDiagnostics,
    /// Menu ☰: "Sobre o VerkomVPN" (modal).
    MenuAbout,
    /// "Sobre": "Fechar".
    AboutClosed,
    /// Menu ☰: "Importar backup do FortiClient…" (abre o seletor de
    /// arquivo; Python `_on_open_backup`).
    ImportBackup,
    /// Menu ☰ (Windows): "Importar do FortiClient instalado" (registro).
    ImportInstalledFortiClient,
    /// Seletor de arquivo respondeu: caminho do `.conf` (ou `None` =
    /// cancelado; Python `_on_backup_chosen`).
    BackupChosen(Option<std::path::PathBuf>),
    /// Menu ☰: "Verificar atualizações agora" (Python `_check_updates(True)`).
    MenuCheckUpdatesNow,
    /// Verificacao de atualizacao: 5s apos o boot e depois a cada
    /// `CHECK_INTERVAL` (Python `GLib.timeout_add_seconds`).
    UpdateCheckTimer,
    /// A consulta terminou: versao nova (ou `None` = atual) e erro
    /// (Python `_update_checked`).
    UpdateChecked(Option<core_updates::UpdateInfo>, Option<String>, bool),
    /// Barra "Nova versão…": "Atualizar" (Python `_start_update`).
    UpdateStart,
    /// Barra "Nova versão…": "Depois" — esconde a barra; o `update_info`
    /// permanece (o item da bandeja continua valendo, como no Python).
    UpdateLater,
    /// Baixar + instalar terminou (Python `_update_installed`/`_update_failed`).
    UpdateFinished(crate::update::UpdateOutcome),
    /// Modal "atualizado": "Depois".
    UpdateDoneLater,
    /// Modal "atualizado": "Reiniciar agora" (Python `os.execv`).
    UpdateDoneRestart,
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
            Message::LogToggled => f.write_str("LogToggled"),
            Message::Finished(t) => f.debug_tuple("Finished").field(t).finish(),
            Message::WindowOpened(_) => f.write_str("WindowOpened"),
            Message::WindowEvent(id, ev) => {
                f.debug_tuple("WindowEvent").field(id).field(ev).finish()
            }
            Message::SystemTheme(_) => f.write_str("SystemTheme"),
            Message::SearchChanged(t) => f.debug_tuple("SearchChanged").field(t).finish(),
            Message::ProfileSelected(n) => f.debug_tuple("ProfileSelected").field(n).finish(),
            Message::UserField(t) => f.debug_tuple("UserField").field(t).finish(),
            Message::PwField(_) => f.write_str("PwField"),
            Message::RememberToggled(v) => f.debug_tuple("RememberToggled").field(v).finish(),
            Message::PersistToggled(v) => f.debug_tuple("PersistToggled").field(v).finish(),
            Message::ConnectClicked => f.write_str("ConnectClicked"),
            // o código de token e' secreto: nao entra no Debug (regra 7)
            Message::TokenChanged(_) => f.write_str("TokenChanged"),
            Message::TokenSend => f.write_str("TokenSend"),
            Message::TokenCancel => f.write_str("TokenCancel"),
            Message::CertAnswer(a) => f.debug_tuple("CertAnswer").field(a).finish(),
            Message::TrayShow => f.write_str("TrayShow"),
            Message::TrayConnectLast => f.write_str("TrayConnectLast"),
            Message::TrayConnect(n) => f.debug_tuple("TrayConnect").field(n).finish(),
            Message::TrayDisconnect => f.write_str("TrayDisconnect"),
            Message::TrayQuit => f.write_str("TrayQuit"),
            Message::EditorNew => f.write_str("EditorNew"),
            Message::EditorEdit => f.write_str("EditorEdit"),
            Message::EditorDelete => f.write_str("EditorDelete"),
            Message::DeleteConfirmed(v) => f.debug_tuple("DeleteConfirmed").field(v).finish(),
            Message::EditorName(t) => f.debug_tuple("EditorName").field(t).finish(),
            Message::EditorUser(t) => f.debug_tuple("EditorUser").field(t).finish(),
            // a senha do editor e' secreta: nao entra no Debug (regra 7)
            Message::EditorPw(_) => f.write_str("EditorPw"),
            Message::EditorPersist(v) => f.debug_tuple("EditorPersist").field(v).finish(),
            Message::EditorRowHost(i, t) => {
                f.debug_tuple("EditorRowHost").field(i).field(t).finish()
            }
            Message::EditorRowPort(i, t) => {
                f.debug_tuple("EditorRowPort").field(i).field(t).finish()
            }
            Message::EditorRowEnter(i) => f.debug_tuple("EditorRowEnter").field(i).finish(),
            Message::EditorRowAdd => f.write_str("EditorRowAdd"),
            Message::EditorRowMove(i, d) => {
                f.debug_tuple("EditorRowMove").field(i).field(d).finish()
            }
            Message::EditorRowRemove(i) => f.debug_tuple("EditorRowRemove").field(i).finish(),
            Message::EditorSave => f.write_str("EditorSave"),
            Message::EditorCancel => f.write_str("EditorCancel"),
            Message::MenuToggled => f.write_str("MenuToggled"),
            Message::ApplyTheme(t) => f.debug_tuple("ApplyTheme").field(t).finish(),
            Message::Shots(e) => f.debug_tuple("Shots").field(e).finish(),
            Message::MenuSettings => f.write_str("MenuSettings"),
            Message::SettingsTheme(t) => f.debug_tuple("SettingsTheme").field(t).finish(),
            Message::SettingsAutostart(v) => f.debug_tuple("SettingsAutostart").field(v).finish(),
            Message::SettingsHideOnConnect(v) => {
                f.debug_tuple("SettingsHideOnConnect").field(v).finish()
            }
            Message::SettingsCheckUpdates(v) => {
                f.debug_tuple("SettingsCheckUpdates").field(v).finish()
            }
            Message::SettingsShowLog(v) => f.debug_tuple("SettingsShowLog").field(v).finish(),
            Message::SettingsCertAuto(v) => f.debug_tuple("SettingsCertAuto").field(v).finish(),
            Message::SettingsUser(t) => f.debug_tuple("SettingsUser").field(t).finish(),
            // a senha padrao e' secreta: nao entra no Debug (regra 7)
            Message::SettingsPw(_) => f.write_str("SettingsPw"),
            Message::SettingsPort(t) => f.debug_tuple("SettingsPort").field(t).finish(),
            Message::SettingsSave => f.write_str("SettingsSave"),
            Message::SettingsCancel => f.write_str("SettingsCancel"),
            Message::Frame(_) => f.write_str("Frame"),
            Message::Win(a) => f.debug_tuple("Win").field(a).finish(),
            Message::MenuDiagnostics => f.write_str("MenuDiagnostics"),
            Message::MenuAbout => f.write_str("MenuAbout"),
            Message::AboutClosed => f.write_str("AboutClosed"),
            Message::ImportBackup => f.write_str("ImportBackup"),
            Message::ImportInstalledFortiClient => f.write_str("ImportInstalledFortiClient"),
            Message::BackupChosen(_) => f.write_str("BackupChosen"),
            Message::MenuCheckUpdatesNow => f.write_str("MenuCheckUpdatesNow"),
            Message::UpdateCheckTimer => f.write_str("UpdateCheckTimer"),
            // `UpdateInfo` nao e' `Debug`; mostra so' o erro e se era manual
            Message::UpdateChecked(_, e, m) => {
                f.debug_tuple("UpdateChecked").field(e).field(m).finish()
            }
            Message::UpdateStart => f.write_str("UpdateStart"),
            Message::UpdateLater => f.write_str("UpdateLater"),
            Message::UpdateFinished(o) => f.debug_tuple("UpdateFinished").field(o).finish(),
            Message::UpdateDoneLater => f.write_str("UpdateDoneLater"),
            Message::UpdateDoneRestart => f.write_str("UpdateDoneRestart"),
        }
    }
}

/// Linha do editor de links (Python `add_row`): servidor + porta.
///
/// A porta e' texto digitavel filtrado para digitos (o Python usa
/// SpinButton 1..65535, sempre numero); vazio vale 443 ao salvar.
#[derive(Clone, Debug)]
pub struct LinkRow {
    pub host: String,
    pub port: String,
}

impl LinkRow {
    /// `host:porta` ou URL colados no campo "Servidor" viram campo separado
    /// (Python `split_pasted`, no Enter do campo).
    pub fn split_pasted(&mut self) {
        let (host, port) = gateway::parse_host_input(&self.host);
        if host != self.host {
            self.host = host;
        }
        if let Some(p) = port {
            self.port = p.to_string();
        }
    }
}

/// Editor "Nova conexão"/"Editar conexão" (Python `_edit_profile`).
///
/// `existing=None` cria; `Some(nome)` edita (renomear apaga a senha antiga
/// e move o `last`).
#[derive(Clone)]
pub struct Editor {
    pub existing: Option<String>,
    pub name: String,
    pub user: String,
    /// "em branco: perguntar ao conectar" (placeholder do Python).
    pub pw: String,
    pub rows: Vec<LinkRow>,
    pub persist: bool,
    pub error: Option<String>,
}

impl fmt::Debug for Editor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // a senha nao entra no Debug (regra 7)
        f.debug_struct("Editor")
            .field("existing", &self.existing)
            .field("name", &self.name)
            .field("user", &self.user)
            .field("pw", &"…")
            .field("rows", &self.rows)
            .field("persist", &self.persist)
            .field("error", &self.error)
            .finish()
    }
}

/// Acoes da barra de titulo propria (a janela nao tem a do sistema).
#[derive(Debug, Clone, Copy)]
pub enum WinAction {
    /// Arrastar a janela (pressionar na barra).
    Drag,
    Minimize,
    /// Maximizar/restaurar (botao ou duplo clique na barra).
    ToggleMaximize,
    /// O ✕: o mesmo que o pedido de fechar do sistema.
    Close,
    /// Redimensionar pela borda/canto.
    Resize(iced::window::Direction),
}

/// Chave do chaveiro da senha padrao das conexoes novas (nao pode ser
/// nome de conexao: o editor recusa).
pub const DEFAULT_PW_KEY: &str = "VerkomVPN (senha padrão para novas conexões)";

/// Tela "Configurações": rascunho das preferencias (so' grava no "Salvar").
#[derive(Clone)]
pub struct Settings {
    /// "system" | "light" | "dark".
    pub theme: String,
    pub autostart: bool,
    pub hide_on_connect: bool,
    pub check_updates: bool,
    pub show_log: bool,
    /// "Aceitar certificado automaticamente" quando o de um endereço mudar.
    pub cert_auto: bool,
    pub user: String,
    pub pw: String,
    pub port: String,
    pub error: Option<String>,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // a senha nao entra no Debug (regra 7)
        f.debug_struct("Settings")
            .field("theme", &self.theme)
            .field("user", &self.user)
            .field("pw", &"…")
            .field("port", &self.port)
            .field("cert_auto", &self.cert_auto)
            .field("error", &self.error)
            .finish()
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

pub(crate) fn tls_probe() -> Arc<Probe> {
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
    /// "Sair" com sessao ativa: ate' quando esperar o logout limpo.
    pub quit_deadline: Option<std::time::Instant>,
    /// Janela maximizada (o botao mostra "restaurar").
    pub maximized: bool,
    /// `--hidden`: a bandeja mostra a janela quando o usuario pedir.
    pub pending_show: bool,
    /// Preferencia de tema da config (`theme`: light/dark/system).
    pub theme_choice: crate::theme::Choice,
    /// Modo do sistema (para `Choice::System`); via `theme_changes`.
    pub system_mode: iced::theme::Mode,
    /// Cliente selecionado na lista (o cartão de acesso o espelha).
    pub selected: Option<String>,
    /// Filtro do campo "Buscar cliente…".
    pub search: String,
    /// Cartão de acesso: usuario e senha digitados.
    pub user_field: String,
    pub pw_field: String,
    /// Checkbox "Salvar senha" (o chaveiro do sistema).
    pub remember: bool,
    /// Checkbox "Reconectar se cair" (conexão persistente).
    pub persist: bool,
    /// Caixa "Insira o token": código digitado (Enter envia, "Cancelar" encerra).
    pub token_field: String,
    /// Chaveiro disponivel? (decide se "Salvar senha" fica ativo).
    pub keyring: bool,
    /// Editor "Nova/Editar conexão" aberto (troca a tela principal).
    pub editor: Option<Editor>,
    /// Confirmacao de exclusao aberta: nome da conexao.
    pub delete_confirm: Option<String>,
    /// Menu ☰ do cabecalho aberto.
    pub menu_open: bool,
    /// Tela "Configurações" aberta (rascunho).
    pub settings: Option<Settings>,
    /// Animacoes da janela (menu, dialogos, troca de tela).
    pub anims: crate::anim::Anims,
    /// Modal "Sobre o VerkomVPN" aberto.
    pub about_open: bool,
    /// Texto de diagnostico aguardando a area de transferencia
    /// (o `update` do main transforma em tarefa do iced).
    pub pending_clipboard: Option<String>,
    /// "Detalhes da conexão (log)" aberto (Python: expander, fechado).
    pub log_open: bool,
    /// A caixa do token abriu: o `update` do main poe o foco no campo.
    pub pending_focus_token: bool,
    /// Esconder a janela agora (conectou e "Esconder a janela ao conectar").
    pub pending_hide: bool,
    /// Ja' escondeu nesta sessao (so' na primeira vez que conecta).
    pub hid_for_session: bool,
    /// `--screenshots`: passos do roteiro esperando o update do main.
    pub shots_queue: Vec<crate::shots::Event>,
    /// Versao nova descoberta na verificacao (Python `self.update_info`).
    pub update_info: Option<core_updates::UpdateInfo>,
    /// Barra "Nova versão…" escondida pelo "Depois" (Python `set_visible`);
    /// o `update_info` continua valendo (bandeja).
    pub update_bar_hidden: bool,
    /// Download/instalacao em andamento (botao "Atualizar" desabilitado).
    pub update_running: bool,
    /// Modal "atualizado" aberto: a versao instalada (Python `AlertDialog`).
    pub update_done: Option<String>,
    /// Rede da verificacao (injetavel nos testes; producao: `update::Http`).
    pub update_fetcher: Arc<dyn core_updates::Fetcher + Send + Sync>,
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
        let status = String::new();
        let keyring = keyring_available();
        Self {
            loop_: UiLoop::new(),
            theme_choice: crate::theme::Choice::from_config(
                config.data.get("theme").and_then(|v| v.as_str()),
            ),
            config,
            pwds: Passwords::new(),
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
            quit_deadline: None,
            maximized: false,
            pending_show: false,
            system_mode: iced::theme::Mode::default(),
            selected: None,
            search: String::new(),
            user_field: String::new(),
            pw_field: String::new(),
            remember: keyring,
            persist: false,
            token_field: String::new(),
            keyring,
            editor: None,
            delete_confirm: None,
            menu_open: false,
            settings: None,
            anims: crate::anim::Anims::new(),
            about_open: false,
            pending_clipboard: None,
            update_info: None,
            update_bar_hidden: false,
            update_running: false,
            update_done: None,
            update_fetcher: Arc::new(crate::update::Http),
            shots_queue: Vec::new(),
            log_open: false,
            pending_hide: false,
            pending_focus_token: false,
            hid_for_session: false,
        }
    }

    /// Estado com config controlada (testes e `--screenshots`).
    pub fn with_config(config: Config) -> Self {
        let status = String::new();
        Self {
            loop_: UiLoop::new(),
            theme_choice: crate::theme::Choice::from_config(
                config.data.get("theme").and_then(|v| v.as_str()),
            ),
            config,
            pwds: Passwords::new(),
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
            quit_deadline: None,
            maximized: false,
            pending_show: false,
            system_mode: iced::theme::Mode::default(),
            selected: None,
            search: String::new(),
            user_field: String::new(),
            pw_field: String::new(),
            // teste: chaveiro desativado (o app segue pedindo a senha)
            remember: false,
            persist: false,
            token_field: String::new(),
            keyring: false,
            editor: None,
            delete_confirm: None,
            menu_open: false,
            settings: None,
            anims: crate::anim::Anims::new(),
            about_open: false,
            pending_clipboard: None,
            update_info: None,
            update_bar_hidden: false,
            update_running: false,
            update_done: None,
            update_fetcher: Arc::new(crate::update::Http),
            shots_queue: Vec::new(),
            log_open: false,
            pending_hide: false,
            pending_focus_token: false,
            hid_for_session: false,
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
            Message::ShowToken(s) => {
                self.token = Some(s);
                self.pending_focus_token = true;
            }
            Message::CloseToken => self.token = None,
            Message::Notify(t, b) => self.pending_notify = Some((t, b)),
            Message::ConfirmCert(p) => {
                if self.cert_auto() {
                    // Configurações: "aceitar sozinho" — fica registrado no log
                    self.log.push(format!(
                        "O certificado de {} mudou e foi aceito automaticamente \
                         (Configurações).",
                        p.key
                    ));
                    p.respond(true);
                } else {
                    self.cert = Some(p);
                }
            }
            Message::SessionChanged(s) => {
                // Python: conectou + bandeja disponivel + preferencia ligada
                // => a janela vai para a bandeja (uma vez por sessao)
                if s.connected()
                    && !self.hid_for_session
                    && self.tray.is_some()
                    && self.pref_bool("hide_on_connect")
                {
                    self.hid_for_session = true;
                    self.pending_hide = true;
                }
                self.session = Some(s);
            }
            Message::LogToggled => self.log_open = !self.log_open,
            Message::Finished(msg) => {
                self.session = None;
                self.hid_for_session = false;
                self.token = None;
                self.cert = None;
                self.status = msg;
                // a sessao pode ter salvo o certificado do link: recarrega
                // (refresh nao zera a memoria se a leitura falhar)
                self.config.refresh();
            }
            Message::WindowOpened(id) => {
                self.window = Some(id);
                self.maximized = false;
            }
            // `WindowEvent` e' lido no update do main (CloseRequested
            // vira set_mode Hidden); aqui so' as outras mensagens importam
            Message::WindowEvent(_, _) => {}
            // No Wayland a janela nova informa "sem tema" (`Mode::None`) e o
            // iced repassa isso como mudanca: ignorar, senao a janela
            // reaberta caia no tema claro mesmo com o sistema no escuro.
            Message::SystemTheme(iced::theme::Mode::None) => {}
            Message::SystemTheme(mode) => self.system_mode = mode,
            Message::TrayShow => self.pending_show = true,
            Message::TrayConnectLast => self.tray_connect(self.last_profile().as_deref()),
            Message::TrayConnect(name) => self.tray_connect(Some(name.as_str())),
            Message::TrayDisconnect => self.disconnect(),
            Message::TrayQuit => self.teardown(),
            Message::SearchChanged(t) => self.search = t,
            Message::ProfileSelected(n) => self.select_profile(&n),
            Message::UserField(t) => self.user_field = t,
            Message::PwField(t) => self.pw_field = t,
            Message::RememberToggled(v) => self.remember = v,
            Message::PersistToggled(v) => self.persist = v,
            Message::ConnectClicked => self.connect_clicked(),
            Message::TokenChanged(t) => self.token_field = t,
            Message::TokenSend => {
                let code = std::mem::take(&mut self.token_field);
                self.send_token(&code);
            }
            Message::TokenCancel => self.cancel_token(),
            Message::CertAnswer(a) => self.answer_cert(a),
            Message::EditorNew => self.editor_new(),
            Message::EditorEdit => self.editor_edit(),
            Message::EditorDelete => self.editor_delete(),
            Message::DeleteConfirmed(yes) => self.delete_confirmed(yes),
            Message::EditorName(t) => self.editor_field(|e| e.name = t),
            Message::EditorUser(t) => self.editor_field(|e| e.user = t),
            Message::EditorPw(t) => self.editor_field(|e| e.pw = t),
            Message::EditorPersist(v) => self.editor_field(|e| e.persist = v),
            Message::EditorRowHost(i, t) => self.editor_field(|e| {
                if let Some(r) = e.rows.get_mut(i) {
                    r.host = t;
                }
            }),
            Message::EditorRowPort(i, t) => self.editor_field(|e| {
                if let Some(r) = e.rows.get_mut(i) {
                    // SpinButton do Python: sempre numero; so' digitos, max 5
                    r.port = t.chars().filter(|c| c.is_ascii_digit()).take(5).collect();
                }
            }),
            Message::EditorRowEnter(i) => self.editor_field(|e| {
                if let Some(r) = e.rows.get_mut(i) {
                    r.split_pasted();
                }
            }),
            Message::EditorRowAdd => {
                let row = self.empty_row();
                self.editor_field(|e| {
                    if e.rows.len() < 10 {
                        e.rows.push(row);
                    }
                })
            }
            Message::EditorRowMove(i, delta) => self.editor_field(|e| {
                let j = i as isize + delta;
                if (0..e.rows.len() as isize).contains(&j) {
                    e.rows.swap(i, j as usize);
                }
            }),
            Message::EditorRowRemove(i) => {
                let port = self.default_port().to_string();
                self.editor_field(|e| {
                    // Python: com uma linha, o ✕ limpa em vez de remover
                    if e.rows.len() == 1 {
                        e.rows[0].host.clear();
                        e.rows[0].port = port;
                    } else {
                        e.rows.remove(i.min(e.rows.len() - 1));
                    }
                })
            }
            Message::EditorSave => self.editor_save(),
            Message::EditorCancel => self.editor_cancel(),
            // O toggle cobre o ☰ e o "clique fora" (a area que envolve o
            // resto da tela so' existe com o menu aberto: abrir->fechar).
            Message::MenuToggled => self.menu_open = !self.menu_open,
            // Cada acao fecha o menu (Python: acao ativa e o dropdown cai).
            // `--screenshots`: o update do main executa (pode pedir a foto
            // da janela, o que o apply nao consegue)
            Message::Shots(e) => self.shots_queue.push(e),
            Message::ApplyTheme(v) => self.menu_theme(&v),
            Message::MenuSettings => self.settings_open(),
            // o tema muda na hora (previa); so' grava no "Salvar"
            Message::SettingsTheme(v) => {
                if self.settings.is_some() {
                    self.theme_choice = crate::theme::Choice::from_config(Some(&v));
                }
                self.settings_field(|s| s.theme = v);
            }
            Message::SettingsAutostart(v) => self.settings_field(|s| s.autostart = v),
            Message::SettingsHideOnConnect(v) => self.settings_field(|s| s.hide_on_connect = v),
            Message::SettingsCheckUpdates(v) => self.settings_field(|s| s.check_updates = v),
            Message::SettingsShowLog(v) => self.settings_field(|s| s.show_log = v),
            Message::SettingsCertAuto(v) => self.settings_field(|s| s.cert_auto = v),
            Message::SettingsUser(t) => self.settings_field(|s| s.user = t),
            Message::SettingsPw(t) => self.settings_field(|s| s.pw = t),
            Message::SettingsPort(t) => self.settings_field(|s| {
                s.port = t.chars().filter(|c| c.is_ascii_digit()).take(5).collect();
            }),
            Message::SettingsSave => self.settings_save(),
            Message::SettingsCancel => {
                // "Cancelar" desfaz a previa: volta ao tema gravado
                self.settings = None;
                self.theme_choice = crate::theme::Choice::from_config(
                    self.config.data.get("theme").and_then(|v| v.as_str()),
                );
            }
            Message::Frame(now) => self.anims.now = now,
            // executado no `update` do main (precisa do id da janela)
            Message::Win(WinAction::ToggleMaximize) => self.maximized = !self.maximized,
            Message::Win(_) => {}
            Message::MenuDiagnostics => {
                self.menu_open = false;
                self.pending_clipboard = Some(self.diagnostics_text());
                // Python `_copy_diagnostics`: o aviso vai no status
                self.status = "Diagnóstico copiado (sem endereços, usuários \
                               ou senhas). Cole no chamado ou na issue do \
                               GitHub."
                    .into();
            }
            Message::MenuAbout => {
                self.menu_open = false;
                self.about_open = true;
            }
            Message::AboutClosed => self.about_open = false,
            Message::ImportBackup => {
                self.menu_open = false;
                // A iced 0.14 nao tem dialogo de arquivo: o seletor nativo
                // (rfd) roda em uma thread para nao travar a UI (Python:
                // `Gtk.FileDialog`). O resultado volta por `BackupChosen`.
                let loop_ = self.loop_.clone();
                std::thread::spawn(move || {
                    let file = rfd::FileDialog::new()
                        .set_title("Importar do FortiClient (backup ou .reg)")
                        .add_filter("Backup do FortiClient", &["conf", "xml", "reg"])
                        .add_filter("Todos os arquivos", &["*"])
                        .pick_file();
                    loop_.post_message(Message::BackupChosen(file));
                });
            }
            Message::BackupChosen(path) => self.import_backup(path),
            Message::ImportInstalledFortiClient => {
                self.menu_open = false;
                match crate::fcreg::installed_tunnels() {
                    Ok(pairs) if pairs.is_empty() => {
                        self.status =
                            "Nenhuma conexão SSL-VPN encontrada no FortiClient deste computador."
                                .into();
                    }
                    Ok(pairs) => self
                        .import_profiles(verkomvpn_core::forticlient::profiles_from_servers(pairs)),
                    Err(e) => self.status = e,
                }
            }
            Message::MenuCheckUpdatesNow => {
                self.menu_open = false;
                self.start_check(true);
            }
            Message::UpdateCheckTimer => {
                self.start_check(false);
                // proximo ciclo (Python `timeout_add_seconds(CHECK_INTERVAL)`)
                let loop_ = self.loop_.clone();
                self.loop_.call_later(
                    core_updates::CHECK_INTERVAL,
                    Box::new(move || loop_.post_message(Message::UpdateCheckTimer)),
                );
            }
            Message::UpdateChecked(info, err, manual) => self.update_checked(info, err, manual),
            Message::UpdateStart => self.start_update(),
            Message::UpdateLater => self.update_bar_hidden = true,
            Message::UpdateFinished(o) => self.update_finished(o),
            Message::UpdateDoneLater => self.update_done = None,
            Message::UpdateDoneRestart => self.update_restarted(),
        }
    }

    // --------------------------------------------------------- menu ☰ ---
    /// Bool de preferencia da config (Python `self.cfg.get(key, True)`).
    /// "Mostrar logs (depuração)": desligado se nunca foi ligado.
    pub fn show_log(&self) -> bool {
        self.config
            .data
            .get("show_log")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn pref_bool(&self, key: &str) -> bool {
        self.config
            .data
            .get(key)
            .and_then(Value::as_bool)
            .unwrap_or(true)
    }

    /// "Aceitar certificado automaticamente"? (ligado se nunca foi mexido)
    pub fn cert_auto(&self) -> bool {
        self.config
            .data
            .get("cert_auto_accept")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    }

    /// Usuário padrão das conexões novas ("" = nenhum).
    pub fn default_user(&self) -> String {
        self.config
            .data
            .get("default_user")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    }

    /// Porta padrão dos endereços novos (443 se ausente ou invalida).
    pub fn default_port(&self) -> u32 {
        self.config
            .data
            .get("default_port")
            .and_then(Value::as_u64)
            .filter(|p| (1..=65535).contains(p))
            .map_or(gateway::DEFAULT_PORT, |p| p as u32)
    }

    /// Senha padrão das conexões novas (do chaveiro; "" sem chaveiro).
    fn default_pw(&self) -> String {
        if self.keyring {
            self.pwds.get(DEFAULT_PW_KEY, "").unwrap_or_default()
        } else {
            String::new()
        }
    }

    /// Linha de endereço vazia com a porta padrão.
    fn empty_row(&self) -> LinkRow {
        LinkRow {
            host: String::new(),
            port: self.default_port().to_string(),
        }
    }

    /// Menu ☰ "Configurações…": abre o rascunho com o que esta' valendo.
    fn settings_open(&mut self) {
        self.menu_open = false;
        if self.editor.is_some() {
            return;
        }
        self.settings = Some(Settings {
            theme: self.theme_choice.as_str().to_string(),
            autostart: crate::autostart::enabled(),
            hide_on_connect: self.pref_bool("hide_on_connect"),
            check_updates: self.pref_bool("check_updates"),
            show_log: self.show_log(),
            cert_auto: self.cert_auto(),
            user: self.default_user(),
            pw: self.default_pw(),
            port: self.default_port().to_string(),
            error: None,
        });
    }

    fn settings_field(&mut self, f: impl FnOnce(&mut Settings)) {
        if let Some(s) = self.settings.as_mut() {
            f(s);
        }
    }

    /// "Salvar" das Configurações: valida usuário/porta e grava tudo junto.
    fn settings_save(&mut self) {
        let Some(mut s) = self.settings.take() else {
            return;
        };
        let user = s.user.trim().to_string();
        if !user.is_empty() && !gateway::user_re().is_match(&user) {
            s.error = Some("Usuário padrão inválido.".into());
            self.settings = Some(s);
            return;
        }
        let port: u32 = match s.port.trim() {
            "" => gateway::DEFAULT_PORT,
            p => match p.parse() {
                Ok(n) if (1..=65535).contains(&n) => n,
                _ => {
                    s.error = Some("Porta padrão inválida (use de 1 a 65535).".into());
                    self.settings = Some(s);
                    return;
                }
            },
        };
        if s.autostart != crate::autostart::enabled() {
            self.menu_autostart(s.autostart);
        }
        if !s.show_log {
            self.log_open = false;
        }
        if let Some(o) = self.config.data.as_object_mut() {
            o.insert("hide_on_connect".into(), Value::Bool(s.hide_on_connect));
            o.insert("check_updates".into(), Value::Bool(s.check_updates));
            o.insert("show_log".into(), Value::Bool(s.show_log));
            o.insert("cert_auto_accept".into(), Value::Bool(s.cert_auto));
            if user.is_empty() {
                o.remove("default_user");
            } else {
                o.insert("default_user".into(), Value::String(user));
            }
            o.insert("default_port".into(), Value::from(port));
        }
        // o tema grava a config (junto com o resto acima)
        self.menu_theme(&s.theme);
        if self.keyring && s.pw != self.default_pw() {
            // em branco apaga a guardada
            self.pwds.set(DEFAULT_PW_KEY, &s.pw);
        }
        if !self.status.starts_with("Não foi possível") {
            self.status = "Configurações salvas.".into();
        }
    }

    /// "Tema" (Python `_on_theme`): grava e aplica na hora.
    fn menu_theme(&mut self, value: &str) {
        self.theme_choice = crate::theme::Choice::from_config(Some(value));
        if let Some(o) = self.config.data.as_object_mut() {
            o.insert("theme".to_string(), Value::String(value.to_string()));
        }
        let _ = self.config.save();
    }

    /// "Iniciar com o sistema" (Python `_on_autostart`).
    fn menu_autostart(&mut self, value: bool) {
        if let Err(e) = crate::autostart::set(value) {
            self.status = format!("Não foi possível alterar o início automático: {e}");
        }
    }

    /// Texto do diagnóstico (Python `_copy_diagnostics`): as regras de
    /// redacao ficam no core (regra 7 — nada de enderecos/usuario/senha).
    fn diagnostics_text(&self) -> String {
        let mut settings = Map::new();
        settings.insert("Motor".into(), Value::String("OpenConnect".into()));
        settings.insert(
            "Bandeja disponível".into(),
            Value::Bool(self.tray.is_some()),
        );
        verkomvpn_core::diagnostics::build(
            &self.log.join("\n"),
            &self.config.profiles(),
            &[],
            &settings,
            os_name().as_deref(),
        )
    }

    /// "Importar backup do FortiClient" (Python `_on_backup_chosen`):
    /// cancelado (None) sai sem nada; erro de leitura vai para o status;
    /// as conexoes novas entram, as que ja existiam nao sao alteradas.
    /// A lista se repinta sozinha: ela e derivada da config.
    fn import_backup(&mut self, path: Option<std::path::PathBuf>) {
        let Some(path) = path else {
            return; // Python: `GLib.Error` (cancelar) -> return
        };
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                self.status = format!("Erro lendo o arquivo: {e}");
                return;
            }
        };
        // XML (UTF-8/UTF-16) ou .reg; o backup com senha e' cifrado
        match verkomvpn_core::forticlient::parse_backup_bytes(&bytes) {
            Ok(imported) => self.import_profiles(imported),
            Err(msg) => self.status = msg,
        }
    }

    /// Junta as conexoes importadas (as que ja existem nao mudam).
    fn import_profiles(&mut self, imported: serde_json::Map<String, Value>) {
        let map = match self
            .config
            .data
            .get_mut("profiles")
            .and_then(Value::as_object_mut)
        {
            Some(m) => m,
            None => return,
        };
        let new = verkomvpn_core::forticlient::merge_profiles(map, &imported);
        let _ = self.config.save(); // Python: sem tratamento de erro
        let (n, old) = (new.len(), imported.len() - new.len());
        let novas = match n {
            0 => "Nenhuma conexão nova".to_string(),
            1 => "1 conexão nova importada".to_string(),
            n => format!("{n} conexões novas importadas"),
        };
        self.status = match old {
            0 => format!("{novas}."),
            1 => format!("{novas} (1 já existia e não foi alterada)."),
            o => format!("{novas} ({o} já existiam e não foram alteradas)."),
        };
    }

    /// Nomes visiveis na lista: ordenados por minúsculas + filtro da busca
    /// (Python `_reload_list` + `_filter_row`).
    pub fn visible_profiles(&self) -> Vec<String> {
        let q = self.search.trim().to_lowercase();
        let mut names: Vec<String> = self
            .config
            .profiles()
            .keys()
            .filter(|n| q.is_empty() || n.to_lowercase().contains(&q))
            .cloned()
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        names
    }

    /// Segunda linha de cada linha da lista, na mesma ordem dos tags do
    /// Python (`_reload_list`): persistente · última usada (a quantidade de
    /// endereços nao aparece: so' interessa no editor).
    pub fn profile_tags(&self, name: &str) -> String {
        let profiles = self.config.profiles();
        let Some(p) = profiles.get(name) else {
            return String::new();
        };
        let mut tags: Vec<String> = Vec::new();
        if p.get("persistent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            tags.push("persistente".into());
        }
        if self.last_profile().as_deref() == Some(name) {
            tags.push("última usada".into());
        }
        tags.join(" · ")
    }

    /// Python `_on_row_selected`: espelha usuario, senha (do chaveiro) e
    /// persistente no cartão de acesso (o status fica limpo).
    fn select_profile(&mut self, name: &str) {
        let Some(p) = self.config.profiles().get(name).cloned() else {
            self.selected = None;
            return;
        };
        let user = p.get("user").and_then(|v| v.as_str()).unwrap_or("");
        self.selected = Some(name.to_string());
        self.user_field = user.to_string();
        self.pw_field = self.pwds.get(name, user).unwrap_or_default();
        self.persist = p
            .get("persistent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        self.status.clear();
    }

    /// Botão "Conectar/Desconectar" (Python `_on_connect_clicked`): com
    /// sessao ativa, desconecta; sem seleção ou com campos vazios, avisa;
    /// senao conecta o cliente selecionado com os campos do cartão.
    pub fn connect_clicked(&mut self) {
        if self.session.is_some() {
            self.disconnect();
            return;
        }
        let Some(name) = self.selected.clone() else {
            self.status = "Selecione um cliente.".into();
            return;
        };
        let user = self.user_field.trim().to_string();
        if user.is_empty() || self.pw_field.is_empty() {
            self.status = "Informe usuário e senha.".into();
            return;
        }
        if !gateway::user_re().is_match(&user) {
            self.status = "Usuário inválido.".into();
            return;
        }
        let pw = self.pw_field.clone();
        if let Err(e) = self.connect(&name, &user, &pw, self.remember, self.persist) {
            // no erro de motor o `connect` ja' setou status/log; aqui so'
            // cobre o resto (ex.: falha ao salvar a config)
            self.status = e;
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
        // o unico motor e' o OpenConnect (`engine` de configs antigas: ignorado)
        let engine = verkomvpn_core::ENGINE_OPENCONNECT.to_string();
        if !(self.engine_available)(&engine) {
            let msg = "OpenConnect não está instalado: sudo apt install openconnect".to_string();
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
        // Python `save_password(name, pw, quiet=True)`: avisa e segue a conexao
        if remember && !self.pwds.set(name, pw) {
            #[cfg(not(windows))]
            self.log
                .push("Chaveiro indisponível: a senha não foi guardada.".into());
            #[cfg(windows)]
            {
                let e = self.pwds.last_error().unwrap_or_default();
                self.log
                    .push(format!("Não foi possível salvar a senha de “{name}”: {e}"));
            }
        }
        #[cfg(windows)]
        if remember {
            // Python: "guardada em {where}" quando nao foi o CredMan
            if let Some(where_) = self
                .pwds
                .last_where()
                .filter(|w| w != "Gerenciador de Credenciais")
            {
                self.log
                    .push(format!("Senha de “{name}” guardada em {where_}."));
            }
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
            backend::new_backend(),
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
            // a mensagem final fica na tela quando a sessao termina
            s.stop("Desconectado");
        }
    }

    /// Envia o token digitado na caixa "Insira o token".
    pub fn send_token(&mut self, code: &str) {
        if let Some(s) = self.token.clone() {
            self.token = None;
            self.status = "Token enviado, aguardando túnel…".into();
            s.send_token(code);
        }
    }

    /// "Cancelar" no token: encerra a conexao na hora (regra 4).
    pub fn cancel_token(&mut self) {
        self.token = None;
        if let Some(s) = self.session.clone() {
            s.stop("Cancelado.");
        }
    }

    /// Responde a pergunta de certificado alterado (regra 3).
    pub fn answer_cert(&mut self, accept: bool) {
        if let Some(p) = self.cert.clone() {
            self.cert = None;
            p.respond(accept);
        }
    }

    // ------------------------------------------------------- editor ------

    pub fn editor_new(&mut self) {
        // Python: os botoes ficam insensiveis com sessao ativa
        if self.editor.is_some() || self.session.is_some() {
            return;
        }
        // conexao nova ja' vem com os padroes das Configurações
        self.editor = Some(Editor {
            existing: None,
            name: String::new(),
            user: self.default_user(),
            pw: self.default_pw(),
            rows: vec![self.empty_row()],
            persist: false,
            error: None,
        });
    }

    /// "Editar" (Python `_edit_selected`): pede selecao quando nao ha.
    pub fn editor_edit(&mut self) {
        if self.editor.is_some() || self.session.is_some() {
            return;
        }
        let Some(name) = self.selected.clone() else {
            self.status = "Selecione a conexão que quer editar.".into();
            return;
        };
        self.open_editor(&name);
    }

    /// Abre o editor espelhando o perfil (Python `_edit_profile(name)`).
    fn open_editor(&mut self, name: &str) {
        let p = self
            .config
            .profiles()
            .get(name)
            .cloned()
            .unwrap_or(serde_json::json!({"gateways": [], "user": ""}));
        let user = p
            .get("user")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let gws: Vec<String> =
            p.get("gateways")
                .and_then(|v| v.as_array())
                .map_or(Vec::new(), |a| {
                    a.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect()
                });
        let mut rows = gateway::gateway_rows(&gws)
            .into_iter()
            .map(|(host, port)| LinkRow {
                host,
                port: port.to_string(),
            })
            .collect::<Vec<_>>();
        if rows.is_empty() {
            rows.push(self.empty_row());
        }
        self.editor = Some(Editor {
            existing: Some(name.to_string()),
            name: name.to_string(),
            user: user.clone(),
            // senha guardada (Python: `pwds.get(name, user)`)
            pw: self.pwds.get(name, &user).unwrap_or_default(),
            rows,
            persist: p
                .get("persistent")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            error: None,
        });
    }

    /// "Excluir" (Python `_delete_selected`): abre a confirmacao.
    pub fn editor_delete(&mut self) {
        if self.editor.is_some() || self.session.is_some() {
            return;
        }
        let Some(name) = self.selected.clone() else {
            self.status = "Selecione a conexão que quer excluir.".into();
            return;
        };
        self.delete_confirm = Some(name);
    }

    /// Confirmacao "Excluir a conexão “…”?": `true` apaga de verdade.
    pub fn delete_confirmed(&mut self, yes: bool) {
        let Some(name) = self.delete_confirm.take() else {
            return;
        };
        if !yes {
            return;
        }
        self.pwds.clear(&name);
        self.config.profiles_mut().remove(&name);
        if self.last_profile().as_deref() == Some(name.as_str()) {
            if let Some(o) = self.config.data.as_object_mut() {
                o.remove("last");
            }
        }
        if self.selected.as_deref() == Some(name.as_str()) {
            self.selected = None;
            self.user_field.clear();
            self.pw_field.clear();
            self.persist = false;
        }
        let _ = self.config.save(); // Python: `cfg.save()` sem tratamento
        self.status = format!("Conexão “{name}” excluída.");
    }

    /// Campos do editor: so' tocam quando o editor esta aberto.
    fn editor_field(&mut self, f: impl FnOnce(&mut Editor)) {
        if let Some(e) = self.editor.as_mut() {
            f(e);
        }
    }

    /// "Cancelar" (Python `cancel.connect`): fecha sem salvar.
    pub fn editor_cancel(&mut self) {
        self.editor = None;
        self.delete_confirm = None;
    }

    /// Guarda um erro do "Salvar" e devolve o editor a tela (Python `err`).
    fn editor_error(&mut self, e: Editor, msg: &str) {
        self.editor = Some(Editor {
            error: Some(msg.to_string()),
            ..e
        });
    }

    /// "Salvar" (Python `on_save`): valida nome/gateways/usuário,
    /// renomeia (apagando a senha antiga e movendo o `last`), grava o
    /// perfil e a senha e reabre a lista com o novo nome selecionado.
    pub fn editor_save(&mut self) {
        let Some(e) = self.editor.take() else {
            return;
        };
        let new_name = e.name.trim().to_string();
        let user = e.user.trim().to_string();
        if new_name.is_empty() {
            self.editor_error(e, "Informe o nome.");
            return;
        }
        if new_name == DEFAULT_PW_KEY {
            self.editor_error(e, "Esse nome é reservado. Escolha outro.");
            return;
        }
        let old = e.existing.as_deref();
        if old != Some(new_name.as_str()) && self.config.profiles().contains_key(&new_name) {
            self.editor_error(e, "Já existe uma conexão com esse nome.");
            return;
        }
        // clone: o editor pode voltar a tela com o erro (Python `err`)
        let mut rows = e.rows.clone();
        for r in rows.iter_mut() {
            r.split_pasted();
        }
        // porta vazio = 443 (SpinButton do Python nunca fica vazio; no Rust
        // o campo aceita texto — digitos ja' sao filtrados no `apply`)
        let parsed: Vec<(String, u32)> = rows
            .iter()
            .map(|r| {
                (
                    r.host.clone(),
                    r.port.trim().parse().unwrap_or(self.default_port()),
                )
            })
            .collect();
        let (gws, error) = gateway::validate_gateway_rows(&parsed);
        let Some(gws) = gws else {
            self.editor_error(
                e,
                error
                    .as_deref()
                    .unwrap_or("Informe pelo menos um endereço."),
            );
            return;
        };
        if !user.is_empty() && !gateway::user_re().is_match(&user) {
            self.editor_error(e, "Usuário inválido.");
            return;
        }
        // renomear: Python apaga a senha antiga e move o `last`
        if let Some(oldn) = old {
            if oldn != new_name {
                self.pwds.clear(oldn);
                self.config.profiles_mut().remove(oldn);
                if self.last_profile().as_deref() == Some(oldn) {
                    if let Some(o) = self.config.data.as_object_mut() {
                        o.insert("last".into(), serde_json::json!(new_name));
                    }
                }
            }
        }
        let p = serde_json::json!({
            "gateways": gws,
            "user": user,
            "persistent": e.persist,
        });
        self.config.profiles_mut().insert(new_name.clone(), p);
        let _ = self.config.save(); // Python: `config.save()` sem tratamento
        self.editor = None;
        self.selected = Some(new_name.clone());
        // Python `_reload_list(new_name)`: a lista reflete e o cartao espelha
        self.select_profile(&new_name);
        // Python: `save_password(new, pw)` por ultimo (o status "salva."
        // nao pode ser apagado pelo reload) — em branco apaga a guardada
        #[cfg(not(windows))]
        {
            self.pwds.set(&new_name, &e.pw);
        }
        #[cfg(windows)]
        {
            if self.pwds.set(&new_name, &e.pw) {
                if !e.pw.is_empty() {
                    self.status = format!("Senha de “{new_name}” salva.");
                }
                if let Some(where_) = self
                    .pwds
                    .last_where()
                    .filter(|w| w != "Gerenciador de Credenciais")
                {
                    self.log
                        .push(format!("Senha de “{new_name}” guardada em {where_}."));
                }
            } else {
                let e_ = self.pwds.last_error().unwrap_or_default();
                self.log.push(format!(
                    "Não foi possível salvar a senha de “{new_name}”: {e_}"
                ));
                self.status =
                    "A conexão funciona normalmente, mas a senha será pedida de novo.".into();
            }
            // Python linha 794: o campo reflete o que ficou guardado
            self.pw_field = self.pwds.get(&new_name, &user).unwrap_or_default();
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
    /// Publica o snapshot da bandeja (so' quando algo mudou — o `sync`
    /// compara antes de pedir update ao ksni).
    pub fn sync_tray(&self) {
        if let Some(t) = &self.tray {
            t.sync(crate::tray::snapshot(self));
        }
    }

    /// Sair de verdade: pede o logout da sessao, derruba a bandeja e marca
    /// `quitting`; o `update` do main encerra o PROCESSO (`quit::now`)
    /// assim que a sessao terminar — ou em 8 s, se o logout demorar (o
    /// servico do Windows tambem faz o logout quando o app some).
    pub fn teardown(&mut self) {
        if self.quitting {
            return;
        }
        if let Some(s) = self.session.clone() {
            s.stop("Encerrado.");
            self.quit_deadline =
                Some(std::time::Instant::now() + std::time::Duration::from_secs(8));
        }
        if let Some(t) = self.tray.take() {
            t.shutdown();
        }
        self.token = None;
        self.cert = None;
        self.status = "Encerrado.".into();
        self.quitting = true;
    }

    /// "Sair" pedido e nada mais a esperar (sessao encerrada ou prazo
    /// do logout esgotado)?
    pub fn ready_to_exit(&self) -> bool {
        self.quitting
            && (self.session.is_none()
                || self
                    .quit_deadline
                    .is_some_and(|d| std::time::Instant::now() >= d))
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

    // ------------------------------------------------------ atualizacoes ---
    /// "Verificar atualizações agora" / timer (Python `_check_updates`).
    /// Com `check_updates` desligado a verificacao automatica nao consulta
    /// o GitHub — so' a manual (`manual=true`) vai (spec, item 7).
    pub fn start_check(&mut self, manual: bool) {
        // versao de teste: nunca se atualiza (instalaria a versao normal)
        if cfg!(feature = "teste") {
            if manual {
                self.status = "Atualizações desativadas na versão de teste.".into();
            }
            return;
        }
        if !manual && !self.pref_bool("check_updates") {
            return;
        }
        if manual {
            self.status = "Verificando atualizações…".into();
        }
        let f = self.update_fetcher.clone();
        let loop_ = self.loop_.clone();
        std::thread::spawn(move || {
            // Python: `updates.check()` com timeout 8s
            let res = core_updates::check(f.as_ref(), 8);
            let err = res.as_ref().err().map(|e| e.0.clone());
            loop_.post_message(Message::UpdateChecked(res.ok().flatten(), err, manual));
        });
    }

    /// Resposta da consulta (Python `_update_checked`).
    fn update_checked(
        &mut self,
        info: Option<core_updates::UpdateInfo>,
        err: Option<String>,
        manual: bool,
    ) {
        if let Some(e) = err {
            if manual {
                self.status = format!("Não foi possível verificar: {e}");
            }
            return;
        }
        let Some(info) = info else {
            if manual {
                self.status = format!(
                    "Você já está na versão mais recente ({}).",
                    verkomvpn_core::VERSION
                );
            }
            return;
        };
        let first = self.update_info.is_none();
        let notify_body = format!("Nova versão {} disponível.", info.version);
        self.update_info = Some(info);
        self.update_bar_hidden = false;
        self.sync_tray();
        if first || manual {
            // Python: notificação `(APP_NAME, "Nova versão … disponível.")`;
            // a entrega segue o caminho de notificacao do app
            self.pending_notify = Some((crate::autostart::APP_NAME.to_string(), notify_body));
        }
    }

    /// "Atualizar" (Python `_start_update`).
    fn start_update(&mut self) {
        let Some(info) = self.update_info.clone() else {
            return;
        };
        if self.session.is_some() {
            self.status = "Desconecte a VPN antes de atualizar.".into();
            return;
        }
        #[cfg(not(windows))]
        if !backend::using_helper() {
            // app sem o helper (codigo-fonte): mostra onde baixar e para
            // (Python `Gtk.UriLauncher(info.page)`); nao instala
            crate::update::open_page(&info.page);
            return;
        }
        // Windows: o Python usava `sys.frozen` (PyInstaller); o binario
        // Rust ja' e' o produto final, entao' sempre segue o fluxo.
        self.update_running = true;
        self.status = format!("Baixando a versão {}…", info.version);
        let f = self.update_fetcher.clone();
        let loop_ = self.loop_.clone();
        let loop2 = loop_.clone();
        std::thread::spawn(move || {
            #[cfg(not(windows))]
            let out = {
                // pasta nova e privada por atualizacao (0700)
                let dir = crate::update::update_dir();
                crate::update::download_and_install(
                    f.as_ref(),
                    &info,
                    core_updates::ASSET_DEB,
                    &dir,
                    &move || {
                        // "Instalando…" aparece DEPOIS do download, antes
                        // do pkexec (Python seta o status la no meio do fluxo)
                        loop2.post_message(Message::Status(
                            "Instalando (o sistema vai pedir a sua senha)…".into(),
                        ));
                    },
                    &|p| crate::update::run_pkexec_install(p),
                )
            };
            #[cfg(windows)]
            let out = {
                // Python `windows/app.py`: %LOCALAPPDATA%\VerkomVPN\updates
                let dir = crate::update::windows_update_dir();
                crate::update::download_and_install(
                    f.as_ref(),
                    &info,
                    core_updates::ASSET_WINDOWS,
                    &dir,
                    &move || {
                        // status de `_run_installer` (depois do download
                        // verificado, antes do startfile)
                        loop2.post_message(Message::Status(
                            "Abrindo o instalador (o Windows vai pedir permissão)…".into(),
                        ));
                    },
                    &crate::update::run_installer,
                )
            };
            loop_.post_message(Message::UpdateFinished(out));
        });
    }

    /// Fim do fluxo (Python `_update_installed` / `_update_failed`).
    fn update_finished(&mut self, o: crate::update::UpdateOutcome) {
        self.update_running = false;
        match o {
            crate::update::UpdateOutcome::Installed => {
                // Python: barra escondida, `update_info=None`, bandeja,
                // dialogo "atualizado" com botao de reiniciar
                let info = self.update_info.take();
                self.update_done = info.map(|i| i.version);
                self.sync_tray();
            }
            // pkexec 126/127 (spec, item 5): o app segue normal
            crate::update::UpdateOutcome::Cancelled => {
                self.status = "Atualização cancelada.".into();
            }
            // Python `QTimer.singleShot(1500, self.app.quit)`: o instalador
            // fecha o app, atualiza e reabre o app; encerramos 1,5 s depois
            crate::update::UpdateOutcome::InstallerLaunched => {
                let loop_ = self.loop_.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    loop_.post_message(Message::TrayQuit);
                });
            }
            crate::update::UpdateOutcome::Failed(msg) => {
                self.status = format!("Atualização não concluída: {msg}");
            }
        }
    }

    /// Modal "atualizado": "Reiniciar agora" (Python `os.execv`).
    fn update_restarted(&mut self) {
        let done = self.update_done.take().is_some();
        // Python: so' reinicia sem sessao ativa; `execv` falhou (binario
        // ausente) e o app segue aberto — mostro o motivo no status
        if done && self.session.is_none() && !crate::update::restart_app() {
            self.status = "Não foi possível reiniciar o app.".into();
        }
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

/// Nome do sistema para o diagnóstico (Python `_os_name`):
/// `PRETTY_NAME (kernel)`; `None` se `/etc/os-release` nao existir.
fn os_name() -> Option<String> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    let pretty = text
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_string())
        .unwrap_or_else(|| "Linux".to_string());
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|v| v.trim().to_string());
    Some(match release {
        Some(r) => format!("{pretty} ({r})"),
        None => pretty,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;
    use verkomvpn_core::session::Ui;
    #[cfg(not(windows))]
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
            st.status.contains("Nenhum endereço online"),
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
        st.session = Some(session_test::dummy_session(st.loop_.clone()));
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
        // janela reaberta no Wayland: "sem tema" nao derruba o escuro
        st.apply(Message::SystemTheme(iced::theme::Mode::None));
        assert!(st.dark());
        st.apply(Message::SystemTheme(iced::theme::Mode::Light));
        assert!(!st.dark());
        st.apply(Message::SystemTheme(iced::theme::Mode::Dark));
        // opcao fixa vence o modo do sistema
        st.theme_choice = crate::theme::Choice::Light;
        assert!(!st.dark());
        // `--hidden`: a bandeja "Mostrar" pede a janela
        st.apply(Message::TrayShow);
        assert!(st.pending_show);
    }

    /// So' no Linux: sem o OpenConnect instalado, "Conectar" avisa e nao
    /// abre sessao (no Windows ele vai junto com o app).
    #[cfg(not(windows))]
    #[test]
    fn engine_gate_uses_real_check_when_not_overridden() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        if !backend::engine_installed(ENGINE_OPENCONNECT) {
            st.engine_available = backend::engine_installed;
            let err = st
                .connect("Cliente Exemplo", "joao.silva", "segredo", false, false)
                .unwrap_err();
            assert!(err.contains("OpenConnect não está instalado"));
            assert!(st.session.is_none());
        }
    }

    #[test]
    fn finished_clears_token_and_cert_prompts() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.token = Some(session_test::dummy_session(st.loop_.clone()));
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

        /// `loop_` compartilhado: os `finished/status` da sessao chegam no
        /// estado (o `stop` deles e' o que a tela do token exerce).
        pub fn dummy_session(loop_: Arc<UiLoop>) -> Arc<Session> {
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
                    loop_: loop_.clone(),
                }),
                backend::new_backend(),
                loop_,
                tls_probe(),
            )
        }
    }

    /// Varios perfis (nomes em caixa misturada) para testar lista/busca/tags.
    fn config_many(dir: &std::path::Path) -> Config {
        let mut cfg = Config::new(dir.join("config.json"));
        cfg.data = json!({
            "profiles": {
                "Zeta": {"gateways": ["203.0.113.1"], "user": "zeta", "persistent": false},
                "alfa": {"gateways": ["203.0.113.2"], "user": "a1", "persistent": true},
                "Beta": {"gateways": ["203.0.113.3:1194"], "user": "b2", "persistent": false, "engine": "openfortivpn"}
            },
            "last": "alfa"
        });
        cfg.save().unwrap();
        cfg.load();
        cfg
    }

    #[test]
    fn visible_profiles_sorted_by_lower_and_filtered() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = AppState::with_config(config_many(tmp.path()));
        // mesma ordenacao do Python: sorted(..., key=str.lower)
        assert_eq!(st.visible_profiles(), vec!["alfa", "Beta", "Zeta"]);
        st.search = "z".into();
        assert_eq!(st.visible_profiles(), vec!["Zeta"]);
        st.search = "  BEta ".into(); // busca ignora caixa e espacos
        assert_eq!(st.visible_profiles(), vec!["Beta"]);
        st.search = "nao-existe".into();
        assert!(st.visible_profiles().is_empty());
    }

    #[test]
    fn profile_tags_match_the_python_order() {
        let tmp = tempfile::tempdir().unwrap();
        let st = AppState::with_config(config_many(tmp.path()));
        assert_eq!(st.profile_tags("alfa"), "persistente · última usada");
        // motor diferente do padrao (openconnect) entra no meio, como no Python
        assert_eq!(st.profile_tags("Beta"), "");
        assert_eq!(st.profile_tags("Zeta"), "");
    }

    #[test]
    fn select_profile_fills_the_access_card() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = AppState::with_config(config_many(tmp.path()));
        st.apply(Message::ProfileSelected("Beta".into()));
        assert_eq!(st.selected.as_deref(), Some("Beta"));
        assert_eq!(st.user_field, "b2");
        assert_eq!(st.pw_field, ""); // chaveiro desativado no teste
        assert!(!st.persist);
        assert_eq!(st.status, "");
        st.apply(Message::ProfileSelected("alfa".into()));
        assert_eq!(st.selected.as_deref(), Some("alfa"));
        assert!(st.persist);
        assert_eq!(st.status, "");
        // desconhecido: a selecao cai
        st.apply(Message::ProfileSelected("Outro".into()));
        assert!(st.selected.is_none());
    }

    #[test]
    fn connect_clicked_without_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = AppState::with_config(config_many(tmp.path()));
        st.apply(Message::ConnectClicked);
        assert_eq!(st.status, "Selecione um cliente.");
        assert!(st.session.is_none());
    }

    #[test]
    fn connect_clicked_requires_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = AppState::with_config(config_many(tmp.path()));
        st.apply(Message::ProfileSelected("Zeta".into()));
        st.apply(Message::ConnectClicked); // senha vazia
        assert_eq!(st.status, "Informe usuário e senha.");
        st.pw_field = "segredo".into();
        st.user_field = "u s!".into(); // usuario invalido
        st.apply(Message::ConnectClicked);
        assert_eq!(st.status, "Usuário inválido.");
        assert!(st.session.is_none());
    }

    /// Clique conecta o cliente selecionado com os campos do cartão
    /// (e o `last` vai para a config, como no Python).
    #[test]
    fn connect_clicked_connects_the_selected_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = AppState::with_config(config_many(tmp.path()));
        st.apply(Message::ProfileSelected("Zeta".into()));
        st.user_field = "zeta@exemplo.com".into();
        st.pw_field = "segredo".into();
        st.remember = false;
        st.apply(Message::ConnectClicked);
        assert!(st.session.is_some());
        assert_eq!(st.status, "Conectando…");
        assert_eq!(st.last_profile().as_deref(), Some("Zeta"));
    }

    /// Token/certificado sem prompt pendente: nao faz nada e nao panica.
    #[test]
    fn token_and_cert_messages_without_prompt_are_noops() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::TokenChanged("123456".into()));
        assert_eq!(st.token_field, "123456");
        st.apply(Message::TokenSend);
        st.apply(Message::TokenCancel);
        st.apply(Message::CertAnswer(true));
        assert!(st.session.is_none());
        assert!(st.token.is_none());
        assert!(st.cert.is_none());
    }

    /// "Cancelar" na caixa de token encerra a conexao na hora (regra 4):
    /// a caixa fecha e a sessao termina com "Cancelado."
    #[test]
    fn token_cancel_stops_the_session() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let s = session_test::dummy_session(st.loop_.clone());
        st.session = Some(s.clone());
        st.token = Some(s);
        st.apply(Message::TokenCancel);
        assert!(st.token.is_none(), "a caixa fecha na hora");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while st.session.is_some() && std::time::Instant::now() < deadline {
            st.pump_once(Message::Wake);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(st.session.is_none());
        assert!(st.status.contains("Cancelado."), "status: {:#?}", st.status);
    }

    /// Com sessao ativa o mesmo botao desconecta (Python `_on_connect_clicked`).
    #[test]
    fn connect_clicked_disconnects_when_active() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = AppState::with_config(config_many(tmp.path()));
        st.apply(Message::ProfileSelected("Zeta".into()));
        st.user_field = "zeta".into();
        st.pw_field = "segredo".into();
        st.apply(Message::ConnectClicked);
        assert!(st.session.is_some());
        st.apply(Message::ConnectClicked);
        assert!(st.session.is_some(), "a sessao some apenas no Finished");
        assert_eq!(st.status, "Desconectando…");
    }

    // ------------------------------------------------------- editor ------

    fn editor_open_new(st: &mut AppState) {
        st.apply(Message::EditorNew);
    }

    /// "＋ Nova" abre o editor vazio com uma linha e porta 443 (Python).
    #[test]
    fn editor_new_starts_empty_with_one_row() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        let e = st.editor.as_ref().expect("editor aberto");
        assert!(e.existing.is_none());
        assert_eq!(e.rows.len(), 1);
        assert_eq!(e.rows[0].host, "");
        assert_eq!(e.rows[0].port, "443");
        assert!(!e.persist);
        assert!(e.error.is_none());
    }

    /// "Editar" sem selecao avisa (Python `_edit_selected`).
    #[test]
    fn editor_edit_requires_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::EditorEdit);
        assert!(st.editor.is_none());
        assert_eq!(st.status, "Selecione a conexão que quer editar.");
    }

    /// "Editar" espelha o perfil: nome, links, porta, usuario (Python).
    #[test]
    fn editor_edit_mirrors_the_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::ProfileSelected("Cliente Exemplo".into()));
        st.apply(Message::EditorEdit);
        let e = st.editor.as_ref().expect("editor aberto");
        assert_eq!(e.existing.as_deref(), Some("Cliente Exemplo"));
        assert_eq!(e.name, "Cliente Exemplo");
        assert_eq!(e.rows[0].host, "127.0.0.1");
        assert_eq!(e.rows[0].port, "1");
        assert_eq!(e.user, "");
    }

    /// "Salvar" cria o perfil com `host:porta` e o seleciona na lista.
    #[test]
    fn editor_save_creates_the_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorName("Prefeitura Exemplo".into()));
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com".into()));
        st.apply(Message::EditorSave);
        assert!(st.editor.is_none(), "o editor fecha");
        let profiles = st.config.profiles();
        let p = profiles.get("Prefeitura Exemplo").expect("perfil criado");
        assert_eq!(
            p.get("gateways").and_then(|v| v.as_array()).unwrap().len(),
            1
        );
        assert_eq!(p.get("user").and_then(|v| v.as_str()).unwrap(), "");
        assert_eq!(st.selected.as_deref(), Some("Prefeitura Exemplo"));
        let gws = p.get("gateways").and_then(|v| v.as_array()).unwrap();
        assert_eq!(gws[0].as_str().unwrap(), "vpn.exemplo.com:443");
    }

    /// Motor de config antiga (openfortivpn) e' ignorado: "Salvar" grava
    /// o perfil sem o campo `engine` (so' existe o OpenConnect).
    #[test]
    fn editor_save_drops_old_engine_field() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.config.profiles_mut().insert(
            "Antiga".into(),
            json!({"gateways": ["vpn.exemplo.com:443"], "user": "", "engine": "openfortivpn"}),
        );
        st.apply(Message::ProfileSelected("Antiga".into()));
        st.apply(Message::EditorEdit);
        st.apply(Message::EditorSave);
        let p = st.config.profiles()["Antiga"].clone();
        assert!(p.get("engine").is_none(), "{p}");
    }

    /// "Salvar" sem nome falha e o editor continua aberto (Python `err`).
    #[test]
    fn editor_save_requires_a_name() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorSave);
        let e = st.editor.as_ref().expect("editor continua aberto");
        assert_eq!(e.error.as_deref(), Some("Informe o nome."));
        assert!(!st.config.profiles().contains_key(""));
    }

    /// "Salvar" com nome ja' usado falha (Python `on_save`).
    #[test]
    fn editor_save_rejects_a_duplicate_name() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorName("Cliente Exemplo".into()));
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com".into()));
        st.apply(Message::EditorSave);
        let e = st.editor.as_ref().expect("editor continua aberto");
        assert_eq!(
            e.error.as_deref(),
            Some("Já existe uma conexão com esse nome.")
        );
    }

    /// "Salvar" com usuário fora do padrao falha (Python: `USER_RE`).
    #[test]
    fn editor_save_rejects_an_invalid_user() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorName("Novo".into()));
        st.apply(Message::EditorUser("us er!".into()));
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com".into()));
        st.apply(Message::EditorSave);
        let e = st.editor.as_ref().expect("editor continua aberto");
        assert_eq!(e.error.as_deref(), Some("Usuário inválido."));
    }

    /// "Salvar" confere os links (Python: `validate_gateway_rows`),
    /// separando antes `host:porta` colada sem Enter (Python `split_pasted`).
    #[test]
    fn editor_save_splits_and_validates_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorName("Novo".into()));
        st.apply(Message::EditorRowHost(
            0,
            "https://vpn.exemplo.com:10443/remote/login?lang=pt".into(),
        ));
        st.apply(Message::EditorSave);
        let profiles = st.config.profiles();
        let p = profiles.get("Novo").expect("perfil criado");
        let gws = p.get("gateways").and_then(|v| v.as_array()).unwrap();
        assert_eq!(gws[0].as_str().unwrap(), "vpn.exemplo.com:10443");

        // servidor invalido: erro do core, editor continua aberto
        st.apply(Message::EditorEdit);
        st.apply(Message::EditorName("Novo".into()));
        st.apply(Message::EditorRowHost(0, "x y".into()));
        st.apply(Message::EditorSave);
        let e = st.editor.as_ref().expect("editor continua aberto");
        assert_eq!(e.error.as_deref(), Some("Link 1: servidor inválido (x y)."));
    }

    /// Enter no "Servidor" separa o que foi colado (Python `split_pasted`).
    #[test]
    fn editor_row_enter_splits_pasted_url() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com:4443".into()));
        st.apply(Message::EditorRowEnter(0));
        let r = st.editor.as_ref().unwrap().rows[0].clone();
        assert_eq!(r.host, "vpn.exemplo.com");
        assert_eq!(r.port, "4443");
    }

    /// Porta: so' digitos (SpinButton do Python) e vazio vale 443 no save.
    #[test]
    fn editor_row_port_keeps_digits_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorRowPort(0, "44a4:9".into()));
        let p = st.editor.as_ref().unwrap().rows[0].port.clone();
        assert_eq!(p, "4449");
    }

    /// "＋ Adicionar link de reserva" tem teto de 10 (Python).
    #[test]
    fn editor_row_add_stops_at_ten() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        for _ in 0..20 {
            st.apply(Message::EditorRowAdd);
        }
        assert_eq!(st.editor.as_ref().unwrap().rows.len(), 10);
    }

    /// ✕ com uma linha limpa em vez de remover (Python `remove`).
    #[test]
    fn editor_row_remove_clears_the_single_row() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com".into()));
        st.apply(Message::EditorRowPort(0, "8443".into()));
        st.apply(Message::EditorRowRemove(0));
        let r = st.editor.as_ref().unwrap().rows[0].clone();
        assert_eq!(r.host, "");
        assert_eq!(r.port, "443");
    }

    /// ✕ com duas linhas remove a linha certa (Python `remove`).
    #[test]
    fn editor_row_remove_deletes_when_there_are_two() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorRowHost(0, "a.exemplo.com".into()));
        st.apply(Message::EditorRowAdd);
        st.apply(Message::EditorRowHost(1, "b.exemplo.com".into()));
        st.apply(Message::EditorRowRemove(0));
        let rows = st.editor.as_ref().unwrap().rows.clone();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "b.exemplo.com");
    }

    /// ↑/↓ trocam de lugar e respeitam as pontas (Python `move`).
    #[test]
    fn editor_row_move_swaps_within_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorRowHost(0, "a.exemplo.com".into()));
        st.apply(Message::EditorRowAdd);
        st.apply(Message::EditorRowHost(1, "b.exemplo.com".into()));
        st.apply(Message::EditorRowMove(0, -1)); // no-op (ja' esta' no topo)
        let hosts: Vec<String> = st
            .editor
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .map(|r| r.host.clone())
            .collect();
        assert_eq!(hosts, vec!["a.exemplo.com", "b.exemplo.com"]);
        st.apply(Message::EditorRowMove(0, 1));
        let hosts: Vec<String> = st
            .editor
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .map(|r| r.host.clone())
            .collect();
        assert_eq!(hosts, vec!["b.exemplo.com", "a.exemplo.com"]);
    }

    /// Renomear apaga o perfil antigo e move o `last` (Python `on_save`).
    #[test]
    fn editor_save_renames_and_moves_last() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.config.data["last"] = serde_json::json!("Cliente Exemplo");
        st.config.save().unwrap();
        st.apply(Message::ProfileSelected("Cliente Exemplo".into()));
        st.apply(Message::EditorEdit);
        st.apply(Message::EditorName("Cliente Renomeado".into()));
        st.apply(Message::EditorSave);
        let profiles = st.config.profiles();
        assert!(!profiles.contains_key("Cliente Exemplo"));
        assert!(profiles.contains_key("Cliente Renomeado"));
        assert_eq!(st.last_profile().as_deref(), Some("Cliente Renomeado"));
    }

    /// "Cancelar" fecha sem salvar (Python `cancel.connect`).
    #[test]
    fn editor_cancel_does_not_save() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        editor_open_new(&mut st);
        st.apply(Message::EditorName("Nao Salvo".into()));
        st.apply(Message::EditorCancel);
        assert!(st.editor.is_none());
        assert!(!st.config.profiles().contains_key("Nao Salvo"));
    }

    /// "Excluir" pede confirmacao; "Cancelar" nao apaga (Python).
    #[test]
    fn delete_confirmation_cancels_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::ProfileSelected("Cliente Exemplo".into()));
        st.apply(Message::EditorDelete);
        assert_eq!(st.delete_confirm.as_deref(), Some("Cliente Exemplo"));
        st.apply(Message::DeleteConfirmed(false));
        assert!(st.config.profiles().contains_key("Cliente Exemplo"));
    }

    /// "Excluir" confirmado apaga o perfil, a senha e o `last` (Python).
    #[test]
    fn delete_confirmed_removes_the_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.config.data["last"] = serde_json::json!("Cliente Exemplo");
        st.config.save().unwrap();
        st.apply(Message::ProfileSelected("Cliente Exemplo".into()));
        st.apply(Message::EditorDelete);
        st.apply(Message::DeleteConfirmed(true));
        assert!(st.config.profiles().is_empty());
        assert!(st.last_profile().is_none());
        assert!(st.selected.is_none());
        assert!(st.status.contains("excluída"), "{}", st.status);
    }

    /// "Excluir" sem selecao avisa (Python `_delete_selected`).
    #[test]
    fn editor_delete_requires_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::EditorDelete);
        assert!(st.delete_confirm.is_none());
        assert_eq!(st.status, "Selecione a conexão que quer excluir.");
    }

    // --------------------------------------------------------- menu ☰ ---

    /// O log e' de depuracao: desligado por padrao; ligar nas
    /// Configurações grava, e desligar tambem fecha o log aberto.
    #[test]
    fn show_log_is_off_by_default_and_persists() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert!(!st.show_log());
        st.apply(Message::MenuSettings);
        st.apply(Message::SettingsShowLog(true));
        // rascunho: so' vale depois do "Salvar"
        assert!(!st.show_log());
        st.apply(Message::SettingsSave);
        assert!(st.settings.is_none());
        assert!(st.show_log());
        assert_eq!(st.config.data["show_log"], json!(true));
        st.apply(Message::LogToggled);
        assert!(st.log_open);
        st.apply(Message::MenuSettings);
        st.apply(Message::SettingsShowLog(false));
        st.apply(Message::SettingsSave);
        assert!(!st.show_log() && !st.log_open);
    }

    #[test]
    fn settings_theme_persists_and_applies_on_save() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::MenuToggled);
        assert!(st.menu_open);
        st.apply(Message::MenuSettings);
        assert!(!st.menu_open && st.settings.is_some());
        // previa: muda na hora, sem gravar
        st.apply(Message::SettingsTheme("dark".into()));
        assert_eq!(st.theme_choice, crate::theme::Choice::Dark);
        assert!(st.config.data.get("theme").is_none());
        // "Cancelar" volta ao anterior
        st.apply(Message::SettingsCancel);
        assert_eq!(st.theme_choice, crate::theme::Choice::System);
        st.apply(Message::MenuSettings);
        assert_eq!(st.settings.as_ref().unwrap().theme, "system");
        st.apply(Message::SettingsTheme("dark".into()));
        st.apply(Message::SettingsSave);
        assert_eq!(st.theme_choice, crate::theme::Choice::Dark);
        assert_eq!(st.config.data["theme"], json!("dark"));
        // a gravacao chegou no arquivo 0600
        let cfg = std::fs::read_to_string(st.config.path).unwrap();
        assert!(cfg.contains("\"theme\": \"dark\""));
    }

    /// "Esconder a janela ao conectar"/"Verificar atualizações
    /// automaticamente": default ON (Python `cfg.get(key, True)`); o
    /// "Salvar" das Configurações grava.
    #[test]
    fn bool_prefs_default_true_and_persist() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert!(st.pref_bool("hide_on_connect"));
        assert!(st.pref_bool("check_updates"));
        st.apply(Message::MenuSettings);
        let s = st.settings.as_ref().unwrap();
        assert!(s.hide_on_connect && s.check_updates && s.cert_auto);
        st.apply(Message::SettingsHideOnConnect(false));
        st.apply(Message::SettingsCheckUpdates(false));
        st.apply(Message::SettingsSave);
        assert_eq!(st.config.data["hide_on_connect"], json!(false));
        assert_eq!(st.config.data["check_updates"], json!(false));
        assert!(!st.pref_bool("hide_on_connect"));
        assert!(!st.pref_bool("check_updates"));
        assert_eq!(st.status, "Configurações salvas.");
    }

    /// Usuário e porta padrão: validados no "Salvar" e usados pela
    /// conexão nova (e pelos endereços de reserva novos).
    #[test]
    fn defaults_fill_new_connections() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::MenuSettings);
        st.apply(Message::SettingsPort("70000".into()));
        st.apply(Message::SettingsSave);
        // porta invalida: a tela continua aberta com o erro
        let s = st.settings.as_ref().unwrap();
        assert!(s.error.as_deref().unwrap().contains("Porta padrão"));
        st.apply(Message::SettingsUser("nome com espaco".into()));
        st.apply(Message::SettingsPort("10443".into()));
        st.apply(Message::SettingsSave);
        assert!(st.settings.as_ref().unwrap().error.as_deref() == Some("Usuário padrão inválido."));
        st.apply(Message::SettingsUser("maria.souza".into()));
        // so' digitos entram no campo da porta
        st.apply(Message::SettingsPort("10a443".into()));
        assert_eq!(st.settings.as_ref().unwrap().port, "10443");
        st.apply(Message::SettingsSave);
        assert!(st.settings.is_none());
        assert_eq!(st.default_port(), 10443);
        assert_eq!(st.default_user(), "maria.souza");

        st.apply(Message::EditorNew);
        let e = st.editor.as_ref().unwrap();
        assert_eq!(e.user, "maria.souza");
        assert_eq!(e.rows[0].port, "10443");
        st.apply(Message::EditorRowAdd);
        assert_eq!(st.editor.as_ref().unwrap().rows[1].port, "10443");
        // porta apagada no editor = a padrao
        st.apply(Message::EditorName("Nova".into()));
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com".into()));
        st.apply(Message::EditorRowPort(0, String::new()));
        st.apply(Message::EditorRowRemove(1));
        st.apply(Message::EditorSave);
        assert!(st.editor.is_none(), "{:?}", st.editor);
        assert_eq!(
            st.config.profiles()["Nova"]["gateways"],
            json!(["vpn.exemplo.com:10443"])
        );
        assert_eq!(st.config.profiles()["Nova"]["user"], json!("maria.souza"));
    }

    /// O nome da senha padrao no chaveiro nao pode virar conexao.
    #[test]
    fn reserved_name_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::EditorNew);
        st.apply(Message::EditorName(DEFAULT_PW_KEY.into()));
        st.apply(Message::EditorRowHost(0, "vpn.exemplo.com".into()));
        st.apply(Message::EditorSave);
        assert!(st
            .editor
            .as_ref()
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("reservado"));
    }

    /// Certificado mudou: por padrao aceita sozinho e registra no log;
    /// desligado nas Configurações, pergunta.
    #[test]
    fn changed_cert_auto_accepts_by_default_or_asks() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let prompt = |tx: std::sync::mpsc::Sender<bool>| CertPrompt {
            key: "vpn.exemplo.com:443".into(),
            old: "a".into(),
            new: "b".into(),
            answer: Arc::new(Mutex::new(Some(Box::new(move |a| {
                tx.send(a).unwrap();
            }) as CertAnswer))),
        };
        // padrao: ligado (aceita); desligado nas Configurações, pergunta
        assert!(st.cert_auto());
        st.apply(Message::MenuSettings);
        st.apply(Message::SettingsCertAuto(false));
        st.apply(Message::SettingsSave);
        let (tx, rx) = std::sync::mpsc::channel();
        st.apply(Message::ConfirmCert(prompt(tx)));
        assert!(st.cert.is_some());
        assert!(rx.try_recv().is_err());
        st.apply(Message::CertAnswer(false));
        assert_eq!(rx.try_recv(), Ok(false));

        st.apply(Message::MenuSettings);
        st.apply(Message::SettingsCertAuto(true));
        st.apply(Message::SettingsSave);
        let (tx, rx) = std::sync::mpsc::channel();
        st.apply(Message::ConfirmCert(prompt(tx)));
        assert!(st.cert.is_none());
        assert_eq!(rx.try_recv(), Ok(true));
        assert!(st.log.last().unwrap().contains("aceito automaticamente"));
    }

    /// "Copiar diagnóstico" fecha o menu e deixa o texto na fila da
    /// area de transferencia, ja' redigido (regra 7).
    #[test]
    fn menu_diagnostics_queues_redacted_text() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        // `joao.silva` e' o usuario do perfil: o redact so' troca segredos
        // conhecidos (gateways/usuarios/nomes dos perfis)
        st.config.data["profiles"]["Cliente Exemplo"]["user"] = json!("joao.silva");
        st.log
            .push("conectando a 127.0.0.1:1 como joao.silva".into());
        st.apply(Message::MenuDiagnostics);
        assert!(!st.menu_open);
        assert_eq!(
            st.status,
            "Diagnóstico copiado (sem endereços, usuários ou senhas). \
             Cole no chamado ou na issue do GitHub."
        );
        let text = st.pending_clipboard.take().expect("texto na fila");
        assert!(text.contains("VerkomVPN"));
        assert!(!text.contains("joao.silva"));
        assert!(text.contains("<usuario>"));
        // 127.0.0.1 e o gateway do perfil: vira <gateway> (se fosse um IP
        // qualquer, o redact o trocaria por x.x.x.x)
        assert!(text.contains("<gateway>:1"));
        assert!(!text.contains("127.0.0.1"));
    }

    /// "Sobre" abre o modal; "Fechar" fecha (Python `_on_about`).
    #[test]
    fn about_opens_and_closes() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.apply(Message::MenuAbout);
        assert!(!st.menu_open);
        assert!(st.about_open);
        st.apply(Message::AboutClosed);
        assert!(!st.about_open);
    }

    const BACKUP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<forticlient_configuration>
  <sslvpn>
    <connections>
      <connection>
        <name>Novo Cliente</name>
        <server>vpn2.exemplo.gov.br:4443; vpn3.exemplo.gov.br</server>
        <username>nova.silva</username>
      </connection>
      <connection>
        <name>Cliente Exemplo</name>
        <server>outro.exemplo.gov.br</server>
        <username>intruso</username>
      </connection>
    </connections>
  </sslvpn>
</forticlient_configuration>
"#;

    /// "Importar backup" (Python `_on_backup_chosen`): novas conexoes
    /// entram (multi-link no server separado por `;`), as que ja
    /// existiam nao sao alteradas, e tudo vai para o arquivo.
    #[test]
    fn backup_chosen_merges_new_profiles_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let backup = tmp.path().join("fc.conf");
        std::fs::write(&backup, BACKUP_XML).unwrap();
        st.apply(Message::BackupChosen(Some(backup)));

        let novo = &st.config.data["profiles"]["Novo Cliente"];
        assert_eq!(
            novo["gateways"],
            json!(["vpn2.exemplo.gov.br:4443", "vpn3.exemplo.gov.br"])
        );
        // usuario do backup nao entra (so' a conexao)
        assert_eq!(novo["user"], json!(""));
        // "Cliente Exemplo" ja existia: continua intacto (nem o usuario)
        assert_eq!(
            st.config.data["profiles"]["Cliente Exemplo"]["user"],
            json!("")
        );
        assert_eq!(
            st.config.data["profiles"]["Cliente Exemplo"]["gateways"],
            json!(["127.0.0.1:1"])
        );
        assert_eq!(
            st.status,
            "1 conexão nova importada (1 já existia e não foi alterada)."
        );
        let disk = std::fs::read_to_string(st.config.path).unwrap();
        assert!(disk.contains("Novo Cliente"));
    }

    /// Cancelar no seletor (None): nao toca em nada (Python `GLib.Error`).
    #[test]
    fn backup_chosen_cancel_keeps_everything() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let (before, status) = (st.config.data.clone(), st.status.clone());
        st.apply(Message::BackupChosen(None));
        assert_eq!(st.config.data, before);
        assert_eq!(st.status, status);
    }

    /// Arquivo inexistente/ilegivel: erro vai para o status
    /// (Python: `Erro lendo o backup: {e}`).
    #[test]
    fn backup_chosen_unreadable_file_sets_status() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let missing = tmp.path().join("nao-existe.conf");
        st.apply(Message::BackupChosen(Some(missing)));
        assert!(
            st.status.starts_with("Erro lendo o arquivo: "),
            "status: {0:?}",
            st.status
        );
        assert!(!st.config.data["profiles"].get("Novo Cliente").is_some());
    }

    /// "Sair" sem sessao: pronto para encerrar o processo na hora; uma
    /// segunda chamada nao refaz nada.
    #[test]
    fn quit_without_session_is_ready_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        assert!(!st.ready_to_exit());
        st.apply(Message::TrayQuit);
        assert!(st.quitting && st.ready_to_exit());
        assert!(st.quit_deadline.is_none());
        assert_eq!(st.status, "Encerrado.");
        st.status.clear();
        st.apply(Message::TrayQuit);
        assert!(st.status.is_empty());
    }

    /// Backup com senha (cifrado): o status explica as alternativas; o
    /// `.reg` exportado do registro do Windows importa as conexoes.
    #[test]
    fn encrypted_backup_and_reg_export() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let enc = tmp.path().join("backup.conf");
        std::fs::write(
            &enc,
            (0..300u32)
                .map(|i| (i * 31 % 253) as u8)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        st.apply(Message::BackupChosen(Some(enc)));
        assert!(st.status.contains("protegido por senha"), "{}", st.status);

        let reg = tmp.path().join("tunnels.reg");
        std::fs::write(
            &reg,
            "Windows Registry Editor Version 5.00\r\n\r\n\
             [HKEY_LOCAL_MACHINE\\SOFTWARE\\Fortinet\\FortiClient\\Sslvpn\\Tunnels\\Cliente Reg]\r\n\
             \"Server\"=\"vpn.reg.exemplo.com:10443\"\r\n",
        )
        .unwrap();
        st.apply(Message::BackupChosen(Some(reg)));
        assert_eq!(
            st.config.profiles()["Cliente Reg"]["gateways"],
            json!(["vpn.reg.exemplo.com:10443"])
        );
        assert_eq!(st.status, "1 conexão nova importada.");
    }

    /// `/etc/os-release` presente: nome do sistema com o kernel
    /// (Python `_os_name`).
    #[test]
    fn os_name_reads_os_release() {
        if !std::path::Path::new("/etc/os-release").exists() {
            return;
        }
        let name = os_name().expect("os-release existe mas os_name() deu None");
        assert!(!name.is_empty());
    }

    // --------------------------------------------------- atualizacoes ---
    /// Rede contada (testes): responde com um corpo fixo a qualquer URL;
    /// corpo vazio = falha. O contador prova quando o GitHub foi (ou
    /// nao) consultado.
    struct Counted {
        body: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl core_updates::Fetcher for Counted {
        fn get(
            &self,
            _url: &str,
            _timeout: u64,
            _accept: &str,
        ) -> Result<core_updates::Fetched, core_updates::UpdateError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.body.is_empty() {
                return Err(core_updates::UpdateError("falha de rede".into()));
            }
            Ok(core_updates::Fetched {
                body: self.body.clone(),
                content_length: None,
            })
        }
    }

    /// Corpo da API `latest release` (mesmo formato que o core espera).
    fn release_body(tag: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "tag_name": tag,
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/verkombr/VerkomVPN/releases",
            "body": "",
            "assets": [
                {"name": core_updates::ASSET_DEB,
                 "browser_download_url": format!(
                     "https://github.com/verkombr/VerkomVPN/releases/download/{tag}/{}",
                     core_updates::ASSET_DEB
                 )},
                {"name": core_updates::SUMS_NAME,
                 "browser_download_url": format!(
                     "https://github.com/verkombr/VerkomVPN/releases/download/{tag}/{}",
                     core_updates::SUMS_NAME
                 )}
            ]
        }))
        .unwrap()
    }

    fn info_v999() -> core_updates::UpdateInfo {
        core_updates::UpdateInfo {
            version: "9.9.9".into(),
            page: "https://github.com/verkombr/VerkomVPN/releases".into(),
            notes: String::new(),
            assets: std::collections::BTreeMap::new(),
        }
    }

    /// `check_updates` desligado: o timer (nada a ver com o menu) NAO
    /// consulta o GitHub; a manual continua funcionando (testes abaixo)
    /// (spec, item 7).
    #[test]
    fn disabled_check_updates_makes_no_network_call() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::new(tmp.path().join("config.json"));
        cfg.data = json!({ "check_updates": false });
        cfg.save().unwrap();
        cfg.load();
        let mut st = AppState::with_config(cfg);
        let net = std::sync::Arc::new(Counted {
            body: release_body("v9.9.9"),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        st.update_fetcher = net.clone();
        st.start_check(false);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(net.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(st.update_info.is_none());
    }

    /// Manual com versao nova: barra visivel + notificacao pendente
    /// (Python `_update_checked`); a consulta foi exatamente uma.
    #[test]
    fn manual_check_shows_bar_and_notifies() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let net = std::sync::Arc::new(Counted {
            body: release_body("v9.9.9"),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        st.update_fetcher = net.clone();
        st.start_check(true);
        assert_eq!(st.status, "Verificando atualizações…");
        // a verificacao roda em thread e volta pela caixa de entrada
        for _ in 0..200 {
            st.pump_once(Message::Wake);
            if st.update_info.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(st.update_info.is_some(), "update_info nao apareceu");
        assert_eq!(st.update_info.as_ref().unwrap().version, "9.9.9");
        assert!(!st.update_bar_hidden);
        assert!(st.pending_notify.is_some());
        assert_eq!(net.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Manual ja' em dia: so' a linha de status (Python `None + manual`).
    #[test]
    fn manual_check_up_to_date_reports_current_version() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let net = std::sync::Arc::new(Counted {
            body: release_body(&format!("v{}", verkomvpn_core::VERSION)),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        st.update_fetcher = net.clone();
        st.start_check(true);
        for _ in 0..200 {
            st.pump_once(Message::Wake);
            if st.status.starts_with("Você já está") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            st.status,
            format!(
                "Você já está na versão mais recente ({}).",
                verkomvpn_core::VERSION
            )
        );
        assert!(st.update_info.is_none());
    }

    /// Manual sem rede: status com o motivo (Python `err + manual`);
    /// nada fica "nao respondido".
    #[test]
    fn manual_check_network_error_shows_the_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        let net = std::sync::Arc::new(Counted {
            body: Vec::new(), // qualquer consulta falha
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        st.update_fetcher = net.clone();
        st.start_check(true);
        for _ in 0..200 {
            st.pump_once(Message::Wake);
            if st.status.starts_with("Não foi possível verificar") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(st.status.contains("falha de rede"), "status: {}", st.status);
        assert!(st.update_info.is_none());
    }

    /// Cancelar o pkexec (126/127): "Atualização cancelada.", o app segue
    /// normal e a atualizacao continua disponivel (botao/barra/bandeja)
    /// (spec, item 5).
    #[test]
    fn pkexec_cancel_keeps_the_app_running() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.update_info = Some(info_v999());
        st.update_running = true;
        st.apply(Message::UpdateFinished(
            crate::update::UpdateOutcome::Cancelled,
        ));
        assert_eq!(st.status, "Atualização cancelada.");
        assert!(!st.update_running);
        assert_eq!(
            st.update_info.as_ref().map(|i| i.version.as_str()),
            Some("9.9.9")
        );
        assert!(st.update_done.is_none());
    }

    /// Sucesso: modal "atualizado" com a versao, `update_info` limpo
    /// (barra/bandeja sem o item); "Depois" fecha (Python
    /// `_update_installed`).
    #[test]
    fn installed_update_opens_dialog_and_clears_info() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.update_info = Some(info_v999());
        st.update_running = true;
        st.apply(Message::UpdateFinished(
            crate::update::UpdateOutcome::Installed,
        ));
        assert!(!st.update_running);
        assert!(st.update_info.is_none());
        assert_eq!(st.update_done.as_deref(), Some("9.9.9"));
        st.apply(Message::UpdateDoneLater);
        assert!(st.update_done.is_none());
    }

    /// Falha no meio: status com o motivo, botao "liberado" de novo e a
    /// atualizacao persiste (Python `_update_failed`).
    #[test]
    fn failed_update_shows_reason_and_keeps_the_bar() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.update_info = Some(info_v999());
        st.update_running = true;
        st.apply(Message::UpdateFinished(
            crate::update::UpdateOutcome::Failed("apt: pacote nao encontrado".into()),
        ));
        assert_eq!(
            st.status,
            "Atualização não concluída: apt: pacote nao encontrado"
        );
        assert!(!st.update_running);
        assert!(st.update_info.is_some());
        assert!(st.update_done.is_none());
    }

    /// "Depois" da barra: esconde so' a barra; a versao segue valendo
    /// (item da bandeja / novo "Verificar agora") (Python `set_visible`).
    #[test]
    fn update_later_hides_only_the_bar() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state_in(tmp.path());
        st.update_info = Some(info_v999());
        st.apply(Message::UpdateLater);
        assert!(st.update_bar_hidden);
        assert!(st.update_info.is_some());
    }
}
