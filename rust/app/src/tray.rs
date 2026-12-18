//! Bandeja (StatusNotifierItem via ksni), em thread propria.
//!
//! O ksni blocking roda o servico em uma thread (zbus/tokio internos); os
//! callback nunca tocam a UI — so' postam `Message` no loop. O menu e'
//! reconstruido a partir do snapshot `Data` que a thread principal publica
//! em `Tray::sync` (com deteccao de mudanca: nada de update desnecessario).
//!
//! O Python usa o mesmo esquema: `Tray.update(icon, title, text, items)`
//! com `Abrir {APP}`, status desabilitado, Desconectar OU conectores,
//! Atualizar (so' quando ha atualizacao) e Sair.

use std::sync::{Arc, Mutex};

use ksni::blocking::TrayMethods;
use ksni::menu::{MenuItem, StandardItem, SubMenu};
use ksni::ToolTip;

use crate::loop_::Loop as UiLoop;
use crate::state::{AppState, Message};

/// Snapshot que a thread principal publica (e a bandeja le).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Data {
    /// `verkomvpn-off` | `verkomvpn-busy` | `verkomvpn-on` (nomes do Python).
    pub icon: String,
    /// Linha de status (nunca leva IP nem servidor — regra 8).
    pub status: String,
    /// Ha sessao ativa (busy ou conectada): mostra "Desconectar".
    pub session: bool,
    /// Ultima conexao (`last` da config) para "Conectar: <nome>".
    pub last: Option<String>,
    /// Perfis, ordenados como no Python (case-insensitive).
    pub profiles: Vec<String>,
    /// Versao com atualizacao disponivel (item "Atualizar para a versão X").
    pub update: Option<String>,
}

/// O item da bandeja no mundo ksni (roda em outra thread).
pub struct State {
    loop_: Arc<UiLoop>,
    data: Arc<Mutex<Data>>,
}

/// Alca do app: o handle (atualizar/derrubar) + o snapshot compartilhado.
pub struct Tray {
    pub handle: ksni::blocking::Handle<State>,
    pub data: Arc<Mutex<Data>>,
}

impl Tray {
    /// Publica o snapshot; atualiza a bandeja so' se algo mudou.
    pub fn sync(&self, d: Data) {
        let mut g = self.data.lock().unwrap();
        if *g != d {
            *g = d;
            drop(g);
            self.handle.update(|_| {});
        }
    }
}

/// Cria e dispara a bandeja (so' no main — testes nunca chamam: o spawn
/// depende de D-Bus e pode demorar/falhar em ambiente sem watcher).
pub fn spawn(loop_: Arc<UiLoop>) -> Result<Tray, ksni::Error> {
    let data = Arc::new(Mutex::new(Data::default()));
    let handle = State {
        loop_,
        data: data.clone(),
    }
    .spawn()?;
    Ok(Tray { handle, data })
}

/// Pasta dos icones de estado instalada pelo pacote `verkomvpn`.
pub const ICON_DIR: &str = "/usr/share/verkomvpn/icons";

impl ksni::Tray for State {
    fn id(&self) -> String {
        if cfg!(feature = "teste") {
            "verkomvpn-rust-teste".into()
        } else {
            "verkomvpn".into()
        }
    }

    fn title(&self) -> String {
        crate::autostart::APP_NAME.to_string()
    }

    fn icon_name(&self) -> String {
        self.data.lock().unwrap().icon.clone()
    }

    /// Onde estao os icones `verkomvpn-on/off/busy` (Python `IconThemePath`):
    /// ficam fora do tema padrao, entao a barra superior precisa da pasta.
    fn icon_theme_path(&self) -> String {
        ICON_DIR.to_string()
    }

    fn tool_tip(&self) -> ToolTip {
        let d = self.data.lock().unwrap();
        ToolTip {
            icon_name: d.icon.clone(),
            title: crate::autostart::APP_NAME.to_string(),
            description: d.status.clone(),
            ..Default::default()
        }
    }

    /// Clique simples: mostrar a janela (mesmo papel do "Abrir" do Python;
    /// o toggle hide/show la vira "Mostrar" aqui, como pede o RUST-PORT).
    fn activate(&mut self, _x: i32, _y: i32) {
        self.loop_.post_message(Message::TrayShow);
    }

    fn menu(&self) -> Vec<MenuItem<State>> {
        let d = self.data.lock().unwrap().clone();
        let loop_ = self.loop_.clone();
        build_menu(&d, move |m| loop_.post_message(m))
    }
}

/// Monta o menu de um snapshot (funcao pura: testavel sem D-Bus).
/// `post` e' `Send`: roda na thread do ksni (o callback e' `Send`).
fn build_menu(d: &Data, post: impl Fn(Message) + Clone + Send + 'static) -> Vec<MenuItem<State>> {
    fn item(
        label: String,
        enabled: bool,
        f: impl Fn(&mut State) + Send + 'static,
    ) -> MenuItem<State> {
        let i = StandardItem::<State> {
            label,
            enabled,
            activate: Box::new(f),
            ..Default::default()
        };
        i.into()
    }

    let mut items: Vec<MenuItem<State>> = Vec::new();
    items.push(item(
        format!("Abrir {}", crate::autostart::APP_NAME),
        true,
        {
            let p = post.clone();
            move |_| p(Message::TrayShow)
        },
    ));
    // status: 70 chars como no Python, desabilitado (apenas informativo)
    items.push(item(d.status.chars().take(70).collect(), false, |_| {}));
    items.push(MenuItem::Separator);

    if d.session {
        items.push(item("Desconectar".into(), true, {
            let p = post.clone();
            move |_| p(Message::TrayDisconnect)
        }));
    } else {
        if let Some(last) = &d.last {
            items.push(item(
                format!("Conectar: {}", last.chars().take(50).collect::<String>()),
                true,
                {
                    let p = post.clone();
                    let n = last.clone();
                    move |_| p(Message::TrayConnect(n.clone()))
                },
            ));
        }
        if !d.profiles.is_empty() {
            let sub = SubMenu::<State> {
                label: "Conectar a…".into(),
                submenu: d
                    .profiles
                    .iter()
                    .map(|n| {
                        item(n.chars().take(60).collect(), true, {
                            let p = post.clone();
                            let name = n.clone();
                            move |_| p(Message::TrayConnect(name.clone()))
                        })
                    })
                    .collect(),
                ..Default::default()
            };
            items.push(sub.into());
        }
    }

    if let Some(v) = &d.update {
        // Python: `self.present(); self._start_update()` — a janela abre
        // e o download comeca
        items.push(item(format!("Atualizar para a versão {v}"), true, {
            let p = post.clone();
            move |_| {
                p(Message::TrayShow);
                p(Message::UpdateStart);
            }
        }));
    }

    items.push(MenuItem::Separator);
    items.push(item("Sair".into(), true, {
        let p = post.clone();
        move |_| p(Message::TrayQuit)
    }));
    items
}

/// Atualiza o snapshot a partir do estado (thread principal).
pub fn snapshot(state: &AppState) -> Data {
    let icon = if let Some(s) = &state.session {
        if s.connected() {
            "verkomvpn-on"
        } else {
            "verkomvpn-busy"
        }
    } else {
        "verkomvpn-off"
    };
    let mut profiles: Vec<String> = state.config.profiles().keys().cloned().collect();
    // mesma ordenacao do Python (sorted, key=str.lower)
    profiles.sort_by_key(|a| a.to_lowercase());
    Data {
        icon: icon.to_string(),
        status: state.status.clone(),
        session: state.session.is_some(),
        last: state.last_profile(),
        profiles,
        update: state.update_info.as_ref().map(|i| i.version.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Perfis ja' ordenados: a ordenacao e' responsabilidade do
    /// `snapshot` (teste abaixo); o menu apenas mostra na ordem dada.
    fn data() -> Data {
        Data {
            icon: "verkomvpn-off".into(),
            status: "Pronto.".into(),
            session: false,
            last: Some("Cliente Exemplo".into()),
            profiles: vec!["alpha".into(), "Beta".into()],
            update: None,
        }
    }

    fn labels(items: &[MenuItem<State>]) -> Vec<String> {
        items
            .iter()
            .filter_map(|m| match m {
                MenuItem::Standard(i) => Some(i.label.clone()),
                MenuItem::SubMenu(s) => Some(s.label.clone()),
                MenuItem::Checkmark(c) => Some(c.label.clone()),
                MenuItem::Separator => None,
                MenuItem::RadioGroup(_) => None,
            })
            .collect()
    }

    #[test]
    fn menu_without_session_lists_connectors() {
        let items = build_menu(&data(), |_| {});
        assert_eq!(
            labels(&items),
            vec![
                "Abrir VerkomVPN".to_string(),
                "Pronto.".to_string(),
                "Conectar: Cliente Exemplo".to_string(),
                "Conectar a…".to_string(),
                "Sair".to_string()
            ]
        );
        // o submenu tem os perfis, ordenados case-insensitive (Python)
        let sub = items.iter().find_map(|m| match m {
            MenuItem::SubMenu(s) => Some(&s.submenu),
            _ => None,
        });
        assert!(sub.is_some());
        assert_eq!(
            labels(sub.unwrap()),
            vec!["alpha".to_string(), "Beta".to_string()]
        );
    }

    #[test]
    fn menu_with_session_only_disconnects() {
        let mut d = data();
        d.session = true;
        let items = build_menu(&d, |_| {});
        assert_eq!(
            labels(&items),
            vec![
                "Abrir VerkomVPN".to_string(),
                "Pronto.".to_string(),
                "Desconectar".to_string(),
                "Sair".to_string()
            ]
        );
    }

    #[test]
    fn update_item_only_when_there_is_an_update() {
        let mut d = data();
        d.update = Some("2.0.0".into());
        let items = build_menu(&d, |_| {});
        assert!(labels(&items).contains(&"Atualizar para a versão 2.0.0".to_string()));
        let d2 = data();
        assert!(!labels(&build_menu(&d2, |_| {}))
            .iter()
            .any(|l| l.starts_with("Atualizar")));
    }

    /// "Atualizar" abre a janela e comeca o fluxo — nesta ordem (Python
    /// `self.present(); self._start_update()`).
    #[test]
    fn update_item_shows_the_window_and_starts_the_flow() {
        let mut d = data();
        d.update = Some("2.0.0".into());
        let seen: Arc<Mutex<Vec<Message>>> = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let items = build_menu(&d, move |m| s.lock().unwrap().push(m));
        let item = items
            .iter()
            .find(|m| matches!(m, MenuItem::Standard(i) if i.label.starts_with("Atualizar")))
            .expect("item de atualizacao no menu");
        let MenuItem::Standard(i) = item else {
            panic!("o item de atualizacao nao e' Standard");
        };
        (i.activate)(&mut State {
            loop_: UiLoop::new(),
            data: Arc::new(Mutex::new(Data::default())),
        });
        let v = seen.lock().unwrap();
        assert_eq!(v.len(), 2);
        assert!(matches!(v[0], Message::TrayShow));
        assert!(matches!(v[1], Message::UpdateStart));
    }

    /// `snapshot` expoe a versao descoberta: e' o que faz o item "Atualizar
    /// para a versão X" aparecer no menu.
    #[test]
    fn snapshot_reflects_the_pending_update() {
        use std::collections::BTreeMap;
        use verkomvpn_core::config::Config;
        use verkomvpn_core::updates::UpdateInfo;
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::new(tmp.path().join("config.json"));
        let mut st = AppState::with_config(cfg);
        st.update_info = Some(UpdateInfo {
            version: "9.9.9".into(),
            page: "https://github.com/verkombr/VerkomVPN/releases".into(),
            notes: String::new(),
            assets: BTreeMap::new(),
        });
        assert_eq!(snapshot(&st).update.as_deref(), Some("9.9.9"));
    }

    #[test]
    fn status_is_truncated_to_seventy_chars() {
        let mut d = data();
        d.status = "x".repeat(100);
        let items = build_menu(&d, |_| {});
        let status = labels(&items)[1].clone();
        assert_eq!(status.chars().count(), 70);
    }

    /// O `snapshot` ordena os perfis case-insensitive (mesmo `sorted`
    /// do Python, `key=str.lower`) e reflete sessao/ultima conexao.
    #[test]
    fn snapshot_sorts_profiles_and_reflects_state() {
        use crate::state::AppState;
        use serde_json::json;
        use verkomvpn_core::config::Config;
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::new(tmp.path().join("config.json"));
        cfg.data = json!({
            "profiles": {
                "Zeta": {"gateways": ["127.0.0.1:1"], "user": "", "persistent": false},
                "alfa": {"gateways": ["127.0.0.1:1"], "user": "", "persistent": false},
                "Beta": {"gateways": ["127.0.0.1:1"], "user": "", "persistent": false}
            },
            "last": "Zeta"
        });
        let st = AppState::with_config(cfg);
        let d = snapshot(&st);
        assert_eq!(
            d.profiles,
            vec!["alfa".to_string(), "Beta".to_string(), "Zeta".to_string()]
        );
        assert_eq!(d.last.as_deref(), Some("Zeta"));
        assert_eq!(d.icon, "verkomvpn-off");
        assert!(!d.session);
    }

    #[test]
    fn menu_items_post_to_the_ui_loop() {
        let l = UiLoop::new();
        let l2 = l.clone();
        let items = build_menu(&data(), move |m| l2.post_message(m));
        // ativa o "Sair" (ultimo item)
        let quit = items
            .last()
            .and_then(|m| match m {
                MenuItem::Standard(i) => Some(&i.activate),
                _ => None,
            })
            .expect("ultimo item e' o Sair");
        quit(&mut State {
            loop_: l.clone(),
            data: Arc::new(Mutex::new(Data::default())),
        });
        let q = l.next_messages();
        assert!(q.iter().any(|m| matches!(m, Message::TrayQuit)));
    }
}
