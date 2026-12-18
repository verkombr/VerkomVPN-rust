//! Bandeja: Linux (StatusNotifierItem via ksni) e Windows (icone de
//! notificacao via tray-icon), cada uma em thread propria.
//!
//! Os callbacks nunca tocam a UI — so' postam `Message` no loop. O menu e'
//! montado de forma neutra (`entries`) a partir do snapshot `Data` que a
//! thread principal publica em `Tray::sync` (com deteccao de mudanca: nada
//! de update desnecessario); cada backend so' traduz para o seu tipo.
//!
//! O Python usa o mesmo esquema: `Tray.update(icon, title, text, items)`
//! com `Abrir {APP}`, status desabilitado, Desconectar OU conectores,
//! Atualizar (so' quando ha atualizacao) e Sair.

use crate::state::{AppState, Message};

#[cfg(not(windows))]
pub use linux::{spawn, Tray};
#[cfg(windows)]
pub use win::{spawn, Tray};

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

/// Item do menu, igual nos dois sistemas.
#[derive(Clone, Debug)]
pub enum Entry {
    /// Item clicavel (ou so' informativo, com `enabled=false`): ao clicar,
    /// as mensagens vao para o loop, na ordem.
    Item {
        label: String,
        enabled: bool,
        msgs: Vec<Message>,
    },
    /// Submenu ("Conectar a…").
    Sub {
        label: String,
        items: Vec<Entry>,
    },
    Separator,
}

fn item(label: String, msgs: Vec<Message>) -> Entry {
    Entry::Item {
        label,
        enabled: true,
        msgs,
    }
}

/// Monta o menu de um snapshot (funcao pura: testavel sem D-Bus/Win32).
pub fn entries(d: &Data) -> Vec<Entry> {
    let mut items = vec![
        item(
            format!("Abrir {}", crate::autostart::APP_NAME),
            vec![Message::TrayShow],
        ),
        // status: 70 chars como no Python, desabilitado (apenas informativo)
        Entry::Item {
            label: d.status.chars().take(70).collect(),
            enabled: false,
            msgs: Vec::new(),
        },
        Entry::Separator,
    ];
    if d.session {
        items.push(item("Desconectar".into(), vec![Message::TrayDisconnect]));
    } else {
        if let Some(last) = &d.last {
            items.push(item(
                format!("Conectar: {}", last.chars().take(50).collect::<String>()),
                vec![Message::TrayConnect(last.clone())],
            ));
        }
        if !d.profiles.is_empty() {
            items.push(Entry::Sub {
                label: "Conectar a…".into(),
                items: d
                    .profiles
                    .iter()
                    .map(|n| {
                        item(
                            n.chars().take(60).collect(),
                            vec![Message::TrayConnect(n.clone())],
                        )
                    })
                    .collect(),
            });
        }
    }
    if let Some(v) = &d.update {
        // Python: `self.present(); self._start_update()` — a janela abre
        // e o download comeca
        items.push(item(
            format!("Atualizar para a versão {v}"),
            vec![Message::TrayShow, Message::UpdateStart],
        ));
    }
    items.push(Entry::Separator);
    items.push(item("Sair".into(), vec![Message::TrayQuit]));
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

// ------------------------------------------------------------ Linux ---
#[cfg(not(windows))]
mod linux {
    use std::sync::{Arc, Mutex};

    use ksni::blocking::TrayMethods;
    use ksni::menu::{MenuItem, StandardItem, SubMenu};
    use ksni::ToolTip;

    use super::{entries, Data, Entry};
    use crate::loop_::Loop as UiLoop;
    use crate::state::Message;

    /// O item da bandeja no mundo ksni (roda em outra thread).
    pub struct State {
        pub(super) loop_: Arc<UiLoop>,
        pub(super) data: Arc<Mutex<Data>>,
    }

    /// Alca do app: o handle (atualizar/derrubar) + o snapshot compartilhado.
    pub struct Tray {
        handle: ksni::blocking::Handle<State>,
        data: Arc<Mutex<Data>>,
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

        /// Derruba o servico da bandeja (Sair).
        pub fn shutdown(self) {
            self.handle.shutdown().wait();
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

        /// Onde estao os icones `verkomvpn-on/off/busy` (Python
        /// `IconThemePath`): ficam fora do tema padrao, entao a barra
        /// superior precisa da pasta.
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

        /// Clique simples: mostrar a janela (mesmo papel do "Abrir" do Python).
        fn activate(&mut self, _x: i32, _y: i32) {
            self.loop_.post_message(Message::TrayShow);
        }

        fn menu(&self) -> Vec<MenuItem<State>> {
            let d = self.data.lock().unwrap().clone();
            let loop_ = self.loop_.clone();
            build_menu(&d, move |m| loop_.post_message(m))
        }
    }

    /// Traduz o menu neutro para o ksni. `post` e' `Send`: roda na thread
    /// do ksni.
    pub(super) fn build_menu(
        d: &Data,
        post: impl Fn(Message) + Clone + Send + 'static,
    ) -> Vec<MenuItem<State>> {
        fn convert(
            e: Entry,
            post: &(impl Fn(Message) + Clone + Send + 'static),
        ) -> MenuItem<State> {
            match e {
                Entry::Item {
                    label,
                    enabled,
                    msgs,
                } => {
                    let p = post.clone();
                    StandardItem::<State> {
                        label,
                        enabled,
                        activate: Box::new(move |_| {
                            for m in &msgs {
                                p(m.clone());
                            }
                        }),
                        ..Default::default()
                    }
                    .into()
                }
                Entry::Sub { label, items } => SubMenu::<State> {
                    label,
                    submenu: items.into_iter().map(|i| convert(i, post)).collect(),
                    ..Default::default()
                }
                .into(),
                Entry::Separator => MenuItem::Separator,
            }
        }
        entries(d).into_iter().map(|e| convert(e, &post)).collect()
    }
}

// ---------------------------------------------------------- Windows ---
#[cfg(windows)]
mod win {
    //! Icone na area de notificacao (Python: `QSystemTrayIcon`). O
    //! tray-icon cria uma janela oculta na thread que o constroi; essa
    //! thread precisa de um loop de mensagens do Win32, entao ela e' nossa:
    //! despacha as mensagens e, quando a UI publica um snapshot novo,
    //! refaz menu, icone e dica.
    //!
    //! Os pedidos da UI ("mudou", "encerrar") vao por flags atomicas, nao
    //! por mensagem de thread: o Windows descarta `PostThreadMessageW`
    //! enquanto a thread esta' num laco modal (o menu aberto) — o "Sair"
    //! do menu perdia o encerramento e o app travava esperando a bandeja.
    //! A mensagem so' acorda a thread; sem ela, a thread confere as flags
    //! a cada 200 ms.

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    use tray_icon::menu::{IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MsgWaitForMultipleObjects, PeekMessageW, PostThreadMessageW,
        TranslateMessage, MSG, PM_NOREMOVE, PM_REMOVE, QS_ALLINPUT, WM_APP, WM_QUIT, WM_USER,
    };

    use super::{entries, Data, Entry};
    use crate::loop_::Loop as UiLoop;
    use crate::state::Message;

    /// So' acorda a thread (o pedido de verdade esta' nas flags).
    const WM_WAKE: u32 = WM_APP + 1;

    /// Pedidos da UI para a thread da bandeja.
    #[derive(Default)]
    struct Flags {
        sync: AtomicBool,
        quit: AtomicBool,
    }

    /// Mensagens de cada item do menu (o muda devolve so' o id).
    type Actions = Arc<Mutex<HashMap<String, Vec<Message>>>>;

    /// Alca do app: snapshot compartilhado + a thread da bandeja.
    pub struct Tray {
        data: Arc<Mutex<Data>>,
        flags: Arc<Flags>,
        thread_id: u32,
        /// Avisa quando a thread terminou (o "Sair" espera no maximo 2 s).
        done: mpsc::Receiver<()>,
    }

    impl Tray {
        fn wake(&self) {
            // SAFETY: so' posta uma mensagem para a fila da thread
            unsafe {
                PostThreadMessageW(self.thread_id, WM_WAKE, 0, 0);
            }
        }
    }

    impl Tray {
        /// Publica o snapshot; acorda a thread so' se algo mudou.
        pub fn sync(&self, d: Data) {
            let mut g = self.data.lock().unwrap();
            if *g != d {
                *g = d;
                drop(g);
                self.flags.sync.store(true, Ordering::SeqCst);
                self.wake();
            }
        }

        /// Encerra a thread (o icone some com o `TrayIcon`). Nunca trava o
        /// "Sair": espera no maximo 2 s e segue (o processo vai terminar).
        pub fn shutdown(self) {
            self.flags.quit.store(true, Ordering::SeqCst);
            self.wake();
            let _ = self.done.recv_timeout(Duration::from_secs(2));
        }
    }

    /// Sobe a thread da bandeja; volta quando o icone ja' existe (ou falhou).
    pub fn spawn(loop_: Arc<UiLoop>) -> Result<Tray, String> {
        let data = Arc::new(Mutex::new(Data::default()));
        let flags = Arc::new(Flags::default());
        let (tx, rx) = mpsc::channel::<Result<u32, String>>();
        let (done_tx, done) = mpsc::channel::<()>();
        let (d2, f2) = (data.clone(), flags.clone());
        std::thread::Builder::new()
            .name("bandeja".into())
            .spawn(move || {
                run(loop_, d2, f2, tx);
                let _ = done_tx.send(());
            })
            .map_err(|e| e.to_string())?;
        let thread_id = rx.recv().map_err(|e| e.to_string())??;
        Ok(Tray {
            data,
            flags,
            thread_id,
            done,
        })
    }

    /// Icones de estado (pixels RGBA 32x32 gerados dos PNG do projeto).
    fn icon(name: &str) -> Option<Icon> {
        let raw: &[u8] = match name {
            "verkomvpn-on" => include_bytes!("../assets/tray-on-32.rgba"),
            "verkomvpn-busy" => include_bytes!("../assets/tray-busy-32.rgba"),
            _ => include_bytes!("../assets/tray-off-32.rgba"),
        };
        Icon::from_rgba(raw.to_vec(), 32, 32).ok()
    }

    /// Dica do icone: nome + status (o Windows corta em 127 caracteres).
    fn tooltip(d: &Data) -> String {
        let t = if d.status.is_empty() {
            crate::autostart::APP_NAME.to_string()
        } else {
            format!("{}\n{}", crate::autostart::APP_NAME, d.status)
        };
        t.chars().take(120).collect()
    }

    /// Traduz o menu neutro para o muda; guarda as mensagens por id.
    fn build(d: &Data) -> (Menu, HashMap<String, Vec<Message>>) {
        fn add(
            e: Entry,
            n: &mut usize,
            map: &mut HashMap<String, Vec<Message>>,
        ) -> Box<dyn IsMenuItem> {
            match e {
                Entry::Item {
                    label,
                    enabled,
                    msgs,
                } => {
                    *n += 1;
                    let id = format!("item-{n}");
                    map.insert(id.clone(), msgs);
                    Box::new(MenuItem::with_id(id, label, enabled, None))
                }
                Entry::Sub { label, items } => {
                    let sub = Submenu::new(label, true);
                    for i in items {
                        let child = add(i, n, map);
                        let _ = sub.append(child.as_ref());
                    }
                    Box::new(sub)
                }
                Entry::Separator => Box::new(PredefinedMenuItem::separator()),
            }
        }
        let menu = Menu::new();
        let mut map = HashMap::new();
        let mut n = 0;
        for e in entries(d) {
            let it = add(e, &mut n, &mut map);
            let _ = menu.append(it.as_ref());
        }
        (menu, map)
    }

    fn run(
        loop_: Arc<UiLoop>,
        data: Arc<Mutex<Data>>,
        flags: Arc<Flags>,
        tx: mpsc::Sender<Result<u32, String>>,
    ) {
        // SAFETY: chamadas Win32 sem ponteiros guardados; o MSG e' local
        let thread_id = unsafe { GetCurrentThreadId() };
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        // cria a fila de mensagens ANTES de devolver o id (senao um
        // PostThreadMessageW logo no comeco se perderia)
        unsafe {
            PeekMessageW(
                &mut msg,
                std::ptr::null_mut(),
                WM_USER,
                WM_USER,
                PM_NOREMOVE,
            );
        }

        let actions: Actions = Arc::new(Mutex::new(HashMap::new()));
        {
            let (loop_, actions) = (loop_.clone(), actions.clone());
            MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
                let msgs = actions.lock().unwrap().get(&e.id.0).cloned();
                for m in msgs.unwrap_or_default() {
                    loop_.post_message(m);
                }
            })));
        }
        {
            let loop_ = loop_.clone();
            // clique esquerdo (ou duplo): mostrar a janela; o direito abre o menu
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| match e {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => loop_.post_message(Message::TrayShow),
                _ => {}
            }));
        }

        let snap = data.lock().unwrap().clone();
        let (menu, map) = build(&snap);
        *actions.lock().unwrap() = map;
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(tooltip(&snap));
        if let Some(i) = icon(&snap.icon) {
            builder = builder.with_icon(i);
        }
        let tray: TrayIcon = match builder.build() {
            Ok(t) => t,
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
                return;
            }
        };
        let _ = tx.send(Ok(thread_id));

        'outer: loop {
            // espera mensagem ou 200 ms (confere as flags mesmo se o
            // "acorda" se perdeu num laco modal)
            // SAFETY: sem handles; MSG local
            unsafe {
                MsgWaitForMultipleObjects(0, std::ptr::null(), 0, 200, QS_ALLINPUT);
            }
            // SAFETY: MSG local; PeekMessageW so' le' a fila desta thread
            while unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
                if msg.message == WM_QUIT {
                    break 'outer;
                }
                if msg.hwnd.is_null() && msg.message == WM_WAKE {
                    continue;
                }
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if flags.quit.load(Ordering::SeqCst) {
                break;
            }
            if flags.sync.swap(false, Ordering::SeqCst) {
                let snap = data.lock().unwrap().clone();
                let (menu, map) = build(&snap);
                *actions.lock().unwrap() = map;
                tray.set_menu(Some(Box::new(menu)));
                let _ = tray.set_icon(icon(&snap.icon));
                let _ = tray.set_tooltip(Some(tooltip(&snap)));
            }
        }
        drop(tray);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    use crate::loop_::Loop as UiLoop;
    #[cfg(not(windows))]
    use std::sync::{Arc, Mutex};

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

    fn labels(items: &[Entry]) -> Vec<String> {
        items
            .iter()
            .filter_map(|e| match e {
                Entry::Item { label, .. } | Entry::Sub { label, .. } => Some(label.clone()),
                Entry::Separator => None,
            })
            .collect()
    }

    fn msgs_of<'a>(items: &'a [Entry], prefix: &str) -> &'a [Message] {
        items
            .iter()
            .find_map(|e| match e {
                Entry::Item { label, msgs, .. } if label.starts_with(prefix) => {
                    Some(msgs.as_slice())
                }
                _ => None,
            })
            .expect("item no menu")
    }

    fn open_label() -> String {
        format!("Abrir {}", crate::autostart::APP_NAME)
    }

    #[test]
    fn menu_without_session_lists_connectors() {
        let items = entries(&data());
        assert_eq!(
            labels(&items),
            vec![
                open_label(),
                "Pronto.".to_string(),
                "Conectar: Cliente Exemplo".to_string(),
                "Conectar a…".to_string(),
                "Sair".to_string()
            ]
        );
        // o submenu tem os perfis, na ordem do snapshot
        let sub = items.iter().find_map(|e| match e {
            Entry::Sub { items, .. } => Some(items),
            _ => None,
        });
        assert_eq!(
            labels(sub.expect("submenu")),
            vec!["alpha".to_string(), "Beta".to_string()]
        );
        assert!(matches!(
            msgs_of(&items, "Conectar: "),
            [Message::TrayConnect(n)] if n == "Cliente Exemplo"
        ));
    }

    #[test]
    fn menu_with_session_only_disconnects() {
        let mut d = data();
        d.session = true;
        let items = entries(&d);
        assert_eq!(
            labels(&items),
            vec![
                open_label(),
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
        assert!(labels(&entries(&d)).contains(&"Atualizar para a versão 2.0.0".to_string()));
        assert!(!labels(&entries(&data()))
            .iter()
            .any(|l| l.starts_with("Atualizar")));
    }

    /// "Atualizar" abre a janela e comeca o fluxo — nesta ordem (Python
    /// `self.present(); self._start_update()`).
    #[test]
    fn update_item_shows_the_window_and_starts_the_flow() {
        let mut d = data();
        d.update = Some("2.0.0".into());
        let items = entries(&d);
        let m = msgs_of(&items, "Atualizar");
        assert_eq!(m.len(), 2);
        assert!(matches!(m[0], Message::TrayShow));
        assert!(matches!(m[1], Message::UpdateStart));
    }

    /// O status e' so' informativo (desativado) e cortado em 70 caracteres.
    #[test]
    fn status_is_disabled_and_truncated_to_seventy_chars() {
        let mut d = data();
        d.status = "x".repeat(100);
        let items = entries(&d);
        let Entry::Item { label, enabled, .. } = &items[1] else {
            panic!("o status e' o segundo item");
        };
        assert_eq!(label.chars().count(), 70);
        assert!(!enabled);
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

    /// O `snapshot` ordena os perfis case-insensitive (mesmo `sorted`
    /// do Python, `key=str.lower`) e reflete sessao/ultima conexao.
    #[test]
    fn snapshot_sorts_profiles_and_reflects_state() {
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

    /// Linux: o item do ksni posta as mensagens do item neutro no loop.
    #[cfg(not(windows))]
    #[test]
    fn ksni_items_post_to_the_ui_loop() {
        use ksni::menu::MenuItem;
        let l = UiLoop::new();
        let l2 = l.clone();
        let items = linux::build_menu(&data(), move |m| l2.post_message(m));
        // ativa o "Sair" (ultimo item)
        let quit = items
            .last()
            .and_then(|m| match m {
                MenuItem::Standard(i) => Some(&i.activate),
                _ => None,
            })
            .expect("ultimo item e' o Sair");
        quit(&mut linux::State {
            loop_: l.clone(),
            data: Arc::new(Mutex::new(Data::default())),
        });
        let q = l.next_messages();
        assert!(q.iter().any(|m| matches!(m, Message::TrayQuit)));
    }
}
