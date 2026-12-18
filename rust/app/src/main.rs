//! App VerkomVPN (fase 2): janela e bandeja no Linux.
//!
//! A janela e o iced (MIT); o trabalho pesado (sessao, protocolo,
//! atualizacoes, diagnostico) fica em `verkomvpn-core`. O cliente roda no
//! pty (`backend`) e fala com a interface pela `UiBridge` (`state`).
//!
//! Comportamento de janela: pedir fechar NAO sai do app — a janela e
//! escondida e a bandeja continua ("Mostrar" traz de volta); `Sair` no
//! menu da bandeja e que encerra de verdade. `--hidden` inicia sem
//! mostrar a janela (autostart). `--version` sai antes de abrir janela.

mod autostart;
mod backend;
#[cfg(not(windows))]
mod backend_linux;
mod loop_;
// chaveiro do Linux; no Windows a fachada `pw` delega ao `winsecrets`
#[cfg(all(test, windows))]
mod e2e_windows;
mod pw;
#[cfg(not(windows))]
mod secrets;
mod shots;
mod single_instance;
mod state;
mod theme;
mod tray;
mod update;
mod winclient;
mod winsecrets;

use iced::alignment::Vertical;
use iced::widget::{
    checkbox, column, combo_box, container, scrollable, space, text, tooltip, MouseArea,
};
use iced::window;
use iced::{border, Alignment, Background, Color, Element, Font, Length, Size, Subscription, Task};

use state::{AppState, Message};
use verkomvpn_core::engine_label;

fn main() -> iced::Result {
    // `--version` sai antes de abrir qualquer janela
    if std::env::args().skip(1).any(|a| a == "--version") {
        println!("{} {}", autostart::APP_NAME, verkomvpn_core::VERSION);
        return Ok(());
    }
    // `--hidden` inicia sem mostrar a janela (autostart); a bandeja cuida do resto
    let hidden = std::env::args().skip(1).any(|a| a == "--hidden");
    // `--screenshots DIR` (CI): conexoes de exemplo, fotos nos dois temas e sai
    if let Some(dir) = shots::requested() {
        return iced::application(move || shots::boot(dir.clone()), update, view)
            .title(|_: &AppState| autostart::APP_NAME.to_string())
            .window(window_settings())
            .theme(|state: &AppState| Some(theme::iced_theme(state.dark())))
            .style(|state, _| theme::iced_style(state.dark()))
            .subscription(subscription)
            .run();
    }
    // `daemon`: o app continua rodando sem janela (na bandeja). Fechar a
    // janela a FECHA de verdade e "Mostrar" abre outra: esconder nao funciona
    // no Wayland (o winit ignora o pedido e o X parecia nao fazer nada).
    iced::daemon(move || boot(hidden), update, view_window)
        .title(|_: &AppState, _id| autostart::APP_NAME.to_string())
        .theme(|state: &AppState, _id| Some(theme::iced_theme(state.dark())))
        .style(|state, _| theme::iced_style(state.dark()))
        .subscription(subscription)
        .run()
}

/// `view` do daemon (uma janela so: a principal).
fn view_window(state: &AppState, _id: window::Id) -> Element<'_, Message> {
    view(state)
}

/// A janela principal (o pedido de fechar chega no `update`).
fn window_settings() -> window::Settings {
    window::Settings {
        size: Size::new(480.0, 740.0),
        min_size: Some(Size::new(400.0, 560.0)),
        exit_on_close_request: false,
        ..window::Settings::default()
    }
}

/// Abre a janela principal (ou traz para frente, se ja estiver aberta).
fn show_window(state: &mut AppState) -> Task<Message> {
    match state.window {
        Some(id) => Task::batch([
            window::set_mode(id, window::Mode::Windowed),
            window::gain_focus(id),
        ]),
        None => {
            let (id, open) = window::open(window_settings());
            state.window = Some(id);
            open.map(Message::WindowOpened)
        }
    }
}

/// Fecha a janela principal; o app segue na bandeja. Sem bandeja nao haveria
/// como abrir de novo: entao encerra o app.
fn close_window(state: &mut AppState, id: window::Id) -> Task<Message> {
    if state.tray.is_none() {
        state.teardown();
        return iced::exit();
    }
    state.window = None;
    window::close(id)
}

/// Estado inicial + o modo do sistema (a opcao "Sistema" parte do real).
/// Tambem garante a instancia unica (segunda chamada sai na hora) e
/// sobe a bandeja — se o D-Bus nao aceitar, `tray` fica `None` e o app
/// segue sem ela (nao ha como "Mostrar" a janela: sem bandeja, fechar a
/// janela encerra, como o `exit_on_close_request`).
fn boot(hidden: bool) -> (AppState, Task<Message>) {
    let mut state = AppState::new();
    single_instance::acquire(state.loop_.clone());
    state.tray = tray::spawn(state.loop_.clone()).ok();
    state.sync_tray();
    // primeira verificacao de atualizacao 5s depois (Python
    // `timeout_add_seconds(5, ...)`); o ciclo de 12h em diante e'
    // auto-renovado dentro do `apply` (`UpdateCheckTimer`)
    let loop_ = state.loop_.clone();
    state.loop_.call_later(
        5,
        Box::new(move || loop_.post_message(Message::UpdateCheckTimer)),
    );
    let theme = iced::system::theme().map(Message::SystemTheme);
    // `--hidden` (autostart): so a bandeja; sem bandeja, abre a janela mesmo
    let open = if hidden && state.tray.is_some() {
        Task::none()
    } else {
        show_window(&mut state)
    };
    (state, Task::batch([theme, open]))
}

/// Ciclo: fila/timers da sessao e, em seguida, as mensagens da janela.
fn update(state: &mut AppState, message: Message) -> Task<Message> {
    if let Message::Shots(ev) = message {
        return shots::handle(state, ev);
    }
    // o pedido de fechar chega ANTES do pump: fechar = esconder na bandeja
    let hide_on_close = match &message {
        Message::WindowEvent(id, window::Event::CloseRequested) => Some(*id),
        _ => None,
    };
    state.pump_once(message);
    state.sync_tray();
    if !state.shots_queue.is_empty() {
        let evs: Vec<_> = std::mem::take(&mut state.shots_queue);
        return Task::batch(
            evs.into_iter()
                .map(|ev| shots::handle(state, ev))
                .collect::<Vec<_>>(),
        );
    }
    if let Some(id) = hide_on_close {
        // fechar = fechar a janela (o app segue na bandeja); mas se "Sair"
        // veio no mesmo ciclo, o runtime encerra de vez
        if state.quitting {
            return iced::exit();
        }
        return close_window(state, id);
    }
    if state.quitting {
        // "Sair" da bandeja: encerra a janela e o app (runtime::exit
        // funciona mesmo com a janela escondida / sem id)
        state.quitting = false;
        return iced::exit();
    }
    if let Some(text) = state.pending_clipboard.take() {
        // "Copiar diagnóstico" (Python `_copy_diagnostics`): grava na
        // area de transferencia; o texto ja' esta' redigido pelo core
        return iced::clipboard::write(text);
    }
    if state.pending_focus_token {
        // a caixa do token acabou de abrir: o cursor ja vai para o campo
        state.pending_focus_token = false;
        return iced::widget::operation::focus(TOKEN_FIELD);
    }
    if state.pending_hide {
        state.pending_hide = false;
        if let Some(id) = state.window {
            return close_window(state, id);
        }
    }
    if state.pending_show {
        state.pending_show = false;
        return show_window(state);
    }
    Task::none()
}

/// Fonte unica de despertos: tick do loop, janela aberta/eventos e o
/// tema do sistema (para a opcao "Sistema").
fn subscription(state: &AppState) -> Subscription<Message> {
    Subscription::batch([
        state.loop_.tick_subscription(),
        window::open_events().map(Message::WindowOpened),
        window::events().map(|(id, event)| Message::WindowEvent(id, event)),
        iced::system::theme_changes().map(Message::SystemTheme),
    ])
}

/// Cor da paleta do core (fonte unica: `theme.py` do Python).
/// Logo do cabecalho (pixels RGBA 64x64 gerados do icone do projeto, para
/// nao precisar de decodificador de PNG).
fn logo() -> iced::widget::image::Handle {
    static LOGO: std::sync::OnceLock<iced::widget::image::Handle> = std::sync::OnceLock::new();
    LOGO.get_or_init(|| {
        iced::widget::image::Handle::from_rgba(
            64,
            64,
            &include_bytes!("../assets/logo-64.rgba")[..],
        )
    })
    .clone()
}

/// Campo de texto no visual do app (Python: entry branco, borda cinza,
/// borda na cor da marca com foco; apagado quando desativado).
fn field<'a>(dark: bool, placeholder: &str, value: &str) -> iced::widget::TextInput<'a, Message> {
    use iced::widget::text_input::{Status, Style};
    iced::widget::text_input(placeholder, value).style(move |_, status| {
        let focused = matches!(status, Status::Focused { .. });
        let disabled = matches!(status, Status::Disabled);
        Style {
            background: Background::Color(pal(
                dark,
                if disabled {
                    "input_disabled"
                } else {
                    "input_bg"
                },
            )),
            border: border::rounded(8)
                .width(1)
                .color(pal(dark, if focused { "brand" } else { "input_border" })),
            icon: pal(dark, "muted"),
            placeholder: pal(dark, "faint"),
            value: pal(dark, if disabled { "faint" } else { "text" }),
            selection: pal(dark, "selection_text_bg"),
        }
    })
}

fn pal(dark: bool, key: &str) -> Color {
    crate::theme::color(dark, key)
}

/// Cartao com fundo da paleta (Python: classe `card`).
fn card<'a, M: 'a>(content: impl Into<Element<'a, M>>, dark: bool) -> Element<'a, M> {
    container(content)
        .padding(12)
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(pal(dark, "card"))),
            border: border::rounded(10),
            ..Default::default()
        })
        .into()
}

/// Selo do cabecalho (Python `_paint_state`): Desconectado/Conectando…/Conectado.
fn pill(state: &AppState) -> Element<'_, Message> {
    let dark = state.dark();
    let (bg, fg, txt) = match &state.session {
        None => ("pill_off_bg", "pill_off_fg", "Desconectado"),
        Some(s) if s.connected() => ("pill_on_bg", "pill_on_fg", "Conectado"),
        Some(_) => ("pill_busy_bg", "pill_busy_fg", "Conectando…"),
    };
    let (bgc, fgc) = (pal(dark, bg), pal(dark, fg));
    container(text(format!("●  {txt}")).size(13).color(fgc))
        .padding([4, 12])
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(bgc)),
            border: border::rounded(999),
            ..Default::default()
        })
        .into()
}

/// Botao pequeno dos dialogos (token/certificado).
fn small_button(
    label: &str,
    bg: Color,
    fg: Color,
    line: Color,
    msg: Message,
) -> Element<'_, Message> {
    let el = container(text(label).size(13).color(fg))
        .padding([6, 14])
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(bg)),
            border: border::rounded(8).width(1).color(line),
            ..Default::default()
        });
    MouseArea::new(el).on_press(msg).into()
}

/// Botao principal: "Conectar" (marca) ou "Desconectar" (cinza, classe `stop`).
fn main_button(state: &AppState, dark: bool) -> Element<'_, Message> {
    let (label, bg) = if state.session.is_some() {
        ("Desconectar", pal(dark, "stop_bg"))
    } else {
        ("Conectar", pal(dark, "brand"))
    };
    let el = container(text(label).size(15).color(Color::WHITE))
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .padding(10)
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(bg)),
            border: border::rounded(8),
            ..Default::default()
        });
    MouseArea::new(el).on_press(Message::ConnectClicked).into()
}

/// Linha da lista de conexoes (Python `_reload_list`): nome + tags em
/// duas linhas e a bolinha do cliente que esta ativo.
fn profile_row<'a>(state: &'a AppState, name: String) -> Element<'a, Message> {
    let dark = state.dark();
    let live = state.session.as_ref().is_some_and(|s| s.name() == name);
    let sub = if live {
        let s = state.session.as_ref().unwrap();
        let word = if s.connected() {
            "conectado"
        } else {
            "conectando…"
        };
        format!("{word} · {}", state.profile_tags(&name))
    } else {
        state.profile_tags(&name)
    };
    let selected = state.selected.as_deref() == Some(name.as_str());
    let dot = if live {
        let on = state.session.as_ref().unwrap().connected();
        container(
            text("●")
                .size(12)
                .color(pal(dark, if on { "dot_on" } else { "dot_busy" })),
        )
    } else {
        container(text(" "))
    }
    .width(16);

    let (bgc, line) = (
        pal(dark, if selected { "selected_bg" } else { "card" }),
        pal(
            dark,
            if selected {
                "selected_border"
            } else {
                "border"
            },
        ),
    );
    // Python: barra de 4 px na cor da marca a esquerda da linha selecionada
    let brand = pal(dark, "brand");
    let bar = container(space::Space::new())
        .width(4)
        .height(26)
        .style(move |_| iced::widget::container::Style {
            background: selected.then_some(Background::Color(brand)),
            border: border::rounded(2),
            ..Default::default()
        });
    let el = container(
        iced::widget::row![
            bar,
            iced::widget::column![
                text(name.clone()).size(15),
                text(sub).size(12).color(pal(dark, "muted"))
            ]
            .spacing(2)
            .width(Length::Fill),
            dot
        ]
        .spacing(8)
        .align_y(Vertical::Center),
    )
    .width(Length::Fill)
    .padding([6, 10])
    .style(move |_| iced::widget::container::Style {
        background: Some(Background::Color(bgc)),
        border: border::rounded(8).color(line),
        ..Default::default()
    });

    // Python: com sessao ativa a lista e insensivel
    if state.session.is_some() {
        el.into()
    } else {
        MouseArea::new(el)
            .on_press(Message::ProfileSelected(name.to_string()))
            .into()
    }
}

/// Botao rotulado pequeno (Python: classes `small`/`small-danger` +
/// tooltip). Sem `msg` = desativado (Python `set_sensitive(false)`).
fn tiny_button<'a>(
    dark: bool,
    label: &'a str,
    bg_key: &str,
    fg_key: &str,
    tip: &'a str,
    msg: Option<Message>,
) -> Element<'a, Message> {
    let (fgc, bgc) = match msg {
        Some(_) => (pal(dark, fg_key), pal(dark, bg_key)),
        None => (pal(dark, "faint"), pal(dark, "card")),
    };
    let el = container(text(label).size(13).color(fgc))
        .padding([5, 12])
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(bgc)),
            border: border::rounded(8).width(1).color(pal(dark, "border")),
            ..Default::default()
        });
    let el = match msg {
        Some(m) => MouseArea::new(el).on_press(m),
        None => MouseArea::new(el), // desativado: sem acao
    };
    tooltip(el, text(tip).size(12), iced::widget::tooltip::Position::Top).into()
}

/// Botao de icone das linhas de link (Python: `icon-btn` + tooltip).
/// Sem `msg` = desativado (Python `set_sensitive(false)`).
fn icon_button<'a>(
    dark: bool,
    glyph: &'a str,
    tip: &'a str,
    msg: Option<Message>,
) -> Element<'a, Message> {
    let (fgc, bgc) = match msg {
        Some(_) => (pal(dark, "text"), pal(dark, "hover")),
        None => (pal(dark, "faint"), pal(dark, "card")),
    };
    let el = container(text(glyph).size(14).color(fgc))
        .padding([4, 8])
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(bgc)),
            border: border::rounded(6).color(pal(dark, "border")),
            ..Default::default()
        });
    let el = match msg {
        Some(m) => MouseArea::new(el).on_press(m),
        None => MouseArea::new(el), // desativado: sem acao
    };
    tooltip(
        el,
        text(tip).size(12),
        iced::widget::tooltip::Position::Bottom,
    )
    .into()
}

/// Editor de conexao (Python `_edit_profile`): modal que ocupa a
/// janela — nome/usuario/senha/motor + links Principal/Reserva com
/// ↑/↓/✕ e o checkbox persistente. "Salvar" valida no estado.
fn editor_view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let e = state
        .editor
        .as_ref()
        .expect("a view so' e montada com o editor aberto");
    let title = if e.existing.is_some() {
        "Editar conexão"
    } else {
        "Nova conexão"
    };

    // motor: o dropdown mostra os ROTULOS (Python `ENGINE_LABELS`); o
    // estado grava o nome do motor (`ENGINES`)
    let engine_options = state.engine_options();
    // o perfil guarda o NOME do motor; o dropdown mostra o rotulo
    let engine_selected = e
        .engine
        .as_deref()
        .map(|e| engine_label(e).to_string())
        .unwrap_or_else(|| engine_options[0].clone());

    let card1 = iced::widget::column![
        iced::widget::row![
            text("Nome").size(13).color(pal(dark, "muted")),
            field(dark, "ex.: Prefeitura de Exemplo", &e.name)
                .on_input(Message::EditorName)
                .padding(8)
                .width(Length::Fill)
        ]
        .spacing(12)
        .align_y(Vertical::Center),
        iced::widget::row![
            text("Usuário").size(13).color(pal(dark, "muted")),
            field(dark, "usuário da VPN", &e.user)
                .on_input(Message::EditorUser)
                .padding(8)
                .width(Length::Fill)
        ]
        .spacing(12)
        .align_y(Vertical::Center),
        iced::widget::row![
            text("Senha").size(13).color(pal(dark, "muted")),
            field(dark, "em branco: perguntar ao conectar", &e.pw)
                .secure(true)
                .on_input(Message::EditorPw)
                .padding(8)
                .width(Length::Fill)
        ]
        .spacing(12)
        .align_y(Vertical::Center),
        iced::widget::row![
            text("Motor").size(13).color(pal(dark, "muted")),
            // 0.14: o combo_box e' stateful — as opcoes sao gravadas no
            // `engine_box` quando o editor abre (state.rs)
            combo_box(
                &state.engine_box,
                "Motor",
                Some(&engine_selected),
                Message::EditorEngine
            )
            .padding(8)
            .width(Length::Fill)
        ]
        .spacing(12)
        .align_y(Vertical::Center),
    ]
    .spacing(8);

    // links (Python `c2`): badge Principal/Reserva, host, porta, ↑ ↓ ✕
    let mut link_rows: Vec<Element<'a, Message>> = Vec::new();
    for (i, r) in e.rows.iter().enumerate() {
        let badge = if i == 0 {
            "Principal".to_string()
        } else {
            format!("Reserva {i}")
        };
        link_rows.push(
            iced::widget::row![
                text(badge)
                    .size(12)
                    .color(pal(dark, if i == 0 { "text" } else { "muted" }))
                    .width(Length::Fixed(68.0)),
                field(dark, "vpn.cliente.com.br ou 203.0.113.10", &r.host)
                    .on_input(move |t| Message::EditorRowHost(i, t))
                    .on_submit(Message::EditorRowEnter(i))
                    .padding(8)
                    .width(Length::Fill),
                text(":").size(13).color(pal(dark, "muted")),
                field(dark, "443", &r.port)
                    .on_input(move |t| Message::EditorRowPort(i, t))
                    .padding([8, 6])
                    .width(Length::Fixed(52.0)),
                icon_button(
                    dark,
                    "↑",
                    "Tentar antes",
                    (i > 0).then(|| Message::EditorRowMove(i, -1))
                ),
                icon_button(
                    dark,
                    "↓",
                    "Tentar depois",
                    (i + 1 < e.rows.len()).then(|| Message::EditorRowMove(i, 1))
                ),
                icon_button(
                    dark,
                    "✕",
                    "Remover este link",
                    Some(Message::EditorRowRemove(i))
                )
            ]
            .spacing(6)
            .into(),
        );
    }
    let add_btn = {
        let (fgc, bgc) = if e.rows.len() < 10 {
            (pal(dark, "text"), pal(dark, "hover"))
        } else {
            (pal(dark, "faint"), pal(dark, "card"))
        };
        let el = container(text("+ Adicionar link de reserva").size(13).color(fgc))
            .padding([6, 14])
            .style(move |_| iced::widget::container::Style {
                background: Some(Background::Color(bgc)),
                border: border::rounded(8).color(pal(dark, "border")),
                ..Default::default()
            });
        let el = if e.rows.len() < 10 {
            MouseArea::new(el).on_press(Message::EditorRowAdd)
        } else {
            MouseArea::new(el) // desativado: 10 links (Python)
        };
        iced::widget::row![el]
    };
    let card2 = iced::widget::column![
        text("Links (servidores)").size(16),
        text("O app tenta um link por vez, de cima para baixo, e usa o primeiro que responder. A senha só é enviada ao link que respondeu.")
            .size(12)
            .color(pal(dark, "muted"))
            .width(Length::Fill),
        column(link_rows).spacing(6),
        add_btn,
        checkbox(e.persist)
            .label("Reconectar se a conexão cair (persistente)")
            .on_toggle(Message::EditorPersist),
    ]
    .spacing(8);

    let mut col = iced::widget::column![
        text(title).size(18),
        card(card1, dark),
        card(card2, dark),
        iced::widget::row![
            space::horizontal(),
            small_button(
                "Cancelar",
                pal(dark, "card"),
                pal(dark, "text"),
                pal(dark, "border"),
                Message::EditorCancel
            ),
            small_button(
                "Salvar",
                pal(dark, "brand"),
                Color::WHITE,
                pal(dark, "brand"),
                Message::EditorSave
            ),
        ]
        .spacing(8),
    ]
    .spacing(12)
    .width(Length::Fill)
    .padding(iced::Padding {
        top: 14.0,
        right: 16.0,
        bottom: 14.0,
        left: 16.0,
    });
    if let Some(err) = &e.error {
        col = col.push(
            text(err)
                .size(13)
                .color(pal(dark, "danger_fg"))
                .width(Length::Fill),
        );
    }
    container(scrollable(col))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Dialogo de exclusao (Python `AlertDialog`): "Excluir a conexão “X”?"
/// com Cancelar/Excluir, o Cancelar primeiro (padrao do Python).
fn delete_view<'a>(state: &'a AppState, name: &'a str) -> Element<'a, Message> {
    let dark = state.dark();
    container(
        iced::widget::column![
            space::Space::new(),
            card(
                iced::widget::column![
                    text(format!("Excluir a conexão “{name}”?"))
                        .size(15)
                        .width(Length::Fill),
                    space::Space::new().height(10),
                    iced::widget::row![
                        space::horizontal(),
                        small_button(
                            "Cancelar",
                            pal(dark, "hover"),
                            pal(dark, "text"),
                            pal(dark, "border"),
                            Message::EditorCancel
                        ),
                        small_button(
                            "Excluir",
                            pal(dark, "danger_bg"),
                            pal(dark, "danger_fg"),
                            pal(dark, "danger_border"),
                            Message::DeleteConfirmed(true)
                        ),
                    ]
                    .spacing(8),
                ]
                .spacing(0),
                dark,
            ),
            space::Space::new(),
        ]
        .width(Length::Fill)
        .spacing(0),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .into()
}

/// Janela principal, na mesma ordem do Python (`_build_ui`):
/// cabecalho (titulo + selo), dialogos (token/certificado), cartao
/// "Conexões" (busca + lista de duas linhas), cartao de acesso
/// (usuario/senha/opcoes/botao/status) e o log da conexao.
/// Editor e exclusao sao modais (Python `modal=True`/`AlertDialog`):
/// quando abertos, ocupam a janela sozinhos.
fn view<'a>(state: &'a AppState) -> Element<'a, Message> {
    if state.editor.is_some() {
        return editor_view(state);
    }
    let dark = state.dark();
    let busy = state.session.is_some();
    let mut items: Vec<Element<'a, Message>> = Vec::new();

    // cabecalho: titulo a esquerda + ☰ + selo a direita (Python `header`)
    items.push(
        iced::widget::row![
            iced::widget::image(logo()).width(30).height(30),
            text(autostart::APP_NAME).size(20),
            space::horizontal(),
            pill(state),
            icon_button(dark, "☰", "Menu", Some(Message::MenuToggled)),
        ]
        .spacing(8)
        .align_y(Vertical::Center)
        .width(Length::Fill)
        .into(),
    );

    // aviso de atualizacao (Python `update_bar`): logo apos o cabecalho,
    // antes do cartao de conexoes. "Depois" so' esconde; o "Atualizar"
    // desabilita durante o download (Python `set_sensitive(False)`)
    if let Some(info) = state.update_info.as_ref() {
        if !state.update_bar_hidden {
            items.push(card(
                iced::widget::row![
                    text(format!(
                        "Nova versão {} disponível (você tem a {}).",
                        info.version,
                        verkomvpn_core::VERSION
                    ))
                    .size(13)
                    .width(Length::Fill)
                    .height(Length::Shrink),
                    iced::widget::button(text("Atualizar").size(13))
                        .on_press_maybe((!state.update_running).then_some(Message::UpdateStart)),
                    iced::widget::button(text("Depois").size(13)).on_press(Message::UpdateLater),
                ]
                .spacing(8)
                .align_y(Vertical::Center)
                .width(Length::Fill),
                dark,
            ));
        }
    }

    // cartao: conexoes (Python: busca + lista; vazio oculta ambos)
    let names = state.visible_profiles();
    // Python: cabecalho do cartao com Nova/Editar/Excluir (desativados
    // enquanto ha sessao ativa)
    let mut conns = iced::widget::column![iced::widget::row![
        text("Conexões").size(16),
        space::horizontal(),
        tiny_button(
            dark,
            "+ Nova",
            "hover",
            "text",
            "Nova conexão",
            (!busy).then_some(Message::EditorNew)
        ),
        tiny_button(
            dark,
            "Editar",
            "hover",
            "text",
            "Editar a conexão selecionada",
            (!busy).then_some(Message::EditorEdit)
        ),
        tiny_button(
            dark,
            "Excluir",
            "hover",
            "danger_fg",
            "Excluir a conexão selecionada",
            (!busy).then_some(Message::EditorDelete)
        ),
    ]
    .spacing(8)
    .align_y(Vertical::Center),];
    if names.is_empty() {
        conns = conns.push(
            container(text("Nenhuma conexão ainda.\nClique em + Nova ou importe o backup do FortiClient (menu ☰).").size(13).color(pal(dark, "muted")))
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([16, 0]),
        );
    } else {
        let search_on = |t: String| Message::SearchChanged(t);
        let search = if busy { None } else { Some(search_on) };
        conns = conns.push(
            field(dark, "Buscar cliente…", &state.search)
                .on_input_maybe(search)
                .padding(8),
        );
        let list: Vec<Element<'a, Message>> = names
            .iter()
            .map(|n| profile_row(state, n.clone()))
            .collect();
        conns = conns.push(scrollable(column(list).spacing(6)).height(Length::Fill));
    }
    items.push(card(conns, dark));

    // cartao: acesso (Python: usuario/senha + opcoes + botao + status)
    let user_on = |t: String| Message::UserField(t);
    let user = if busy { None } else { Some(user_on) };
    let pw_on = |t: String| Message::PwField(t);
    let pw = if busy { None } else { Some(pw_on) };
    let pw_submit = if busy {
        None
    } else {
        Some(Message::ConnectClicked)
    };
    let remember_on = |b: bool| Message::RememberToggled(b);
    let remember = if state.keyring && !busy {
        Some(remember_on)
    } else {
        None
    };
    let persist_on = |b: bool| Message::PersistToggled(b);
    let persist = if busy { None } else { Some(persist_on) };
    items.push(card(
        iced::widget::column![
            iced::widget::row![
                text("Usuário").size(13).color(pal(dark, "muted")),
                field(dark, "usuário da VPN", &state.user_field)
                    .on_input_maybe(user)
                    .padding(8)
                    .width(Length::Fill)
            ]
            .spacing(12)
            .align_y(Vertical::Center),
            iced::widget::row![
                text("Senha").size(13).color(pal(dark, "muted")),
                field(dark, "senha", &state.pw_field)
                    .secure(true)
                    .on_input_maybe(pw)
                    .on_submit_maybe(pw_submit)
                    .padding(8)
                    .width(Length::Fill)
            ]
            .spacing(12)
            .align_y(Vertical::Center),
            iced::widget::row![
                checkbox(state.remember)
                    .label("Salvar senha")
                    .on_toggle_maybe(remember),
                checkbox(state.persist)
                    .label("Reconectar se cair")
                    .on_toggle_maybe(persist),
            ]
            .spacing(16),
            main_button(state, dark),
            text(&state.status).size(13).width(Length::Fill),
        ]
        .spacing(10),
        dark,
    ));

    // log da conexao: so com "Mostrar logs (depuração)" ligado no menu, e
    // mesmo assim recolhido (abre com um clique). E' ferramenta de suporte,
    // nao do usuario final.
    let arrow = if state.log_open { "▾" } else { "▸" };
    if state.show_log() {
        items.push(
            MouseArea::new(
                text(format!("{arrow}  Detalhes da conexão (log)"))
                    .size(13)
                    .color(pal(dark, "muted")),
            )
            .on_press(Message::LogToggled)
            .into(),
        );
    }
    if state.show_log() && state.log_open {
        let lines: Vec<Element<'a, Message>> = state
            .log
            .iter()
            .rev()
            .take(200)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|l| text(l).size(12).font(Font::MONOSPACE).into())
            .collect();
        items.push(card(
            iced::widget::column![{
                let bgc = pal(dark, "log_bg");
                // ancora no fim: como um terminal, mostra as ultimas linhas
                scrollable(
                    container(column(lines).spacing(2).padding(8))
                        .width(Length::Fill)
                        .style(move |_| iced::widget::container::Style {
                            background: Some(Background::Color(bgc)),
                            border: border::rounded(8),
                            ..Default::default()
                        }),
                )
                .height(160)
                .direction(iced::widget::scrollable::Direction::Vertical(
                    iced::widget::scrollable::Scrollbar::new()
                        .anchor(iced::widget::scrollable::Anchor::End),
                ))
            }]
            .spacing(6),
            dark,
        ));
    }

    let base: Element<'a, Message> = container(column(items).spacing(12).padding(iced::Padding {
        top: 4.0,
        right: 16.0,
        bottom: 12.0,
        left: 16.0,
    }))
    .width(Length::Fill)
    .height(Length::Fill)
    .into();
    let mut layers = vec![base];

    // menu ☰ suspenso por cima da tela (Python: `MenuButton`); clicar fora fecha
    if state.menu_open {
        layers.push(
            MouseArea::new(
                container(space::Space::new())
                    .width(Length::Fill)
                    .height(Length::Fill),
            )
            .on_press(Message::MenuToggled)
            .into(),
        );
        layers.push(
            container(iced::widget::opaque(
                container(card(menu_column(state), dark))
                    .width(Length::Fixed(290.0))
                    .style(move |_| iced::widget::container::Style {
                        shadow: iced::Shadow {
                            color: Color::from_rgba(0.0, 0.0, 0.0, 0.25),
                            offset: iced::Vector::new(0.0, 4.0),
                            blur_radius: 16.0,
                        },
                        border: border::rounded(10),
                        ..Default::default()
                    }),
            ))
            .width(Length::Fill)
            .align_x(Alignment::End)
            .padding(iced::Padding {
                top: 44.0,
                right: 16.0,
                bottom: 0.0,
                left: 0.0,
            })
            .into(),
        );
    }

    // dialogos por cima da tela, com o fundo escurecido (Python: dialogos
    // modais): certificado mudou, token, excluir, sobre, atualizado
    let dialog: Option<Element<'a, Message>> = if let Some(c) = &state.cert {
        Some(dialog_card(cert_dialog(state, c), dark))
    } else if let Some(s) = &state.token {
        Some(dialog_card(token_dialog(state, s), dark))
    } else if let Some(name) = &state.delete_confirm {
        Some(delete_view(state, name))
    } else if state.about_open {
        Some(about_view(state))
    } else {
        state
            .update_done
            .as_deref()
            .map(|v| update_done_view(state, v))
    };
    if let Some(d) = dialog {
        layers.push(iced::widget::opaque(
            container(space::Space::new())
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|_| iced::widget::container::Style {
                    background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.45))),
                    ..Default::default()
                }),
        ));
        layers.push(d);
    }
    iced::widget::Stack::with_children(layers)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Campo do token (recebe o foco quando a caixa abre).
pub const TOKEN_FIELD: &str = "token";

/// Cartao de dialogo centralizado na janela.
fn dialog_card<'a>(content: Element<'a, Message>, dark: bool) -> Element<'a, Message> {
    container(container(card(content, dark)).max_width(400))
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(24)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .into()
}

/// Certificado mudou (regra 3) — "Cancelar" e o padrao (Python).
fn cert_dialog<'a>(state: &'a AppState, c: &'a state::CertPrompt) -> Element<'a, Message> {
    let dark = state.dark();

    iced::widget::column![
                text(format!("O certificado de {} mudou", c.key)).size(15),
                space::Space::new().height(6),
                text(format!(
                    "Isso acontece quando o certificado do FortiGate é renovado, mas também pode indicar interceptação.\n\nAnterior: {}\nAtual:     {}",
                    c.old, c.new
                ))
                .size(13)
                .color(pal(dark, "muted"))
                .width(Length::Fill),
                space::Space::new().height(10),
                iced::widget::row![
                    space::horizontal(),
                    small_button("Cancelar", pal(dark, "hover"), pal(dark, "text"), pal(dark, "border"), Message::CertAnswer(false)),
                    small_button("Confiar e conectar", pal(dark, "brand"), Color::WHITE, pal(dark, "brand"), Message::CertAnswer(true)),
                ]
                .spacing(8)
            ]
            .spacing(8)
        .into()
}

/// "Insira o token" (regra 4) — Enter envia, "Cancelar" encerra na hora.
fn token_dialog<'a>(
    state: &'a AppState,
    s: &'a std::sync::Arc<verkomvpn_core::session::Session>,
) -> Element<'a, Message> {
    let dark = state.dark();

    iced::widget::column![
        text("Insira o token").size(17),
        text(s.name().to_string())
            .size(13)
            .color(pal(dark, "muted")),
        space::Space::new().height(4),
        field(dark, "código", &state.token_field)
            .id(TOKEN_FIELD)
            .on_input(Message::TokenChanged)
            .on_submit(Message::TokenSend)
            .padding(8),
        space::Space::new().height(8),
        iced::widget::row![
            space::horizontal(),
            small_button(
                "Cancelar",
                pal(dark, "hover"),
                pal(dark, "text"),
                pal(dark, "border"),
                Message::TokenCancel
            ),
            small_button(
                "Enviar",
                pal(dark, "brand"),
                Color::WHITE,
                pal(dark, "brand"),
                Message::TokenSend
            ),
        ]
        .spacing(8)
    ]
    .spacing(8)
    .into()
}

/// Conteudo do menu ☰, na ordem do Python (`Gio.Menu`): secao de
/// preferencias (tema, motor padrão, autostart, esconder, atualizações),
/// ferramentas (diagnóstico) e "sobre". "✓" marca o item ativo.
fn menu_column<'a>(state: &'a AppState) -> iced::widget::Column<'a, Message> {
    let dark = state.dark();
    // secao 1 — preferencias (Python `prefs`). Sem submenu no iced 0.14:
    // os itens dos submenus "Tema"/"Motor padrão" aparecem na propria
    // lista, na ordem do Python, com ✓ no ativo
    let mut col = iced::widget::column![menu_header(dark, "Tema")].spacing(2);
    for (key, label) in verkomvpn_core::gateway::THEME_LABELS {
        col = col.push(menu_row(
            dark,
            label,
            state.theme_choice == crate::theme::Choice::from_config(Some(key)),
            Message::MenuTheme(key.to_string()),
        ));
    }
    col = col.push(menu_header(dark, "Motor padrão"));
    for e in verkomvpn_core::ENGINES {
        col = col.push(menu_row(
            dark,
            verkomvpn_core::engine_label(e),
            e == state.config.default_engine(),
            Message::MenuDefaultEngine(e.to_string()),
        ));
    }
    col = col.push(menu_row(
        dark,
        "Iniciar com o sistema",
        crate::autostart::enabled(),
        Message::MenuAutostart(!crate::autostart::enabled()),
    ));
    col = col.push(menu_row(
        dark,
        "Esconder a janela ao conectar",
        state.pref_bool("hide_on_connect"),
        Message::MenuHideOnConnect(!state.pref_bool("hide_on_connect")),
    ));
    col = col.push(menu_row(
        dark,
        "Verificar atualizações automaticamente",
        state.pref_bool("check_updates"),
        Message::MenuCheckUpdates(!state.pref_bool("check_updates")),
    ));
    // secao 2 — ferramentas (Python `tools`)
    col = col.push(sep(dark));
    col = col.push(menu_row(
        dark,
        "Verificar atualizações agora",
        false,
        Message::MenuCheckUpdatesNow,
    ));
    col = col.push(menu_row(
        dark,
        "Importar backup do FortiClient…",
        false,
        Message::ImportBackup,
    ));
    col = col.push(menu_row(
        dark,
        "Copiar diagnóstico",
        false,
        Message::MenuDiagnostics,
    ));
    // depuracao: com isso desligado (padrao) o log nem aparece na janela
    col = col.push(menu_row(
        dark,
        "Mostrar logs (depuração)",
        state.show_log(),
        Message::MenuShowLog(!state.show_log()),
    ));
    // secao 3 — sobre (Python `about_sec`)
    col = col.push(sep(dark));
    let about = format!("Sobre o {}", autostart::APP_NAME);
    col = col.push(menu_row(dark, &about, false, Message::MenuAbout));
    col
}

/// Linha clicavel do menu ☰ ("✓ " no inicio quando ativa).
fn menu_row(dark: bool, label: &str, is_checked: bool, msg: Message) -> Element<'static, Message> {
    let shown = if is_checked {
        format!("✓ {label}")
    } else {
        label.to_string()
    };
    MouseArea::new(
        container(text(shown).size(13).color(pal(dark, "text")))
            .padding([6, 10])
            .width(Length::Fill),
    )
    .on_press(msg)
    .into()
}

/// Titulo de "submenu" do menu — no iced 0.14 e' um rotulo fixo
/// (Python: `append_submenu` "Tema"/"Motor padrão").
fn menu_header<'a>(dark: bool, label: &'a str) -> Element<'a, Message> {
    container(text(label).size(12).color(pal(dark, "faint")))
        .padding(iced::Padding {
            top: 8.0,
            right: 10.0,
            bottom: 2.0,
            left: 10.0,
        })
        .width(Length::Fill)
        .into()
}

/// Separador entre as secoes do menu (Python: `append_section`).
fn sep(_dark: bool) -> Element<'static, Message> {
    // 0.14: o construtor e' `rule::horizontal(largura/altura em px)`
    iced::widget::rule::horizontal(1.0).into()
}

/// Modal "Sobre" (Python `_on_about`/`AboutDialog`): nome, versao,
/// o que o app e' e a licenca.
fn about_view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    container(
        iced::widget::column![
            space::Space::new(),
            card(
                iced::widget::column![
                    text(autostart::APP_NAME).size(18),
                    text(format!("Versão {}", verkomvpn_core::VERSION))
                        .size(13)
                        .color(pal(dark, "muted")),
                    space::Space::new().height(6),
                    text("Cliente SSL-VPN FortiGate com failover e 2FA.")
                        .size(13)
                        .width(Length::Fill),
                    text("Licença Apache-2.0")
                        .size(13)
                        .color(pal(dark, "muted")),
                    space::Space::new().height(10),
                    iced::widget::row![
                        space::horizontal(),
                        small_button(
                            "Fechar",
                            pal(dark, "brand"),
                            Color::WHITE,
                            pal(dark, "brand"),
                            Message::AboutClosed
                        )
                    ]
                    .spacing(8),
                ]
                .spacing(0),
                dark,
            ),
            space::Space::new(),
        ]
        .width(Length::Fill)
        .spacing(0),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .into()
}

/// Modal "atualizado" (Python `_update_installed` + `AlertDialog`):
/// "Depois" fecha (o `update_info` ja' saiu, a bandeja sem o item);
/// "Reiniciar agora" troca o processo (Python `os.execv` — e o padrao
/// do dialog, por isso fica a direita, como o "Fechar" do Sobre).
fn update_done_view<'a>(state: &'a AppState, version: &'a str) -> Element<'a, Message> {
    let dark = state.dark();
    container(
        iced::widget::column![
            space::Space::new(),
            card(
                iced::widget::column![
                    text(format!(
                        "{} atualizado para a versão {version}",
                        autostart::APP_NAME
                    ))
                    .size(18)
                    .width(Length::Fill),
                    text("Reinicie o app para usar a versão nova.")
                        .size(13)
                        .color(pal(dark, "muted"))
                        .width(Length::Fill),
                    space::Space::new().height(10),
                    iced::widget::row![
                        space::horizontal(),
                        small_button(
                            "Depois",
                            pal(dark, "hover"),
                            pal(dark, "text"),
                            pal(dark, "border"),
                            Message::UpdateDoneLater
                        ),
                        small_button(
                            "Reiniciar agora",
                            pal(dark, "brand"),
                            Color::WHITE,
                            pal(dark, "brand"),
                            Message::UpdateDoneRestart
                        ),
                    ]
                    .spacing(8),
                ]
                .spacing(0),
                dark,
            ),
            space::Space::new(),
        ]
        .width(Length::Fill)
        .spacing(0),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .into()
}
