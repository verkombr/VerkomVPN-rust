//! App VerkomVPN: janela e bandeja (Linux e Windows).
//!
//! A janela e o iced (MIT); o trabalho pesado (sessao, protocolo,
//! atualizacoes, diagnostico) fica em `verkomvpn-core`. O cliente roda no
//! pty (`backend`) e fala com a interface pela `UiBridge` (`state`).
//!
//! Comportamento de janela: pedir fechar NAO sai do app — a janela e
//! escondida e a bandeja continua ("Mostrar" traz de volta); `Sair` no
//! menu da bandeja e que encerra de verdade. `--hidden` inicia sem
//! mostrar a janela (autostart). `--version` sai antes de abrir janela.
//!
//! No Windows o build release e' um programa de janela: sem console junto
//! (antes abria um terminal, e fechar o terminal derrubava o app).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod anim;
mod autostart;
mod backend;
#[cfg(not(windows))]
mod backend_linux;
mod loop_;
// chaveiro do Linux; no Windows a fachada `pw` delega ao `winsecrets`
#[cfg(all(test, windows))]
mod e2e_windows;
mod fcreg;
mod pw;
mod quit;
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
use iced::widget::{button, checkbox, column, container, row, scrollable, space, text, tooltip};
use iced::window;
use iced::{
    border, Alignment, Background, Color, Element, Font, Length, Padding, Size, Subscription, Task,
    Vector,
};

use anim::Screen;
use state::{AppState, Message, WinAction};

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
            .style(|state, _| app_style(state.dark()))
            .subscription(subscription)
            .run();
    }
    // `daemon`: o app continua rodando sem janela (na bandeja). Fechar a
    // janela a FECHA de verdade e "Mostrar" abre outra: esconder nao funciona
    // no Wayland (o winit ignora o pedido e o X parecia nao fazer nada).
    iced::daemon(move || boot(hidden), update, view_window)
        .title(|_: &AppState, _id| autostart::APP_NAME.to_string())
        .theme(|state: &AppState, _id| Some(theme::iced_theme(state.dark())))
        .style(|state, _| app_style(state.dark()))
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
        // sem a barra do sistema: o app desenha a sua (logo, nome e
        // minimizar/maximizar/fechar), igual no Linux e no Windows
        decorations: false,
        transparent: ROUNDED,
        // icone da janela (barra de tarefas/Alt+Tab no Windows, X11 no Linux)
        icon: window::icon::from_rgba(include_bytes!("../assets/logo-64.rgba").to_vec(), 64, 64)
            .ok(),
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
        // o `update` encerra o processo assim que o logout terminar
        state.teardown();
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
        // o ✕ da barra propria = o pedido de fechar do sistema
        Message::Win(WinAction::Close) => state.window,
        _ => None,
    };
    #[cfg(windows)]
    let opened = match &message {
        Message::WindowOpened(id) => Some(*id),
        _ => None,
    };
    // barra de titulo propria: a acao vai direto para a janela (o arrastar
    // precisa sair enquanto o botao do mouse ainda esta' apertado)
    let win_task = match (&message, state.window) {
        (Message::Win(a), Some(id)) => match a {
            WinAction::Drag => Some(window::drag(id)),
            WinAction::Minimize => Some(window::minimize(id, true)),
            WinAction::ToggleMaximize => Some(window::toggle_maximize(id)),
            WinAction::Resize(d) => Some(window::drag_resize(id, *d)),
            WinAction::Close => None,
        },
        _ => None,
    };
    state.pump_once(message);
    state.sync_tray();
    // menu/dialogo/tela mudou? a animacao comeca agora
    state
        .anims
        .observe(state.menu_open, dialog_kind(state), screen_of(state));
    if !state.shots_queue.is_empty() {
        let evs: Vec<_> = std::mem::take(&mut state.shots_queue);
        return Task::batch(
            evs.into_iter()
                .map(|ev| shots::handle(state, ev))
                .collect::<Vec<_>>(),
        );
    }
    if let Some(t) = win_task {
        return t;
    }
    #[cfg(windows)]
    if let Some(id) = opened {
        return round_corners(id);
    }
    if let Some(id) = hide_on_close {
        // fechar = fechar a janela (o app segue na bandeja)
        if !state.quitting {
            return close_window(state, id);
        }
    }
    if state.quitting {
        // "Sair": o processo termina de verdade (antes so' o runtime do
        // iced, e no Windows o processo ficava vivo). Com sessao, espera o
        // logout (ate' 8 s) com a janela ja' fechada.
        if state.ready_to_exit() {
            quit::now();
        }
        if let Some(id) = state.window.take() {
            return window::close(id);
        }
        return Task::none();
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
    let frames = if state.anims.running() {
        window::frames().map(Message::Frame)
    } else {
        Subscription::none()
    };
    Subscription::batch([
        state.loop_.tick_subscription(),
        window::open_events().map(Message::WindowOpened),
        window::events().map(|(id, event)| Message::WindowEvent(id, event)),
        iced::system::theme_changes().map(Message::SystemTheme),
        frames,
    ])
}

/// Qual tela ocupa a janela (para a animacao de troca).
fn screen_of(state: &AppState) -> Screen {
    if state.editor.is_some() {
        Screen::Editor
    } else if state.settings.is_some() {
        Screen::Settings
    } else {
        Screen::Main
    }
}

/// Qual dialogo esta' por cima (prioridade: certificado > token >
/// excluir > sobre > atualizado).
fn dialog_kind(state: &AppState) -> Option<u8> {
    if state.cert.is_some() {
        Some(1)
    } else if state.token.is_some() {
        Some(2)
    } else if state.delete_confirm.is_some() {
        Some(3)
    } else if state.about_open {
        Some(4)
    } else if state.update_done.is_some() {
        Some(5)
    } else {
        None
    }
}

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

/// Cor da paleta do core (fonte unica: `theme.py` do Python).
fn pal(dark: bool, key: &str) -> Color {
    crate::theme::color(dark, key)
}

/// Largura dos rotulos dos formularios (os campos ficam alinhados).
const LABEL_W: f32 = 64.0;

/// Campo de texto no visual do app (Python: entry branco, borda cinza,
/// borda na cor da marca com foco; apagado quando desativado).
fn field<'a>(dark: bool, placeholder: &str, value: &str) -> iced::widget::TextInput<'a, Message> {
    use iced::widget::text_input::{Status, Style};
    iced::widget::text_input(placeholder, value)
        .padding(8)
        .style(move |_, status| {
            let focused = matches!(status, Status::Focused { .. });
            let hovered = matches!(status, Status::Hovered);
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
                border: border::rounded(8).width(1).color(if focused {
                    pal(dark, "brand")
                } else if hovered {
                    pal(dark, "muted")
                } else {
                    pal(dark, "input_border")
                }),
                icon: pal(dark, "muted"),
                placeholder: pal(dark, "faint"),
                value: pal(dark, if disabled { "faint" } else { "text" }),
                selection: pal(dark, "selection_text_bg"),
            }
        })
}

/// Linha "Rotulo  [campo]" dos formularios.
fn form_row<'a>(
    dark: bool,
    label: &'a str,
    input: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    row![
        text(label)
            .size(13)
            .color(pal(dark, "muted"))
            .width(Length::Fixed(LABEL_W)),
        input.into()
    ]
    .spacing(10)
    .align_y(Vertical::Center)
    .into()
}

/// Cartao com fundo da paleta (Python: classe `card`).
fn card<'a, M: 'a>(content: impl Into<Element<'a, M>>, dark: bool) -> Element<'a, M> {
    container(content)
        .padding(14)
        .width(Length::Fill)
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(pal(dark, "card"))),
            border: border::rounded(12).width(1).color(pal(dark, "border")),
            ..Default::default()
        })
        .into()
}

/// Cartao com titulo (telas de editor e configurações).
fn section<'a>(
    dark: bool,
    title: &'a str,
    content: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    card(
        column![text(title).size(15), content.into()].spacing(10),
        dark,
    )
}

/// Texto de ajuda (cinza, quebra linha).
fn hint<'a>(dark: bool, t: impl text::IntoFragment<'a>) -> Element<'a, Message> {
    text(t)
        .size(12)
        .color(pal(dark, "muted"))
        .width(Length::Fill)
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
    container(text(format!("●  {txt}")).size(12).color(fgc))
        .padding([4, 12])
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(bgc)),
            border: border::rounded(999),
            ..Default::default()
        })
        .into()
}

/// Aparencia dos botoes (todos com retorno ao passar o mouse e ao clicar).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Cor da marca ("Conectar", "Salvar", "Enviar").
    Primary,
    /// Cinza com borda ("Cancelar", "+ Nova", "Editar").
    Neutral,
    /// Neutro com texto vermelho ("Excluir").
    Danger,
    /// Vermelho cheio (confirmar exclusao).
    DangerSolid,
    /// Sem fundo ate' passar o mouse (itens do menu, ☰, ↑ ↓ ✕).
    Ghost,
    /// "Desconectar" (classe `stop` do Python).
    Stop,
    /// Opcao marcada de um grupo (tema escolhido).
    Selected,
}

/// Mistura duas cores (`t` = 0 → `a`, 1 → `b`).
fn mix(a: Color, b: Color, t: f32) -> Color {
    Color {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}

fn button_style(dark: bool, kind: Kind, status: button::Status) -> button::Style {
    use button::Status as S;
    let hovered = matches!(status, S::Hovered);
    let pressed = matches!(status, S::Pressed);
    let disabled = matches!(status, S::Disabled);
    let line = pal(dark, "border");
    let (mut bg, fg, mut edge) = match kind {
        Kind::Primary | Kind::Selected => (
            if hovered || pressed {
                pal(dark, "brand_hover")
            } else {
                pal(dark, "brand")
            },
            Color::WHITE,
            Color::TRANSPARENT,
        ),
        Kind::Stop => (
            if hovered || pressed {
                pal(dark, "stop_hover")
            } else {
                pal(dark, "stop_bg")
            },
            Color::WHITE,
            Color::TRANSPARENT,
        ),
        Kind::DangerSolid => (
            if hovered || pressed {
                mix(pal(dark, "error"), Color::BLACK, 0.15)
            } else {
                pal(dark, "error")
            },
            Color::WHITE,
            Color::TRANSPARENT,
        ),
        Kind::Neutral => (
            if hovered || pressed {
                pal(dark, "hover")
            } else {
                pal(dark, "card")
            },
            pal(dark, "text"),
            line,
        ),
        Kind::Danger => (
            if hovered || pressed {
                pal(dark, "danger_bg")
            } else {
                pal(dark, "card")
            },
            pal(dark, "danger_fg"),
            if hovered || pressed {
                pal(dark, "danger_border")
            } else {
                line
            },
        ),
        Kind::Ghost => (
            if hovered || pressed {
                pal(dark, "hover")
            } else {
                Color::TRANSPARENT
            },
            pal(dark, "text"),
            Color::TRANSPARENT,
        ),
    };
    if pressed {
        // um tom a mais no clique (retorno imediato)
        bg = mix(bg, pal(dark, "text"), 0.06);
    }
    let fg = if disabled {
        bg = if kind == Kind::Ghost {
            Color::TRANSPARENT
        } else {
            pal(dark, "card")
        };
        edge = if kind == Kind::Ghost {
            Color::TRANSPARENT
        } else {
            line
        };
        pal(dark, "faint")
    } else {
        fg
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: border::rounded(8).width(1).color(edge),
        shadow: iced::Shadow::default(),
        snap: true,
    }
}

/// Botao de texto. Sem `msg` = desativado.
fn btn<'a>(dark: bool, kind: Kind, label: &'a str, msg: Option<Message>) -> Element<'a, Message> {
    button(text(label).size(13))
        .padding([6, 14])
        .on_press_maybe(msg)
        .style(move |_, st| button_style(dark, kind, st))
        .into()
}

/// Dica ao passar o mouse, no visual do app.
fn tip<'a>(
    dark: bool,
    content: impl Into<Element<'a, Message>>,
    label: &'a str,
    pos: tooltip::Position,
) -> Element<'a, Message> {
    tooltip(
        content,
        container(text(label).size(12).color(pal(dark, "tooltip_fg")))
            .padding([4, 8])
            .style(move |_| iced::widget::container::Style {
                background: Some(Background::Color(pal(dark, "tooltip_bg"))),
                border: border::rounded(6),
                ..Default::default()
            }),
        pos,
    )
    .gap(4)
    .into()
}

/// Botao pequeno com dica (cabecalho do cartao "Conexões").
fn tiny_button<'a>(
    dark: bool,
    label: &'a str,
    kind: Kind,
    hint_text: &'a str,
    msg: Option<Message>,
) -> Element<'a, Message> {
    let b = button(text(label).size(13))
        .padding([5, 12])
        .on_press_maybe(msg)
        .style(move |_, st| button_style(dark, kind, st));
    tip(dark, b, hint_text, tooltip::Position::Bottom)
}

/// Botao de icone (↑ ↓ ✕ ☰) com dica. Sem `msg` = desativado.
fn icon_button<'a>(
    dark: bool,
    glyph: &'a str,
    hint_text: &'a str,
    msg: Option<Message>,
) -> Element<'a, Message> {
    let b = button(
        container(text(glyph).size(15))
            .width(Length::Fixed(18.0))
            .align_x(Alignment::Center),
    )
    .padding([4, 7])
    .on_press_maybe(msg)
    .style(move |_, st| button_style(dark, Kind::Ghost, st));
    tip(dark, b, hint_text, tooltip::Position::Bottom)
}

/// Botao principal: "Conectar" (marca) ou "Desconectar" (cinza, classe `stop`).
fn main_button(state: &AppState, dark: bool) -> Element<'_, Message> {
    let (label, kind) = if state.session.is_some() {
        ("Desconectar", Kind::Stop)
    } else {
        ("Conectar", Kind::Primary)
    };
    button(
        container(text(label).size(15))
            .width(Length::Fill)
            .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(11)
    .on_press(Message::ConnectClicked)
    .style(move |_, st| button_style(dark, kind, st))
    .into()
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
        let tags = state.profile_tags(&name);
        if tags.is_empty() {
            word.to_string()
        } else {
            format!("{word} · {tags}")
        }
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

    // Python: barra de 4 px na cor da marca a esquerda da linha selecionada
    let brand = pal(dark, "brand");
    let bar = container(space::Space::new())
        .width(4)
        .height(28)
        .style(move |_| iced::widget::container::Style {
            background: selected.then_some(Background::Color(brand)),
            border: border::rounded(2),
            ..Default::default()
        });
    let content = row![
        bar,
        // sem tags, so' o nome (centrado na linha)
        if sub.is_empty() {
            column![text(name.clone()).size(15)]
        } else {
            column![
                text(name.clone()).size(15),
                text(sub).size(12).color(pal(dark, "muted"))
            ]
        }
        .spacing(2)
        .width(Length::Fill),
        dot
    ]
    .spacing(10)
    .align_y(Vertical::Center);

    // Python: com sessao ativa a lista e insensivel
    let msg = state
        .session
        .is_none()
        .then(|| Message::ProfileSelected(name.to_string()));
    button(content)
        .width(Length::Fill)
        .padding([7, 10])
        .on_press_maybe(msg)
        .style(move |_, st| {
            use button::Status as S;
            let hover = matches!(st, S::Hovered | S::Pressed);
            let (bg, line) = if selected {
                (pal(dark, "selected_bg"), pal(dark, "selected_border"))
            } else if hover {
                (pal(dark, "hover"), pal(dark, "border"))
            } else {
                (pal(dark, "card"), pal(dark, "border"))
            };
            button::Style {
                background: Some(Background::Color(bg)),
                text_color: pal(dark, "text"),
                border: border::rounded(9).width(1).color(line),
                shadow: iced::Shadow::default(),
                snap: true,
            }
        })
        .into()
}

/// Linha "Cancelar  Salvar" alinhada a direita.
fn actions<'a>(buttons: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    let mut r = row![space::horizontal()].spacing(8);
    for b in buttons {
        r = r.push(b);
    }
    r.into()
}

/// Tela inteira (editor/configurações): conteudo com rolagem, botoes
/// fixos no rodape e o deslize de entrada.
fn screen<'a>(
    state: &'a AppState,
    content: Element<'a, Message>,
    footer: Element<'a, Message>,
) -> Element<'a, Message> {
    let dark = state.dark();
    let off = state.anims.screen_offset();
    let body = scrollable(container(content).padding(Padding {
        top: 14.0,
        right: 18.0,
        bottom: 18.0,
        left: 18.0,
    }))
    // barra fina por cima, na margem da direita (nao empurra os cartoes)
    .direction(iced::widget::scrollable::Direction::Vertical(
        iced::widget::scrollable::Scrollbar::new()
            .width(6)
            .scroller_width(6)
            .margin(5),
    ))
    .height(Length::Fill);
    let bar = container(footer)
        .width(Length::Fill)
        .padding([10, 18])
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(pal(dark, "card"))),
            border: border::width(1).color(pal(dark, "border")),
            ..Default::default()
        });
    iced::widget::float(column![body, bar])
        .translate(move |_, _| Vector::new(off, 0.0))
        .into()
}

/// Editor de conexao (Python `_edit_profile`): tela propria com nome,
/// usuário e senha + os endereços (principal e reservas) com ↑/↓/✕.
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

    let card1 = section(
        dark,
        "Conexão",
        column![
            form_row(
                dark,
                "Nome",
                field(dark, "ex.: Prefeitura de Exemplo", &e.name)
                    .on_input(Message::EditorName)
                    .width(Length::Fill)
            ),
            form_row(
                dark,
                "Usuário",
                field(dark, "usuário da VPN", &e.user)
                    .on_input(Message::EditorUser)
                    .width(Length::Fill)
            ),
            form_row(
                dark,
                "Senha",
                field(dark, "em branco: perguntar ao conectar", &e.pw)
                    .secure(true)
                    .on_input(Message::EditorPw)
                    .width(Length::Fill)
            ),
        ]
        .spacing(10),
    );

    // endereços: rotulo + ↑ ↓ ✕ numa linha, o campo inteiro na de baixo
    // (assim o exemplo do campo cabe mesmo com a janela estreita)
    let mut addr: Vec<Element<'a, Message>> = Vec::new();
    for (i, r) in e.rows.iter().enumerate() {
        let badge = if i == 0 {
            "Principal".to_string()
        } else {
            format!("Reserva {i}")
        };
        addr.push(
            column![
                row![
                    text(badge)
                        .size(12)
                        .color(pal(dark, if i == 0 { "text" } else { "muted" })),
                    space::horizontal(),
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
                        "Remover este endereço",
                        Some(Message::EditorRowRemove(i))
                    ),
                ]
                .spacing(2)
                .align_y(Vertical::Center),
                row![
                    field(dark, "vpn.cliente.com.br", &r.host)
                        .on_input(move |t| Message::EditorRowHost(i, t))
                        .on_submit(Message::EditorRowEnter(i))
                        .width(Length::Fill),
                    text(":").size(14).color(pal(dark, "muted")),
                    field(dark, "porta", &r.port)
                        .on_input(move |t| Message::EditorRowPort(i, t))
                        .width(Length::Fixed(76.0)),
                ]
                .spacing(6)
                .align_y(Vertical::Center),
            ]
            .spacing(4)
            .into(),
        );
    }
    let card2 = section(
        dark,
        "Endereços",
        column![
            hint(
                dark,
                "Nome ou IP do FortiGate. O app tenta um endereço por vez, de \
                 cima para baixo, e usa o primeiro que responder. A senha só é \
                 enviada ao endereço que respondeu."
            ),
            column(addr).spacing(12),
            row![btn(
                dark,
                Kind::Neutral,
                "+ Adicionar endereço de reserva",
                (e.rows.len() < 10).then_some(Message::EditorRowAdd)
            )],
            checkbox(e.persist)
                .label("Conexão persistente")
                .text_size(14)
                .on_toggle(Message::EditorPersist),
        ]
        .spacing(12),
    );

    let mut col = column![text(title).size(19), card1, card2].spacing(14);
    if let Some(err) = &e.error {
        col = col.push(
            text(err)
                .size(13)
                .color(pal(dark, "danger_fg"))
                .width(Length::Fill),
        );
    }
    let footer = actions(vec![
        btn(dark, Kind::Neutral, "Cancelar", Some(Message::EditorCancel)),
        btn(dark, Kind::Primary, "Salvar", Some(Message::EditorSave)),
    ]);
    screen(state, col.into(), footer)
}

/// Tela "Configurações": aparência, comportamento, padrões das conexões
/// novas, certificados e depuração. Tudo vale so' no "Salvar".
fn settings_view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let s = state
        .settings
        .as_ref()
        .expect("a view so' e montada com as configurações abertas");

    // tema: tres botoes lado a lado, o escolhido na cor da marca
    let mut themes = row![].spacing(6);
    for (key, label) in [
        ("system", "Sistema"),
        ("light", "Claro"),
        ("dark", "Escuro"),
    ] {
        let kind = if s.theme == key {
            Kind::Selected
        } else {
            Kind::Neutral
        };
        themes = themes.push(
            button(
                container(text(label).size(13))
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([7, 10])
            .on_press(Message::SettingsTheme(key.to_string()))
            .style(move |_, st| button_style(dark, kind, st)),
        );
    }

    let look = section(dark, "Aparência", themes);

    let behavior = section(
        dark,
        "Comportamento",
        column![
            checkbox(s.autostart)
                .label("Iniciar com o sistema")
                .text_size(14)
                .on_toggle(Message::SettingsAutostart),
            checkbox(s.hide_on_connect)
                .label("Esconder a janela ao conectar")
                .text_size(14)
                .on_toggle(Message::SettingsHideOnConnect),
            checkbox(s.check_updates)
                .label("Verificar atualizações automaticamente")
                .text_size(14)
                .on_toggle(Message::SettingsCheckUpdates),
        ]
        .spacing(10),
    );

    let pw_input = if state.keyring {
        field(dark, "em branco: nenhuma", &s.pw)
            .secure(true)
            .on_input(Message::SettingsPw)
            .width(Length::Fill)
    } else {
        field(dark, "chaveiro indisponível", "")
            .secure(true)
            .width(Length::Fill)
    };
    let defaults = section(
        dark,
        "Novas conexões",
        column![
            hint(
                dark,
                "Já vêm preenchidos ao criar uma conexão; dá para mudar em \
                 cada uma."
            ),
            form_row(
                dark,
                "Usuário",
                field(dark, "em branco: nenhum", &s.user)
                    .on_input(Message::SettingsUser)
                    .width(Length::Fill)
            ),
            form_row(dark, "Senha", pw_input),
            form_row(
                dark,
                "Porta",
                field(dark, "443", &s.port)
                    .on_input(Message::SettingsPort)
                    .width(Length::Fixed(96.0))
            ),
        ]
        .spacing(10),
    );

    let security = section(
        dark,
        "Certificados",
        column![
            checkbox(s.cert_auto)
                .label("Aceitar certificado automaticamente")
                .text_size(14)
                .on_toggle(Message::SettingsCertAuto),
            hint(
                dark,
                "O certificado de cada endereço é guardado na primeira \
                 conexão. Ligado, quando ele mudar (renovação do FortiGate) o \
                 app aceita o novo e registra no log. Desligado, o app \
                 pergunta antes de conectar — mais seguro, porque uma troca \
                 também pode ser interceptação."
            ),
        ]
        .spacing(8),
    );

    let debug = section(
        dark,
        "Depuração",
        column![
            checkbox(s.show_log)
                .label("Mostrar logs da conexão")
                .text_size(14)
                .on_toggle(Message::SettingsShowLog),
            hint(
                dark,
                "Para suporte: mostra “Detalhes da conexão” na tela \
                 principal (recolhido)."
            ),
        ]
        .spacing(8),
    );

    let mut col = column![
        text("Configurações").size(19),
        look,
        behavior,
        defaults,
        security,
        debug
    ]
    .spacing(14);
    if let Some(err) = &s.error {
        col = col.push(
            text(err)
                .size(13)
                .color(pal(dark, "danger_fg"))
                .width(Length::Fill),
        );
    }
    let footer = actions(vec![
        btn(
            dark,
            Kind::Neutral,
            "Cancelar",
            Some(Message::SettingsCancel),
        ),
        btn(dark, Kind::Primary, "Salvar", Some(Message::SettingsSave)),
    ]);
    screen(state, col.into(), footer)
}

/// Janela principal, na mesma ordem do Python (`_build_ui`):
/// cabecalho (titulo + selo), cartao "Conexões" (busca + lista de duas
/// linhas), cartao de acesso (usuario/senha/opcoes/botao/status) e o log
/// (so' com a depuracao ligada). Editor e Configurações sao telas
/// proprias; menu e dialogos ficam por cima, animados.
fn view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let max = state.maximized;
    // cantos de cima arredondados (Linux: a janela e' transparente e o
    // fundo e' desenhado aqui; Windows 11: o proprio sistema arredonda)
    let r = if max || !ROUNDED { 0.0 } else { CORNER };
    let app = container(column![title_bar(state), body(state)])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_| iced::widget::container::Style {
            background: Some(Background::Color(pal(dark, "bg"))),
            // contorno fino da janela (sem a moldura do sistema)
            border: iced::Border {
                color: pal(dark, "border"),
                width: if max { 0.0 } else { 1.0 },
                radius: iced::border::Radius {
                    top_left: r,
                    top_right: r,
                    bottom_right: 0.0,
                    bottom_left: 0.0,
                },
            },
            ..Default::default()
        });
    if max {
        return app.into();
    }
    // bordas invisiveis para redimensionar (sem moldura do sistema)
    let mut layers: Vec<Element<'a, Message>> = vec![app.into()];
    layers.extend(resize_edges());
    iced::widget::Stack::with_children(layers)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Cabecalho proprio (no lugar da barra do sistema), em duas linhas:
/// logo + nome | minimizar/maximizar/fechar redondos; embaixo, o status
/// da conexao | ☰. O cabecalho todo arrasta a janela e o duplo clique
/// maximiza (os botoes pegam o clique antes).
fn title_bar<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let maximize_tip = if state.maximized {
        "Restaurar"
    } else {
        "Maximizar"
    };
    let menu = button(
        container(text("☰").size(15))
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center),
    )
    .width(Length::Fixed(34.0))
    .height(Length::Fixed(30.0))
    .padding(0)
    .on_press(Message::MenuToggled)
    .style(move |_, st| {
        use button::Status as S;
        let hot = matches!(st, S::Hovered | S::Pressed);
        button::Style {
            background: Some(Background::Color(bar_button_bg(dark, hot))),
            text_color: pal(dark, "text"),
            border: border::rounded(8),
            shadow: iced::Shadow::default(),
            snap: true,
        }
    });
    let controls = row![
        win_button(dark, WinGlyph::Minimize, "Minimizar", WinAction::Minimize),
        win_button(
            dark,
            if state.maximized {
                WinGlyph::Restore
            } else {
                WinGlyph::Maximize
            },
            maximize_tip,
            WinAction::ToggleMaximize
        ),
        win_button(dark, WinGlyph::Close, "Fechar", WinAction::Close),
    ]
    .spacing(WIN_GAP)
    .align_y(Vertical::Center);
    // o nome encolhe (corta) antes de empurrar os botoes para fora
    let top = row![
        iced::widget::image(logo()).width(26).height(26),
        container(
            text(autostart::APP_NAME)
                .size(19)
                .wrapping(text::Wrapping::None)
        )
        .width(Length::Fill)
        .clip(true),
        controls,
    ]
    .spacing(10)
    .align_y(Vertical::Center);
    let second = row![
        pill(state),
        space::horizontal(),
        tip(dark, menu, "Menu", tooltip::Position::Bottom),
    ]
    .align_y(Vertical::Center);
    iced::widget::mouse_area(
        container(column![top, second].spacing(8))
            .padding(Padding {
                top: 12.0,
                right: BAR_PAD,
                bottom: 2.0,
                left: BAR_PAD,
            })
            .width(Length::Fill),
    )
    .on_press(Message::Win(WinAction::Drag))
    .on_double_click(Message::Win(WinAction::ToggleMaximize))
    .into()
}

/// Medidas do cabecalho (o menu suspenso se alinha ao botao ☰).
const BAR_PAD: f32 = 16.0;
const WIN_BTN: f32 = 26.0;
const WIN_GAP: f32 = 8.0;
/// Distancia da borda direita da janela ate' a direita do botao ☰.
const MENU_RIGHT: f32 = BAR_PAD;
/// Raio dos cantos de cima da janela (fora de maximizada).
const CORNER: f32 = 12.0;

/// Linux: janela transparente, o app desenha o fundo com os cantos de cima
/// arredondados. Windows: janela opaca, quem arredonda e' o Windows 11
/// (`round_corners`; a transparencia la' depende do driver de video).
const ROUNDED: bool = cfg!(not(windows));

/// Fundo da janela: transparente onde o app desenha os cantos.
fn app_style(dark: bool) -> iced::theme::Style {
    let mut s = theme::iced_style(dark);
    if ROUNDED {
        s.background_color = Color::TRANSPARENT;
    }
    s
}

/// Windows 11: pede ao DWM os cantos arredondados da janela (sem a
/// moldura do sistema ela viria quadrada). No Windows 10 nao faz nada.
#[cfg(windows)]
fn round_corners(id: window::Id) -> Task<Message> {
    window::run(id, |w| {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use windows_sys::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
        };
        let Ok(h) = w.window_handle() else {
            return;
        };
        if let RawWindowHandle::Win32(h) = h.as_raw() {
            let pref: i32 = DWMWCP_ROUND;
            // SAFETY: HWND valido enquanto a janela existe (estamos no
            // callback dela); o atributo e' um i32 lido na hora
            unsafe {
                DwmSetWindowAttribute(
                    h.hwnd.get() as *mut core::ffi::c_void,
                    DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                    (&pref as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    })
    .discard()
}

/// Fundo dos botoes da barra: um tom acima do fundo da janela (visivel no
/// claro e no escuro); `hot` = passando o mouse.
fn bar_button_bg(dark: bool, hot: bool) -> Color {
    mix(
        pal(dark, "bg"),
        pal(dark, "text"),
        match (dark, hot) {
            (true, false) => 0.10,
            (true, true) => 0.18,
            (false, false) => 0.07,
            (false, true) => 0.14,
        },
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WinGlyph {
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// Desenho dos botoes da janela com linhas (nitidos em qualquer fonte).
fn win_glyph<'a>(ink: Color, bg: Color, g: WinGlyph) -> Element<'a, Message> {
    let boxed = move |size: f32, fill: Option<Color>| {
        container(space::Space::new())
            .width(size)
            .height(size)
            .style(move |_| iced::widget::container::Style {
                background: fill.map(Background::Color),
                border: border::width(1).color(ink),
                ..Default::default()
            })
    };
    match g {
        WinGlyph::Minimize => container(space::Space::new())
            .width(8)
            .height(1)
            .style(move |_| iced::widget::container::Style {
                background: Some(Background::Color(ink)),
                ..Default::default()
            })
            .into(),
        WinGlyph::Maximize => boxed(8.0, None).into(),
        // dois quadrados: o de tras aparece por cima e a direita
        WinGlyph::Restore => iced::widget::Stack::with_children([
            container(boxed(6.0, None))
                .padding(Padding {
                    top: 0.0,
                    right: 0.0,
                    bottom: 2.0,
                    left: 2.0,
                })
                .into(),
            container(boxed(6.0, Some(bg)))
                .padding(Padding {
                    top: 2.0,
                    right: 2.0,
                    bottom: 0.0,
                    left: 0.0,
                })
                .into(),
        ])
        .width(8)
        .height(8)
        .into(),
        // sem cor propria: herda a do botao (branco no hover vermelho)
        WinGlyph::Close => text("✕").size(11).into(),
    }
}

/// Botao redondo da janela (estilo GNOME/Adwaita); o ✕ fica vermelho ao
/// passar o mouse.
fn win_button<'a>(
    dark: bool,
    g: WinGlyph,
    hint_text: &'a str,
    action: WinAction,
) -> Element<'a, Message> {
    let close = g == WinGlyph::Close;
    let ink = pal(dark, "text");
    let bg = bar_button_bg(dark, false);
    let b = button(
        container(win_glyph(ink, bg, g))
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center),
    )
    .width(Length::Fixed(WIN_BTN))
    .height(Length::Fixed(WIN_BTN))
    .padding(0)
    .on_press(Message::Win(action))
    .style(move |_, st| {
        use button::Status as S;
        let hot = matches!(st, S::Hovered | S::Pressed);
        let fill = if hot && close {
            Color::from_rgb8(0xC4, 0x2B, 0x1C)
        } else {
            bar_button_bg(dark, hot)
        };
        button::Style {
            background: Some(Background::Color(fill)),
            text_color: if hot && close { Color::WHITE } else { ink },
            border: border::rounded(999),
            shadow: iced::Shadow::default(),
            snap: true,
        }
    });
    tip(dark, b, hint_text, tooltip::Position::Bottom)
}

/// Faixas invisiveis nas bordas e cantos: arrastar redimensiona.
fn resize_edges<'a>() -> Vec<Element<'a, Message>> {
    use iced::mouse::Interaction as I;
    use iced::window::Direction as D;
    const E: f32 = 5.0;
    const C: f32 = 10.0;
    let strip = |d: D, w: Length, h: Length, ax: Alignment, ay: Alignment, cur: I| {
        container(
            iced::widget::mouse_area(container(space::Space::new()).width(w).height(h))
                .on_press(Message::Win(WinAction::Resize(d)))
                .interaction(cur),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(ax)
        .align_y(ay)
        .into()
    };
    let (f, e, c) = (Length::Fill, Length::Fixed(E), Length::Fixed(C));
    let (st, en, ce) = (Alignment::Start, Alignment::End, Alignment::Center);
    vec![
        strip(D::North, f, e, ce, st, I::ResizingVertically),
        strip(D::South, f, e, ce, en, I::ResizingVertically),
        strip(D::West, e, f, st, ce, I::ResizingHorizontally),
        strip(D::East, e, f, en, ce, I::ResizingHorizontally),
        strip(D::NorthWest, c, c, st, st, I::ResizingDiagonallyDown),
        strip(D::SouthEast, c, c, en, en, I::ResizingDiagonallyDown),
        strip(D::NorthEast, c, c, en, st, I::ResizingDiagonallyUp),
        strip(D::SouthWest, c, c, st, en, I::ResizingDiagonallyUp),
    ]
}

/// Conteudo abaixo da barra de titulo: a tela atual + menu e dialogos.
fn body<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let base: Element<'a, Message> = match screen_of(state) {
        Screen::Editor => editor_view(state),
        Screen::Settings => settings_view(state),
        Screen::Main => main_view(state),
    };
    let mut layers = vec![base];

    // menu ☰ suspenso: desce do botao (e sobe ao fechar); clicar fora fecha
    if state.anims.menu_visible(state.menu_open) {
        if state.menu_open {
            layers.push(
                iced::widget::mouse_area(
                    container(space::Space::new())
                        .width(Length::Fill)
                        .height(Length::Fill),
                )
                .on_press(Message::MenuToggled)
                .into(),
            );
        }
        let p = state.anims.menu_progress();
        layers.push(
            container(iced::widget::opaque(
                container(menu_column(state))
                    .padding(6)
                    .width(Length::Fixed(260.0))
                    .max_height(4.0 + p * 300.0)
                    .clip(true)
                    .style(move |_| iced::widget::container::Style {
                        background: Some(Background::Color(pal(dark, "card"))),
                        border: border::rounded(10).width(1).color(pal(dark, "border")),
                        shadow: iced::Shadow {
                            color: Color::from_rgba(0.0, 0.0, 0.0, 0.22 * p),
                            offset: Vector::new(0.0, 6.0),
                            blur_radius: 18.0,
                        },
                        ..Default::default()
                    }),
            ))
            .width(Length::Fill)
            .align_x(Alignment::End)
            .padding(Padding {
                top: 2.0,
                right: MENU_RIGHT,
                bottom: 0.0,
                left: 0.0,
            })
            .into(),
        );
    }

    // dialogos por cima, com o fundo escurecendo e o cartao subindo
    // (mesma prioridade do `dialog_kind`)
    let dialog: Option<Element<'a, Message>> = if let Some(c) = &state.cert {
        Some(cert_dialog(state, c))
    } else if let Some(s) = &state.token {
        Some(token_dialog(state, s))
    } else if let Some(name) = &state.delete_confirm {
        Some(delete_dialog(state, name))
    } else if state.about_open {
        Some(about_dialog(state))
    } else {
        state
            .update_done
            .as_deref()
            .map(|v| update_done_dialog(state, v))
    };
    if let Some(d) = dialog {
        let p = state.anims.dialog_progress();
        layers.push(iced::widget::opaque(
            container(space::Space::new())
                .width(Length::Fill)
                .height(Length::Fill)
                .style(move |_| iced::widget::container::Style {
                    background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.45 * p))),
                    ..Default::default()
                }),
        ));
        let lift = (1.0 - p) * 18.0;
        let card_el = container(container(d).padding(18).max_width(400).style(move |_| {
            iced::widget::container::Style {
                background: Some(Background::Color(pal(dark, "card"))),
                border: border::rounded(14).width(1).color(pal(dark, "border")),
                shadow: iced::Shadow {
                    color: Color::from_rgba(0.0, 0.0, 0.0, 0.3 * p),
                    offset: Vector::new(0.0, 8.0),
                    blur_radius: 28.0,
                },
                ..Default::default()
            }
        }))
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(24)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center);
        layers.push(
            iced::widget::float(card_el)
                .translate(move |_, _| Vector::new(0.0, lift))
                .into(),
        );
    }
    iced::widget::Stack::with_children(layers)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Tela principal (lista + acesso + log de depuracao).
fn main_view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let busy = state.session.is_some();
    let mut items: Vec<Element<'a, Message>> = Vec::new();

    // aviso de atualizacao (Python `update_bar`): logo apos o cabecalho.
    // "Depois" so' esconde; o "Atualizar" desabilita durante o download
    if let Some(info) = state.update_info.as_ref() {
        if !state.update_bar_hidden {
            items.push(card(
                row![
                    text(format!(
                        "Nova versão {} disponível (você tem a {}).",
                        info.version,
                        verkomvpn_core::VERSION
                    ))
                    .size(13)
                    .width(Length::Fill),
                    btn(
                        dark,
                        Kind::Primary,
                        "Atualizar",
                        (!state.update_running).then_some(Message::UpdateStart)
                    ),
                    btn(dark, Kind::Neutral, "Depois", Some(Message::UpdateLater)),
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
    let mut conns = column![row![
        text("Conexões").size(16),
        space::horizontal(),
        tiny_button(
            dark,
            "+ Nova",
            Kind::Neutral,
            "Nova conexão",
            (!busy).then_some(Message::EditorNew)
        ),
        tiny_button(
            dark,
            "Editar",
            Kind::Neutral,
            "Editar a conexão selecionada",
            (!busy).then_some(Message::EditorEdit)
        ),
        tiny_button(
            dark,
            "Excluir",
            Kind::Danger,
            "Excluir a conexão selecionada",
            (!busy).then_some(Message::EditorDelete)
        ),
    ]
    .spacing(6)
    .align_y(Vertical::Center)]
    .spacing(12);
    if names.is_empty() && state.search.is_empty() {
        conns = conns.push(
            container(
                text(
                    "Nenhuma conexão ainda.\nClique em + Nova ou importe o \
                     backup do FortiClient (menu ☰).",
                )
                .size(13)
                .color(pal(dark, "muted"))
                .align_x(Alignment::Center),
            )
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .padding([18, 0]),
        );
    } else {
        let search = (!busy).then_some(Message::SearchChanged as fn(String) -> Message);
        conns = conns.push(
            field(dark, "Buscar cliente…", &state.search)
                .on_input_maybe(search)
                .width(Length::Fill),
        );
        let list: Vec<Element<'a, Message>> = names
            .iter()
            .map(|n| profile_row(state, n.clone()))
            .collect();
        let list: Element<'a, Message> = if list.is_empty() {
            hint(dark, "Nenhuma conexão com esse nome.")
        } else {
            column(list).spacing(6).into()
        };
        // barra de rolagem fina por cima (a lista fica alinhada com a busca)
        conns = conns.push(
            scrollable(list)
                .direction(iced::widget::scrollable::Direction::Vertical(
                    iced::widget::scrollable::Scrollbar::new()
                        .width(4)
                        .scroller_width(4),
                ))
                .height(Length::Fill),
        );
    }
    items.push(container(card(conns, dark)).height(Length::Fill).into());

    // cartao: acesso (Python: usuario/senha + opcoes + botao + status)
    let user = (!busy).then_some(Message::UserField as fn(String) -> Message);
    let pw = (!busy).then_some(Message::PwField as fn(String) -> Message);
    let pw_submit = (!busy).then_some(Message::ConnectClicked);
    let remember =
        (state.keyring && !busy).then_some(Message::RememberToggled as fn(bool) -> Message);
    let persist = (!busy).then_some(Message::PersistToggled as fn(bool) -> Message);
    items.push(card(
        column![
            form_row(
                dark,
                "Usuário",
                field(dark, "usuário da VPN", &state.user_field)
                    .on_input_maybe(user)
                    .width(Length::Fill)
            ),
            form_row(
                dark,
                "Senha",
                field(dark, "senha", &state.pw_field)
                    .secure(true)
                    .on_input_maybe(pw)
                    .on_submit_maybe(pw_submit)
                    .width(Length::Fill)
            ),
            row![
                checkbox(state.remember)
                    .label("Salvar senha")
                    .text_size(14)
                    .on_toggle_maybe(remember),
                checkbox(state.persist)
                    .label("Conexão persistente")
                    .text_size(14)
                    .on_toggle_maybe(persist),
            ]
            .spacing(18),
            main_button(state, dark),
            text(&state.status).size(13).width(Length::Fill),
        ]
        .spacing(12),
        dark,
    ));

    // log da conexao: so com "Mostrar logs" ligado nas Configurações, e
    // mesmo assim recolhido (abre com um clique). Ferramenta de suporte.
    if state.show_log() {
        let arrow = if state.log_open { "▾" } else { "▸" };
        items.push(
            button(text(format!("{arrow}  Detalhes da conexão (log)")).size(13))
                .padding([4, 8])
                .on_press(Message::LogToggled)
                .style(move |_, st| {
                    let mut s = button_style(dark, Kind::Ghost, st);
                    s.text_color = pal(dark, "muted");
                    s
                })
                .into(),
        );
    }
    if state.show_log() && state.log_open {
        let lines: Vec<Element<'a, Message>> = state
            .log
            .iter()
            .rev()
            .take(200)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|l| text(l).size(12).font(Font::MONOSPACE).into())
            .collect();
        let bgc = pal(dark, "log_bg");
        // ancora no fim: como um terminal, mostra as ultimas linhas
        items.push(
            scrollable(
                container(column(lines).spacing(2).padding(10))
                    .width(Length::Fill)
                    .style(move |_| iced::widget::container::Style {
                        background: Some(Background::Color(bgc)),
                        border: border::rounded(10),
                        ..Default::default()
                    }),
            )
            .height(160)
            .direction(iced::widget::scrollable::Direction::Vertical(
                iced::widget::scrollable::Scrollbar::new()
                    .anchor(iced::widget::scrollable::Anchor::End),
            ))
            .into(),
        );
    }

    let body = container(column(items).spacing(14).padding(Padding {
        top: 10.0,
        right: 16.0,
        bottom: 14.0,
        left: 16.0,
    }))
    .width(Length::Fill)
    .height(Length::Fill);
    let off = state.anims.screen_offset();
    iced::widget::float(body)
        .translate(move |_, _| Vector::new(off, 0.0))
        .into()
}

/// Campo do token (recebe o foco quando a caixa abre).
pub const TOKEN_FIELD: &str = "token";

/// Certificado mudou (regra 3) — "Cancelar" e o padrao (Python).
fn cert_dialog<'a>(state: &'a AppState, c: &'a state::CertPrompt) -> Element<'a, Message> {
    let dark = state.dark();
    column![
        text("O certificado mudou").size(17),
        text(c.key.clone()).size(13).color(pal(dark, "muted")),
        hint(
            dark,
            "Isso acontece quando o certificado do FortiGate é renovado, mas \
             também pode indicar interceptação. Confirme com quem administra \
             o FortiGate antes de confiar."
        ),
        text(format!("Anterior: {}\nAtual:     {}", c.old, c.new))
            .size(11)
            .font(Font::MONOSPACE)
            .color(pal(dark, "muted"))
            .width(Length::Fill),
        space::Space::new().height(2),
        actions(vec![
            btn(
                dark,
                Kind::Neutral,
                "Cancelar",
                Some(Message::CertAnswer(false))
            ),
            btn(
                dark,
                Kind::Primary,
                "Confiar e conectar",
                Some(Message::CertAnswer(true))
            ),
        ]),
    ]
    .spacing(10)
    .into()
}

/// "Insira o token" (regra 4) — Enter envia, "Cancelar" encerra na hora.
fn token_dialog<'a>(
    state: &'a AppState,
    s: &'a std::sync::Arc<verkomvpn_core::session::Session>,
) -> Element<'a, Message> {
    let dark = state.dark();
    column![
        text("Insira o token").size(17),
        text(s.name().to_string())
            .size(13)
            .color(pal(dark, "muted")),
        space::Space::new().height(2),
        field(dark, "código", &state.token_field)
            .id(TOKEN_FIELD)
            .on_input(Message::TokenChanged)
            .on_submit(Message::TokenSend),
        space::Space::new().height(4),
        actions(vec![
            btn(dark, Kind::Neutral, "Cancelar", Some(Message::TokenCancel)),
            btn(dark, Kind::Primary, "Enviar", Some(Message::TokenSend)),
        ]),
    ]
    .spacing(10)
    .into()
}

/// Exclusao (Python `AlertDialog`): "Excluir a conexão “X”?" — Cancelar
/// primeiro (padrao do Python).
fn delete_dialog<'a>(state: &'a AppState, name: &'a str) -> Element<'a, Message> {
    let dark = state.dark();
    column![
        text(format!("Excluir a conexão “{name}”?"))
            .size(17)
            .width(Length::Fill),
        hint(dark, "A senha guardada dela também é apagada."),
        space::Space::new().height(4),
        actions(vec![
            btn(dark, Kind::Neutral, "Cancelar", Some(Message::EditorCancel)),
            btn(
                dark,
                Kind::DangerSolid,
                "Excluir",
                Some(Message::DeleteConfirmed(true))
            ),
        ]),
    ]
    .spacing(10)
    .into()
}

/// "Sobre" (Python `AboutDialog`): nome, versao, o que o app e' e a licenca.
fn about_dialog<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    column![
        row![
            iced::widget::image(logo()).width(36).height(36),
            column![
                text(autostart::APP_NAME).size(18),
                text(format!("Versão {}", verkomvpn_core::VERSION))
                    .size(13)
                    .color(pal(dark, "muted")),
            ]
            .spacing(2),
        ]
        .spacing(12)
        .align_y(Vertical::Center),
        text("Cliente SSL-VPN FortiGate com failover e 2FA, sobre o OpenConnect.")
            .size(13)
            .width(Length::Fill),
        text("Licença Apache-2.0")
            .size(13)
            .color(pal(dark, "muted")),
        space::Space::new().height(4),
        actions(vec![btn(
            dark,
            Kind::Primary,
            "Fechar",
            Some(Message::AboutClosed)
        )]),
    ]
    .spacing(10)
    .into()
}

/// "Atualizado" (Python `_update_installed` + `AlertDialog`): "Depois"
/// fecha; "Reiniciar agora" troca o processo (Python `os.execv`).
fn update_done_dialog<'a>(state: &'a AppState, version: &'a str) -> Element<'a, Message> {
    let dark = state.dark();
    column![
        text(format!(
            "{} atualizado para a versão {version}",
            autostart::APP_NAME
        ))
        .size(17)
        .width(Length::Fill),
        hint(dark, "Reinicie o app para usar a versão nova."),
        space::Space::new().height(4),
        actions(vec![
            btn(
                dark,
                Kind::Neutral,
                "Depois",
                Some(Message::UpdateDoneLater)
            ),
            btn(
                dark,
                Kind::Primary,
                "Reiniciar agora",
                Some(Message::UpdateDoneRestart)
            ),
        ]),
    ]
    .spacing(10)
    .into()
}

/// Menu ☰: so' acoes. As preferencias foram para "Configurações…".
fn menu_column<'a>(state: &'a AppState) -> iced::widget::Column<'a, Message> {
    let dark = state.dark();
    let about = format!("Sobre o {}", autostart::APP_NAME);
    column![
        menu_row(dark, "Configurações…".into(), Message::MenuSettings),
        menu_row(
            dark,
            "Importar backup do FortiClient…".into(),
            Message::ImportBackup
        ),
        // so' no Windows: le as VPNs do registro do FortiClient instalado
        if cfg!(windows) {
            menu_row(
                dark,
                "Importar do FortiClient instalado".into(),
                Message::ImportInstalledFortiClient,
            )
        } else {
            space::Space::new().height(0).into()
        },
        menu_row(
            dark,
            "Verificar atualizações agora".into(),
            Message::MenuCheckUpdatesNow
        ),
        menu_row(dark, "Copiar diagnóstico".into(), Message::MenuDiagnostics),
        container(iced::widget::rule::horizontal(1.0)).padding([4, 6]),
        menu_row(dark, about, Message::MenuAbout),
        menu_row(dark, "Sair".into(), Message::TrayQuit),
    ]
    .spacing(1)
}

/// Item clicavel do menu ☰ (destaca ao passar o mouse).
fn menu_row(dark: bool, label: String, msg: Message) -> Element<'static, Message> {
    button(text(label).size(13))
        .width(Length::Fill)
        .padding([7, 10])
        .on_press(msg)
        .style(move |_, st| {
            let mut s = button_style(dark, Kind::Ghost, st);
            s.border = border::rounded(7);
            s
        })
        .into()
}
