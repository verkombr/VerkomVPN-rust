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
mod loop_;
mod secrets;
mod single_instance;
mod state;
mod theme;
mod tray;

use iced::alignment::Vertical;
use iced::widget::{checkbox, column, container, scrollable, space, text, text_input, MouseArea};
use iced::window;
use iced::{border, Alignment, Background, Color, Element, Font, Length, Size, Subscription, Task};

use state::{AppState, Message};

fn main() -> iced::Result {
    // `--version` sai antes de abrir qualquer janela
    if std::env::args().skip(1).any(|a| a == "--version") {
        println!("{} {}", autostart::APP_NAME, verkomvpn_core::VERSION);
        return Ok(());
    }
    // `--hidden` inicia sem mostrar a janela (autostart); a bandeja cuida do resto
    let hidden = std::env::args().skip(1).any(|a| a == "--hidden");
    iced::application(boot, update, view)
        .window(window::Settings {
            size: Size::new(480.0, 740.0),
            visible: !hidden,
            ..window::Settings::default()
        })
        // fechar a janela = esconder na bandeja (o pedido chega no update)
        .exit_on_close_request(false)
        .theme(|state: &AppState| Some(theme::iced_theme(state.dark())))
        .style(|state, _| theme::iced_style(state.dark()))
        .subscription(subscription)
        .run()
}

/// Estado inicial + o modo do sistema (a opcao "Sistema" parte do real).
/// Tambem garante a instancia unica (segunda chamada sai na hora) e
/// sobe a bandeja — se o D-Bus nao aceitar, `tray` fica `None` e o app
/// segue sem ela (nao ha como "Mostrar" a janela: sem bandeja, fechar a
/// janela encerra, como o `exit_on_close_request`).
fn boot() -> (AppState, Task<Message>) {
    let mut state = AppState::new();
    single_instance::acquire(state.loop_.clone());
    state.tray = tray::spawn(state.loop_.clone()).ok();
    state.sync_tray();
    (state, iced::system::theme().map(Message::SystemTheme))
}

/// Ciclo: fila/timers da sessao e, em seguida, as mensagens da janela.
fn update(state: &mut AppState, message: Message) -> Task<Message> {
    // o pedido de fechar chega ANTES do pump: fechar = esconder na bandeja
    let hide_on_close = match &message {
        Message::WindowEvent(id, window::Event::CloseRequested) => Some(*id),
        _ => None,
    };
    state.pump_once(message);
    state.sync_tray();
    if let Some(id) = hide_on_close {
        // fechar = esconder na bandeja; mas se "Sair" veio no mesmo
        // ciclo, o runtime encerra de vez
        if state.quitting {
            return iced::exit();
        }
        return window::set_mode(id, window::Mode::Hidden);
    }
    if state.quitting {
        // "Sair" da bandeja: encerra a janela e o app (runtime::exit
        // funciona mesmo com a janela escondida / sem id)
        state.quitting = false;
        return iced::exit();
    }
    if state.pending_show {
        state.pending_show = false;
        return state.show_window_task();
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
            border: border::rounded(8).color(line),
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
    let el = container(
        iced::widget::row![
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

/// Janela principal, na mesma ordem do Python (`_build_ui`):
/// cabecalho (titulo + selo), dialogos (token/certificado), cartao
/// "Conexões" (busca + lista de duas linhas), cartao de acesso
/// (usuario/senha/opcoes/botao/status) e o log da conexao.
fn view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let dark = state.dark();
    let busy = state.session.is_some();
    let mut items: Vec<Element<'a, Message>> = Vec::new();

    // cabecalho: titulo a esquerda + selo a direita (Python `header`)
    items.push(
        iced::widget::row![text(autostart::APP_NAME).size(20), pill(state)]
            .spacing(8)
            .align_y(Vertical::Center)
            .width(Length::Fill)
            .into(),
    );

    // dialogo: certificado mudou (regra 3) — "Cancelar" e o padrao (Python)
    if let Some(c) = &state.cert {
        items.push(card(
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
                    space::Space::new(),
                    small_button("Cancelar", pal(dark, "hover"), pal(dark, "text"), pal(dark, "border"), Message::CertAnswer(false)),
                    small_button("Confiar e conectar", pal(dark, "brand"), Color::WHITE, pal(dark, "brand"), Message::CertAnswer(true)),
                ]
                .spacing(8)
            ]
            .spacing(8),
            dark,
        ));
    }

    // dialogo: "Insira o token" (regra 4) — Enter envia, "Cancelar" encerra
    if let Some(s) = &state.token {
        items.push(card(
            iced::widget::column![
                text(format!("{}\nInsira o token:", s.name())).size(14),
                space::Space::new().height(6),
                text_input("código", &state.token_field)
                    .on_input(Message::TokenChanged)
                    .on_submit(Message::TokenSend)
                    .padding(8),
                space::Space::new().height(8),
                iced::widget::row![
                    space::Space::new(),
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
            .spacing(8),
            dark,
        ));
    }

    // cartao: conexoes (Python: busca + lista; vazio oculta ambos)
    let names = state.visible_profiles();
    let mut conns = iced::widget::column![text("Conexões").size(16)];
    if names.is_empty() {
        conns = conns.push(
            container(text("Nenhuma conexão ainda.\nClique em ＋ Nova ou importe o backup do FortiClient (menu ☰).").size(13).color(pal(dark, "muted")))
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding([16, 0]),
        );
    } else {
        let search_on = |t: String| Message::SearchChanged(t);
        let search = if busy { None } else { Some(search_on) };
        conns = conns.push(
            text_input("Buscar cliente…", &state.search)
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
                text_input("usuário da VPN", &state.user_field)
                    .on_input_maybe(user)
                    .padding(8)
                    .width(Length::Fill)
            ]
            .spacing(12)
            .align_y(Vertical::Center),
            iced::widget::row![
                text("Senha").size(13).color(pal(dark, "muted")),
                text_input("senha", &state.pw_field)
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

    // log da conexao (Python: expander "Detalhes da conexão (log)")
    if !state.log.is_empty() {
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
            iced::widget::column![
                text("Detalhes da conexão (log)")
                    .size(13)
                    .color(pal(dark, "muted")),
                {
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
                }
            ]
            .spacing(6),
            dark,
        ));
    }

    container(column(items).spacing(12).padding(iced::Padding {
        top: 4.0,
        right: 16.0,
        bottom: 12.0,
        left: 16.0,
    }))
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}
