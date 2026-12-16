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

use iced::widget::{column, container, scrollable, space, text, text_input};
use iced::window;
use iced::{Alignment, Element, Length, Size, Subscription, Task};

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

fn view<'a>(state: &'a AppState) -> Element<'a, Message> {
    let mut items: Vec<Element<'a, Message>> = Vec::new();
    items.push(text(autostart::APP_NAME).size(22).into());
    items.push(text(&state.status).size(14).into());

    if state.token.is_some() {
        // caixa de token (dialogo completo na proxima etapa)
        items.push(
            text_input("Insira o token:", "")
                .on_input(|_| Message::Wake)
                .padding(8)
                .into(),
        );
    }
    if let Some(c) = &state.cert {
        items.push(
            container(text(format!(
                "O certificado de {key} mudou.\nAnterior: {old}…\nAtual:     {new}…",
                key = c.key,
                old = c.old.chars().take(16).collect::<String>(),
                new = c.new.chars().take(16).collect::<String>(),
            )))
            .into(),
        );
    }

    items.push(space::Space::new().height(4).into());
    let logs: Vec<Element<'a, Message>> = state
        .log
        .iter()
        .rev()
        .take(20)
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|l| text(l).size(11).into())
        .collect();
    items.push(scrollable(column(logs)).height(Length::Fill).into());

    container(column(items))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .into()
}
