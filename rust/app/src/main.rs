//! App VerkomVPN (fase 2): janela e bandeja no Linux.
//!
//! A janela e o iced (MIT); o trabalho pesado (sessao, protocolo,
//! atualizacoes, diagnostico) fica em `verkomvpn-core`. O pty do cliente
//! roda em `backend`; eventos dele voltam pela thread principal via
//! `loop_::Loop`.

mod backend;
mod loop_;

use std::sync::Arc;

use iced::widget::{center, text};
use iced::{Element, Task};

use backend::Pty;
use loop_::Loop;

/// Estado da interface (janela + bandeja).
struct AppState {
    loop_: Arc<Loop>,
    // usado ao ligar a sessao (próxima etapa); mantido desde o início
    #[allow(dead_code)]
    backend: Pty,
}

impl AppState {
    fn new() -> Self {
        Self {
            loop_: Loop::new(),
            backend: Pty,
        }
    }
}

/// Mensagens repostadas na thread principal pelo iced.
#[derive(Debug)]
enum Message {
    /// Tick do loop: drenar a fila e disparar os timers vencidos.
    Wake,
}

fn main() -> iced::Result {
    iced::application("VerkomVPN", update, view)
        .window_size(iced::Size::new(480.0, 740.0))
        .subscription(subscription)
        .run_with(|| (AppState::new(), Task::none()))
}

fn update(state: &mut AppState, _message: Message) -> Task<Message> {
    state.loop_.drain();
    state.loop_.due();
    Task::none()
}

/// Desperta a janela a cada tick do loop (canal unico de entrada).
fn subscription(state: &AppState) -> iced::Subscription<Message> {
    state.loop_.tick_subscription()
}

fn view<'a>(_state: &'a AppState) -> Element<'a, Message> {
    center(text("VerkomVPN")).into()
}
