//! App VerkomVPN (fase 2): janela e bandeja no Linux.

use iced::widget::{center, text};

#[derive(Default)]
struct App {}

enum Message {}

fn main() -> iced::Result {
    iced::application("VerkomVPN", Message::update, view)
        .window_size(480.0, 740.0)
        .run_with(App::default())
}

impl Message {
    fn update(_state: &mut App, _message: Self) -> iced::Command<Message> {
        iced::Command::none()
    }
}

fn view(_state: &App) -> iced::Element<Message> {
    center(text("VerkomVPN")).into()
}
