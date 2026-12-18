//! Animacoes curtas da janela (menu, dialogos e troca de tela).
//!
//! O iced 0.14 tem `Animation`; aqui so' guardamos uma por elemento e o
//! "agora" do ultimo quadro. O `update` do main chama `observe` depois de
//! cada mensagem: quando algo abriu/fechou, a animacao comeca. Enquanto
//! alguma estiver rodando, a assinatura `window::frames()` manda quadros
//! (`Message::Frame`) — parada, nao gasta nada.

use iced::animation::Easing;
use iced::time::{Duration, Instant};
use iced::Animation;

/// Qual tela ocupa a janela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Main,
    Editor,
    Settings,
}

pub struct Anims {
    /// Instante do ultimo quadro (o `view` interpola por ele).
    pub now: Instant,
    menu: Animation<bool>,
    dialog: Animation<bool>,
    screen: Animation<bool>,
    last_menu: bool,
    last_dialog: Option<u8>,
    last_screen: Screen,
    /// A troca de tela foi PARA a principal (desliza da esquerda).
    back: bool,
}

fn anim(ms: u64) -> Animation<bool> {
    Animation::new(false)
        .easing(Easing::EaseOutCubic)
        .duration(Duration::from_millis(ms))
}

impl Default for Anims {
    fn default() -> Self {
        Self::new()
    }
}

impl Anims {
    pub fn new() -> Self {
        Self {
            now: Instant::now(),
            menu: anim(170),
            dialog: anim(190),
            screen: anim(220).go(true, Instant::now() - Duration::from_secs(1)),
            last_menu: false,
            last_dialog: None,
            last_screen: Screen::Main,
            back: false,
        }
    }

    /// Compara com o estado anterior e dispara o que mudou.
    pub fn observe(&mut self, menu: bool, dialog: Option<u8>, screen: Screen) {
        self.observe_at(menu, dialog, screen, Instant::now());
    }

    pub fn observe_at(&mut self, menu: bool, dialog: Option<u8>, screen: Screen, now: Instant) {
        let mut started = false;
        if menu != self.last_menu {
            self.menu.go_mut(menu, now);
            self.last_menu = menu;
            started = true;
        }
        if dialog != self.last_dialog {
            if dialog.is_some() {
                // dialogo novo (ou outro no lugar): entra do zero
                self.dialog = anim(190).go(true, now);
                started = true;
            } else {
                // o conteudo ja' saiu do estado: fecha na hora
                self.dialog = anim(190);
            }
            self.last_dialog = dialog;
        }
        if screen != self.last_screen {
            self.back = screen == Screen::Main;
            self.screen = anim(220).go(true, now);
            self.last_screen = screen;
            started = true;
        }
        if started {
            self.now = now;
        }
    }

    /// Algo ainda anima? (decide se a assinatura de quadros fica ligada)
    pub fn running(&self) -> bool {
        self.menu.is_animating(self.now)
            || self.dialog.is_animating(self.now)
            || self.screen.is_animating(self.now)
    }

    /// 0 = menu fechado, 1 = aberto (com o fechamento animado).
    pub fn menu_progress(&self) -> f32 {
        self.menu.interpolate(0.0, 1.0, self.now)
    }

    /// O menu precisa ser desenhado (aberto ou ainda fechando)?
    pub fn menu_visible(&self, open: bool) -> bool {
        open || self.menu.is_animating(self.now)
    }

    /// 0 = dialogo acabou de abrir, 1 = assentado.
    pub fn dialog_progress(&self) -> f32 {
        self.dialog.interpolate(0.0, 1.0, self.now)
    }

    /// Deslocamento horizontal da tela que entrou (px; 0 = no lugar).
    pub fn screen_offset(&self) -> f32 {
        let d = self.screen.interpolate(28.0, 0.0, self.now);
        if self.back {
            -d
        } else {
            d
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_at_start() {
        let a = Anims::new();
        assert!(!a.running());
        assert_eq!(a.screen_offset(), 0.0);
        assert!(!a.menu_visible(false));
    }

    #[test]
    fn menu_opens_and_closes_animated() {
        let mut a = Anims::new();
        let t0 = Instant::now();
        a.observe_at(true, None, Screen::Main, t0);
        assert!(a.running());
        assert!(a.menu_progress() < 0.05);
        a.now = t0 + Duration::from_millis(400);
        assert!(!a.running());
        assert!((a.menu_progress() - 1.0).abs() < 1e-3);
        // fechando: continua visivel ate' terminar
        let t1 = a.now;
        a.observe_at(false, None, Screen::Main, t1);
        a.now = t1 + Duration::from_millis(50);
        assert!(a.menu_visible(false));
        a.now = t1 + Duration::from_millis(400);
        assert!(!a.menu_visible(false));
    }

    #[test]
    fn screen_change_slides_and_settles() {
        let mut a = Anims::new();
        let t0 = Instant::now();
        a.observe_at(false, None, Screen::Settings, t0);
        assert!(a.screen_offset() > 20.0);
        a.now = t0 + Duration::from_millis(500);
        assert_eq!(a.screen_offset(), 0.0);
        // voltando para a principal: vem da esquerda
        let t1 = a.now;
        a.observe_at(false, None, Screen::Main, t1);
        assert!(a.screen_offset() < -20.0);
    }

    #[test]
    fn dialog_enters_and_closes_at_once() {
        let mut a = Anims::new();
        let t0 = Instant::now();
        a.observe_at(false, Some(1), Screen::Main, t0);
        assert!(a.dialog_progress() < 0.05);
        a.now = t0 + Duration::from_millis(500);
        assert!((a.dialog_progress() - 1.0).abs() < 1e-3);
        a.observe_at(false, None, Screen::Main, a.now);
        assert!(!a.running());
    }
}
