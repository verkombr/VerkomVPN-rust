//! Tema da janela: claro/escuro/sistema, com a paleta da marca (core).
//!
//! O Python usa `theme.py` (THEMES/THEME_LABELS) + um `ThemeManager` GTK
//! que segue a preferencia do sistema. Aqui: `Choice` vem da config
//! (`"theme": "light" | "dark" | "system"`), o modo do sistema chega pela
//! assinatura `iced::system::theme_changes` e a paleta de cores e a mesma
//! do core (`verkomvpn_core::theme`), aplicada no `Theme`/`Style` do iced
//! e nos detalhes dos widgets por `color(dark, key)`.

use std::sync::Arc;

use iced::theme::{self, palette::Palette, Custom};
use iced::{Color, Theme};

use verkomvpn_core::theme as core;

/// Preferencia do usuario (persistida na config).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Light,
    Dark,
    System,
}

impl Choice {
    /// Da config (`config.json` -> `theme`); so' aceita os nomes do Python.
    pub fn from_config(v: Option<&str>) -> Self {
        match v {
            Some("light") => Self::Light,
            Some("dark") => Self::Dark,
            _ => Self::System,
        }
    }

    /// Como volta para a config.
    // `#[allow(dead_code)]`: usado ao gravar a escolha, proximo commit.
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::System => "system",
        }
    }

    /// O modo que deve valer: a opcao fixa vence, "system" segue o sistema.
    pub fn is_dark(self, system_mode: theme::Mode) -> bool {
        match self {
            Self::Light => false,
            Self::Dark => true,
            Self::System => system_mode == theme::Mode::Dark,
        }
    }
}

/// Hex `#rrggbb` -> `Color` do iced (entrada invalida: preto, nunca panica).
pub fn hex(s: &str) -> Color {
    let b = s.trim().trim_start_matches('#');
    if b.len() == 6 {
        let r = u8::from_str_radix(&b[0..2], 16);
        let g = u8::from_str_radix(&b[2..4], 16);
        let bl = u8::from_str_radix(&b[4..6], 16);
        if let (Ok(r), Ok(g), Ok(bl)) = (r, g, bl) {
            return Color::from_rgb8(r, g, bl);
        }
    }
    Color::BLACK
}

/// Uma cor da paleta do core (mesma fonte do Python: `theme.py`).
pub fn color(dark: bool, key: &str) -> Color {
    let value = core::palette(dark)
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or(core::BRAND);
    hex(value)
}

/// O `Theme` do iced: paleta base da marca, da qual o iced deriva o resto.
pub fn iced_theme(dark: bool) -> Theme {
    let palette = Palette {
        background: color(dark, "bg"),
        text: color(dark, "text"),
        primary: color(dark, "brand"),
        success: color(dark, "dot_on"),
        warning: color(dark, "dot_busy"),
        danger: color(dark, "error"),
    };
    let name = if dark {
        "verkomvpn-dark".to_string()
    } else {
        "verkomvpn-light".to_string()
    };
    Theme::Custom(Arc::new(Custom::new(name, palette)))
}

/// Estilo base (fundo + texto) da janela.
pub fn iced_style(dark: bool) -> theme::Style {
    theme::Style {
        background_color: color(dark, "bg"),
        text_color: color(dark, "text"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_parses_only_python_names() {
        assert_eq!(Choice::from_config(Some("light")), Choice::Light);
        assert_eq!(Choice::from_config(Some("dark")), Choice::Dark);
        // qualquer outra coisa (ausente ou texto estranho) => sistema
        assert_eq!(Choice::from_config(None), Choice::System);
        assert_eq!(Choice::from_config(Some("x")), Choice::System);
        assert_eq!(Choice::from_config(Some("system")), Choice::System);
    }

    #[test]
    fn choice_round_trips_through_config_value() {
        for c in [Choice::Light, Choice::Dark, Choice::System] {
            assert_eq!(Choice::from_config(Some(c.as_str())), c);
        }
    }

    #[test]
    fn is_dark_follows_the_choice() {
        assert!(!Choice::Light.is_dark(theme::Mode::Dark));
        assert!(Choice::Dark.is_dark(theme::Mode::Light));
        assert!(!Choice::System.is_dark(theme::Mode::Light));
        assert!(Choice::System.is_dark(theme::Mode::Dark));
    }

    #[test]
    fn hex_parses_and_falls_back() {
        let c = hex("#d7192a");
        assert!((c.r - 0xd7 as f32 / 255.0).abs() < 0.01);
        assert!((c.b - 0x2a as f32 / 255.0).abs() < 0.01);
        assert_eq!(hex("nada"), Color::BLACK);
    }

    #[test]
    fn colors_come_from_the_core_palette() {
        // mesma fonte do Python (theme.py): brand e fundo do tema claro
        assert_eq!(color(false, "brand"), hex(core::BRAND));
        assert_eq!(color(false, "bg"), hex("#f3f4f6"));
        assert_eq!(color(true, "bg"), hex("#16181d"));
        assert_eq!(color(true, "text"), hex("#e6e8eb"));
    }

    #[test]
    fn iced_theme_uses_brand_colors() {
        let theme = iced_theme(false);
        let palette = theme.palette(); // Custom: a paleta que carregamos
        assert_eq!(palette.primary, hex(core::BRAND));
        assert_eq!(palette.background, hex("#f3f4f6"));
    }
}
