//! Cores do VerkomVPN, iguais no Windows (iced) e no Linux (GTK).
//! Mudar uma cor aqui muda as duas versoes.

/// Cor da marca.
pub const BRAND: &str = "#d7192a";

pub const LIGHT: [(&str, &str); 34] = [
    ("brand", BRAND),
    ("brand_hover", "#b81322"),
    ("bg", "#f3f4f6"),
    ("card", "#ffffff"),
    ("border", "#e5e7eb"),
    ("input_border", "#d1d5db"),
    ("input_bg", "#ffffff"),
    ("input_disabled", "#f3f4f6"),
    ("text", "#1f2328"),
    ("muted", "#6b7280"),
    ("faint", "#9ca3af"),
    ("hover", "#f3f4f6"),
    ("selected_bg", "#fdecee"),
    ("selected_border", "#f2b8bd"),
    ("selection_text_bg", "#f6c9cd"),
    ("log_bg", "#fbfbfc"),
    ("pill_off_bg", "#eef0f3"),
    ("pill_off_fg", "#6b7280"),
    ("pill_busy_bg", "#fff4d6"),
    ("pill_busy_fg", "#92600a"),
    ("pill_on_bg", "#dcf5e3"),
    ("pill_on_fg", "#17733a"),
    ("dot_on", "#1f9d55"),
    ("dot_busy", "#d69e2e"),
    ("stop_bg", "#374151"),
    ("stop_hover", "#1f2937"),
    ("danger_fg", "#b81322"),
    ("danger_bg", "#fdecee"),
    ("danger_border", "#f2b8bd"),
    ("info_bg", "#eaf2ff"),
    ("info_border", "#c7dbff"),
    ("error", "#c01c28"),
    ("tooltip_bg", "#1f2328"),
    ("tooltip_fg", "#ffffff"),
];

pub const DARK: [(&str, &str); 34] = [
    ("brand", "#e0283a"),
    ("brand_hover", "#f04050"),
    ("bg", "#16181d"),
    ("card", "#1f2228"),
    ("border", "#2d3139"),
    ("input_border", "#3a3f49"),
    ("input_bg", "#272a31"),
    ("input_disabled", "#1c1f24"),
    ("text", "#e6e8eb"),
    ("muted", "#9aa1ad"),
    ("faint", "#6b7280"),
    ("hover", "#272a31"),
    ("selected_bg", "#3a1a1f"),
    ("selected_border", "#6e2530"),
    ("selection_text_bg", "#6e2530"),
    ("log_bg", "#191b20"),
    ("pill_off_bg", "#2a2d34"),
    ("pill_off_fg", "#9aa1ad"),
    ("pill_busy_bg", "#3d3214"),
    ("pill_busy_fg", "#f2c45c"),
    ("pill_on_bg", "#163a24"),
    ("pill_on_fg", "#5fd38d"),
    ("dot_on", "#3fbf72"),
    ("dot_busy", "#e0b040"),
    ("stop_bg", "#4b5563"),
    ("stop_hover", "#5b6573"),
    ("danger_fg", "#ff7b86"),
    ("danger_bg", "#3a1a1f"),
    ("danger_border", "#6e2530"),
    ("info_bg", "#17263d"),
    ("info_border", "#2a4470"),
    ("error", "#ff7b86"),
    ("tooltip_bg", "#e6e8eb"),
    ("tooltip_fg", "#16181d"),
];

/// Paleta escolhida: `dark` -> DARK, senao LIGHT.
pub fn palette(dark: bool) -> &'static [(&'static str, &'static str); 34] {
    if dark {
        &DARK
    } else {
        &LIGHT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_keys_in_both_themes() {
        let keys = |p: &[(&str, &str); 34]| {
            p.iter()
                .map(|(k, _)| k.to_string())
                .collect::<Vec<String>>()
        };
        let mut l = keys(&LIGHT);
        let mut d = keys(&DARK);
        l.sort();
        d.sort();
        assert_eq!(l, d);
    }
}
