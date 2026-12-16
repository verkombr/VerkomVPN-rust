//! Gateways: validacao, edicao de linhas e temas (port de `core.py`).

use std::sync::OnceLock;

use regex::Regex;

pub const HOST_RE: &str = r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$";
pub const CERT_RE: &str = r"^[0-9a-f]{64}$";
pub const PIN_RE: &str = r"^pin-sha256:[A-Za-z0-9+/]{43}=$";
pub const USER_RE: &str = r"^[A-Za-z0-9._@\\][A-Za-z0-9._@\\\-]{0,127}$";

pub fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(HOST_RE).unwrap())
}

pub fn user_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(USER_RE).unwrap())
}

pub fn pin_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(PIN_RE).unwrap())
}

pub fn cert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(CERT_RE).unwrap())
}

/// `'host:porta' -> (host, porta)`. Sem porta, usa 443.
pub fn split_gw(gw: &str) -> Result<(String, u32), String> {
    let gw = gw.trim();
    if let Some((host, port)) = gw.rsplit_once(':') {
        let port: u32 = port.parse::<u32>().map_err(|e| e.to_string())?;
        Ok((host.to_string(), port))
    } else {
        Ok((gw.to_string(), 443))
    }
}

pub fn valid_gw(gw: &str) -> bool {
    match split_gw(gw) {
        Ok((host, port)) => (1..65536).contains(&port) && host_re().is_match(&host),
        Err(_) => false,
    }
}

pub fn parse_gateway_list(text: &str) -> Vec<String> {
    text.split(['\n', ';', ','])
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect()
}

pub const DEFAULT_PORT: u32 = 443;

/// O que a pessoa digitou ou colou no campo "Servidor" -> (host, porta ou None).
///
/// Aceita "vpn.cliente.com", "vpn.cliente.com:4443",
/// "https://vpn.cliente.com:4443/remote/login" e "[2001:db8::1]:443".
/// A porta so vem quando estava no texto.
pub fn parse_host_input(text: &str) -> (String, Option<u32>) {
    let mut t = text.trim().to_string();
    // https://
    t = strip_scheme(&t).to_string();
    // caminho / query / fragmento
    t = t.split(['/', '?', '#']).next().unwrap_or("").to_string();
    if let Some(at) = t.rfind('@') {
        t = t[at + 1..].to_string();
    }
    if let Some(inner) = t.strip_prefix('[') {
        if let Some(close) = inner.find(']') {
            let host = &inner[..close];
            let rest = &inner[close + 1..];
            if host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            {
                let port = match rest.strip_prefix(':') {
                    Some(p) if p.chars().count() <= 5 && p.chars().all(|c| c.is_ascii_digit()) => {
                        Some(p.parse().unwrap_or(65535))
                    }
                    Some(_) => None,
                    None => None,
                };
                return (host.to_string(), port);
            }
        }
    }
    if let Some((host, port)) = t.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            return (host.to_string(), Some(port.parse().unwrap_or(u32::MAX)));
        }
        return (host.to_string(), None);
    }
    (t, None)
}

fn strip_scheme(t: &str) -> &str {
    // `^[a-zA-Z][a-zA-Z0-9+.-]*://`
    let bytes = t.as_bytes();
    if bytes.first().is_some_and(|b| b.is_ascii_alphabetic()) {
        let mut i = 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || b"+.-".contains(&bytes[i])) {
            i += 1;
        }
        if bytes.get(i..i + 3) == Some(b"://".as_slice()) {
            return &t[i + 3..];
        }
    }
    t
}

pub fn join_gw(host: &str, port: u32) -> String {
    let host = host.trim();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Lista salva -> [(host, porta)] para o editor.
pub fn gateway_rows(gws: &[String]) -> Vec<(String, u32)> {
    gws.iter()
        .map(|g| {
            let (host, port) = parse_host_input(g);
            (host, port.unwrap_or(DEFAULT_PORT))
        })
        .collect()
}

/// [(host, porta)] do editor -> (lista para salvar, erro ou None).
pub fn validate_gateway_rows(rows: &[(String, u32)]) -> (Option<Vec<String>>, Option<String>) {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (i, (host, port)) in rows.iter().enumerate() {
        let host = host.trim().to_string();
        if host.is_empty() {
            continue;
        }
        let gw = join_gw(&host, *port);
        if !valid_gw(&gw) {
            return (
                None,
                Some(format!("Link {}: servidor inválido ({}).", i + 1, host)),
            );
        }
        let low = gw.to_lowercase();
        if !seen.insert(low.clone()) {
            return (None, Some(format!("Link {}: repetido.", i + 1)));
        }
        out.push(gw);
    }
    if out.is_empty() {
        (None, Some("Informe pelo menos um link (servidor).".into()))
    } else {
        (Some(out), None)
    }
}

pub const THEMES: [&str; 3] = ["system", "light", "dark"];
pub const THEME_LABELS: [(&str, &str); 3] = [
    ("system", "Automático (igual ao sistema)"),
    ("light", "Claro"),
    ("dark", "Escuro"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_validate() {
        assert_eq!(
            split_gw("vpn.exemplo.com").unwrap(),
            ("vpn.exemplo.com".into(), 443)
        );
        assert_eq!(
            split_gw("200.1.2.3:10443").unwrap(),
            ("200.1.2.3".into(), 10443)
        );
        for ok in ["vpn.exemplo.com", "vpn.exemplo.com:10443", "10.0.0.1:443"] {
            assert!(valid_gw(ok), "{ok}");
        }
        for bad in [
            "",
            "-c",
            "host com espaco",
            "x:0",
            "x:65536",
            "x:abc",
            "a;b:443",
        ] {
            assert!(!valid_gw(bad), "{bad}");
        }
        assert_eq!(
            parse_gateway_list("a:1\n b:2 ;c,\n\n"),
            vec!["a:1", "b:2", "c"]
        );
    }

    #[test]
    fn user_regex() {
        for ok in ["joao", "joao.silva", "joao@empresa.com", "DOMINIO\\joao"] {
            assert!(user_re().is_match(ok), "{ok}");
        }
        for bad in ["", "-u", "--pppd-plugin=/x.so", "a b", "a;b"] {
            assert!(!user_re().is_match(bad), "{bad}");
        }
    }

    #[test]
    fn parse_host_input_cases() {
        assert_eq!(
            parse_host_input(" vpn.cliente.com "),
            ("vpn.cliente.com".into(), None)
        );
        assert_eq!(
            parse_host_input("vpn.cliente.com:4443"),
            ("vpn.cliente.com".into(), Some(4443))
        );
        assert_eq!(
            parse_host_input("https://vpn.cliente.com:10443/remote/login?lang=pt"),
            ("vpn.cliente.com".into(), Some(10443))
        );
        assert_eq!(
            parse_host_input("https://203.0.113.5/"),
            ("203.0.113.5".into(), None)
        );
        assert_eq!(
            parse_host_input("[2001:db8::1]:443"),
            ("2001:db8::1".into(), Some(443))
        );
        assert_eq!(
            parse_host_input("[2001:db8::1]"),
            ("2001:db8::1".into(), None)
        );
        assert_eq!(
            parse_host_input("https://user@vpn.x.com/"),
            ("vpn.x.com".into(), None)
        );
    }

    #[test]
    fn rows_roundtrip_and_errors() {
        let rows = gateway_rows(&["a.exemplo.com:4443".into(), "b.exemplo.com".into()]);
        assert_eq!(
            rows,
            vec![
                ("a.exemplo.com".into(), 4443),
                ("b.exemplo.com".into(), 443)
            ]
        );
        assert_eq!(
            validate_gateway_rows(&rows),
            (
                Some(vec![
                    "a.exemplo.com:4443".into(),
                    "b.exemplo.com:443".into()
                ]),
                None
            )
        );
        assert!(validate_gateway_rows(&[]).1.is_some());
        assert!(validate_gateway_rows(&[("".into(), 443)]).1.is_some());
        assert!(
            validate_gateway_rows(&[("a.com".into(), 443), ("x y".into(), 443)])
                .1
                .as_deref()
                .unwrap()
                .contains("Link 2")
        );
        assert!(
            validate_gateway_rows(&[("a.com".into(), 443), ("A.com".into(), 443)])
                .1
                .as_deref()
                .unwrap()
                .contains("repetido")
        );
        assert_eq!(
            validate_gateway_rows(&[("a.com".into(), 1), ("".into(), 443), ("b.com".into(), 2)]).0,
            Some(vec!["a.com:1".into(), "b.com:2".into()])
        );
        assert!(validate_gateway_rows(&[("a.com".into(), 70000)])
            .1
            .is_some());
    }
}
