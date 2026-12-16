//! Classificacao dos prompts do openfortivpn/OpenConnect e marcadores de
//! linha (port de `core.py`).

use std::sync::OnceLock;

use regex::Regex;

fn otp_prompt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(token|otp|two-factor|2fa|code|c[oó]digo)[^\n]*:\s*$").unwrap()
    })
}

fn pw_prompt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)password[^\n]*:\s*$").unwrap())
}

fn cert_prompt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)enter 'yes' to accept").unwrap())
}

fn ansi() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // CSI (cores/cursor) | OSC (titulo da janela) | ESC de 2 bytes
        Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
            .unwrap()
    })
}

/// Resultado de [`classify_prompt`] (o OTP vem antes do password, como em Python).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    Otp,
    Password,
    Cert,
}

/// Analisa o fim da saida do openfortivpn (texto apos a ultima quebra).
pub fn classify_prompt(tail: &str) -> Option<Prompt> {
    if otp_prompt().is_match(tail) {
        Some(Prompt::Otp)
    } else if pw_prompt().is_match(tail) {
        Some(Prompt::Password)
    } else if cert_prompt().is_match(tail) {
        Some(Prompt::Cert)
    } else {
        None
    }
}

pub const AUTH_FAIL_MARKERS: [&str; 10] = [
    // openfortivpn
    "could not authenticate",
    "permission denied",
    // openconnect
    "login failed",
    "authentication failed",
    "failed to complete authentication",
    "failed to obtain webvpn cookie",
    // pkexec / sudo
    "not authorized",
    "request dismissed",
    "a password is required",
    "a terminal is required",
];

pub const CONNECTED_MARKERS: [&str; 2] = ["tunnel is up and running", "configured as "];

pub fn is_auth_failure(line: &str) -> bool {
    let low = line.to_lowercase();
    AUTH_FAIL_MARKERS.iter().any(|m| low.contains(m))
}

pub fn is_connected_line(line: &str) -> bool {
    let low = line.to_lowercase();
    CONNECTED_MARKERS.iter().any(|m| low.contains(m))
}

/// Remove sequencias de controle de terminal (o ConPTY do Windows as gera).
pub fn strip_ansi(text: &str) -> String {
    ansi().replace_all(text, "").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_before_password() {
        assert_eq!(classify_prompt("token: "), Some(Prompt::Otp));
        assert_eq!(classify_prompt("Código: "), Some(Prompt::Otp));
        assert_eq!(classify_prompt("Password: "), Some(Prompt::Password));
        assert_eq!(
            classify_prompt("Enter 'yes' to accept, 'no' to abort: "),
            Some(Prompt::Cert)
        );
        assert_eq!(classify_prompt("INFO: Connected to gateway."), None);
    }

    #[test]
    fn strip_ansi_removes_csi_osc() {
        assert_eq!(strip_ansi("\x1b[31merr\x1b[0m"), "err");
        assert_eq!(strip_ansi("t\x1b[0m"), "t");
    }

    #[test]
    fn classify_prompt_cases() {
        assert_eq!(
            classify_prompt("VPN account password: "),
            Some(Prompt::Password)
        );
        assert_eq!(
            classify_prompt("Two-factor authentication token: "),
            Some(Prompt::Otp)
        );
        assert_eq!(classify_prompt("INFO:   Connected to gateway."), None);
        assert_eq!(classify_prompt("Password: "), Some(Prompt::Password));
        assert_eq!(classify_prompt("Code: "), Some(Prompt::Otp));
        assert_eq!(
            classify_prompt("Enter 'yes' to accept, 'no' to abort; anything else to view: "),
            Some(Prompt::Cert)
        );
    }

    #[test]
    fn connected_lines() {
        assert!(is_connected_line("INFO:   Tunnel is up and running."));
        assert!(is_connected_line(
            "Configured as 10.212.134.200, with SSL disconnected and DTLS established"
        ));
        assert!(!is_connected_line("Got Legacy IP address 10.212.134.200"));
    }

    #[test]
    fn auth_failure_lines() {
        assert!(is_auth_failure(
            "ERROR:  Could not authenticate to gateway."
        ));
        assert!(is_auth_failure(
            "Error executing command as another user: Not authorized"
        ));
        assert!(is_auth_failure("Login failed."));
        assert!(!is_auth_failure("INFO:   Tunnel is up and running."));
    }
}
