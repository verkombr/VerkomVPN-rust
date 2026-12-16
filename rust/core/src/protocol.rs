//! Protocolo entre o app (usuario comum) e o servico privilegiado (Windows).
//!
//! Mensagens JSON, uma por linha (UTF-8), num named pipe.
//!
//! App -> servico:
//!     {"op": "connect", "host": "...", "port": 4443, "user": "...", "cert": "pin-sha256:..."}
//!     {"op": "input", "text": "senha ou token\\n"}
//!     {"op": "stop", "force": false}      // false: logout limpo (Ctrl+C); true: encerra
//!     {"op": "ping"}
//!
//! Servico -> app:
//!     {"ev": "output", "text": "..."}     // saida do OpenConnect (sem codigos de terminal)
//!     {"ev": "exit", "code": 0}
//!     {"ev": "error", "msg": "..."}
//!     {"ev": "pong", "version": "...", "running": false}

use serde_json::Value;

use crate::gateway::{host_re, pin_re, user_re};

/// Tamanho maximo de uma linha/mensagem no pipe.
pub const MAX_LINE: usize = 64 * 1024;
/// Tamanho maximo do texto digitado pelo usuario (senha/token).
pub const MAX_INPUT: usize = 4096;

#[derive(Debug)]
pub struct ProtocolError(pub String);

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtocolError {}

impl From<serde_json::Error> for ProtocolError {
    fn from(e: serde_json::Error) -> Self {
        Self(format!("mensagem invalida: {e}"))
    }
}

/// Codifica uma mensagem: JSON compacto + "\n" (sem ASCII-escape, como no Python).
pub fn encode(msg: &Value) -> Vec<u8> {
    let mut out = serde_json::to_string(msg)
        .unwrap_or_else(|_| "null".to_string())
        .into_bytes();
    out.push(b'\n');
    out
}

/// Junta pedacos lidos do pipe e devolve mensagens completas.
pub struct LineReader {
    buf: Vec<u8>,
}

impl LineReader {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Value>, ProtocolError> {
        self.buf.extend_from_slice(data);
        if self.buf.len() > MAX_LINE && !self.buf.contains(&b'\n') {
            self.buf.clear();
            return Err(ProtocolError("mensagem grande demais".into()));
        }
        let mut msgs = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            let line = &line[..line.len() - 1];
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            let text = String::from_utf8(line.to_vec())
                .map_err(|_| ProtocolError("mensagem invalida: bytes nao-utf-8".into()))?;
            let v: Value = serde_json::from_str(&text)?;
            if !v.is_object() {
                return Err(ProtocolError("mensagem invalida".into()));
            }
            msgs.push(v);
        }
        Ok(msgs)
    }
}

impl Default for LineReader {
    fn default() -> Self {
        Self::new()
    }
}

/// Confere um pedido de conexao. Devolve (host, port, user, cert).
pub fn validate_connect(msg: &Value) -> Result<(String, u32, String, String), ProtocolError> {
    let host = msg
        .get("host")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError("host inválido".into()))?;
    if !host_re().is_match(host) {
        return Err(ProtocolError("host inválido".into()));
    }
    let port = msg
        .get("port")
        .and_then(Value::as_u64)
        .ok_or_else(|| ProtocolError("porta inválida".into()))?;
    if !(0 < port && port < 65536) {
        return Err(ProtocolError("porta inválida".into()));
    }
    let user = msg
        .get("user")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError("usuário inválido".into()))?;
    if !user_re().is_match(user) {
        return Err(ProtocolError("usuário inválido".into()));
    }
    let cert = msg
        .get("cert")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError("pin do certificado inválido".into()))?;
    if !pin_re().is_match(cert) {
        return Err(ProtocolError("pin do certificado inválido".into()));
    }
    Ok((
        host.to_string(),
        port as u32,
        user.to_string(),
        cert.to_string(),
    ))
}

/// Comando fixo do OpenConnect; nada vem do app alem dos 4 valores validados.
pub fn openconnect_argv(exe: &str, host: &str, port: u32, user: &str, cert: &str) -> Vec<String> {
    vec![
        exe.to_string(),
        "--protocol=fortinet".into(),
        format!("{host}:{port}"),
        "--user".into(),
        user.to_string(),
        "--servercert".into(),
        cert.to_string(),
        "--reconnect-timeout".into(),
        "30".into(),
    ]
}

/// So texto digitavel e quebra de linha: nada de Ctrl+C/Ctrl+\ etc. por aqui.
pub fn validate_input(msg: &Value) -> Result<String, ProtocolError> {
    let text = msg
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError("entrada inválida".into()))?;
    if text.chars().count() > MAX_INPUT {
        return Err(ProtocolError("entrada inválida".into()));
    }
    if text.chars().any(|c| (c as u32) < 32 && c != '\n') {
        return Err(ProtocolError("entrada inválida".into()));
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn ok_msg() -> Value {
        json!({"op": "connect", "host": "vpn.exemplo.com", "port": 4443, "user": "joao.silva", "cert": PIN})
    }

    #[test]
    fn line_reader_handles_partial_chunks() {
        let mut r = LineReader::new();
        let mut data = encode(&json!({"op": "ping"}));
        data.extend(encode(&json!({"op": "stop", "force": true})));
        assert!(r.feed(&data[..5]).unwrap().is_empty());
        assert_eq!(
            r.feed(&data[5..]).unwrap(),
            vec![json!({"op": "ping"}), json!({"op": "stop", "force": true})]
        );
    }

    #[test]
    fn line_reader_rejects_garbage() {
        assert!(LineReader::new().feed(b"{nao e json\n").is_err());
        assert!(LineReader::new().feed(b"[1,2]\n").is_err());
        let big = "x".repeat(MAX_LINE + 1).into_bytes();
        assert!(LineReader::new().feed(&big).is_err());
    }

    #[test]
    fn validate_connect_ok_and_bad() {
        assert_eq!(
            validate_connect(&ok_msg()).unwrap(),
            (
                "vpn.exemplo.com".to_string(),
                4443,
                "joao.silva".to_string(),
                PIN.to_string()
            )
        );
        let bad: Vec<Value> = vec![
            json!({"op": "connect", "host": "-c", "port": 4443, "user": "u", "cert": PIN}),
            json!({"op": "connect", "host": "a b", "port": 4443, "user": "u", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": "443", "user": "u", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": true, "user": "u", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": 0, "user": "u", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": 70000, "user": "u", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": 443, "user": "--script=x", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": 443, "user": "", "cert": PIN}),
            json!({"op": "connect", "host": "h", "port": 443, "user": "u", "cert": "a".repeat(64)}),
            json!({"op": "connect", "host": "h", "port": 443, "user": "u", "cert": format!("{PIN} --script=x")}),
            json!({"op": "connect"}),
        ];
        for msg in &bad {
            assert!(validate_connect(msg).is_err(), "{msg}");
        }
    }

    #[test]
    fn argv_is_fixed() {
        assert_eq!(
            openconnect_argv(
                "C:\\oc\\openconnect.exe",
                "vpn.exemplo.com",
                4443,
                "joao",
                PIN
            ),
            vec![
                "C:\\oc\\openconnect.exe",
                "--protocol=fortinet",
                "vpn.exemplo.com:4443",
                "--user",
                "joao",
                "--servercert",
                PIN,
                "--reconnect-timeout",
                "30"
            ]
        );
    }

    #[test]
    fn validate_input_blocks_control_chars() {
        assert_eq!(
            validate_input(&json!({"text": "123456\n"})).unwrap(),
            "123456\n"
        );
        let bad: Vec<Value> = vec![
            json!({"text": "\u{03}"}),
            json!({"text": "a\u{1c}b"}),
            json!({"text": "\r\n"}),
            json!({"text": 5}),
            json!({"text": "x".repeat(5000)}),
        ];
        for msg in &bad {
            assert!(validate_input(msg).is_err(), "{msg}");
        }
    }
}
