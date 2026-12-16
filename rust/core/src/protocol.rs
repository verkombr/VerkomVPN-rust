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
