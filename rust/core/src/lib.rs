//! Logica independente de plataforma (port de `core.py`, `session.py`,
//! `protocol.py`, `servicecore.py`, `updates.py`, `diagnostics.py` e
//! `theme.py` do VerkomVPN em Python).
//!
//! Nada de interface grafica nem de privilegios: so logica + testes.
#![forbid(unsafe_code)]

pub mod cert;
pub mod config;
pub mod diagnostics;
pub mod failover;
pub mod forticlient;
pub mod gateway;
pub mod prompts;
pub mod protocol;
pub mod servicecore;
pub mod session;
pub mod theme;
pub mod updates;

pub const PROBE_TIMEOUT: u64 = 3; // s por link no teste de failover
pub const RECONNECT_DELAY: u64 = 5; // s depois que o tunel cai (modo persistente)
pub const OFFLINE_RETRY: u64 = 15; // s entre rodadas quando nenhum link responde

/// O unico motor: OpenConnect (`--protocol=fortinet`). O openfortivpn saiu
/// no app Rust; o campo `engine` de configs antigas e' ignorado.
pub const ENGINE_OPENCONNECT: &str = "openconnect";

/// Versao do pacote (usada no "pong" do servico e no User-Agent das atualizacoes).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO: &str = "verkombr/VerkomVPN";

pub const PASSWORD_REJECTED: &str =
    "Senha recusada pelo servidor. Confira a senha (o app não tenta de novo para não bloquear o usuário).";

/// Nome do motor para o log ("OpenConnect").
pub fn engine_label(_engine: &str) -> &'static str {
    "OpenConnect"
}
