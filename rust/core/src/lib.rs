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

pub const ENGINE_OPENCONNECT: &str = "openconnect";
pub const ENGINE_OPENFORTIVPN: &str = "openfortivpn";
pub const ENGINES: [&str; 2] = [ENGINE_OPENCONNECT, ENGINE_OPENFORTIVPN];
pub const DEFAULT_ENGINE: &str = ENGINE_OPENCONNECT;

pub const ENGINE_LABELS: [(&str, &str); 2] = [
    (ENGINE_OPENCONNECT, "OpenConnect"),
    (ENGINE_OPENFORTIVPN, "openfortivpn"),
];

/// Versao do pacote (usada no "pong" do servico e no User-Agent das atualizacoes).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO: &str = "verkombr/VerkomVPN";

pub const PASSWORD_REJECTED: &str =
    "Senha recusada pelo servidor. Confira a senha (o app não tenta de novo para não bloquear o usuário).";

pub fn engine_label(engine: &str) -> &'static str {
    ENGINE_LABELS
        .iter()
        .find(|(k, _)| *k == engine)
        .map(|(_, l)| *l)
        .unwrap_or(ENGINE_OPENCONNECT)
}
