//! Como o tunel e iniciado, por plataforma.
//!
//! - **Linux** (`backend_linux`): pty + helper instalado pelo .deb
//!   (`pkexec`) ou `sudo -n` em modo desenvolvimento.
//! - **Windows**: o motor roda no servico LocalSystem e o app conversa
//!   com o pipe dele (`winclient`, port de `windows/client.py`). No
//!   Windows so existe o OpenConnect (Python: `# no Windows so existe
//!   o OpenConnect`).

/// Backend da plataforma atual (e' o que entra na sessao).
pub fn new_backend() -> std::sync::Arc<dyn verkomvpn_core::session::Backend> {
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(crate::backend_linux::Pty)
    }
    #[cfg(windows)]
    {
        std::sync::Arc::new(crate::winclient::Win)
    }
}

/// O motor escolhido esta disponivel?
#[cfg(windows)]
pub fn engine_installed(engine: &str) -> bool {
    engine == verkomvpn_core::ENGINE_OPENCONNECT
}

#[cfg(not(windows))]
pub use crate::backend_linux::*;
