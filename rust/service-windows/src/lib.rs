//! `VerkomVPN-Service` (RUST-PORT 3.3): o named pipe, o runner por pipes e o
//! host do servico do Windows (LocalSystem).
//!
//! O binario `VerkomVPN-Service` (`main.rs`) so' despacha a linha de comando
//! (`--install`/`--stop`/`--uninstall`/`--selftest`/servico); o backend do
//! app (parte 3d) reusa [`pipe`] do lado cliente, e o servico reusa o resto.

// no Linux so' a logica pura (SDDL, codigos de EOF, codificacao de argv)
// e compilada e testada; o Win32 vive dentro de cada modulo
#[cfg_attr(not(windows), allow(dead_code))]
pub mod args;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod log;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod pipe;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod runner;
// o corpo do servico so' existe no Windows
#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
pub mod selftest;
#[cfg(windows)]
pub mod server;
#[cfg(windows)]
pub mod svc;
