//! `--selftest` (Python `selftest()` de `windows/service.py`): usado pelo
//! CI — confere o named pipe (ida-e-volta + recusa de dono errado) e um
//! processo de verdade no runner por pipes.
//!
//! Divergencia declarada do Python: o bloco informativo de ConPTY
//! (pywinpty) nao existe no Rust — RUST-PORT 3.3 define so' o runner
//! por pipes.

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::System::Threading::{CreateEventW, SetEvent};

use crate::pipe::{self, SendHandle};
use crate::runner::PipeRunner;
use verkomvpn_core::servicecore::Runner;

/// Forca o closure `move` a capturar o wrapper inteiro (e nao so' o campo
/// `HANDLE`, que nao e' `Send` — capturas disjuntas do edition 2021).
fn raw(h: SendHandle) -> windows::Win32::Foundation::HANDLE {
    h.0
}

fn stop_event() -> Result<windows::Win32::Foundation::HANDLE, String> {
    // Python: `win32event.CreateEvent(None, True, False, None)`
    unsafe { CreateEventW(None, true, false, None) }.map_err(|e| e.to_string())
}

pub fn run() -> Result<(), String> {
    // Marcadores de progresso (stderr): se o processo morrer no meio do
    // autoteste, o log do CI mostra ate' qual estagio ele chegou.
    eprintln!("selftest: estagio 1 (pipe ida-e-volta)");
    let stop = stop_event()?;
    let h = pipe::create_server(false).map_err(|e| e.to_string())?; // nao roda como SYSTEM
    let got = Arc::new(Mutex::new(None::<Vec<u8>>));
    let reply = Arc::new(Mutex::new(None::<Vec<u8>>));

    // lado do "servico": espera, le' e responde
    let got_t = got.clone();
    let h1 = h.clone();
    let stop1 = SendHandle(stop);
    let t1 = thread::spawn(move || {
        if pipe::wait_client(h1.handle(), raw(stop1)).unwrap_or(false) {
            let data = h1.read().unwrap_or_default();
            *got_t.lock().unwrap() = Some(data);
            let _ = h1.write(b"pong\n");
        }
    });

    // lado do "app": conecta e troca as mensagens
    let client = pipe::connect_client(3000, 5, false).map_err(|e| e.to_string())?;
    client.write(b"ping\n").map_err(|e| e.to_string())?;
    *reply.lock().unwrap() = Some(client.read().map_err(|e| e.to_string())?);
    drop(client);

    // Python: `t.join(5)` — so' bloqueia ate' o "servico" entregar o ping
    let fim = Instant::now() + Duration::from_secs(5);
    while got.lock().unwrap().is_none() && Instant::now() < fim {
        thread::sleep(Duration::from_millis(50));
    }
    if got.lock().unwrap().is_some() {
        let _ = t1.join();
    }
    if got.lock().unwrap().as_deref() != Some(b"ping\n") {
        return Err(format!("pipe: got={:?}", *got.lock().unwrap()));
    }
    if reply.lock().unwrap().as_deref() != Some(b"pong\n") {
        return Err(format!("pipe: reply={:?}", *reply.lock().unwrap()));
    }
    pipe::disconnect_client(h.handle());
    eprintln!("selftest: estagio 1 ok");

    // o app precisa RECUSAR um pipe cujo dono nao seja SYSTEM
    eprintln!("selftest: estagio 2 (recusa de dono errado)");
    let hraw = SendHandle(h.handle());
    let stop2 = SendHandle(stop);
    let t2 = thread::spawn(move || {
        let _ = pipe::wait_client(raw(hraw), raw(stop2));
    });
    eprintln!("selftest: estagio 2 (conectando)");
    match pipe::connect_client(3000, 1, true) {
        Ok(_) => return Err("o app aceitou um pipe que não é do serviço".into()),
        Err(e) => {
            if !e.to_string().contains("segurança") {
                return Err(e.to_string());
            }
        }
    }
    eprintln!("selftest: estagio 2 (recusado como esperado)");
    // Python: `t.join(5)` com thread daemon — aqui destrava o espera para
    // o processo poder terminar
    eprintln!("selftest: estagio 2 (set stop)");
    let _ = unsafe { SetEvent(stop) };
    pipe::disconnect_client(h.handle());
    eprintln!("selftest: estagio 2 (desconectado)");
    let _ = t2.join();
    println!("pipe com dono errado recusado: ok");

    // runner padrao (pipes): entrada e saida com um processo de verdade
    eprintln!("selftest: estagio 3 (runner por pipes)");
    let outs = Arc::new(Mutex::new(Vec::<String>::new()));
    let codes = Arc::new(Mutex::new(Vec::<i64>::new()));
    let o2 = outs.clone();
    let c2 = codes.clone();
    let r = PipeRunner::new(
        &[
            "C:\\Windows\\System32\\cmd.exe".to_string(),
            "/v:on".to_string(),
            "/c".to_string(),
            "set /p X= & echo VERKOM_!X!".to_string(),
        ],
        Box::new(move |s: &str| o2.lock().unwrap().push(s.to_string())),
        Box::new(move |c: i64| c2.lock().unwrap().push(c)),
        Box::new(|m: &str| eprintln!("selftest: {m}")), // diagnostico no CI
    )
    .map_err(|e| e.to_string())?;
    eprintln!("selftest: estagio 3 ok (processo iniciado)");
    r.write("OK\n");
    let fim = Instant::now() + Duration::from_secs(15);
    while codes.lock().unwrap().is_empty() && Instant::now() < fim {
        thread::sleep(Duration::from_millis(100));
    }
    let joined = outs.lock().unwrap().join("");
    if !joined.contains("VERKOM_OK") {
        return Err(format!("{joined:?}"));
    }
    let cs = codes.lock().unwrap().clone();
    if cs != [0] {
        return Err(format!("códigos: {cs:?}"));
    }
    println!("selftest ok: named pipe + runner por pipes");
    Ok(())
}
