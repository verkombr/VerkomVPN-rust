//! `--screenshots DIR`: abre a janela com conexoes de exemplo, tira as fotos
//! nos dois temas (desconectado, conectado, editor) e fecha. So' o CI usa
//! (equivalente do `--screenshots` da versao Python).
//!
//! Usa o estado real do app e a `Session` de verdade. Apenas o cliente VPN e'
//! falso: um backend que "conecta" na hora, para fotografar o estado
//! "Conectado" sem servidor. Nao toca na bandeja, no chaveiro, no config do
//! usuario nem na rede.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use iced::{window, Task};
use serde_json::json;
use verkomvpn_core::config::Config;
use verkomvpn_core::session::{Backend, Probe, Session, SessionEvents, TunnelHandle};
use verkomvpn_core::ENGINE_OPENCONNECT;

use crate::state::{AppState, Message, UiBridge};

/// Certificado de exemplo (o mesmo dos testes do core).
const DEMO_CERT: &[u8] = include_bytes!("../../core/tests/data/cert-rsa.der");
const DEMO_NAME: &str = "Prefeitura Exemplo";

#[derive(Clone)]
pub enum Event {
    Step,
    Taken(String, window::Screenshot),
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Event::Step => f.write_str("Step"),
            Event::Taken(n, _) => f.debug_tuple("Taken").field(n).finish(),
        }
    }
}

enum Step {
    Do(Message),
    Connect,
    Shot(&'static str),
    Quit,
}

impl Step {
    fn label(&self) -> &'static str {
        match self {
            Step::Do(_) => "acao",
            Step::Connect => "conectar",
            Step::Shot(n) => n,
            Step::Quit => "sair",
        }
    }
}

struct Script {
    dir: PathBuf,
    steps: Vec<Step>,
    ok: bool,
}

static SCRIPT: Mutex<Option<Script>> = Mutex::new(None);

/// Pasta das capturas, se o app foi aberto com `--screenshots DIR`.
pub fn requested() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == "--screenshots")?;
    Some(PathBuf::from(args.get(i + 1)?))
}

/// Estado inicial: config temporario com conexoes de exemplo.
pub fn boot(dir: PathBuf) -> (AppState, Task<Message>) {
    let _ = std::fs::create_dir_all(&dir);
    // pasta propria a cada execucao (os testes rodam em paralelo no mesmo processo)
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let cfg_dir =
        std::env::temp_dir().join(format!("verkomvpn-capturas-{}-{n}", std::process::id()));
    let _ = std::fs::create_dir_all(&cfg_dir);
    let mut config = Config::new(cfg_dir.join("config.json"));
    config.data = json!({
        "profiles": {
            "Prefeitura Exemplo": {"gateways": ["vpn0.exemplo.com:4443", "vpn1.exemplo.com:4444",
                                               "vpn2.exemplo.com:4445"],
                                   "user": "usuario", "persistent": true},
            "Hospital Central": {"gateways": ["vpn0.exemplo.com:4443"], "user": "usuario"},
            "Escritório Matriz": {"gateways": ["vpn0.exemplo.com:4443", "vpn1.exemplo.com:4444"],
                                  "user": "usuario"},
            "Cliente Demonstração": {"gateways": ["vpn0.exemplo.com:4443"], "user": "usuario",
                                     "persistent": true},
        },
        "certs": {},
        "last": DEMO_NAME,
        "theme": "light",
        "check_updates": false,
        "hide_on_connect": false,
    });
    let _ = config.save();
    let mut state = AppState::with_config(config);
    state.engine_available = |_| true;

    let mut steps = vec![
        Step::Do(Message::ProfileSelected(DEMO_NAME.into())),
        Step::Do(Message::PwField("senha-exemplo".into())),
    ];
    for (theme, tag) in [("light", "claro"), ("dark", "escuro")] {
        steps.push(Step::Do(Message::ApplyTheme(theme.into())));
        steps.push(Step::Shot(if tag == "claro" {
            "claro-1-desconectado"
        } else {
            "escuro-1-desconectado"
        }));
        steps.push(Step::Connect);
        steps.push(Step::Shot(if tag == "claro" {
            "claro-2-conectado"
        } else {
            "escuro-2-conectado"
        }));
        steps.push(Step::Do(Message::ConnectClicked)); // desconectar
        steps.push(Step::Do(Message::EditorEdit));
        steps.push(Step::Shot(if tag == "claro" {
            "claro-3-editar"
        } else {
            "escuro-3-editar"
        }));
        steps.push(Step::Do(Message::EditorCancel));
        steps.push(Step::Do(Message::MenuToggled));
        steps.push(Step::Shot(if tag == "claro" {
            "claro-4-menu"
        } else {
            "escuro-4-menu"
        }));
        steps.push(Step::Do(Message::MenuToggled));
        steps.push(Step::Do(Message::MenuSettings));
        steps.push(Step::Shot(if tag == "claro" {
            "claro-5-configuracoes"
        } else {
            "escuro-5-configuracoes"
        }));
        steps.push(Step::Do(Message::SettingsCancel));
        steps.push(Step::Do(Message::MenuAbout));
        steps.push(Step::Shot(if tag == "claro" {
            "claro-6-sobre"
        } else {
            "escuro-6-sobre"
        }));
        steps.push(Step::Do(Message::AboutClosed));
    }
    steps.push(Step::Quit);
    steps.reverse(); // pop() tira do fim
    *SCRIPT.lock().unwrap() = Some(Script {
        dir,
        steps,
        ok: true,
    });

    // espera a janela abrir e desenhar antes do primeiro passo
    schedule(&state, 2);
    (state, Task::none())
}

fn schedule(state: &AppState, sec: u64) {
    let lp = state.loop_.clone();
    state.loop_.call_later(
        sec,
        Box::new(move || lp.post_message(Message::Shots(Event::Step))),
    );
}

/// Um passo do roteiro (chamado pelo `update` do main).
pub fn handle(state: &mut AppState, ev: Event) -> Task<Message> {
    match ev {
        Event::Taken(name, shot) => {
            let mut guard = SCRIPT.lock().unwrap();
            if let Some(s) = guard.as_mut() {
                let path = s.dir.join(format!("{name}.png"));
                match save_png(&path, shot.size.width, shot.size.height, &shot.rgba) {
                    Ok(()) => println!("captura salva: {}", path.display()),
                    Err(e) => {
                        eprintln!("falha ao salvar {}: {e}", path.display());
                        s.ok = false;
                    }
                }
            }
            drop(guard);
            schedule(state, 1);
            Task::none()
        }
        Event::Step => {
            let step = SCRIPT.lock().unwrap().as_mut().and_then(|s| s.steps.pop());
            println!(
                "capturas: passo {}",
                step.as_ref().map_or("fim", Step::label)
            );
            match step {
                Some(Step::Do(m)) => {
                    state.pump_once(m);
                    schedule(state, 1);
                    Task::none()
                }
                Some(Step::Connect) => {
                    connect_demo(state);
                    // a sessao passa pela sondagem e "conecta" em poucos ticks
                    schedule(state, 2);
                    Task::none()
                }
                Some(Step::Shot(name)) => match state.window {
                    Some(id) => window::screenshot(id)
                        .map(move |s| Message::Shots(Event::Taken(name.to_string(), s))),
                    None => {
                        eprintln!("janela ainda nao abriu; tentando de novo");
                        if let Some(s) = SCRIPT.lock().unwrap().as_mut() {
                            s.steps.push(Step::Shot(name));
                        }
                        schedule(state, 1);
                        Task::none()
                    }
                },
                Some(Step::Quit) | None => {
                    let ok = SCRIPT.lock().unwrap().as_ref().is_some_and(|s| s.ok);
                    let _ = std::fs::remove_file(state.config.path.clone());
                    if !ok {
                        std::process::exit(1);
                    }
                    iced::exit()
                }
            }
        }
    }
}

/// Sessao de verdade com cliente VPN falso.
fn connect_demo(state: &mut AppState) {
    let Some(p) = state.config.profiles().get(DEMO_NAME).cloned() else {
        return;
    };
    let gws = p["gateways"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|g| g.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let probe: Arc<Probe> = Arc::new(|_host, _port| Ok(DEMO_CERT.to_vec()));
    let s = Session::new(
        DEMO_NAME,
        gws,
        "usuario",
        "senha-exemplo",
        ENGINE_OPENCONNECT,
        true,
        state.config.clone(),
        Arc::new(UiBridge {
            loop_: state.loop_.clone(),
        }),
        Arc::new(DemoBackend),
        state.loop_.clone(),
        probe,
    );
    state.session = Some(s.clone());
    s.start();
}

struct DemoBackend;
struct DemoHandle(SessionEvents);

impl Backend for DemoBackend {
    fn start(
        &self,
        events: SessionEvents,
        _engine: &str,
        _host: &str,
        _port: u32,
        _user: &str,
        _cert_sha256: &str,
        _cert_pin: Option<&str>,
    ) -> Result<Box<dyn TunnelHandle>, std::io::Error> {
        // a mesma linha que o OpenConnect imprime quando o tunel sobe
        events.on_output("Connected as 10.0.0.2, using SSL\nConfigured as 10.0.0.2\n");
        Ok(Box::new(DemoHandle(events)))
    }
}

impl TunnelHandle for DemoHandle {
    fn write(&self, _text: &str) -> Result<(), std::io::Error> {
        Ok(())
    }
    fn stop(&self, _force: bool) {
        self.0.on_exit(0);
    }
}

/// PNG RGBA 8 bits sem compressao (blocos "stored" do deflate): evita uma
/// biblioteca nova so' para o CI. Arquivos maiores, mas legiveis em qualquer
/// visualizador.
pub fn save_png(path: &Path, w: u32, h: u32, rgba: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, encode_png(w, h, rgba))
}

fn encode_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let row = w as usize * 4;
    let mut raw = Vec::with_capacity((row + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0); // filtro "None"
        raw.extend_from_slice(&rgba[y * row..(y + 1) * row]);
    }
    let mut z = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    if chunks.peek().is_none() {
        z.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(c) = chunks.next() {
        z.push(u8::from(chunks.peek().is_none()));
        let n = c.len() as u16;
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&(!n).to_le_bytes());
        z.extend_from_slice(c);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8 bits, RGBA
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O roteiro e' global: os testes que chamam `boot` rodam um de cada vez.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// O passo agendado pelo roteiro precisa chegar a fila que o `update`
    /// do main executa (foi o que travou a primeira versao no CI).
    #[test]
    fn scheduled_step_reaches_the_update_queue() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _task) = boot(dir.path().to_path_buf());
        assert!(state.config.profiles().contains_key(DEMO_NAME));
        let t0 = std::time::Instant::now();
        while state.shots_queue.is_empty() {
            assert!(t0.elapsed().as_secs() < 30, "o primeiro passo nao chegou");
            std::thread::sleep(std::time::Duration::from_millis(100));
            state.pump_once(Message::Wake);
        }
        assert!(matches!(state.shots_queue[0], Event::Step));
        // o primeiro passo seleciona a conexao de exemplo
        let ev = state.shots_queue.remove(0);
        let _ = handle(&mut state, ev);
        assert_eq!(state.selected.as_deref(), Some(DEMO_NAME));
        let _ = std::fs::remove_file(&state.config.path);
    }

    /// O passo "conectar" (que travou no CI) chega a "Conectado".
    #[test]
    fn demo_connect_reaches_connected() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _task) = boot(dir.path().to_path_buf());
        connect_demo(&mut state);
        let t0 = std::time::Instant::now();
        while !state.session.as_ref().is_some_and(|s| s.connected()) {
            assert!(
                t0.elapsed().as_secs() < 30,
                "a sessao de exemplo nao conectou"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
            state.pump_once(Message::Wake);
        }
        // sem bandeja (CI) a janela nao se esconde ao conectar (Python idem)
        assert!(!state.pending_hide);
        // e desconecta pelo botao, como no roteiro
        state.pump_once(Message::ConnectClicked);
        assert_eq!(state.status, "Desconectando…");
        let t0 = std::time::Instant::now();
        while state.session.is_some() {
            assert!(
                t0.elapsed().as_secs() < 30,
                "a sessao de exemplo nao desconectou"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
            state.pump_once(Message::Wake);
        }
        // a mensagem final fica na tela (ficava "Desconectando…" para sempre)
        assert_eq!(state.status, "Desconectado");
        let _ = std::fs::remove_file(&state.config.path);
    }

    #[test]
    fn crc_and_adler_known_values() {
        assert_eq!(crc32(b"IEND"), 0xae42_6082);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    fn png_has_signature_and_chunks() {
        let px = vec![255u8; 3 * 2 * 4];
        let png = encode_png(3, 2, &px);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }
}
