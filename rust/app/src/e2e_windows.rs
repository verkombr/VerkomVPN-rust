//! Teste de ponta a ponta do app no Windows: a `Session` de verdade, com o
//! backend do app (`winclient::Win`), a sondagem TLS e o pin do certificado,
//! conecta pelo servico instalado ao FortiGate falso.
//!
//! Roda so no CI, pelo `packaging/windows/e2e_app.py`, que sobe o FortiGate
//! falso, passa a porta em `VERKOMVPN_E2E_PORT` e depois confere que a senha
//! chegou byte a byte e UMA unica vez (o FortiGate falso nega o login; um app
//! que reenviasse a senha geraria mais de uma tentativa).

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use verkomvpn_core::config::Config;
use verkomvpn_core::session::{Loop as _, Session, Ui};
use verkomvpn_core::ENGINE_OPENCONNECT;

struct TestUi {
    log: Mutex<Vec<String>>,
    done: Mutex<Option<mpsc::Sender<String>>>,
}

impl TestUi {
    fn push(&self, s: String) {
        println!("[app] {s}");
        self.log.lock().unwrap().push(s);
    }
    fn end(&self, msg: String) {
        if let Some(tx) = self.done.lock().unwrap().take() {
            let _ = tx.send(msg);
        }
    }
}

impl Ui for TestUi {
    fn log(&self, text: &str) {
        self.push(text.to_string());
    }
    fn status(&self, text: &str) {
        self.push(format!("status: {text}"));
    }
    fn ask_token(&self, _session: Arc<Session>) {
        // o FortiGate falso nao pede token
        self.push("TOKEN PEDIDO (inesperado)".into());
        self.end("token pedido".into());
    }
    fn close_token(&self) {}
    fn notify(&self, title: &str, body: &str) {
        self.push(format!("aviso: {title}: {body}"));
    }
    fn confirm_cert(
        &self,
        key: &str,
        _old: &str,
        _new: &str,
        on_answer: Box<dyn FnOnce(bool) + Send>,
    ) {
        // config novo: o certificado e "novo", nunca "alterado"
        self.push(format!("CERTIFICADO ALTERADO (inesperado): {key}"));
        on_answer(false);
    }
    fn changed(&self, _session: Arc<Session>) {}
    fn finished(&self, _session: Arc<Session>, msg: &str) {
        self.push(format!("fim: {msg}"));
        self.end(msg.to_string());
    }
}

#[test]
#[ignore = "precisa do servico instalado e do FortiGate falso (packaging/windows/e2e_app.py)"]
fn e2e_app_conecta_pelo_servico() {
    let port: u32 = std::env::var("VERKOMVPN_E2E_PORT")
        .expect("VERKOMVPN_E2E_PORT (porta do FortiGate falso)")
        .parse()
        .expect("porta invalida");
    let password =
        std::env::var("VERKOMVPN_E2E_PASSWORD").unwrap_or_else(|_| "Sénha 123!@#".to_string());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let mut cfg = Config::new(path.clone());
    cfg.load();
    cfg.save().unwrap();

    let (tx, rx) = mpsc::channel();
    let ui = Arc::new(TestUi {
        log: Mutex::new(Vec::new()),
        done: Mutex::new(Some(tx)),
    });
    let lp = crate::loop_::Loop::new();
    let gw = format!("127.0.0.1:{port}");
    let s = Session::new(
        "E2E",
        vec![gw.clone()],
        "teste",
        &password,
        ENGINE_OPENCONNECT,
        false,
        cfg,
        ui.clone(),
        Arc::new(crate::winclient::Win),
        lp.clone(),
        crate::state::tls_probe(),
    );
    lp.post(Box::new(move || s.start()));

    // o mesmo laco da janela: eventos e timers na "thread principal"
    let deadline = Instant::now() + Duration::from_secs(90);
    let msg = loop {
        lp.drain();
        lp.due();
        if let Ok(m) = rx.try_recv() {
            break m;
        }
        assert!(Instant::now() < deadline, "a sessao nao terminou em 90 s");
        std::thread::sleep(crate::loop_::TICK);
    };
    // deixa o logout/kill do servico terminar antes de o FortiGate falso sair
    let fim = Instant::now() + Duration::from_secs(3);
    while Instant::now() < fim {
        lp.drain();
        lp.due();
        std::thread::sleep(crate::loop_::TICK);
    }
    println!("E2E_APP_FIM: {msg}");

    let log = ui.log.lock().unwrap().join("\n");
    assert!(!log.contains(&password), "a senha apareceu no log do app");
    assert!(
        !log.contains("inesperado"),
        "o app fez algo inesperado:\n{log}"
    );
    // TOFU: o certificado do link ficou fixado no config
    let mut disk = Config::new(path);
    disk.load();
    assert!(
        disk.certs().contains_key(&gw),
        "o certificado de {gw} nao foi fixado:\n{log}"
    );
}
