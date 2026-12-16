//! Loop da interface: eventos de outras threads e timers, na thread principal.
//!
//! `post`/`call_later` podem ser chamados de qualquer thread (leitura do pty).
//! A assinatura `tick_subscription` desperta a janela a cada `TICK` (100 ms,
//! bem menos que qualquer atraso percebivel); a cada despertar `drain` roda a
//! fila de eventos e `due` dispara os timers vencidos. A precisao dos timers
//! e' de ~100 ms, o suficiente para as etapas de sessao (segundos).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use verkomvpn_core::session::Loop as CoreLoop;

/// Ritmo de despertar da interface e granularidade dos timers.
pub const TICK: Duration = Duration::from_millis(100);

/// Um timer: quando vence + o que fazer.
type Timer = (Instant, Box<dyn FnOnce() + Send>);

pub struct Loop {
    pending: Mutex<VecDeque<Box<dyn FnOnce() + Send>>>,
    timers: Mutex<BTreeMap<u64, Timer>>,
    next_id: AtomicU64,
    /// Mensagens da interface postadas por outras threads (a sessao fala
    /// com a janela por aqui: log, status, token, certificado…).
    inbox: Mutex<VecDeque<crate::state::Message>>,
}

impl Loop {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            pending: Mutex::new(VecDeque::new()),
            timers: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            inbox: Mutex::new(VecDeque::new()),
        })
    }

    /// Assinatura do iced: um tick a cada `TICK` vira `Message::Wake`.
    pub fn tick_subscription(&self) -> iced::Subscription<crate::state::Message> {
        let _ = self; // a assinatura e' estavel: o mesmo hash em toda chamada
        iced::time::every(TICK).map(|_| crate::state::Message::Wake)
    }

    /// Roda a fila de eventos postados por outras threads (thread principal).
    pub fn drain(&self) {
        let mut q = self.pending.lock().unwrap();
        while let Some(f) = q.pop_front() {
            f();
        }
    }

    /// Enfileira uma mensagem da interface (de qualquer thread).
    pub fn post_message(&self, m: crate::state::Message) {
        self.inbox.lock().unwrap().push_back(m);
    }

    /// Timer em segundos (de qualquer thread): o mesmo `call_later` do
    /// trait do core, sem exigir o trait em escopo no lado do app.
    pub fn call_later(&self, sec: u64, f: Box<dyn FnOnce() + Send>) -> u64 {
        CoreLoop::call_later(self, sec, f)
    }

    /// Tira todas as mensagens da caixa de entrada (thread principal).
    pub fn next_messages(&self) -> VecDeque<crate::state::Message> {
        self.inbox.lock().unwrap().split_off(0)
    }

    /// Dispara os timers vencidos (thread principal).
    pub fn due(&self) {
        let now = Instant::now();
        let mut t = self.timers.lock().unwrap();
        let due: Vec<u64> = t
            .iter()
            .filter(|(_, (at, _))| *at <= now)
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            if let Some((_, f)) = t.remove(&id) {
                f();
            }
        }
    }
}

impl CoreLoop for Loop {
    fn post(&self, f: Box<dyn FnOnce() + Send>) {
        self.pending.lock().unwrap().push_back(f);
    }

    fn call_later(&self, sec: u64, f: Box<dyn FnOnce() + Send>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let at = Instant::now() + Duration::from_secs(sec);
        self.timers.lock().unwrap().insert(id, (at, f));
        id
    }

    fn cancel(&self, id: u64) {
        self.timers.lock().unwrap().remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_runs_on_drain() {
        let l = Loop::new();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        l.post(Box::new(move || d.store(true, Ordering::SeqCst)));
        l.drain();
        assert!(done.load(Ordering::SeqCst));
    }

    #[test]
    fn timer_fires_when_due() {
        let l = Loop::new();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        l.call_later(0, Box::new(move || d.store(true, Ordering::SeqCst)));
        l.due();
        assert!(done.load(Ordering::SeqCst));
    }

    #[test]
    fn timer_not_fired_before_delay() {
        let l = Loop::new();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        l.call_later(3600, Box::new(move || d.store(true, Ordering::SeqCst)));
        l.due();
        assert!(!done.load(Ordering::SeqCst));
    }

    #[test]
    fn cancelled_timer_never_fires() {
        let l = Loop::new();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        let id = l.call_later(0, Box::new(move || d.store(true, Ordering::SeqCst)));
        l.cancel(id);
        l.due();
        assert!(!done.load(Ordering::SeqCst));
    }

    #[test]
    fn ids_are_unique() {
        let l = Loop::new();
        let mut ids = Vec::new();
        for _ in 0..4 {
            ids.push(l.call_later(3600, Box::new(|| {})));
        }
        let unique: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
    }

    #[test]
    fn drain_runs_in_order() {
        let l = Loop::new();
        let order = Arc::new(Mutex::new(Vec::<u8>::new()));
        for i in 0..3u8 {
            let o = order.clone();
            l.post(Box::new(move || o.lock().unwrap().push(i)));
        }
        l.drain();
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
    }

    #[test]
    fn inbox_carries_messages_in_order() {
        let l = Loop::new();
        l.post_message(crate::state::Message::Status("a".into()));
        l.post_message(crate::state::Message::Status("b".into()));
        let q = l.next_messages();
        match (&q[0], &q[1]) {
            (crate::state::Message::Status(a), crate::state::Message::Status(b)) => {
                assert_eq!((a.as_str(), b.as_str()), ("a", "b"));
            }
            _ => panic!("mensagens erradas"),
        }
        assert!(l.next_messages().is_empty());
    }

    #[test]
    fn cross_thread_post_reaches_drain() {
        let l = Loop::new();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        let l2 = l.clone();
        std::thread::spawn(move || {
            l2.post(Box::new(move || d.store(true, Ordering::SeqCst)));
        })
        .join()
        .unwrap();
        l.drain();
        assert!(done.load(Ordering::SeqCst));
    }
}
