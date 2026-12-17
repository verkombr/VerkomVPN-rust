//! Senhas — fachada unica para a UI (mesmo criterio do `backend.rs`):
//! **Linux** = chaveiro do sistema (`secrets`), **Windows** =
//! Gerenciador de Credenciais + reserva DPAPI (`winsecrets`). A UI so'
//! conhece `keyring_available` e `Passwords::get/set/clear`, com a mesma
//! assinatura nas duas plataformas (o `user` so' tem sentido no Linux: a
//! leitura confere o esquema legado por usuario).

#[cfg(not(windows))]
pub use crate::secrets::{keyring_available, Passwords};

#[cfg(windows)]
mod windows {
    use std::sync::Mutex;

    /// O "lembre-se" no Windows sempre esta' disponivel (o CredMan ou a
    /// reserva DPAPI aceitam); a falha vira aviso na tela (Python
    /// `save_password`) e nunca impede a conexao.
    pub fn keyring_available() -> bool {
        true
    }

    /// Dele' `winsecrets::Passwords` para a API da UI. `Mutex`: `set`
    /// precisa de `&mut` (`last_error`) e a UI guarda a fachada imutavel.
    pub struct Passwords {
        inner: Mutex<crate::winsecrets::Passwords>,
        where_: Mutex<Option<String>>,
    }

    impl Default for Passwords {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Passwords {
        pub fn new() -> Self {
            Self {
                inner: Mutex::new(crate::winsecrets::Passwords::new()),
                where_: Mutex::new(None),
            }
        }

        /// Testes: armazenamentos explicitos (fakes), como no `winsecrets`.
        #[cfg(test)]
        pub fn with_stores(stores: Vec<std::sync::Arc<dyn crate::winsecrets::Store>>) -> Self {
            Self {
                inner: Mutex::new(crate::winsecrets::Passwords::with_stores(stores, |_| {})),
                where_: Mutex::new(None),
            }
        }

        /// `user` so' existe no Linux (esquema legado); no Windows a chave
        /// e' so' o nome da conexao.
        pub fn get(&self, profile: &str, _user: &str) -> Option<String> {
            self.inner.lock().unwrap().get(profile)
        }

        /// Grava (ou apaga, se vazia); devolve se guardou em algum lugar.
        pub fn set(&self, profile: &str, password: &str) -> bool {
            let mut inner = self.inner.lock().unwrap();
            match inner.set(profile, password) {
                // "" = senha vazia (apagou) — nao e' um "onde"
                Ok(where_) => {
                    *self.where_.lock().unwrap() = (!where_.is_empty()).then_some(where_);
                    true
                }
                Err(_) => {
                    *self.where_.lock().unwrap() = None;
                    false
                }
            }
        }

        pub fn clear(&self, profile: &str) {
            self.inner.lock().unwrap().clear(profile)
        }

        /// Mensagem pronta do `winsecrets` (nunca leva a senha).
        pub fn last_error(&self) -> Option<String> {
            self.inner.lock().unwrap().last_error.clone()
        }

        /// Onde guardou: se nao for o CredMan, a UI loga "guardada em …".
        pub fn last_where(&self) -> Option<String> {
            self.where_.lock().unwrap().clone()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::winsecrets::{PasswordError, Store};
        use std::collections::BTreeMap;
        use std::sync::Arc;

        /// Armazenamento falso para testar a fachada (mesma estrategia
        /// dos testes do `winsecrets`).
        struct Fake {
            fail: bool,
            mem: Mutex<BTreeMap<String, String>>,
        }

        impl Store for Fake {
            fn name(&self) -> &str {
                "fake"
            }
            fn get(&self, key: &str) -> Result<Option<String>, PasswordError> {
                Ok(self.mem.lock().unwrap().get(key).cloned())
            }
            fn set(&self, key: &str, pw: &str) -> Result<(), PasswordError> {
                if self.fail {
                    return Err(PasswordError("recusado".into()));
                }
                self.mem.lock().unwrap().insert(key.into(), pw.into());
                Ok(())
            }
            fn clear(&self, key: &str) -> Result<(), PasswordError> {
                self.mem.lock().unwrap().remove(key);
                Ok(())
            }
        }

        fn fake(fail: bool) -> Arc<dyn Store> {
            Arc::new(Fake {
                fail,
                mem: Mutex::new(BTreeMap::new()),
            }) as Arc<dyn Store>
        }

        #[test]
        fn keyring_is_always_available_on_windows() {
            assert!(keyring_available());
        }

        #[test]
        fn set_returns_true_and_reads_back() {
            let pw = Passwords::with_stores(vec![fake(false)]);
            assert!(pw.set("Cliente", "segredo"));
            assert_eq!(pw.last_where().as_deref(), Some("fake"));
            assert_eq!(pw.get("Cliente", "joao"), Some("segredo".into()));
        }

        #[test]
        fn set_failure_records_error_without_the_password() {
            let pw = Passwords::with_stores(vec![fake(true)]);
            assert!(!pw.set("Cliente", "segredo"));
            let e = pw.last_error().expect("erro registrado");
            assert!(e.contains("fake"));
            assert!(!e.contains("segredo"));
            assert_eq!(pw.last_where(), None);
            assert_eq!(pw.get("Cliente", ""), None);
        }

        #[test]
        fn empty_password_clears_and_never_reports_where() {
            let mut mem = BTreeMap::new();
            mem.insert("Cliente".to_string(), "segredo".to_string());
            let store: Arc<dyn Store> = Arc::new(Fake {
                fail: false,
                mem: Mutex::new(mem),
            }) as Arc<dyn Store>;
            let pw = Passwords::with_stores(vec![store]);
            assert!(pw.set("Cliente", ""));
            assert_eq!(pw.last_where(), None);
            assert_eq!(pw.get("Cliente", ""), None);
        }
    }
}

#[cfg(windows)]
pub use windows::{keyring_available, Passwords};
