//! Senhas salvas no chaveiro do sistema (port de `linux/secrets.py`).
//!
//! Esquema `br.verkom.vpn.profile`, atributo `profile` = nome da conexao,
//! rotulo `VerkomVPN: {nome}`. A leitura tambem confere o esquema antigo
//! `br.verkom.vpn` (atributo `user`), so leitura: assim a troca do Python
//! para o Rust nao perde senha salva.
//!
//! Detalhe do spec: o map de atributos precisa levar `xdg:schema` = nome do
//! esquema; sem isso o item gravado nao e encontrado nas buscas.
//!
//! A API usada e' a `blocking` da crate (sem runtime assincrono): cada
//! operacao bloqueia a thread principal por um instante de D-Bus, o que e'
//! aceitavel para uma senha gravada/consultada uma vez por conexao.

use std::collections::HashMap;
use std::sync::OnceLock;

use secret_service::blocking::{Item, SecretService};
use secret_service::EncryptionType;

/// Esquema atual (leitura e gravacao).
pub const SCHEMA_PROFILE: &str = "br.verkom.vpn.profile";
/// Esquema antigo do Python (so leitura).
pub const SCHEMA_LEGACY: &str = "br.verkom.vpn";

/// Atributos do item: `profile` + `xdg:schema` (obrigatorio para achá-lo).
pub fn profile_attributes(profile: &str) -> HashMap<String, String> {
    HashMap::from([
        ("profile".to_string(), profile.to_string()),
        ("xdg:schema".to_string(), SCHEMA_PROFILE.to_string()),
    ])
}

/// Atributos da busca no esquema antigo (rotulo do item nao importa).
pub fn legacy_attributes(user: &str) -> HashMap<String, String> {
    HashMap::from([
        ("user".to_string(), user.to_string()),
        ("xdg:schema".to_string(), SCHEMA_LEGACY.to_string()),
    ])
}

/// Nome exibido pelo chaveiro para o item.
pub fn item_label(profile: &str) -> String {
    format!("VerkomVPN: {profile}")
}

/// O chaveiro esta disponivel? (cacheia: a tentativa de conexao e' lenta)
fn available() -> bool {
    static AVAIL: OnceLock<bool> = OnceLock::new();
    *AVAIL.get_or_init(|| SecretService::connect(EncryptionType::Dh).is_ok())
}

/// Chaveiro disponivel para o app (checkbox "Salvar senha" da tela).
pub fn keyring_available() -> bool {
    available()
}

/// Senhas das conexoes. Os metodos nunca paniqueiam: sem chaveiro, o app
/// segue pedindo a senha a cada conexao (comportamento do Python).
#[derive(Default)]
pub struct Passwords;

impl Passwords {
    /// Construtor unico (o clippy nao aceita `unit::default()`; no
    /// Windows a fachada `pw` tambem expoe `new()`, entao a UI usa a
    /// mesma chamada nas duas plataformas).
    pub fn new() -> Self {
        Self
    }

    /// Busca a senha: esquema atual primeiro; senao, o antigo (por usuario).
    pub fn get(&self, profile: &str, user: &str) -> Option<String> {
        if !available() {
            return None;
        }
        let ss = SecretService::connect(EncryptionType::Dh).ok()?;
        if let Some(secret) = find_secret(&ss, &profile_attributes(profile)) {
            return Some(secret);
        }
        if user.is_empty() {
            return None;
        }
        find_secret(&ss, &legacy_attributes(user))
    }

    /// Grava a senha; vazio apaga (nao guardar mais).
    pub fn set(&self, profile: &str, password: &str) -> bool {
        if !available() {
            return false;
        }
        let ss = match SecretService::connect(EncryptionType::Dh) {
            Ok(ss) => ss,
            Err(_) => return false,
        };
        if password.is_empty() {
            delete_items(&ss, &profile_attributes(profile));
            return true;
        }
        let attrs = profile_attributes(profile);
        let collection = match ss.get_default_collection() {
            Ok(c) => c,
            Err(_) => return false,
        };
        if let Some(item) = first_item(&ss, &attrs) {
            item.set_secret(password.as_bytes(), "text/plain").is_ok()
        } else {
            collection
                .create_item(
                    &item_label(profile),
                    attr_refs(&attrs),
                    password.as_bytes(),
                    true,
                    "text/plain",
                )
                .is_ok()
        }
    }

    /// Apaga a senha da conexao (so o esquema atual).
    // `#[allow(dead_code)]`: usado ao excluir um perfil, proximo commit.
    #[allow(dead_code)]
    pub fn clear(&self, profile: &str) {
        if !available() {
            return;
        }
        if let Ok(ss) = SecretService::connect(EncryptionType::Dh) {
            delete_items(&ss, &profile_attributes(profile));
        }
    }
}

fn attr_refs(m: &HashMap<String, String>) -> HashMap<&str, &str> {
    m.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

fn first_item<'a>(ss: &'a SecretService<'a>, attrs: &HashMap<String, String>) -> Option<Item<'a>> {
    let found = ss.search_items(attr_refs(attrs)).ok()?;
    found
        .unlocked
        .into_iter()
        .next()
        .or_else(|| found.locked.into_iter().next())
}

fn find_secret(ss: &SecretService<'_>, attrs: &HashMap<String, String>) -> Option<String> {
    let item = first_item(ss, attrs)?;
    item.ensure_unlocked().ok()?;
    let bytes = item.get_secret().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn delete_items(ss: &SecretService<'_>, attrs: &HashMap<String, String>) {
    let found = match ss.search_items(attr_refs(attrs)) {
        Ok(f) => f,
        Err(_) => return,
    };
    for item in found.unlocked.into_iter().chain(found.locked) {
        let _ = item.delete();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_search_needs_schema_attribute() {
        // Regra do spec: sem `xdg:schema` o item gravado nao e achado.
        let attrs = profile_attributes("Prefeitura Exemplo");
        assert_eq!(attrs.get("profile").unwrap(), "Prefeitura Exemplo");
        assert_eq!(attrs.get("xdg:schema").unwrap(), SCHEMA_PROFILE);
    }

    #[test]
    fn legacy_search_uses_old_schema_and_user() {
        let attrs = legacy_attributes("joao.silva");
        assert_eq!(attrs.get("user").unwrap(), "joao.silva");
        assert_eq!(attrs.get("xdg:schema").unwrap(), SCHEMA_LEGACY);
    }

    #[test]
    fn item_label_matches_python() {
        assert_eq!(
            item_label("Prefeitura Exemplo"),
            "VerkomVPN: Prefeitura Exemplo"
        );
    }

    #[test]
    fn keyring_probe_does_not_panic() {
        // Sem chaveiro no ambiente de teste: deve responder false, nao derrubar.
        let _ = keyring_available();
    }
}
