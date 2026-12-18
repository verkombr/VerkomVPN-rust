//! config.json: conexoes, certificados fixados e preferencias (port de `core.py`).
//!
//! Chaves desconhecidas sao preservadas: o arquivo e lido/gravado como JSON
//! livre, so `profiles` e `certs` sao garantidos.

use std::fs;
use std::io;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use std::path::Path;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use serde_json::{Map, Value};

use crate::DEFAULT_ENGINE;
use crate::ENGINES;

#[cfg(unix)]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[cfg(windows)]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(PathBuf::from)
}

/// Pasto de configuracao por plataforma (o app usa a mesma regra).
pub fn config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        // Python: `os.environ.get("APPDATA") or os.path.expanduser("~")`
        let base = match std::env::var("APPDATA") {
            Ok(v) => v,
            Err(_) => home_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        PathBuf::from(base).join(if cfg!(feature = "teste") {
            "VerkomVPN-Rust-Teste"
        } else {
            "VerkomVPN"
        })
    }
    #[cfg(target_os = "macos")]
    {
        home_dir()
            .map(|p| p.join("Library/Application Support/VerkomVPN"))
            .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| {
            home_dir()
                .map(|p| p.join(".config"))
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        });
        Path::new(&base).join(if cfg!(feature = "teste") {
            "verkomvpn-rust-teste"
        } else {
            "verkomvpn"
        })
    }
}

/// Pasta da versao normal (a versao de teste copia a config de la).
fn product_config_dir() -> PathBuf {
    let teste = config_dir();
    let name = teste.file_name().map(|n| n.to_string_lossy().into_owned());
    let real = match name.as_deref() {
        Some("VerkomVPN-Rust-Teste") => "VerkomVPN",
        _ => "verkomvpn",
    };
    teste.with_file_name(real)
}

/// Configuracao da versao pre-1.0 (migrada na primeira leitura).
pub fn legacy_config_dirs() -> Vec<PathBuf> {
    // versao de teste: primeiro a config da versao normal (copiada, nunca movida)
    let teste: Vec<PathBuf> = if cfg!(feature = "teste") {
        vec![product_config_dir()]
    } else {
        Vec::new()
    };
    #[cfg(not(target_os = "windows"))]
    let antiga = vec![home_dir()
        .map(|p| p.join(".config/vpn-verkom"))
        .unwrap_or_default()];
    #[cfg(target_os = "windows")]
    let antiga: Vec<PathBuf> = Vec::new();
    teste.into_iter().chain(antiga).collect()
}

/// config.json: conexoes, certificados fixados e preferencias.
#[derive(Clone)]
pub struct Config {
    pub dir: PathBuf,
    pub path: PathBuf,
    /// Diretorio legado testado quando `path` ainda nao existe (vazio nos testes).
    pub legacy_dirs: Vec<PathBuf>,
    pub data: Value,
}

impl Config {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        Self {
            dir,
            path,
            legacy_dirs: legacy_config_dirs(),
            data: Value::Object(Map::new()),
        }
    }

    /// Versao de teste: sem diretorio legado (o equivalente do monkey-patch de
    /// `LEGACY_CONFIG_DIRS` nos testes Python).
    pub fn new_with_legacy(path: impl Into<PathBuf>, legacy_dirs: Vec<PathBuf>) -> Self {
        let mut c = Self::new(path);
        c.legacy_dirs = legacy_dirs;
        c
    }

    /// Le o arquivo (migrando o legado se for o caso). Arquivo ausente/quebrado
    /// vira configuracao vazia.
    pub fn load(&mut self) -> &mut Self {
        self.migrate_legacy();
        match fs::read_to_string(&self.path) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(v) => self.data = v,
                Err(_) => self.data = Value::Object(Map::new()),
            },
            Err(_) => self.data = Value::Object(Map::new()),
        }
        if let Some(obj) = self.data.as_object_mut() {
            obj.entry("profiles")
                .or_insert_with(|| Value::Object(Map::new()));
            obj.entry("certs")
                .or_insert_with(|| Value::Object(Map::new()));
        }
        self
    }

    /// Gravacao atomica (`.tmp` + rename), permissao 0600 no Linux.
    /// Grava a configuracao. Certificados que ja estao no disco e faltam na
    /// memoria sao mantidos: o app e a sessao tem cada um a sua copia, e uma
    /// copia antiga nunca pode apagar um certificado fixado (senao a proxima
    /// conexao aceitaria um certificado diferente como "novo", sem aviso).
    pub fn save(&self) -> io::Result<()> {
        let mut data = self.data.clone();
        if let Some(disk) = self.disk_certs() {
            if let Some(certs) = data
                .as_object_mut()
                .and_then(|o| o.get_mut("certs"))
                .and_then(Value::as_object_mut)
            {
                for (k, v) in disk {
                    certs.entry(k).or_insert(v);
                }
            }
        }
        self.write(&data)
    }

    /// Registra o certificado de um link a partir do que esta no disco, para
    /// nao sobrescrever preferencias que o app mudou enquanto a sessao rodava.
    pub fn record_cert(&mut self, key: &str, sha256: &str) -> io::Result<()> {
        self.refresh();
        self.certs_mut()
            .insert(key.to_string(), Value::String(sha256.to_string()));
        self.save()
    }

    /// Relê o disco, mas so troca a memoria se o arquivo for lido e
    /// entendido (nunca fica vazio por um erro de leitura, o que apagaria as
    /// conexoes na proxima gravacao).
    pub fn refresh(&mut self) {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            return;
        };
        if v.is_object() {
            self.data = v;
            self.object_mut("profiles");
            self.object_mut("certs");
        }
    }

    fn disk_certs(&self) -> Option<Map<String, Value>> {
        let text = fs::read_to_string(&self.path).ok()?;
        let v: Value = serde_json::from_str(&text).ok()?;
        v.get("certs").and_then(Value::as_object).cloned()
    }

    fn write(&self, data: &Value) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        let tmp = self.path.with_extension("tmp");
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp)?;
            #[cfg(unix)]
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            let text = serde_json::to_string_pretty(data).unwrap_or_else(|_| "{}".into());
            f.write_all(text.as_bytes())?;
            f.flush()?;
        }
        fs::rename(&tmp, &self.path)
    }

    fn migrate_legacy(&mut self) {
        if self.path.exists() {
            return;
        }
        for old in &self.legacy_dirs {
            let old_cfg = old.join("config.json");
            if old_cfg.is_file() {
                let _ = fs::create_dir_all(&self.dir);
                #[cfg(unix)]
                let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
                if fs::copy(&old_cfg, &self.path).is_ok() {
                    #[cfg(unix)]
                    let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
                    return;
                }
            }
        }
    }

    /// Motor padrao global (so `openconnect`/`openfortivpn`).
    pub fn default_engine(&self) -> &str {
        match self.data.get("default_engine").and_then(Value::as_str) {
            Some(e) if ENGINES.contains(&e) => e,
            _ => DEFAULT_ENGINE,
        }
    }

    /// Motor da conexao: o escolhido nela ou o padrao global.
    pub fn engine_for<'a>(&'a self, profile: &'a Value) -> &'a str {
        match profile.get("engine").and_then(Value::as_str) {
            Some(e) if ENGINES.contains(&e) => e,
            _ => self.default_engine(),
        }
    }

    pub fn profiles(&self) -> Map<String, Value> {
        self.data
            .get("profiles")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }

    pub fn profiles_mut(&mut self) -> &mut Map<String, Value> {
        self.object_mut("profiles")
    }

    pub fn certs(&self) -> Map<String, Value> {
        self.data
            .get("certs")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }

    pub fn certs_mut(&mut self) -> &mut Map<String, Value> {
        self.object_mut("certs")
    }

    fn object_mut(&mut self, key: &str) -> &mut Map<String, Value> {
        let obj = self.data.as_object_mut().unwrap();
        if !obj.contains_key(key) {
            obj.insert(key.to_string(), Value::Object(Map::new()));
        }
        obj.get_mut(key)
            .unwrap()
            .as_object_mut()
            .expect("campo do config deve ser um objeto")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Versao de teste: comeca com uma COPIA da config da versao Python e
    /// nunca mexe no arquivo dela.
    #[cfg(all(feature = "teste", not(target_os = "windows")))]
    #[test]
    fn teste_copies_the_python_config_and_never_touches_it() {
        let d = tmpdir();
        std::env::set_var("XDG_CONFIG_HOME", d.path());
        let real = d.path().join("verkomvpn");
        fs::create_dir_all(&real).unwrap();
        let original = r#"{"profiles": {"C": {"gateways": ["a.exemplo.com:443"]}}, "certs": {"a.exemplo.com:443": "ab"}}"#;
        fs::write(real.join("config.json"), original).unwrap();

        let dir = config_dir();
        assert_eq!(dir, d.path().join("verkomvpn-rust-teste"));
        let mut c = Config::new_with_legacy(dir.join("config.json"), legacy_config_dirs());
        c.load();
        assert!(c.profiles().contains_key("C"), "nao copiou as conexoes");
        assert_eq!(
            c.certs().get("a.exemplo.com:443").and_then(Value::as_str),
            Some("ab")
        );
        c.data
            .as_object_mut()
            .unwrap()
            .insert("theme".into(), "dark".into());
        c.record_cert("b.exemplo.com:443", "cd").unwrap();

        assert_eq!(
            fs::read_to_string(real.join("config.json")).unwrap(),
            original,
            "a config da versao Python foi alterada"
        );
        assert!(dir.join("config.json").exists());
    }

    /// O app e a sessao tem cada um a sua copia: a copia antiga do app nao
    /// pode apagar o certificado que a sessao fixou, e a sessao nao pode
    /// desfazer uma preferencia que o app mudou durante a conexao.
    #[test]
    fn copies_never_lose_pinned_certs_or_prefs() {
        let d = tmpdir();
        let path = d.path().join("config.json");
        let mut app = Config::new(path.clone());
        app.load();
        app.profiles_mut().insert(
            "C".into(),
            serde_json::json!({"gateways": ["a.exemplo.com:443"]}),
        );
        app.save().unwrap();
        let mut session = app.clone();

        // durante a conexao: o app muda o tema, a sessao fixa um certificado
        app.data
            .as_object_mut()
            .unwrap()
            .insert("theme".into(), "dark".into());
        app.save().unwrap();
        session.record_cert("a.exemplo.com:443", "abc").unwrap();
        // e o app grava de novo a sua copia, que nao tem o certificado
        app.data
            .as_object_mut()
            .unwrap()
            .insert("last".into(), "C".into());
        app.save().unwrap();

        let mut disk = Config::new(path);
        disk.load();
        assert_eq!(
            disk.certs()
                .get("a.exemplo.com:443")
                .and_then(Value::as_str),
            Some("abc")
        );
        assert_eq!(disk.data.get("theme").and_then(Value::as_str), Some("dark"));
        assert_eq!(disk.data.get("last").and_then(Value::as_str), Some("C"));
        assert!(disk.data["profiles"].get("C").is_some());
    }

    #[test]
    fn refresh_keeps_memory_when_disk_is_unreadable() {
        let d = tmpdir();
        let path = d.path().join("config.json");
        let mut c = Config::new(path.clone());
        c.load();
        c.profiles_mut().insert("C".into(), serde_json::json!({}));
        fs::write(&path, "{ corrompido").unwrap();
        c.refresh();
        assert!(c.data["profiles"].get("C").is_some());
        c.record_cert("x:1", "y").unwrap();
        let mut disk = Config::new(path);
        disk.load();
        assert!(
            disk.data["profiles"].get("C").is_some(),
            "as conexoes nao podem sumir"
        );
    }

    fn tmpdir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn roundtrip_and_permissions() {
        let d = tmpdir();
        let path = d.path().join("sub/config.json");
        let mut cfg = Config::new_with_legacy(path.clone(), vec![]);
        cfg.load();
        let mut p = Map::new();
        p.insert(
            "gateways".into(),
            Value::Array(vec![Value::String("a:443".into())]),
        );
        p.insert("user".into(), Value::String("u".into()));
        cfg.profiles_mut()
            .insert("Cliente".into(), Value::Object(p));
        cfg.save().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let mut again = Config::new_with_legacy(path.clone(), vec![]);
        again.load();
        assert!(again.certs().is_empty());
        assert_eq!(
            again.profiles()["Cliente"]["gateways"][0].as_str().unwrap(),
            "a:443"
        );
        drop(again);
    }

    #[test]
    fn legacy_migration() {
        let d = tmpdir();
        let old = d.path().join("old");
        fs::create_dir_all(&old).unwrap();
        let mut f = fs::File::create(old.join("config.json")).unwrap();
        f.write_all(br#"{"profiles": {"X": {"gateways": ["h"], "user": "u"}}}"#)
            .unwrap();
        let path = d.path().join("new/config.json");
        let mut cfg = Config::new_with_legacy(path, vec![old]);
        cfg.load();
        assert!(cfg.profiles().contains_key("X"));
    }

    #[test]
    fn engine_resolution() {
        let d = tmpdir();
        let mut cfg = Config::new_with_legacy(d.path().join("c.json"), vec![]);
        cfg.load();
        assert_eq!(cfg.default_engine(), "openconnect");
        assert_eq!(cfg.engine_for(&Value::Object(Map::new())), "openconnect");
        assert_eq!(
            cfg.engine_for(&serde_json::json!({"engine": "openfortivpn"})),
            "openfortivpn"
        );
        cfg.data["default_engine"] = Value::String("openfortivpn".into());
        assert_eq!(cfg.engine_for(&Value::Object(Map::new())), "openfortivpn");
        assert_eq!(
            cfg.engine_for(&serde_json::json!({"engine": "lixo"})),
            "openfortivpn"
        );
    }

    #[test]
    fn unknown_keys_preserved() {
        let d = tmpdir();
        let p = d.path().join("c.json");
        fs::write(&p, r#"{"theme": "dark", "algo": 1}"#).unwrap();
        let p2 = p.clone();
        let mut cfg = Config::new_with_legacy(p2, vec![]);
        cfg.load();
        assert_eq!(cfg.data["algo"], 1);
        cfg.save().unwrap();
        let again = fs::read_to_string(&p).unwrap();
        assert!(again.contains("\"algo\": 1"));
    }
}
