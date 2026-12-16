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
        PathBuf::from(base).join("VerkomVPN")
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
        Path::new(&base).join("verkomvpn")
    }
}

/// Configuracao da versao pre-1.0 (migrada na primeira leitura).
pub fn legacy_config_dirs() -> Vec<PathBuf> {
    #[cfg(not(target_os = "windows"))]
    {
        vec![home_dir()
            .map(|p| p.join(".config/vpn-verkom"))
            .unwrap_or_default()]
    }
    #[cfg(target_os = "windows")]
    {
        vec![]
    }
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
    pub fn save(&self) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        let tmp = self.path.with_extension("tmp");
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp)?;
            #[cfg(unix)]
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            let text = serde_json::to_string_pretty(&self.data).unwrap_or_else(|_| "{}".into());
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
