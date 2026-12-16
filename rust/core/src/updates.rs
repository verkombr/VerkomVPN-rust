//! Verificacao de atualizacoes nas Releases do GitHub (repositorio publico).
//!
//! Consulta a ultima Release, compara versoes, baixa um arquivo e confere o
//! SHA-256 contra o SHA256SUMS publicado pelo CI. Quem instala e o app de
//! cada sistema. A rede entra por um [`Fetcher`] injetavel (o teste usa
//! respostas simuladas).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::VERSION;

/// URL da API: ultima Release.
pub const API_LATEST: &str = "https://api.github.com/repos/verkombr/VerkomVPN/releases/latest";
/// Pagina de Releases no navegador.
pub const RELEASES_PAGE: &str = "https://github.com/verkombr/VerkomVPN/releases/latest";
/// Prefixo dos downloads diretos.
pub const DOWNLOAD_PREFIX: &str = "https://github.com/verkombr/VerkomVPN/releases/download/";
/// Nome do arquivo de somas publicado pelo CI.
pub const SUMS_NAME: &str = "SHA256SUMS";
/// s entre verificacoes com o app aberto.
pub const CHECK_INTERVAL: u64 = 12 * 3600;

pub const ASSET_WINDOWS: &str = "VerkomVPN-Setup-latest.exe";
pub const ASSET_DEB: &str = "verkomvpn_latest_all.deb";

#[derive(Debug)]
pub struct UpdateError(pub String);

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UpdateError {}

fn version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^v?(\d+)\.(\d+)\.(\d+)").unwrap())
}

fn hex64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[0-9a-fA-F]{64}").unwrap())
}

/// `"v1.2.3"` -> (1, 2, 3); `None` se nao for versao.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    version_re()
        .captures(text.trim())?
        .iter()
        .map(|g| g.as_ref().and_then(|m| m.as_str().parse().ok()))
        .collect::<Option<Vec<_>>>()
        .map(|v| (v[0], v[1], v[2]))
}

/// `latest` e mais nova que `current` (padrao: a versao do app)?
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// Dados da Release mais nova.
#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub version: String,
    pub page: String,
    pub notes: String,
    /// {nome do arquivo: url de download}
    pub assets: std::collections::BTreeMap<String, String>,
}

/// Resposta bruta de um download (equivalente do objeto da `urlopen`).
#[derive(Clone)]
pub struct Fetched {
    pub body: Vec<u8>,
    pub content_length: Option<u64>,
}

/// Rede injetavel (o app usa HTTP de verdade; o teste, respostas simuladas).
pub trait Fetcher {
    fn get(&self, url: &str, timeout: u64, accept: &str) -> Result<Fetched, UpdateError>;
}

fn fetch(f: &dyn Fetcher, url: &str, timeout: u64, accept: &str) -> Result<Fetched, UpdateError> {
    f.get(url, timeout, accept)
        .map_err(|_| UpdateError(format!("falha de rede em {url}")))
}

/// A ultima Release publicavel, ou None (em dia / rascunho / sem tag).
pub fn fetch_latest(f: &dyn Fetcher, timeout: u64) -> Result<Option<UpdateInfo>, UpdateError> {
    let body = match fetch(f, API_LATEST, timeout, "application/vnd.github+json") {
        Ok(r) => r.body,
        Err(e) => {
            return Err(UpdateError(format!(
                "não foi possível consultar as versões: {}",
                e.0
            )))
        }
    };
    let data: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return Err(UpdateError(format!(
                "não foi possível consultar as versões: {e}"
            )))
        }
    };
    let Some(obj) = data.as_object() else {
        return Ok(None);
    };
    if obj
        .get("draft")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || obj
            .get("prerelease")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    {
        return Ok(None);
    }
    let tag = obj
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if parse_version(tag).is_none() {
        return Ok(None);
    }
    let mut assets = std::collections::BTreeMap::new();
    if let Some(list) = obj.get("assets").and_then(serde_json::Value::as_array) {
        for a in list {
            let name = a.get("name").and_then(serde_json::Value::as_str);
            let url = a
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str);
            // so aceita arquivos da Release deste repositorio
            if let (Some(n), Some(u)) = (name, url) {
                if u.starts_with(DOWNLOAD_PREFIX) {
                    assets.insert(n.to_string(), u.to_string());
                }
            }
        }
    }
    Ok(Some(UpdateInfo {
        version: tag.trim_start_matches('v').to_string(),
        page: obj
            .get("html_url")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(RELEASES_PAGE)
            .to_string(),
        notes: obj
            .get("body")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        assets,
    }))
}

/// Devolve [`UpdateInfo`] se houver versao mais nova; None se estiver em dia.
pub fn check(f: &dyn Fetcher, timeout: u64) -> Result<Option<UpdateInfo>, UpdateError> {
    let info = fetch_latest(f, timeout)?;
    Ok(match info {
        Some(i) if is_newer(&i.version, VERSION) => Some(i),
        _ => None,
    })
}

/// Linha do SHA256SUMS: `{arquivo: hash em hex minúsculo}`.
pub fn parse_sums(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut sums = std::collections::BTreeMap::new();
    for line in text.split('\n') {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && hex64_re().is_match(parts[0]) {
            sums.insert(
                parts[1].trim_start_matches('*').to_string(),
                parts[0].to_lowercase(),
            );
        }
    }
    sums
}

/// SHA-256 de um arquivo em hex.
pub fn sha256_file(path: &Path) -> Result<String, UpdateError> {
    let mut h = Sha256::new();
    let mut f = fs::File::open(path).map_err(|e| UpdateError(e.to_string()))?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        use std::io::Read;
        let n = f.read(&mut buf).map_err(|e| UpdateError(e.to_string()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex_lower(&h.finalize()))
}

fn hex_lower(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Baixa o arquivo e confere o SHA-256. Devolve o caminho final.
pub fn download_verified(
    f: &dyn Fetcher,
    info: &UpdateInfo,
    asset_name: &str,
    dest_dir: &Path,
    timeout: u64,
    progress: Option<Box<dyn Fn(u64, u64)>>,
) -> Result<PathBuf, UpdateError> {
    if !info.assets.contains_key(asset_name) {
        return Err(UpdateError(format!(
            "a versão {} não tem o arquivo {asset_name}",
            info.version
        )));
    }
    if !info.assets.contains_key(SUMS_NAME) {
        return Err(UpdateError(format!(
            "a versão {} não publicou {SUMS_NAME}",
            info.version
        )));
    }
    let sums = match fetch(
        f,
        &info.assets[SUMS_NAME],
        timeout,
        "application/octet-stream",
    ) {
        Ok(r) => parse_sums(&String::from_utf8_lossy(&r.body)),
        Err(e) => return Err(UpdateError(format!("falha ao baixar {SUMS_NAME}: {}", e.0))),
    };
    let Some(expected) = sums.get(asset_name) else {
        return Err(UpdateError(format!("{asset_name} não está no {SUMS_NAME}")));
    };

    fs::create_dir_all(dest_dir).map_err(|e| UpdateError(e.to_string()))?;
    let path = dest_dir.join(format!("{}-{asset_name}", info.version));
    let tmp = dest_dir.join(format!("{}-{asset_name}.part", info.version));
    let got = match fetch(
        f,
        &info.assets[asset_name],
        timeout,
        "application/octet-stream",
    ) {
        Ok(r) => {
            let total = r.content_length.unwrap_or(0);
            fs::write(&tmp, &r.body).map_err(|e| UpdateError(e.to_string()))?;
            let done = r.body.len() as u64;
            if let Some(p) = &progress {
                p(done, total);
            }
            sha256_file(&tmp)?
        }
        Err(e) => {
            return Err(UpdateError(format!(
                "falha ao baixar {asset_name}: {}",
                e.0
            )))
        }
    };
    if got != *expected {
        let _ = fs::remove_file(&tmp);
        return Err(UpdateError(
            "o arquivo baixado não confere com o SHA256SUMS (download corrompido?)".to_string(),
        ));
    }
    fs::rename(&tmp, &path).map_err(|e| UpdateError(e.to_string()))?;
    Ok(path)
}
