//! "Verificar atualizações agora" (Linux) — download real e instalador.
//!
//! A logica (API do GitHub, comparacao de versoes, checksum) vive em
//! `verkomvpn_core::updates`; este modulo agrega o que so' existe no app:
//! HTTP com as raizes de confianca do sistema, pasta de download privada
//! (0700) e a instalacao via `pkexec apt-get install -y` — o mesmo modelo
//! de pedido de privilegio que o app ja' usa para conectar (decisao do
//! usuario, opcao 2: mesmo comportamento do Python, sem excecao a spec).
//!
//! Garantias (regra 9 do RUST-PORT):
//! - baixar o .deb e o SHA256SUMS SOMENTE de
//!   `https://github.com/verkombr/VerkomVPN/releases/download/`
//!   (a consulta de versao vai a `api.github.com`);
//! - conferir o SHA-256 contra o SHA256SUMS ANTES de instalar;
//! - cancelar a senha do pkexec (126/127) nao quebra o app.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use verkomvpn_core::updates::{self as core_updates};
use verkomvpn_core::updates::{download_verified, Fetched, UpdateError, UpdateInfo};

/// `true` so' para URLs que o app pode consultar: o endpoint da API do
/// GitHub (ultima Release) ou o prefixo de downloads oficiais.
pub fn url_ok(url: &str) -> bool {
    url == core_updates::API_LATEST || url.starts_with(core_updates::DOWNLOAD_PREFIX)
}

/// Resultado da etapa baixar + instalar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// `apt-get` concluiu: o app oferece reiniciar.
    Installed,
    /// pkexec 126/127: o usuario cancelou o prompt de senha.
    Cancelled,
    /// Falha, com a mensagem para a linha de status.
    Failed(String),
}

/// Rede real (producao). O `Agent` e' montado uma unica vez: raizes de
/// confianca do sistema (bundle da distro, como o .deb espera) e o
/// provider `ring` do rustls do workspace.
#[derive(Default)]
pub struct Http;

static AGENT: OnceLock<ureq::Agent> = OnceLock::new();

fn agent() -> &'static ureq::Agent {
    AGENT.get_or_init(|| {
        let certs: Vec<ureq::tls::Certificate> = rustls_native_certs::load_native_certs()
            .certs
            .iter()
            .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
            .collect();
        // rustls >= 0.23.48 marca o provider `ring` como "deprecated"
        // (sem algoritmos pos-quanticos). O app so' faz TLS para o
        // GitHub (regra 9) e o workspace usa o `ring` — o ureq
        // (`rustls-no-provider`) exige o provider explicito, senao'
        // panica sem o aws-lc-rs. O `allow` faz o que o proprio rustls
        // faz internamente e anula o -D warnings aqui.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        ureq::Agent::config_builder()
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::Rustls)
                    .root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
                    .unversioned_rustls_crypto_provider(provider)
                    .build(),
            )
            .build()
            .new_agent()
    })
}

impl core_updates::Fetcher for Http {
    fn get(&self, url: &str, timeout: u64, accept: &str) -> Result<Fetched, UpdateError> {
        if !url_ok(url) {
            return Err(UpdateError(format!(
                "recusado: {url} não é do prefixo oficial de downloads"
            )));
        }
        let mut res = agent()
            .get(url)
            .header("accept", accept)
            .config()
            .timeout_per_call(Some(Duration::from_secs(timeout)))
            .build()
            .call()
            .map_err(|e| UpdateError(e.to_string()))?;
        let total = res.body().content_length();
        let data = res
            .body_mut()
            .read_to_vec()
            .map_err(|e| UpdateError(e.to_string()))?;
        Ok(Fetched {
            body: data,
            content_length: total,
        })
    }
}

/// Sequencia de pastas de atualizacao (a app e' de instancia unica: o
/// pid + contador ja' garantem nome novo a cada tentativa).
static SEQ: AtomicUsize = AtomicUsize::new(0);

/// Pasta nova, so' do usuario (0700), por atualizacao:
/// `<XDG_CACHE_HOME|~/.cache>/verkomvpn/update-<pid>-<n>` (Python usava
/// a pasta compartilhada `~/.cache/verkomvpn`; o desvio para pasta
/// privada e' pedido explicito do usuario).
pub fn update_dir() -> PathBuf {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::home_dir()
                .map(|h| h.join(".cache"))
                .unwrap_or_else(std::env::temp_dir)
        });
    let root = cache.join("verkomvpn");
    let _ = std::fs::create_dir_all(&root);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = root.join(format!("update-{}-{n:04x}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

/// Baixa o .deb e o SHA256SUMS, confere o SHA-256 e instala.
///
/// `install` e' o executor do `pkexec` (injetado: o teste conta chamadas
/// para provar que SHA errado NUNCA chega ao instalador). As URLs
/// passam por uma segunda checagem de prefixo aqui — a `check` do core
/// ja' filtra os assets, mas o caminho do download nunca pode apontar
/// para outro lugar.
pub fn download_and_install(
    f: &dyn core_updates::Fetcher,
    info: &UpdateInfo,
    asset: &str,
    dest_dir: &Path,
    on_verified: &dyn Fn(),
    install: &dyn Fn(&Path) -> UpdateOutcome,
) -> UpdateOutcome {
    for url in [
        info.assets.get(core_updates::SUMS_NAME),
        info.assets.get(asset),
    ] {
        let Some(u) = url else {
            // sem a URL, o `download_verified` explica o motivo
            break;
        };
        if !url_ok(u) {
            return UpdateOutcome::Failed(format!(
                "recusado: {u} não é do prefixo oficial de downloads"
            ));
        }
    }
    match download_verified(f, info, asset, dest_dir, 120, None) {
        // Python: `os.chmod(path, 0o644)` antes do `pkexec apt-get`
        Ok(path) => {
            // "Instalando (o sistema vai pedir a sua senha)…": o Python
            // so' mostra depois que o download (e o SHA) terminaram
            on_verified();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            }
            install(&path)
        }
        Err(e) => UpdateOutcome::Failed(e.0),
    }
}

/// Abre a pagina de Releases no navegador (Python `Gtk.UriLauncher`);
/// so' quando o app roda sem o helper (codigo-fonte): a janela mostra
/// onde baixar, mas a instalacao nao acontece. Erros sao ignorados
/// (sem display, sem `xdg-open` etc.) — o Python tambem ignora.
pub fn open_page(url: &str) {
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

/// `pkexec apt-get install -y <caminho absoluto do .deb>` — argumentos
/// fixos, nada de texto do usuario.
pub fn run_pkexec_install(path: &Path) -> UpdateOutcome {
    let out = match std::process::Command::new("pkexec")
        .args(["apt-get", "install", "-y"])
        .arg(path)
        .output()
    {
        Ok(o) => o,
        Err(e) => return UpdateOutcome::Failed(e.to_string()),
    };
    match out.status.code() {
        // 126/127: o polkit cancelou o prompt de senha (o usuario
        // apertou Cancelar) — "Atualização cancelada", app segue normal
        Some(126) | Some(127) => UpdateOutcome::Cancelled,
        Some(0) => UpdateOutcome::Installed,
        _ => UpdateOutcome::Failed(last_line(&out.stderr, &out.stdout)),
    }
}

/// Python: `(r.stderr or r.stdout).strip().splitlines()[-1:] or ["cancelado"]`
fn last_line(stderr: &[u8], stdout: &[u8]) -> String {
    let src = if !stderr.is_empty() { stderr } else { stdout };
    String::from_utf8_lossy(src)
        .lines()
        .last()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "cancelado".to_string())
}

/// "Reiniciar agora": substitui o processo pelo binario instalado
/// (Python `os.execv("/usr/bin/verkomvpn", ["/usr/bin/verkomvpn"])`).
/// `true` quando o `execv` substituiu o processo (nao retorna);
/// `false` se o binario nao estiver disponivel — o app segue aberto.
pub fn restart_app() -> bool {
    // `execv` nao retorna no sucesso (substitui o processo)
    nix::unistd::execv(c"/usr/bin/verkomvpn", &[c"/usr/bin/verkomvpn"]).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    const BASE: &str = "https://github.com/verkombr/VerkomVPN/releases/download/v9.9.9/";

    /// Rede simulada: arquivos fixos por URL, conta as consultas.
    #[derive(Default)]
    struct Fake {
        files: HashMap<String, Vec<u8>>,
        calls: Mutex<Vec<String>>,
    }

    impl core_updates::Fetcher for Fake {
        fn get(&self, url: &str, _timeout: u64, _accept: &str) -> Result<Fetched, UpdateError> {
            self.calls.lock().unwrap().push(url.to_string());
            let Some(body) = self.files.get(url) else {
                return Err(UpdateError(format!("404 {url}")));
            };
            Ok(Fetched {
                body: body.clone(),
                content_length: Some(body.len() as u64),
            })
        }
    }

    fn sha256_hex(d: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(d);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn info_with(asset_url: &str) -> UpdateInfo {
        let mut assets = BTreeMap::new();
        assets.insert(core_updates::ASSET_DEB.to_string(), asset_url.to_string());
        assets.insert(
            core_updates::SUMS_NAME.to_string(),
            format!("{BASE}{}", core_updates::SUMS_NAME),
        );
        UpdateInfo {
            version: "9.9.9".into(),
            page: core_updates::RELEASES_PAGE.into(),
            notes: String::new(),
            assets,
        }
    }

    /// Executor que so' responde e registra que foi chamado.
    fn recorder() -> (Arc<AtomicBool>, Arc<Mutex<PathBuf>>) {
        (
            Arc::new(AtomicBool::new(false)),
            Arc::new(Mutex::new(PathBuf::new())),
        )
    }

    #[test]
    fn url_ok_only_official_prefix() {
        assert!(url_ok(core_updates::API_LATEST));
        assert!(url_ok(&format!("{BASE}{}", core_updates::ASSET_DEB)));
        assert!(url_ok(&format!("{BASE}{}", core_updates::SUMS_NAME)));
        // a pagina de Releases e a API de outro repositorio nao valem
        assert!(!url_ok(core_updates::RELEASES_PAGE));
        assert!(!url_ok("https://evil.example/x.deb"));
        assert!(!url_ok(
            "http://github.com/verkombr/VerkomVPN/releases/download/v1/a.deb"
        ));
    }

    #[test]
    fn sha_mismatch_never_installs() {
        let payload = b"conteudo do .deb";
        let mut files = HashMap::new();
        // soma ERRADA (a de outro conteudo)
        files.insert(
            format!("{BASE}{}", core_updates::SUMS_NAME),
            format!(
                "{}  {}\n",
                sha256_hex(b"outro conteudo"),
                core_updates::ASSET_DEB
            )
            .into_bytes(),
        );
        files.insert(
            format!("{BASE}{}", core_updates::ASSET_DEB),
            payload.to_vec(),
        );
        let fake = Fake {
            files,
            calls: Mutex::new(Vec::new()),
        };
        let (called, path) = recorder();
        let d = tempfile::tempdir().unwrap();
        let out = download_and_install(
            &fake,
            &info_with(&format!("{BASE}{}", core_updates::ASSET_DEB)),
            core_updates::ASSET_DEB,
            d.path(),
            &|| {},
            &|p| {
                called.store(true, Ordering::SeqCst);
                *path.lock().unwrap() = p.to_path_buf();
                UpdateOutcome::Installed
            },
        );
        let UpdateOutcome::Failed(msg) = out else {
            panic!("esperava Failed, veio {out:?}");
        };
        assert!(msg.contains("SHA256SUMS"), "{msg}");
        assert!(!called.load(Ordering::SeqCst), "instalador rodou");
        // o .part foi apagado: nada fica na pasta
        assert_eq!(d.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn good_download_installs() {
        let payload = b"conteudo do .deb";
        let mut files = HashMap::new();
        files.insert(
            format!("{BASE}{}", core_updates::SUMS_NAME),
            format!("{}  {}\n", sha256_hex(payload), core_updates::ASSET_DEB).into_bytes(),
        );
        files.insert(
            format!("{BASE}{}", core_updates::ASSET_DEB),
            payload.to_vec(),
        );
        let fake = Fake {
            files,
            calls: Mutex::new(Vec::new()),
        };
        let (called, path) = recorder();
        let d = tempfile::tempdir().unwrap();
        let out = download_and_install(
            &fake,
            &info_with(&format!("{BASE}{}", core_updates::ASSET_DEB)),
            core_updates::ASSET_DEB,
            d.path(),
            &|| {},
            &|p| {
                called.store(true, Ordering::SeqCst);
                *path.lock().unwrap() = p.to_path_buf();
                UpdateOutcome::Installed
            },
        );
        assert_eq!(out, UpdateOutcome::Installed);
        assert!(called.load(Ordering::SeqCst));
        let p = path.lock().unwrap();
        assert!(p.ends_with("9.9.9-verkomvpn_latest_all.deb"));
        assert_eq!(std::fs::read(&*p).unwrap(), payload);
    }

    #[test]
    fn foreign_url_rejected_before_any_fetch() {
        let mut files = HashMap::new();
        files.insert(
            format!("{BASE}{}", core_updates::SUMS_NAME),
            b"deadbeef  verkomvpn_latest_all.deb\n".to_vec(),
        );
        let fake = Fake {
            files,
            calls: Mutex::new(Vec::new()),
        };
        let (called, _) = recorder();
        let d = tempfile::tempdir().unwrap();
        let out = download_and_install(
            &fake,
            &info_with("https://evil.example/verkomvpn_latest_all.deb"),
            core_updates::ASSET_DEB,
            d.path(),
            &|| {},
            &|_| {
                called.store(true, Ordering::SeqCst);
                UpdateOutcome::Installed
            },
        );
        let UpdateOutcome::Failed(msg) = out else {
            panic!("esperava Failed, veio {out:?}");
        };
        assert!(msg.contains("recusado"), "{msg}");
        assert!(!called.load(Ordering::SeqCst), "instalador rodou");
        // nem o SHA256SUMS foi baixado: a checagem vem ANTES de qualquer fetch
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn last_line_fallback_like_python() {
        assert_eq!(last_line(b"", b""), "cancelado");
        assert_eq!(last_line(b"erro final\n", b""), "erro final");
        assert_eq!(last_line(b"", b"a\nb\n"), "b");
    }
}
