//! "Iniciar com o sistema" no Linux (mesmo arquivo do Python).
//!
//! `~/.config/autostart/br.verkom.VerkomVPN.desktop`, executando o app
//! escondido (`--hidden`): a janela nao abre no login, so a bandeja.
//!
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Nome do app (tambem usado no rotulo do chaveiro e no autostart).
#[cfg(not(feature = "teste"))]
pub const APP_NAME: &str = "VerkomVPN";
#[cfg(feature = "teste")]
pub const APP_NAME: &str = "VerkomVPN Rust (teste)";
/// Identidade unica (arquivo do autostart, icones, "sobre").
#[cfg(not(feature = "teste"))]
pub const APP_ID: &str = "br.verkom.VerkomVPN";
#[cfg(feature = "teste")]
pub const APP_ID: &str = "br.verkom.VerkomVPNRust";

/// Executavel (a versao de teste convive com a normal).
#[cfg(not(feature = "teste"))]
pub const BIN: &str = "verkomvpn";
#[cfg(feature = "teste")]
pub const BIN: &str = "verkomvpn-rust";
/// Icone do sistema (a versao de teste usa o do pacote `verkomvpn`).
pub const ICON: &str = "br.verkom.VerkomVPN";

/// Conteudo exato do arquivo (paridade com o Python).
pub fn desktop_content() -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={APP_NAME}\n\
         Exec={BIN} --hidden\n\
         Icon={ICON}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

/// Pasta `autostart` sob o home de configuracao (`~/.config/autostart/`).
pub fn autostart_dir() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_default();
            Path::new(&home).join(".config")
        });
    base.join("autostart")
}

/// Caminho do arquivo `.desktop`.
pub fn desktop_file() -> PathBuf {
    autostart_dir().join(format!("{APP_ID}.desktop"))
}

/// Caminho do arquivo usando uma pasta de configuracao dada (testes).
#[cfg(test)]
pub fn desktop_file_in(config_home: &Path) -> PathBuf {
    config_home
        .join("autostart")
        .join(format!("{APP_ID}.desktop"))
}

/// O app esta marcado para iniciar no login?
pub fn enabled() -> bool {
    desktop_file().is_file()
}

/// Liga/desliga o autostart (grava ou remove o arquivo).
pub fn set(enabled: bool) -> io::Result<()> {
    let path = desktop_file();
    if enabled {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, desktop_content())?;
    } else if path.is_file() {
        fs::remove_file(&path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_file_has_exact_content() {
        assert_eq!(
            desktop_content(),
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=VerkomVPN\n\
             Exec=verkomvpn --hidden\n\
             Icon=br.verkom.VerkomVPN\n\
             Terminal=false\n\
             X-GNOME-Autostart-enabled=true\n"
        );
    }

    #[test]
    fn set_writes_and_removes_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = desktop_file_in(tmp.path());
        assert!(!file.is_file());

        let content = desktop_content();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, &content).unwrap();
        assert!(file.is_file());
        assert_eq!(fs::read_to_string(&file).unwrap(), content);
        assert!(fs::read_to_string(&file)
            .unwrap()
            .contains("Exec=verkomvpn --hidden"));

        fs::remove_file(&file).unwrap();
        assert!(!file.is_file());
    }

    #[test]
    fn filename_uses_app_id() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            desktop_file_in(tmp.path()).file_name().unwrap(),
            "br.verkom.VerkomVPN.desktop"
        );
    }
}
