//! "Iniciar com o sistema" (mesmo mecanismo do Python em cada sistema).
//!
//! - Linux: `~/.config/autostart/br.verkom.VerkomVPN.desktop`.
//! - Windows: valor `VerkomVPN` em `HKCU\Software\Microsoft\Windows\
//!   CurrentVersion\Run` (Python `windows/autostart.py`).
//!
//! Nos dois o app sobe escondido (`--hidden`): so' a bandeja no login.
//!
// so' o .desktop do Linux (e os testes dele) mexem em arquivo
#[cfg(any(not(windows), test))]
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
#[cfg_attr(windows, allow(dead_code))] // so' o Linux usa o .desktop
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
#[cfg_attr(windows, allow(dead_code))] // so' o Linux usa o .desktop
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
#[cfg_attr(windows, allow(dead_code))] // so' o Linux usa o .desktop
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
#[cfg(not(windows))]
pub fn enabled() -> bool {
    desktop_file().is_file()
}

/// O app esta marcado para iniciar no login? (valor na chave Run)
#[cfg(windows)]
pub fn enabled() -> bool {
    win::enabled()
}

/// Liga/desliga o autostart (chave Run do usuario).
#[cfg(windows)]
pub fn set(enabled: bool) -> io::Result<()> {
    win::set(enabled)
}

/// Nome do valor na chave Run (a versao de teste tem o seu).
#[cfg(windows)]
pub const RUN_VALUE: &str = if cfg!(feature = "teste") {
    "VerkomVPN Rust (teste)"
} else {
    "VerkomVPN"
};

/// Port de `windows/autostart.py` (winreg) com a API do Win32.
#[cfg(windows)]
mod win {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn err(code: u32) -> io::Error {
        io::Error::from_raw_os_error(code as i32)
    }

    /// Python `command()`: `"<exe>" --hidden`.
    fn command() -> io::Result<String> {
        let exe = std::env::current_exe()?;
        Ok(format!("\"{}\" --hidden", exe.display()))
    }

    pub fn enabled() -> bool {
        let (path, name) = (wide(RUN_KEY), wide(super::RUN_VALUE));
        let mut key: HKEY = null_mut();
        // SAFETY: ponteiros validos ate' o fim da chamada; a chave e' fechada
        unsafe {
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            ) != ERROR_SUCCESS
            {
                return false;
            }
            let r = RegQueryValueExW(
                key,
                name.as_ptr(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            RegCloseKey(key);
            r == ERROR_SUCCESS
        }
    }

    pub fn set(on: bool) -> io::Result<()> {
        let (path, name) = (wide(RUN_KEY), wide(super::RUN_VALUE));
        let mut key: HKEY = null_mut();
        // SAFETY: ponteiros validos ate' o fim da chamada; a chave e' fechada
        unsafe {
            let r = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut key,
                null_mut(),
            );
            if r != ERROR_SUCCESS {
                return Err(err(r));
            }
            let r = if on {
                match command() {
                    Ok(cmd) => {
                        let data = wide(&cmd);
                        RegSetValueExW(
                            key,
                            name.as_ptr(),
                            0,
                            REG_SZ,
                            data.as_ptr().cast(),
                            (data.len() * 2) as u32,
                        )
                    }
                    Err(e) => {
                        RegCloseKey(key);
                        return Err(e);
                    }
                }
            } else {
                match RegDeleteValueW(key, name.as_ptr()) {
                    ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
                    r => r,
                }
            };
            RegCloseKey(key);
            if r == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(err(r))
            }
        }
    }
}

/// Liga/desliga o autostart (grava ou remove o arquivo).
#[cfg(not(windows))]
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
