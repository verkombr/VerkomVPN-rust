//! Registro do servico no SCM (Python: bloco "registro do servico" de
//! `windows/service.py`): `--install` (cria/atualiza, inicio automatico,
//! descricao e reinicio apos 3 falhas, inicia), `--stop`, `--uninstall`.
//!
//! Os codigos de erro tratados sao os mesmos do Python:
//!     1056  ERRO de ja' estar rodando (install ignora)
//!     1060  servico nao existe (install cria; stop nao faz nada)
//!     1062  servico nao esta' ativo (stop ignora)

use std::io;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows::core::{Error as WError, HSTRING, PWSTR};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
    SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING,
    SERVICE_STATUS, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
};

/// Nome do servico no SCM (Python `SERVICE_NAME`).
#[cfg(not(feature = "teste"))]
pub const SERVICE_NAME: &str = "VerkomVPN";
#[cfg(not(feature = "teste"))]
pub const SERVICE_DISPLAY_NAME: &str = "VerkomVPN";
/// Versao de teste: servico proprio (convive com o da versao Python).
#[cfg(feature = "teste")]
pub const SERVICE_NAME: &str = "VerkomVPNRustTeste";
#[cfg(feature = "teste")]
pub const SERVICE_DISPLAY_NAME: &str = "VerkomVPN Rust (teste)";
/// Python `_svc_description_` (exibida no Gerenciador de Servicos).
pub const SERVICE_DESCRIPTION: &str = "Inicia os túneis VPN do VerkomVPN (OpenConnect) com privilégio de sistema. Só aceita pedidos de usuários logados na máquina.";

const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

fn win32_code(e: &WError) -> u32 {
    e.code().0 as u32 & 0xffff
}

fn io_err(e: &WError) -> io::Error {
    io::Error::other(e.to_string())
}

fn open_scm() -> io::Result<SC_HANDLE> {
    // Python: OpenSCManager(None, None, SC_MANAGER_ALL_ACCESS)
    unsafe { OpenSCManagerW(None, None, SC_MANAGER_ALL_ACCESS) }.map_err(|e| io_err(&e))
}

fn open_service(scm: SC_HANDLE) -> Result<SC_HANDLE, WError> {
    let nome = HSTRING::from(SERVICE_NAME);
    unsafe { OpenServiceW(scm, &nome, SERVICE_ALL_ACCESS) }
}

/// Python `_wait_status`: ate' 20s, verificando a cada 300ms.
fn wait_status(
    h: SC_HANDLE,
    wanted: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
) -> bool {
    let fim = Instant::now() + Duration::from_secs(20);
    while Instant::now() < fim {
        let mut st = SERVICE_STATUS::default();
        if unsafe { QueryServiceStatus(h, &mut st) }.is_ok() && st.dwCurrentState == wanted {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

/// Python `install()`: atualiza a config existente ou cria, depois inicia.
pub fn install() -> io::Result<()> {
    // Python: exe = f'"{os.path.abspath(sys.executable)}"'
    let exe = std::env::current_exe().map_err(io::Error::other)?;
    let binary = format!("\"{}\"", exe.to_string_lossy());
    let binary_h = HSTRING::from(binary.as_str());
    let display = HSTRING::from(SERVICE_DISPLAY_NAME);
    let nome = HSTRING::from(SERVICE_NAME);

    let scm = open_scm()?;
    let resultado = (|| -> io::Result<()> {
        let h = match open_service(scm) {
            Ok(h) => {
                // ja' existe: atualiza (Python: mesma ordem de argumentos)
                unsafe {
                    ChangeServiceConfigW(
                        h,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        &binary_h,
                        None,
                        None,
                        None,
                        None,
                        None,
                        &display,
                    )
                }
                .map_err(|e| io_err(&e))?;
                h
            }
            Err(e) if win32_code(&e) == ERROR_SERVICE_DOES_NOT_EXIST => unsafe {
                CreateServiceW(
                    scm,
                    &nome,
                    &display,
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    &binary_h,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .map_err(|e| io_err(&e))?,
            Err(e) => return Err(io_err(&e)),
        };

        // descricao e reinicio automatico sao EXTRAS (Python:
        // `except pywintypes.error: pass`)
        let desc = HSTRING::from(SERVICE_DESCRIPTION);
        let _ = unsafe {
            ChangeServiceConfig2W(
                h,
                SERVICE_CONFIG_DESCRIPTION,
                Some(&desc as *const HSTRING as *const _),
            )
        };
        let acao = SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5000,
        };
        let mut actions = [acao; 3];
        let falhas = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86400,
            lpRebootMsg: PWSTR(null_mut()),
            lpCommand: PWSTR(null_mut()),
            cActions: 3,
            lpsaActions: actions.as_mut_ptr(),
        };
        let _ = unsafe {
            ChangeServiceConfig2W(
                h,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                Some(&falhas as *const SERVICE_FAILURE_ACTIONSW as *const _),
            )
        };

        match unsafe { StartServiceW(h, None) } {
            Ok(()) => {}
            Err(e) if win32_code(&e) == ERROR_SERVICE_ALREADY_RUNNING => {}
            Err(e) => return Err(io_err(&e)),
        }
        // Python ignora o retorno do _wait_status
        let _ = wait_status(h, SERVICE_RUNNING);
        unsafe {
            let _ = CloseServiceHandle(h);
        }
        Ok(())
    })();
    // Python `finally`: fecha o SCM
    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    resultado
}

/// Python `stop(remove)`: 1060 nao faz nada; 1062 ignora o control.
pub fn stop(remove: bool) -> io::Result<()> {
    let scm = open_scm()?;
    let resultado = (|| -> io::Result<()> {
        let h = match open_service(scm) {
            Ok(h) => h,
            Err(e) if win32_code(&e) == ERROR_SERVICE_DOES_NOT_EXIST => return Ok(()),
            Err(e) => return Err(io_err(&e)),
        };
        let mut st = SERVICE_STATUS::default();
        match unsafe { ControlService(h, SERVICE_CONTROL_STOP, &mut st) } {
            Ok(()) => {}
            Err(e) if win32_code(&e) == ERROR_SERVICE_NOT_ACTIVE => {}
            Err(e) => return Err(io_err(&e)),
        }
        let _ = wait_status(h, SERVICE_STOPPED);
        if remove {
            unsafe { DeleteService(h) }.map_err(|e| io_err(&e))?;
        }
        unsafe {
            let _ = CloseServiceHandle(h);
        }
        Ok(())
    })();
    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    resultado
}
