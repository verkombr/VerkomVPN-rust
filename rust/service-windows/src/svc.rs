//! Corpo do servico (Python `VerkomVPNService` + `start_service` do
//! `windows/service.py`): o `windows-service` (MIT) registra a entrada no
//! SCM; aqui reportamos status e traduzimos Stop.
//!
//!     SvcStop  -> reporta StopPending + `Server.stop`
//!     SvcDoRun -> log de inicio + `Server.run` (bloqueia ate parar)

use std::ffi::OsString;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

use crate::log::{service_dir, Log};
use crate::scm::SERVICE_NAME;
use crate::server::{self, Server};

/// Python: `start_service_ctrl_dispatcher(...)` — bloqueia ate parar.
pub fn run() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Entrada em thread separada criada pelo sistema (Python `SvcDoRun`).
fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        // Python: LogErrorMsg — so' existe o log de arquivo
        eprintln!("VerkomVPN-Service: erro no serviço: {e}");
    }
}

fn status_of(state: ServiceState, controls: ServiceControlAccept) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn run_service() -> windows_service::Result<()> {
    let log = Arc::new(Log::new(service_dir()));
    // Python: `self.server = Server(log=servicemanager.LogInfoMsg)`
    let server = Arc::new(Server::new(log.clone()).map_err(windows_service::Error::Winapi)?);

    // o handler de Stop precisa do handle de status, que so' existe depois
    // do `register` — caixinha (Copy) preenchida em seguida
    let status: Arc<Mutex<Option<windows_service::service_control_handler::ServiceStatusHandle>>> =
        Arc::new(Mutex::new(None));
    let status_h = status.clone();
    let server_main = server.clone();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop => {
                // Python `SvcStop`: primeiro o pendente, depois para o pipe
                if let Some(h) = *status_h.lock().unwrap() {
                    let _ = h.set_service_status(status_of(
                        ServiceState::StopPending,
                        ServiceControlAccept::STOP,
                    ));
                }
                server.stop();
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    *status.lock().unwrap() = Some(handle);

    log.write("VerkomVPN: serviço iniciado");
    let oc = server::openconnect_exe().to_string_lossy().to_string();
    log.write(&format!("servico iniciado; runner=pipe; openconnect={oc}"));
    handle.set_service_status(status_of(ServiceState::Running, ServiceControlAccept::STOP))?;

    // la' principal: um app por vez ate' o Stop (Python `self.server.run()`)
    server_main.run();

    // o `Server.run` retorna so' apos o stop: avisa o SCM
    handle.set_service_status(status_of(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
    ))?;
    Ok(())
}
