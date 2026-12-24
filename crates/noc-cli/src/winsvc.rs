//! Running the agent as a Windows service (`noc agent --windows-service ...`, registered
//! by `install.ps1`). The Service Control Manager starts the process and calls the
//! service main on a thread; there the agent runs as usual. Stop and shutdown end the
//! process after reporting `Stopped`. If the agent dies, the process exits non-zero
//! without reporting, which the SCM treats as a crash and answers with the restart
//! actions the installer set (`sc.exe failure`).
use std::ffi::OsString;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "noc-agent";

static CONFIG: Mutex<Option<noc_agent::runtime::AgentConfig>> = Mutex::new(None);
static HANDLE: OnceLock<ServiceStatusHandle> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

fn status(state: ServiceState, accept: ServiceControlAccept) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    }
}

/// Hand `cfg` to the service main and block until the service stops.
pub fn run(cfg: noc_agent::runtime::AgentConfig) -> anyhow::Result<()> {
    *CONFIG.lock().unwrap_or_else(|e| e.into_inner()) = Some(cfg);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| anyhow::anyhow!("not started by the service manager: {e}"))
}

fn service_main(_args: Vec<OsString>) {
    let handler = |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            tracing::info!("service stop requested");
            if let Some(h) = HANDLE.get() {
                let _ = h.set_service_status(status(
                    ServiceState::Stopped,
                    ServiceControlAccept::empty(),
                ));
            }
            std::process::exit(0)
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let h = match service_control_handler::register(SERVICE_NAME, handler) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("service: register: {e}");
            std::process::exit(1)
        }
    };
    let _ = HANDLE.set(h);
    let _ = h.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    ));
    let Some(cfg) = CONFIG.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        std::process::exit(1)
    };
    match tokio::runtime::Runtime::new() {
        Ok(rt) => rt.block_on(noc_agent::runtime::run_agent(cfg)),
        Err(e) => {
            tracing::error!("runtime: {e}");
            std::process::exit(1)
        }
    }
}

/// Default directory for the agent's token and log (`%ProgramData%\noc`).
pub fn data_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()),
    )
    .join("noc")
}

/// Log to `%ProgramData%\noc\agent.log` (a service has no console). The previous log is
/// kept as `agent.log.1` once it passes 5 MB.
pub fn init_file_tracing() {
    use tracing_subscriber::EnvFilter;
    let dir = data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("agent.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 5 << 20) {
        let _ = std::fs::rename(&path, dir.join("agent.log.1"));
    }
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        Ok(f) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(Mutex::new(f))
            .init(),
        Err(_) => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
}
