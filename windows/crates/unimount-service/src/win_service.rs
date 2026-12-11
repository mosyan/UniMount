//! Windows Service Control Manager (SCM) Integration with `PRESHUTDOWN` Multi-Boot Guard
//!
//! Registers `SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN`
//! so Windows waits up to 45 seconds during Shutdown/Restart while UniMount flushes buffers
//! and cleanly unmounts all foreign OS partitions & virtual images.

#[cfg(windows)]
pub mod scm {
    use crate::http_api::run_http_server;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use unimount_core::logging::log;
    use unimount_core::mount::{flush_active_rw_volumes, unmount_all_managed};
    use unimount_core::{SERVICE_DISPLAY_NAME, SERVICE_NAME};
    use windows_service::service::{
        PowerEventParam, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
        ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, unimount_service_main);

    pub fn dispatch_service() -> Result<(), String> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| format!("Failed starting Windows Service dispatcher: {}", e))
    }

    fn unimount_service_main(_arguments: Vec<OsString>) {
        if let Err(e) = run_service() {
            log("ERROR", &format!("[SCM] Service error: {}", e));
        }
    }

    fn configure_preshutdown_timeout() {
        if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
            if let Ok(svc) = manager.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG) {
                let _ = svc.set_preshutdown_timeout(Duration::from_secs(60));
            }
        }
    }

    fn run_service() -> Result<(), String> {
        configure_preshutdown_timeout();

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown_flag);
        let is_preshutdown_flag = Arc::new(AtomicBool::new(false));
        let is_preshutdown_clone = Arc::clone(&is_preshutdown_flag);

        // Keep Windows SCM event_handler strictly non-blocking (< 1ms) per MSDN guidelines!
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    let is_shutdown = matches!(
                        control_event,
                        ServiceControl::Shutdown | ServiceControl::Preshutdown
                    );
                    if is_shutdown {
                        is_preshutdown_clone.store(true, Ordering::SeqCst);
                    }
                    shutdown_clone.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(PowerEventParam::QuerySuspend | PowerEventParam::Suspend) => {
                    // Flush dirty R/W buffers immediately before Sleep/Hibernate; unmount foreign mounts ONLY if unmount_on_sleep is explicitly enabled
                    let _ = std::thread::spawn(|| {
                        flush_active_rw_volumes();
                        let cfg = unimount_core::config::load_config();
                        if cfg.global_settings.unmount_on_sleep {
                            log("INFO", "[POWER-GUARD] Sistem akan Sleep/Hibernate — flush & unmount partisi/VM aktif (unmount_on_sleep=true)...");
                            let _ = unmount_all_managed(true);
                        }
                    });
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(_) => ServiceControlHandlerResult::NoError,
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
            .map_err(|e| format!("Failed registering SCM handler: {}", e))?;

        status_handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Running,
                controls_accepted: ServiceControlAccept::STOP
                    | ServiceControlAccept::PRESHUTDOWN
                    | ServiceControlAccept::POWER_EVENT,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })
            .map_err(|e| format!("Failed setting Running state: {}", e))?;

        let server_res = run_http_server(Arc::clone(&shutdown_flag), true);

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(65),
            process_id: None,
        });

        let cfg = unimount_core::config::load_config();
        let is_shutdown = is_preshutdown_flag.load(Ordering::SeqCst);
        if cfg.global_settings.safe_unmount_on_shutdown {
            // Keep updating SCM StopPending checkpoints every 2s so Windows never terminates mid-flush
            let hb_done = Arc::new(AtomicBool::new(false));
            let hb_flag = Arc::clone(&hb_done);
            let hb_thread = std::thread::spawn(move || {
                let mut cp: u32 = 2;
                while !hb_flag.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_secs(2));
                    if hb_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = status_handle.set_service_status(ServiceStatus {
                        service_type: ServiceType::OWN_PROCESS,
                        current_state: ServiceState::StopPending,
                        controls_accepted: ServiceControlAccept::empty(),
                        exit_code: ServiceExitCode::Win32(0),
                        checkpoint: cp,
                        wait_hint: Duration::from_secs(65),
                        process_id: None,
                    });
                    cp = cp.saturating_add(1);
                }
            });

            log(
                "INFO",
                if is_shutdown {
                    "[PRESHUTDOWN-GUARD] Menjalankan Safe Auto-Unmount sebelum shutdown/restart Windows..."
                } else {
                    "[SCM-STOP] Melepas mount UniMount yang aktif sebelum service berhenti..."
                },
            );
            let _ = unmount_all_managed(is_shutdown);
            hb_done.store(true, Ordering::SeqCst);
            let _ = hb_thread.join();
        } else {
            flush_active_rw_volumes();
        }

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        server_res
    }

    pub fn install_windows_service() -> Result<(), String> {
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .map_err(|e| format!("Gagal membuka Windows SCM (jalankan sebagai Administrator): {}", e))?;

        let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
        let service_info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(SERVICE_DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path,
            launch_arguments: vec![OsString::from("--service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };

        let service = manager
            .create_service(&service_info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
            .map_err(|e| format!("Gagal mendaftarkan service {}: {}", SERVICE_NAME, e))?;

        let _ = service.set_description(
            "UniMount Universal Partition Mounter, Forensic 0-Bit Write-Blocker, and Safe Pre-Shutdown Multi-Boot Guard.",
        );
        let _ = service.set_preshutdown_timeout(Duration::from_secs(60));
        let _ = service.start(&[OsString::from("--service")]);
        Ok(())
    }

    pub fn uninstall_windows_service() -> Result<(), String> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("Gagal membuka Windows SCM: {}", e))?;
        let service = manager
            .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE)
            .map_err(|e| format!("Service {} tidak ditemukan: {}", SERVICE_NAME, e))?;
        let _ = service.stop();
        service
            .delete()
            .map_err(|e| format!("Gagal menghapus service {}: {}", SERVICE_NAME, e))?;
        Ok(())
    }
}

