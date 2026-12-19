//! Núcleo principal de DTV Care v2.1.0 (Tauri v2).

pub mod auth;
pub mod branding;
pub mod commands;
pub mod driver_updater;
pub mod hardware_check;
pub mod health;
pub mod network_diag;
pub mod optimizer;
pub mod quarantine;
pub mod realtime_shield;
pub mod scanner;
pub mod security;
pub mod startup_manager;
pub mod storage;
pub mod updater;
pub mod usb_monitor;

use std::sync::{Arc, Mutex};

use tauri::menu::{MenuBuilder, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

const EVENT_TRAY_QUICK_CHECK: &str = "tray-quick-check";
const EVENT_TRAY_SHIELD_TOGGLED: &str = "tray-shield-toggled";
const TRAY_ID_STATUS: &str = "tray-shield-status";
const TRAY_ID_OPEN: &str = "tray-open";
const TRAY_ID_QUICK_CHECK: &str = "tray-quick-check";
const TRAY_ID_TOGGLE_SHIELD: &str = "tray-toggle-shield";
const TRAY_ID_QUIT: &str = "tray-quit";

/// Referencias dinámicas a los elementos de menú del System Tray para actualizar su estado en vivo.
#[derive(Default)]
pub struct TrayMenuHandles {
    status_item: Mutex<Option<MenuItem<tauri::Wry>>>,
    toggle_item: Mutex<Option<MenuItem<tauri::Wry>>>,
}

impl TrayMenuHandles {
    fn set_items(&self, status: MenuItem<tauri::Wry>, toggle: MenuItem<tauri::Wry>) {
        if let Ok(mut g) = self.status_item.lock() {
            *g = Some(status);
        }
        if let Ok(mut g) = self.toggle_item.lock() {
            *g = Some(toggle);
        }
    }

    /// Actualiza los textos del menú del System Tray según si el Escudo en Tiempo Real está activo.
    pub fn update_shield_labels(&self, enabled: bool) {
        let status_label = if enabled {
            "Escudo en Tiempo Real: Activo"
        } else {
            "Escudo en Tiempo Real: Pausado"
        };
        let toggle_label = if enabled {
            "Pausar Escudo en Tiempo Real"
        } else {
            "Reanudar Escudo en Tiempo Real"
        };

        if let Ok(g) = self.status_item.lock() {
            if let Some(item) = g.as_ref() {
                let _ = item.set_text(status_label);
            }
        }
        if let Ok(g) = self.toggle_item.lock() {
            if let Some(item) = g.as_ref() {
                let _ = item.set_text(toggle_label);
            }
        }
    }
}

pub(crate) fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn setup_system_tray(app: &AppHandle, shield_enabled: bool) -> tauri::Result<()> {
    let status_label = if shield_enabled {
        "Escudo en Tiempo Real: Activo"
    } else {
        "Escudo en Tiempo Real: Pausado"
    };
    let toggle_label = if shield_enabled {
        "Pausar Escudo en Tiempo Real"
    } else {
        "Reanudar Escudo en Tiempo Real"
    };

    let status_item = MenuItem::with_id(app, TRAY_ID_STATUS, status_label, false, None::<&str>)?;
    let toggle_item =
        MenuItem::with_id(app, TRAY_ID_TOGGLE_SHIELD, toggle_label, true, None::<&str>)?;

    app.state::<TrayMenuHandles>()
        .set_items(status_item.clone(), toggle_item.clone());

    let menu = MenuBuilder::new(app)
        .item(&status_item)
        .separator()
        .text(TRAY_ID_OPEN, "Abrir DTV Care")
        .text(TRAY_ID_QUICK_CHECK, "Revisión Rápida")
        .item(&toggle_item)
        .separator()
        .text(TRAY_ID_QUIT, "Salir")
        .build()?;

    let mut builder = TrayIconBuilder::with_id("dtv-care-tray")
        .menu(&menu)
        .tooltip("DTV Care — Antivirus y Mantenimiento Inteligente")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            TRAY_ID_OPEN => {
                show_main_window(app);
            }
            TRAY_ID_QUICK_CHECK => {
                show_main_window(app);
                let _ = app.emit(EVENT_TRAY_QUICK_CHECK, ());
            }
            TRAY_ID_TOGGLE_SHIELD => {
                if let Ok(mut settings) = storage::load_settings(app) {
                    settings.realtime_shield_enabled = !settings.realtime_shield_enabled;
                    let _ = storage::save_settings(app, &settings);
                    let rt_state = app.state::<realtime_shield::RealtimeShieldState>();
                    rt_state.apply_settings(&settings);
                    app.state::<TrayMenuHandles>()
                        .update_shield_labels(settings.realtime_shield_enabled);
                    let _ = app.emit(EVENT_TRAY_SHIELD_TOGGLED, settings.realtime_shield_enabled);
                }
            }
            TRAY_ID_QUIT => {
                updater::trigger_pending_update_on_exit(app);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                show_main_window(tray.app_handle());
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

/// Inicializa plugins oficiales de Tauri v2, autostart `--minimized`, System Tray enriquecido,
/// Escudo en Tiempo Real, monitor USB y comandos IPC.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(scanner::ScannerState::default())
        .manage(updater::FreshclamState::default())
        .manage(updater::DepInstallState::default())
        .manage(updater::AppUpdateState::default())
        .manage(driver_updater::DriverUpdaterState::default())
        .manage(hardware_check::HardwareCheckState::default())
        .manage(health::HealthState::default())
        .manage(commands::OneClickState::default())
        .manage(commands::TraySettingsState::new(true))
        .manage(TrayMenuHandles::default())
        .manage(usb_monitor::UsbMonitorState::new(true))
        .manage(realtime_shield::RealtimeShieldState::default())
        .manage(auth::AuthFlowState::default())
        .setup(|app| {
            let handle = app.handle();
            let _ = updater::ensure_clamav_env(handle);

            let settings = storage::load_settings(handle).unwrap_or_default();
            let rt_stats = storage::load_realtime_stats(handle).unwrap_or_default();

            let usb_state = app.state::<usb_monitor::UsbMonitorState>();
            usb_state.set_enabled(settings.usb_shield);
            usb_state.set_notifications_enabled(settings.notifications_enabled);

            let tray_state = app.state::<commands::TraySettingsState>();
            tray_state.set_minimize_to_tray(settings.minimize_to_tray);

            let rt_state = app.state::<realtime_shield::RealtimeShieldState>();
            rt_state.hydrate_stats(rt_stats);
            rt_state.apply_settings(&settings);

            if settings.eula_accepted {
                let autostart = app.autolaunch();
                if settings.auto_start_enabled {
                    let _ = autostart.enable();
                } else {
                    let _ = autostart.disable();
                }
            }

            let tray_ok = match setup_system_tray(handle, settings.realtime_shield_enabled) {
                Ok(()) => {
                    tray_state.set_tray_available(true);
                    true
                }
                Err(err) => {
                    eprintln!("[DTV Care] Aviso: no se pudo iniciar el icono en bandeja: {err}");
                    tray_state.set_tray_available(false);
                    false
                }
            };

            realtime_shield::start_realtime_shield(handle.clone(), rt_state.inner().clone());

            usb_monitor::start_usb_monitor(
                handle.clone(),
                Arc::clone(&usb_state.enabled),
                Arc::clone(&usb_state.notifications_enabled),
                Arc::clone(&usb_state.notify),
                rt_state.inner().clone(),
            );

            updater::start_autopilot_schedulers(handle.clone());

            let has_minimized_arg = std::env::args().any(|arg| arg == "--minimized");
            let start_silently =
                has_minimized_arg && settings.start_minimized && settings.eula_accepted && tray_ok;
            if !start_silently {
                show_main_window(handle);
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let tray_state = window.state::<commands::TraySettingsState>();
                if tray_state.should_minimize_on_close() {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    updater::trigger_pending_update_on_exit(window.app_handle());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_branding,
            commands::exit_app,
            commands::get_settings,
            commands::save_settings,
            commands::reset_default_settings,
            commands::set_usb_shield,
            commands::get_autostart_status,
            commands::set_autostart_enabled,
            commands::get_realtime_shield_status,
            commands::set_realtime_shield_enabled,
            commands::add_realtime_watched_dir,
            commands::remove_realtime_watched_dir,
            commands::add_exclusion,
            commands::remove_exclusion,
            commands::list_startup_items,
            commands::set_startup_item_enabled,
            commands::run_network_diagnostics,
            commands::get_security_audit,
            commands::get_history,
            commands::add_history_entry,
            commands::check_dependencies,
            commands::install_missing_dependencies,
            commands::update_clamav_signatures,
            commands::check_app_release,
            commands::get_app_update_status,
            commands::download_and_verify_app_update,
            commands::apply_verified_update,
            commands::check_driver_updates,
            commands::install_safe_drivers,
            commands::open_system_restore,
            commands::run_hardware_check,
            commands::get_cached_hardware_report,
            commands::run_weekly_maintenance_now,
            commands::start_scan,
            commands::cancel_scan,
            commands::create_eicar_test_file,
            commands::delete_eicar_test_file,
            commands::run_eicar_verification,
            commands::list_quarantine,
            commands::quarantine_file,
            commands::restore_quarantine_item,
            commands::delete_quarantine_item,
            commands::get_system_metrics,
            commands::get_smart_health,
            commands::get_cached_smart_report,
            commands::analyze_cleanup,
            commands::execute_cleanup,
            commands::list_upgradable_apps,
            commands::upgrade_apps,
            commands::run_one_click_check,
            commands::export_technician_report,
            commands::get_account_status,
            commands::start_google_login,
            commands::cancel_google_login,
            commands::link_account_with_code,
            commands::sync_account_preferences,
            commands::send_report_to_dtv_account,
            commands::logout_account,
            commands::unlink_device,
        ])
        .run(tauri::generate_context!())
        .expect("Error al iniciar DTV Care");
}
