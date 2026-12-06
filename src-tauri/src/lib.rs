//! Núcleo principal de DTV Care (Tauri v2).

pub mod branding;
pub mod commands;
pub mod health;
pub mod optimizer;
pub mod quarantine;
pub mod scanner;
pub mod storage;
pub mod updater;
pub mod usb_monitor;

use tauri::menu::MenuBuilder;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

const EVENT_TRAY_QUICK_CHECK: &str = "tray-quick-check";
const TRAY_ID_OPEN: &str = "tray-open";
const TRAY_ID_QUICK_CHECK: &str = "tray-quick-check";
const TRAY_ID_QUIT: &str = "tray-quit";

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn setup_system_tray(app: &AppHandle) -> tauri::Result<()> {
    let menu = MenuBuilder::new(app)
        .text(TRAY_ID_OPEN, "Abrir DTV Care")
        .text(TRAY_ID_QUICK_CHECK, "Revisión Rápida")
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
            TRAY_ID_QUIT => {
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

/// Inicializa plugins oficiales de Tauri v2, estados gestionados, System Tray, monitor USB y comandos IPC.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_shell::init())
        .manage(scanner::ScannerState::default())
        .manage(updater::FreshclamState::default())
        .manage(updater::DepInstallState::default())
        .manage(health::HealthState::default())
        .manage(commands::OneClickState::default())
        .manage(commands::TraySettingsState::new(true))
        .manage(usb_monitor::UsbMonitorState::new(true))
        .setup(|app| {
            let handle = app.handle();
            let _ = updater::ensure_clamav_env(handle);

            let settings = storage::load_settings(handle).unwrap_or_default();
            let usb_state = app.state::<usb_monitor::UsbMonitorState>();
            usb_state.set_enabled(settings.usb_shield);

            let tray_state = app.state::<commands::TraySettingsState>();
            tray_state.set_minimize_to_tray(settings.minimize_to_tray);

            match setup_system_tray(handle) {
                Ok(()) => tray_state.set_tray_available(true),
                Err(err) => {
                    eprintln!("[DTV Care] Aviso: no se pudo iniciar el icono en bandeja: {err}");
                    tray_state.set_tray_available(false);
                }
            }

            usb_monitor::start_usb_monitor(
                handle.clone(),
                std::sync::Arc::clone(&usb_state.enabled),
                std::sync::Arc::clone(&usb_state.notify),
            );
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let tray_state = window.state::<commands::TraySettingsState>();
                if tray_state.should_minimize_on_close() {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_branding,
            commands::exit_app,
            commands::get_settings,
            commands::save_settings,
            commands::set_usb_shield,
            commands::get_history,
            commands::add_history_entry,
            commands::check_dependencies,
            commands::install_missing_dependencies,
            commands::update_clamav_signatures,
            commands::check_app_release,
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
        ])
        .run(tauri::generate_context!())
        .expect("Error al iniciar DTV Care");
}
