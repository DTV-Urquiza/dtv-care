// Oculta la ventana de consola adicional en compilaciones release de Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    dtv_care_lib::run();
}
