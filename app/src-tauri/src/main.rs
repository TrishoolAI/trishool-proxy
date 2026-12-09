// No console window on Windows release builds (harmless on macOS).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    trishool_proxy_app_lib::run();
}
