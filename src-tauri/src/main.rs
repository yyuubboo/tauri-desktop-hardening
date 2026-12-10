#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod commands;
mod core;
mod policy;

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    tauri::Builder::default()
        // 可选：记住窗口尺寸与位置。不用就删掉这一行和 Cargo 依赖。
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .invoke_handler(tauri::generate_handler![
            commands::secure_ping,
            commands::public_ping
        ])
        .setup(|app| {
            // 窗口与三个 WebView 全部在这里创建
            app::shell::init(app)?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("应用启动失败");
}
