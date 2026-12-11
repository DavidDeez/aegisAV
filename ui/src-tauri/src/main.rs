#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;
use std::path::PathBuf;

#[derive(Serialize)]
struct IpcCredentials {
    api_base: String,
    token: Option<String>,
    token_path: String,
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("AEGIS_DATA_DIR") {
        return PathBuf::from(override_dir);
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("AEGIS_AV");
    }
    PathBuf::from("AEGIS_AV")
}

#[tauri::command]
fn get_ipc_credentials() -> IpcCredentials {
    let data_dir = resolve_data_dir();
    let token_path = data_dir.join("ipc.token");
    let token = fs::read_to_string(&token_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    IpcCredentials {
        api_base: "http://127.0.0.1:17842".to_string(),
        token,
        token_path: token_path.to_string_lossy().to_string(),
    }
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_ipc_credentials])
        .run(tauri::generate_context!())
        .expect("error while running AEGIS AV desktop application");
}
