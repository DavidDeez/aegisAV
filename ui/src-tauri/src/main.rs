#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data).join("AEGIS_AV");
        }
        return PathBuf::from("AEGIS_AV");
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("AEGIS_AV");
        }
        return PathBuf::from("AEGIS_AV");
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("aegis-av");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("aegis-av");
        }
        return PathBuf::from("aegis-av");
    }
}

fn is_engine_running() -> bool {
    let addr: SocketAddr = "127.0.0.1:17842".parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn ensure_engine_started() {
    if is_engine_running() {
        return;
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            #[cfg(target_os = "windows")]
            {
                candidates.push(dir.join("aegis-engine.exe"));
                candidates.push(dir.join("aegis-engine-x86_64-pc-windows-msvc.exe"));
                candidates.push(dir.join("binaries").join("aegis-engine-x86_64-pc-windows-msvc.exe"));
            }
            #[cfg(not(target_os = "windows"))]
            {
                candidates.push(dir.join("aegis-engine"));
                candidates.push(dir.join("aegis-engine-aarch64-apple-darwin"));
                candidates.push(dir.join("aegis-engine-x86_64-apple-darwin"));
                candidates.push(dir.join("aegis-engine-x86_64-unknown-linux-gnu"));
                candidates.push(dir.join("binaries").join("aegis-engine"));
            }
        }
    }

    for bin in candidates {
        if bin.is_file() {
            let mut cmd = Command::new(&bin);
            cmd.arg("run")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(target_os = "windows")]
            {
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = cmd.spawn();
            break;
        }
    }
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
    ensure_engine_started();

    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_ipc_credentials])
        .run(tauri::generate_context!())
        .expect("error while running AEGIS AV desktop application");
}
