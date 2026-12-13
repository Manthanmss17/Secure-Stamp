#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rand::{distributions::Alphanumeric, Rng};
use serde::Serialize;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::State;

struct SidecarState {
    port: Mutex<Option<u16>>,
    launch_token: String,
    child: Mutex<Option<Child>>,
}

#[derive(Serialize)]
struct SidecarEndpoint {
    host: &'static str,
    port: u16,
    launch_token: String,
}

#[tauri::command]
fn get_sidecar_endpoint(state: State<SidecarState>) -> Result<SidecarEndpoint, String> {
    let guard = state.port.lock().map_err(|_| "State lock failed".to_string())?;
    let port = guard.ok_or_else(|| "Station Agent sidecar is not ready yet".to_string())?;
    Ok(SidecarEndpoint {
        host: "127.0.0.1",
        port,
        launch_token: state.launch_token.clone(),
    })
}

fn generate_launch_token() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect()
}

fn main() {
    let launch_token = generate_launch_token();
    let mut cmd = Command::new("station-agent");
    cmd.env("STATION_IPC_SECRET", &launch_token)
        .env("STATION_SIDECAR_PORT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child_opt = cmd.spawn().ok();
    let mut discovered_port: Option<u16> = None;
    if let Some(ref mut child) = child_opt {
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let mut first_line = String::new();
            if reader.read_line(&mut first_line).is_ok() {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&first_line) {
                    if let Some(p) = val.get("port").and_then(|v| v.as_u64()) {
                        discovered_port = Some(p as u16);
                    }
                }
            }
        }
    }

    tauri::Builder::default()
        .manage(SidecarState {
            port: Mutex::new(discovered_port),
            launch_token,
            child: Mutex::new(child_opt),
        })
        .invoke_handler(tauri::generate_handler![get_sidecar_endpoint])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                let state: State<SidecarState> = window.state();
                if let Ok(mut guard) = state.child.lock() {
                    if let Some(ref mut proc_handle) = *guard {
                        let _ = proc_handle.kill();
                    }
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("Failed running SecureStamp Tauri Station Shell");
}
