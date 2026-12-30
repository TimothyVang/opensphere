#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use opensphere_desktop::gateway::{start_gateway, GatewayOptions, WindowController, WindowFlags};
use opensphere_desktop::platform::{install_linux_desktop_entry, register_main_hwnd};
use opensphere_desktop::store::default_data_dir;
use tauri::{WebviewUrl, WebviewWindow, WebviewWindowBuilder};

struct TauriWindowBridge {
    win: Mutex<Option<WebviewWindow>>,
    always_on_top: Mutex<bool>,
}

impl TauriWindowBridge {
    fn new() -> Self {
        Self {
            win: Mutex::new(None),
            always_on_top: Mutex::new(false),
        }
    }

    fn bind(&self, win: WebviewWindow) {
        *self.win.lock().expect("win lock") = Some(win);
    }
}

impl WindowController for TauriWindowBridge {
    fn apply(&self, action: &str) -> WindowFlags {
        let guard = self.win.lock().expect("win lock");
        let Some(w) = guard.as_ref() else {
            return WindowFlags::default();
        };
        match action {
            "minimize" => {
                let _ = w.minimize();
            }
            "toggleMaximize" => {
                if w.is_maximized().unwrap_or(false) {
                    let _ = w.unmaximize();
                } else {
                    let _ = w.maximize();
                }
            }
            "close" => {
                let _ = w.close();
            }
            "startDrag" => {
                let _ = w.start_dragging();
            }
            "toggleFullscreen" => {
                let next = !w.is_fullscreen().unwrap_or(false);
                let _ = w.set_fullscreen(next);
            }
            "toggleAlwaysOnTop" => {
                let mut aot = self.always_on_top.lock().expect("aot lock");
                *aot = !*aot;
                let _ = w.set_always_on_top(*aot);
            }
            _ => {}
        }
        drop(guard);
        self.flags()
    }

    fn flags(&self) -> WindowFlags {
        let guard = self.win.lock().expect("win lock");
        let aot = *self.always_on_top.lock().expect("aot lock");
        let Some(w) = guard.as_ref() else {
            return WindowFlags {
                maximized: false,
                fullscreen: false,
                always_on_top: aot,
            };
        };
        WindowFlags {
            maximized: w.is_maximized().unwrap_or(false),
            fullscreen: w.is_fullscreen().unwrap_or(false),
            always_on_top: aot,
        }
    }
}

fn parse_deep_link(arg: &str) -> Option<(String, String)> {
    // Supports opensphere://connect?url=https://10.20.0.10:8443&name=prod-kvm
    let rest = arg.strip_prefix("opensphere://")?;
    let (_, query) = rest.split_once('?')?;
    let mut url = None;
    let mut name = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "url" {
                url = Some(v.to_string());
            } else if k == "name" {
                name = Some(v.to_string());
            }
        }
    }
    let u = url?;
    let n = name.unwrap_or_else(|| "deep-link-cluster".into());
    Some((n, u))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut connect_url: Option<String> = env::var("OPENSPHERE_SERVER_URL").ok();
    let mut cluster_name = env::var("OPENSPHERE_CLUSTER_NAME").unwrap_or_else(|_| "linux-cluster".into());
    let mut data_dir: Option<PathBuf> = None;
    let mut bind_port: u16 = 0;
    let mut headless_gateway_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("opensphere-desktop {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--install-desktop-entry" => {
                if let Ok(exe) = env::current_exe() {
                    match install_linux_desktop_entry(&exe) {
                        Ok(p) => println!("Installed desktop entry: {}", p.display()),
                        Err(e) => {
                            eprintln!("Failed installing desktop entry: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                return;
            }
            "--connect" if i + 1 < args.len() => {
                connect_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--cluster" if i + 1 < args.len() => {
                cluster_name = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--gateway-port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse::<u16>() {
                    bind_port = p;
                }
                i += 2;
            }
            "--headless-gateway" => {
                headless_gateway_only = true;
                i += 1;
            }
            other if other.starts_with("opensphere://") => {
                if let Some((n, u)) = parse_deep_link(other) {
                    cluster_name = n;
                    connect_url = Some(u);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }

    let resolved_data_dir = data_dir.unwrap_or_else(default_data_dir);
    let win_bridge = Arc::new(TauriWindowBridge::new());
    let initial_cluster = connect_url.map(|u| (cluster_name, u));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let win_ctl: Arc<dyn WindowController> = win_bridge.clone();
    let gw = rt
        .block_on(start_gateway(GatewayOptions {
            data_dir: resolved_data_dir,
            bind_port,
            use_os_keyring: true,
            initial_cluster,
            window_ctl: Some(win_ctl),
        }))
        .expect("failed to start OpenSphere local desktop gateway");

    if headless_gateway_only {
        println!("OPENSPHERE_DESKTOP_GATEWAY={} token={}", gw.base_url(), gw.gateway_token);
        rt.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        gw.shutdown();
        return;
    }

    let ui_url: tauri::Url = gw.base_url().parse().expect("valid gateway url");
    let event_tx = gw.event_tx.clone();
    let _keep_alive = (rt, gw);

    tauri::Builder::default()
        .setup(move |app| {
            let win = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(ui_url))
                .title("OpenSphere")
                .decorations(false)
                .inner_size(1440.0, 900.0)
                .min_inner_size(1024.0, 660.0)
                .center()
                .build()?;

            #[cfg(windows)]
            {
                if let Ok(hwnd) = win.hwnd() {
                    register_main_hwnd(hwnd.0 as isize, event_tx.clone());
                }
            }
            #[cfg(not(windows))]
            {
                register_main_hwnd(0, event_tx.clone());
            }

            win_bridge.bind(win);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error running OpenSphere native desktop application");
}
