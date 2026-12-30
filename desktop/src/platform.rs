use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub enum PlatformDesktopEvent {
    KeyGrabChanged { enabled: bool, reason: &'static str },
    CapturedKey { keysym: u32, down: bool },
}

static KEYGRAB_ACTIVE: AtomicBool = AtomicBool::new(false);
static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);

pub fn is_keygrab_active() -> bool {
    KEYGRAB_ACTIVE.load(Ordering::SeqCst)
}

pub fn set_keygrab_active(enabled: bool, tx: &broadcast::Sender<PlatformDesktopEvent>, reason: &'static str) -> bool {
    KEYGRAB_ACTIVE.store(enabled, Ordering::SeqCst);
    let _ = tx.send(PlatformDesktopEvent::KeyGrabChanged { enabled, reason });
    enabled
}

pub fn register_main_hwnd(hwnd: isize, tx: broadcast::Sender<PlatformDesktopEvent>) {
    MAIN_HWND.store(hwnd, Ordering::SeqCst);
    #[cfg(windows)]
    {
        apply_win32_dark_frame(hwnd);
        start_win32_keyboard_hook_once(tx);
    }
    #[cfg(not(windows))]
    {
        let _ = tx;
    }
}

#[cfg(windows)]
fn apply_win32_dark_frame(hwnd: isize) {
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;

    let dark: i32 = 1;
    // COLORREF is 0x00BBGGRR: #0b0e11 -> 0x00110E0B, border #202933 -> 0x00332920
    let caption_color: u32 = 0x0011_0E0B;
    let border_color: u32 = 0x0033_2920;
    // SAFETY: Valid HWND and stack-allocated `i32`/`u32` attribute values with exact `size_of` byte counts.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&caption_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&border_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

#[cfg(windows)]
fn start_win32_keyboard_hook_once(tx: broadcast::Sender<PlatformDesktopEvent>) {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        VK_ESCAPE, VK_LWIN, VK_RCONTROL, VK_RWIN, VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GetForegroundWindow, GetMessageW, SetWindowsHookExW,
        TranslateMessage, HC_ACTION, KBDLLHOOKSTRUCT, LLKHF_ALTDOWN, MSG, WH_KEYBOARD_LL,
        WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP,
    };

    static HOOK_TX: OnceLock<broadcast::Sender<PlatformDesktopEvent>> = OnceLock::new();
    if HOOK_TX.set(tx).is_err() {
        return;
    }

    unsafe extern "system" fn low_level_kbd_proc(code: i32, wparam: usize, lparam: isize) -> isize {
        if code == HC_ACTION as i32 && KEYGRAB_ACTIVE.load(Ordering::Relaxed) {
            let app_hwnd = MAIN_HWND.load(Ordering::Relaxed);
            let fg_hwnd = GetForegroundWindow() as isize;
            if app_hwnd != 0 && fg_hwnd == app_hwnd && lparam != 0 {
                let kb = &*(lparam as *const KBDLLHOOKSTRUCT);
                let msg = wparam as u32;
                let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
                let up = msg == WM_KEYUP || msg == WM_SYSKEYUP;

                if kb.vkCode == VK_RCONTROL as u32 && down {
                    KEYGRAB_ACTIVE.store(false, Ordering::SeqCst);
                    if let Some(sender) = HOOK_TX.get() {
                        let _ = sender.send(PlatformDesktopEvent::KeyGrabChanged {
                            enabled: false,
                            reason: "right_ctrl",
                        });
                    }
                    return 1;
                }

                if down || up {
                    let alt_down = (kb.flags & LLKHF_ALTDOWN) != 0;
                    let captured_keysym = match kb.vkCode as u16 {
                        VK_LWIN => Some(0xffeb_u32), // X11XK_Super_L
                        VK_RWIN => Some(0xffec_u32), // X11XK_Super_R
                        VK_TAB if alt_down => Some(0xff09_u32), // X11XK_Tab while Alt held
                        VK_ESCAPE if alt_down => Some(0xff1b_u32),
                        _ => None,
                    };
                    if let Some(keysym) = captured_keysym {
                        if let Some(sender) = HOOK_TX.get() {
                            let _ = sender.send(PlatformDesktopEvent::CapturedKey { keysym, down });
                        }
                        return 1;
                    }
                }
            }
        }
        CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
    }

    std::thread::Builder::new()
        .name("os-win32-keygrab".into())
        .spawn(move || unsafe {
            let hmod = GetModuleHandleW(std::ptr::null());
            let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(low_level_kbd_proc), hmod, 0);
            if hook.is_null() {
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        })
        .ok();
}

pub fn pick_local_iso_dialog() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let script = r#"Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.OpenFileDialog; $f.Title = 'Select Local ISO / Disk Image for OpenSphere Virtual Media'; $f.Filter = 'Disk Images (*.iso;*.img;*.qcow2)|*.iso;*.img;*.qcow2|All Files (*.*)|*.*'; if ($f.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($f.FileName) }"#;
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8(out.stdout).ok()?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(out) = Command::new("zenity")
            .args([
                "--file-selection",
                "--title=Select Local ISO / Disk Image",
                "--file-filter=Disk Images | *.iso *.img *.qcow2",
            ])
            .output()
        {
            if out.status.success() {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(PathBuf::from(t));
                    }
                }
            }
        }
        if let Ok(out) = Command::new("kdialog")
            .args(["--getopenfilename", ".", "*.iso *.img *.qcow2"])
            .output()
        {
            if out.status.success() {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(PathBuf::from(t));
                    }
                }
            }
        }
        None
    }
}

pub fn validate_ssh_target(host: &str, user: &str) -> Result<(String, String), String> {
    let h = host.trim();
    let u = user.trim();
    if h.is_empty() || h.starts_with('-') || h.len() > 253 {
        return Err("Invalid SSH host".into());
    }
    if !h
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return Err("SSH host contains disallowed characters".into());
    }
    if u.is_empty() || u.starts_with('-') || u.len() > 64 {
        return Err("Invalid SSH username".into());
    }
    if !u
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("SSH username contains disallowed characters".into());
    }
    Ok((h.to_string(), u.to_string()))
}

pub fn launch_native_ssh_terminal(host: &str, user: &str, port: u16) -> Result<String, String> {
    let (clean_host, clean_user) = validate_ssh_target(host, user)?;
    let dest = format!("{clean_user}@{clean_host}");
    let port_str = port.to_string();

    #[cfg(windows)]
    {
        if Command::new("wt.exe")
            .args(["new-tab", "--title", &format!("SSH {dest}"), "ssh.exe", "-p", &port_str, "--", &dest])
            .spawn()
            .is_ok()
        {
            return Ok(format!("wt.exe new-tab ssh -p {port_str} {dest}"));
        }
        Command::new("powershell.exe")
            .args(["-NoExit", "-Command", "ssh.exe", "-p", &port_str, "--", &dest])
            .spawn()
            .map_err(|e| format!("Failed to launch Windows SSH terminal: {e}"))?;
        Ok(format!("powershell.exe ssh -p {port_str} {dest}"))
    }

    #[cfg(not(windows))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("x-terminal-emulator", &["-e"]),
            ("ptyxis", &["--"]),
            ("gnome-terminal", &["--"]),
            ("konsole", &["-e"]),
            ("kitty", &[]),
            ("alacritty", &["-e"]),
            ("xterm", &["-e"]),
        ];
        for (bin, prefix_args) in candidates {
            let mut cmd = Command::new(bin);
            cmd.args(*prefix_args);
            cmd.args(["ssh", "-p", &port_str, "--", &dest]);
            if cmd.spawn().is_ok() {
                return Ok(format!("{bin} ssh -p {port_str} {dest}"));
            }
        }
        Err("No graphical terminal emulator found on PATH".into())
    }
}

pub fn install_linux_desktop_entry(exe_path: &std::path::Path) -> Result<PathBuf, String> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "HOME not set".to_string())?;
    let apps_dir = PathBuf::from(home).join(".local/share/applications");
    std::fs::create_dir_all(&apps_dir).map_err(|e| e.to_string())?;
    let desktop_file = apps_dir.join("opensphere-desktop.desktop");
    let body = format!(
        "[Desktop Entry]\nType=Application\nName=OpenSphere\nGenericName=Multi-Hypervisor Control Plane\nComment=Connect to Linux OpenSphere hypervisor clusters\nExec=\"{}\" %u\nIcon=opensphere-desktop\nTerminal=false\nCategories=System;Network;Virtualization;\nMimeType=x-scheme-handler/opensphere;\nStartupWMClass=opensphere-desktop\n",
        exe_path.display()
    );
    std::fs::write(&desktop_file, body).map_err(|e| e.to_string())?;
    Ok(desktop_file)
}
