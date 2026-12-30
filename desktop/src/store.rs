use std::env;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    pub ca_pem: Option<String>,
    pub ca_fingerprint_sha256: Option<String>,
    pub last_connected_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedConfig {
    pub active_cluster_id: Option<String>,
    pub clusters: Vec<ClusterProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedSession {
    pub access_token: String,
    pub user: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterSummary {
    pub id: String,
    pub name: String,
    pub url: String,
    pub ca_fingerprint_sha256: Option<String>,
    pub has_pinned_ca: bool,
    pub has_saved_session: bool,
    pub last_connected_at: Option<String>,
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(lad) = env::var("LOCALAPPDATA") {
            return PathBuf::from(lad).join("OpenSphere");
        }
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("opensphere");
    }
    if let Ok(home) = env::var("HOME").or_else(|_| env::var("USERPROFILE")) {
        return PathBuf::from(home).join(".config").join("opensphere");
    }
    PathBuf::from(".opensphere-desktop")
}

pub fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sanitize_slug(raw: &str) -> String {
    let s: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        format!("cluster-{}", &random_hex(3))
    } else {
        trimmed.chars().take(48).collect()
    }
}

pub fn normalize_cluster_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Server URL is required".into());
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let rest = with_scheme
        .strip_prefix("https://")
        .or_else(|| with_scheme.strip_prefix("http://"))
        .ok_or_else(|| "Unsupported URL scheme".to_string())?;
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err("Provide base origin only (e.g. https://10.20.0.10:8443)".into());
    }
    Ok(with_scheme)
}

pub fn compute_pem_fingerprint_sha256(pem: &str) -> Result<String, String> {
    let mut reader = Cursor::new(pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile_certs(&mut reader)?;
    let first = certs
        .first()
        .ok_or_else(|| "No X.509 CERTIFICATE block found in PEM".to_string())?;
    Ok(format_sha256_colon(first))
}

pub fn format_sha256_colon(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn rustls_pemfile_certs(reader: &mut dyn std::io::BufRead) -> Result<Vec<Vec<u8>>, String> {
    use base64::Engine;
    let mut text = String::new();
    reader
        .read_to_string(&mut text)
        .map_err(|e| format!("Failed reading PEM: {e}"))?;
    let mut certs = Vec::new();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut rest = text.as_str();
    while let Some(start_idx) = rest.find(begin) {
        let after_begin = &rest[start_idx + begin.len()..];
        let end_idx = after_begin
            .find(end)
            .ok_or_else(|| "Truncated PEM certificate block".to_string())?;
        let b64: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("Invalid PEM base64: {e}"))?;
        certs.push(der);
        rest = &after_begin[end_idx + end.len()..];
    }
    Ok(certs)
}

pub struct ProfileStore {
    data_dir: PathBuf,
    use_os_keyring: bool,
}

impl ProfileStore {
    pub fn open(data_dir: PathBuf, use_os_keyring: bool) -> Result<Self, String> {
        fs::create_dir_all(&data_dir).map_err(|e| format!("create data dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            data_dir,
            use_os_keyring,
        })
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join("clusters.json")
    }

    pub fn load_config(&self) -> PersistedConfig {
        let p = self.config_path();
        let Ok(raw) = fs::read_to_string(p) else {
            return PersistedConfig::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save_config(&self, cfg: &PersistedConfig) -> Result<(), String> {
        let p = self.config_path();
        let tmp = self.data_dir.join("clusters.json.tmp");
        let raw = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
        fs::write(&tmp, raw).map_err(|e| format!("write clusters.json.tmp: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &p).map_err(|e| format!("commit clusters.json: {e}"))?;
        Ok(())
    }

    pub fn summaries(&self, cfg: &PersistedConfig) -> Vec<ClusterSummary> {
        cfg.clusters
            .iter()
            .map(|c| ClusterSummary {
                id: c.id.clone(),
                name: c.name.clone(),
                url: c.url.clone(),
                ca_fingerprint_sha256: c.ca_fingerprint_sha256.clone(),
                has_pinned_ca: c.ca_pem.is_some(),
                has_saved_session: self.read_session(&c.id).is_some(),
                last_connected_at: c.last_connected_at.clone(),
            })
            .collect()
    }

    pub fn save_session(&self, cluster_id: &str, sess: &SavedSession) -> Result<(), String> {
        let json = serde_json::to_string(sess).map_err(|e| e.to_string())?;
        if self.use_os_keyring && os_keyring_write(cluster_id, &json).is_ok() {
            let _ = fs::remove_file(self.fallback_secret_path(cluster_id));
            return Ok(());
        }
        let vault_dir = self.data_dir.join("keyring");
        fs::create_dir_all(&vault_dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700));
        }
        let p = self.fallback_secret_path(cluster_id);
        fs::write(&p, json.as_bytes()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn read_session(&self, cluster_id: &str) -> Option<SavedSession> {
        if self.use_os_keyring {
            if let Some(raw) = os_keyring_read(cluster_id) {
                if let Ok(parsed) = serde_json::from_str::<SavedSession>(&raw) {
                    return Some(parsed);
                }
            }
        }
        let raw = fs::read_to_string(self.fallback_secret_path(cluster_id)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn clear_session(&self, cluster_id: &str) {
        if self.use_os_keyring {
            os_keyring_delete(cluster_id);
        }
        let _ = fs::remove_file(self.fallback_secret_path(cluster_id));
    }

    fn fallback_secret_path(&self, cluster_id: &str) -> PathBuf {
        let safe = sanitize_slug(cluster_id);
        self.data_dir.join("keyring").join(format!("{safe}.session"))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

#[cfg(windows)]
fn win_target_wide(cluster_id: &str) -> Vec<u16> {
    let mut s: Vec<u16> = format!("OpenSphere/{cluster_id}").encode_utf16().collect();
    s.push(0);
    s
}

#[cfg(windows)]
fn os_keyring_write(cluster_id: &str, secret: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    let target = win_target_wide(cluster_id);
    let mut user: Vec<u16> = "opensphere-operator".encode_utf16().collect();
    user.push(0);
    let mut blob = secret.as_bytes().to_vec();
    if blob.len() > 2560 {
        return Err("Session credential exceeds WinCred blob limit".into());
    }
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_ptr() as *mut u16,
        Comment: std::ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: user.as_mut_ptr(),
    };
    // SAFETY: `cred` and its pointed buffers (`target`, `user`, `blob`) stay alive for the synchronous `CredWriteW` call.
    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        Err("CredWriteW failed".into())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn os_keyring_read(cluster_id: &str) -> Option<String> {
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };
    let target = win_target_wide(cluster_id);
    let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: `target` is NUL-terminated UTF-16; on success Windows allocates `pcred` which we free with `CredFree`.
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
    if ok == 0 || pcred.is_null() {
        return None;
    }
    let out = unsafe {
        let cred = &*pcred;
        if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            None
        } else {
            let bytes = std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            String::from_utf8(bytes.to_vec()).ok()
        }
    };
    unsafe { CredFree(pcred as *const _) };
    out
}

#[cfg(windows)]
fn os_keyring_delete(cluster_id: &str) {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
    let target = win_target_wide(cluster_id);
    // SAFETY: `target` is NUL-terminated UTF-16.
    unsafe {
        let _ = CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
}

#[cfg(not(windows))]
fn os_keyring_write(cluster_id: &str, secret: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label=OpenSphere Cluster Session",
            "service",
            "opensphere-desktop",
            "cluster",
            cluster_id,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(secret.as_bytes()).map_err(|e| e.to_string())?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("secret-tool store returned non-zero".into())
    }
}

#[cfg(not(windows))]
fn os_keyring_read(cluster_id: &str) -> Option<String> {
    use std::process::Command;
    let out = Command::new("secret-tool")
        .args(["lookup", "service", "opensphere-desktop", "cluster", cluster_id])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let trimmed = s.trim().to_string();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

#[cfg(not(windows))]
fn os_keyring_delete(cluster_id: &str) {
    use std::process::Command;
    let _ = Command::new("secret-tool")
        .args(["clear", "service", "opensphere-desktop", "cluster", cluster_id])
        .status();
}
