use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::Serialize;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::store::random_hex;

pub struct SharedIsoEntry {
    pub id: String,
    pub name: String,
    pub file_path: PathBuf,
    pub size_bytes: u64,
    pub bytes_served: AtomicU64,
    pub range_requests: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IsoShareSummary {
    pub id: String,
    pub name: String,
    pub file_path: String,
    pub size_bytes: u64,
    pub stream_url: String,
    pub bytes_served: u64,
    pub range_requests: u64,
}

#[derive(Clone, Default)]
pub struct IsoRegistry {
    inner: Arc<RwLock<HashMap<String, Arc<SharedIsoEntry>>>>,
}

impl IsoRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, path: &Path, gateway_base: &str) -> Result<IsoShareSummary, String> {
        let canonical = path
            .canonicalize()
            .map_err(|e| format!("Cannot read ISO file {}: {e}", path.display()))?;
        let meta = std::fs::metadata(&canonical)
            .map_err(|e| format!("Cannot stat ISO file {}: {e}", canonical.display()))?;
        if !meta.is_file() {
            return Err("Selected path is not a regular file".into());
        }
        let ext = canonical
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "iso" | "img" | "raw" | "qcow2") {
            return Err("Virtual media must be .iso, .img, .raw, or .qcow2".into());
        }
        let file_name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("media.iso")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect::<String>();

        let id = format!("iso_{}", random_hex(16));
        let entry = Arc::new(SharedIsoEntry {
            id: id.clone(),
            name: file_name,
            file_path: canonical,
            size_bytes: meta.len(),
            bytes_served: AtomicU64::new(0),
            range_requests: AtomicU64::new(0),
        });
        let summary = Self::to_summary(&entry, gateway_base);
        self.inner.write().expect("iso lock").insert(id, entry);
        Ok(summary)
    }

    pub fn remove(&self, id: &str) -> bool {
        self.inner.write().expect("iso lock").remove(id).is_some()
    }

    pub fn get(&self, id: &str) -> Option<Arc<SharedIsoEntry>> {
        self.inner.read().expect("iso lock").get(id).cloned()
    }

    pub fn list(&self, gateway_base: &str) -> Vec<IsoShareSummary> {
        let guard = self.inner.read().expect("iso lock");
        let mut items: Vec<_> = guard
            .values()
            .map(|e| Self::to_summary(e, gateway_base))
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    fn to_summary(e: &SharedIsoEntry, gateway_base: &str) -> IsoShareSummary {
        let display_path = e.file_path.to_string_lossy();
        let clean_path = display_path.strip_prefix(r"\\?\").unwrap_or(&display_path).to_string();
        IsoShareSummary {
            id: e.id.clone(),
            name: e.name.clone(),
            file_path: clean_path,
            size_bytes: e.size_bytes,
            stream_url: format!("{gateway_base}/iso-stream/{}/{}", e.id, e.name),
            bytes_served: e.bytes_served.load(Ordering::Relaxed),
            range_requests: e.range_requests.load(Ordering::Relaxed),
        }
    }
}

/// Parses a single RFC 9110 `Range: bytes=start-end` header against `total_size`.
/// Returns `Ok(Some((start, end_inclusive)))` when satisfiable, `Ok(None)` when absent, or `Err(())` when 416.
pub fn parse_byte_range(range_header: Option<&str>, total_size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(raw) = range_header else {
        return Ok(None);
    };
    let spec = raw.trim().strip_prefix("bytes=").ok_or(())?;
    if spec.contains(',') || total_size == 0 {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total_size.saturating_sub(suffix);
        Ok(Some((start, total_size - 1)))
    } else {
        let start: u64 = start_s.parse().map_err(|_| ())?;
        if start >= total_size {
            return Err(());
        }
        let end = if end_s.is_empty() {
            total_size - 1
        } else {
            let parsed_end: u64 = end_s.parse().map_err(|_| ())?;
            if parsed_end < start {
                return Err(());
            }
            parsed_end.min(total_size - 1)
        };
        Ok(Some((start, end)))
    }
}

pub async fn serve_iso_http(
    stream: &mut TcpStream,
    method: &str,
    range_header: Option<&str>,
    entry: Arc<SharedIsoEntry>,
) -> std::io::Result<()> {
    let total = entry.size_bytes;
    let parsed = match parse_byte_range(range_header, total) {
        Ok(r) => r,
        Err(()) => {
            let hdr = format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nAccept-Ranges: bytes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(hdr.as_bytes()).await?;
            return Ok(());
        }
    };

    let (status_line, start, end, content_range_hdr) = match parsed {
        Some((s, e)) => (
            "HTTP/1.1 206 Partial Content",
            s,
            e,
            format!("Content-Range: bytes {s}-{e}/{total}\r\n"),
        ),
        None => {
            if total == 0 {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                stream.write_all(hdr.as_bytes()).await?;
                return Ok(());
            }
            ("HTTP/1.1 200 OK", 0, total - 1, String::new())
        }
    };

    let length = end - start + 1;
    let headers = format!(
        "{status_line}\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\n{content_range_hdr}Content-Length: {length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(headers.as_bytes()).await?;

    if method.eq_ignore_ascii_case("HEAD") {
        return Ok(());
    }

    entry.range_requests.fetch_add(1, Ordering::Relaxed);
    let mut file = File::open(&entry.file_path).await?;
    file.seek(SeekFrom::Start(start)).await?;

    let mut remaining = length;
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = buf.len().min(remaining as usize);
        let n = file.read(&mut buf[..to_read]).await?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n]).await?;
        remaining -= n as u64;
        entry.bytes_served.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok(())
}
