use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use futures_util::SinkExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_rustls::TlsConnector;

use crate::iso::{serve_iso_http, IsoRegistry, IsoShareSummary};
use crate::platform::{
    is_keygrab_active, launch_native_ssh_terminal, pick_local_iso_dialog, set_keygrab_active,
    PlatformDesktopEvent,
};
use crate::store::{
    compute_pem_fingerprint_sha256, format_sha256_colon, normalize_cluster_url, random_hex,
    rustls_pemfile_certs, sanitize_slug, ClusterProfile, ClusterSummary, PersistedConfig,
    ProfileStore, SavedSession,
};

include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WindowFlags {
    pub maximized: bool,
    pub fullscreen: bool,
    pub always_on_top: bool,
}

pub trait WindowController: Send + Sync + 'static {
    fn apply(&self, action: &str) -> WindowFlags;
    fn flags(&self) -> WindowFlags;
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopStatePayload {
    pub platform: &'static str,
    pub arch: &'static str,
    pub version: &'static str,
    pub maximized: bool,
    pub fullscreen: bool,
    pub always_on_top: bool,
    pub key_grab_active: bool,
    pub active_cluster_id: Option<String>,
    pub clusters: Vec<ClusterSummary>,
    pub isos: Vec<IsoShareSummary>,
}

pub struct GatewayOptions {
    pub data_dir: PathBuf,
    pub bind_port: u16,
    pub use_os_keyring: bool,
    pub initial_cluster: Option<(String, String)>,
    pub window_ctl: Option<Arc<dyn WindowController>>,
}

pub struct GatewayHandle {
    pub addr: SocketAddr,
    pub gateway_token: String,
    pub event_tx: broadcast::Sender<PlatformDesktopEvent>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl GatewayHandle {
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct GatewayShared {
    gateway_token: String,
    port: u16,
    store: ProfileStore,
    config: RwLock<PersistedConfig>,
    isos: IsoRegistry,
    window_ctl: Option<Arc<dyn WindowController>>,
    event_tx: broadcast::Sender<PlatformDesktopEvent>,
}

impl GatewayShared {
    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn snapshot_state(&self) -> DesktopStatePayload {
        let cfg = self.config.read().expect("cfg lock").clone();
        let wf = self
            .window_ctl
            .as_ref()
            .map(|w| w.flags())
            .unwrap_or_default();
        DesktopStatePayload {
            platform: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            version: env!("CARGO_PKG_VERSION"),
            maximized: wf.maximized,
            fullscreen: wf.fullscreen,
            always_on_top: wf.always_on_top,
            key_grab_active: is_keygrab_active(),
            active_cluster_id: cfg.active_cluster_id.clone(),
            clusters: self.store.summaries(&cfg),
            isos: self.isos.list(&self.base_url()),
        }
    }

    fn active_profile(&self) -> Option<ClusterProfile> {
        let cfg = self.config.read().expect("cfg lock");
        let id = cfg.active_cluster_id.as_ref()?;
        cfg.clusters.iter().find(|c| &c.id == id).cloned()
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_iso_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

#[derive(Debug)]
struct OsCsprngProvider;

impl rustls::crypto::SecureRandom for OsCsprngProvider {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use rand::RngCore;
        rand::rngs::OsRng
            .try_fill_bytes(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

impl rustls::crypto::KeyProvider for OsCsprngProvider {
    fn load_private_key(
        &self,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

static WEBPKI_RING_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[
            webpki::ring::ECDSA_P256_SHA256,
            webpki::ring::ECDSA_P256_SHA384,
            webpki::ring::ECDSA_P384_SHA256,
            webpki::ring::ECDSA_P384_SHA384,
            webpki::ring::ED25519,
            webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        mapping: &[
            (
                SignatureScheme::ECDSA_NISTP384_SHA384,
                &[webpki::ring::ECDSA_P384_SHA384, webpki::ring::ECDSA_P256_SHA384],
            ),
            (
                SignatureScheme::ECDSA_NISTP256_SHA256,
                &[webpki::ring::ECDSA_P256_SHA256, webpki::ring::ECDSA_P384_SHA256],
            ),
            (SignatureScheme::ED25519, &[webpki::ring::ED25519]),
            (
                SignatureScheme::RSA_PSS_SHA512,
                &[webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
            ),
            (
                SignatureScheme::RSA_PSS_SHA384,
                &[webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
            ),
            (
                SignatureScheme::RSA_PSS_SHA256,
                &[webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA512,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA512],
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA384,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA384],
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA256,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA256],
            ),
        ],
    };

fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: WEBPKI_RING_ALGS,
        secure_random: &OsCsprngProvider,
        key_provider: &OsCsprngProvider,
    })
}

pub async fn start_gateway(opts: GatewayOptions) -> Result<GatewayHandle, String> {
    let store = ProfileStore::open(opts.data_dir, opts.use_os_keyring)?;
    let mut cfg = store.load_config();

    if let Some((name, raw_url)) = opts.initial_cluster {
        if let Ok(clean_url) = normalize_cluster_url(&raw_url) {
            let existing_id = cfg
                .clusters
                .iter()
                .find(|c| c.url.eq_ignore_ascii_case(&clean_url))
                .map(|c| c.id.clone());
            if let Some(id) = existing_id {
                cfg.active_cluster_id = Some(id);
            } else {
                let id = sanitize_slug(&name);
                cfg.clusters.push(ClusterProfile {
                    id: id.clone(),
                    name,
                    url: clean_url,
                    ca_pem: None,
                    ca_fingerprint_sha256: None,
                    last_connected_at: Some(now_iso_timestamp()),
                });
                cfg.active_cluster_id = Some(id);
            }
            let _ = store.save_config(&cfg);
        }
    }

    let listener = TcpListener::bind(("127.0.0.1", opts.bind_port))
        .await
        .map_err(|e| format!("bind local gateway: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let gateway_token = random_hex(32);
    let (event_tx, _) = broadcast::channel::<PlatformDesktopEvent>(64);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let shared = Arc::new(GatewayShared {
        gateway_token: gateway_token.clone(),
        port: addr.port(),
        store,
        config: RwLock::new(cfg),
        isos: IsoRegistry::new(),
        window_ctl: opts.window_ctl,
        event_tx: event_tx.clone(),
    });

    let loop_shared = Arc::clone(&shared);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { continue };
                    let s = Arc::clone(&loop_shared);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, s).await;
                    });
                }
            }
        }
    });

    Ok(GatewayHandle {
        addr,
        gateway_token,
        event_tx,
        shutdown_tx,
    })
}

struct ParsedHttpHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body_prefix: Vec<u8>,
}

impl ParsedHttpHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn content_length(&self) -> usize {
        self.header("content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0)
    }

    fn is_websocket_upgrade(&self) -> bool {
        self.header("upgrade")
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
    }
}

async fn read_http_head(stream: &mut TcpStream) -> std::io::Result<Option<ParsedHttpHead>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Incomplete HTTP header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_prefix = buf[header_end..].to_vec();
    Ok(Some(ParsedHttpHead {
        method,
        target,
        headers,
        body_prefix,
    }))
}

async fn read_full_body(stream: &mut TcpStream, head: &ParsedHttpHead, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let want = head.content_length().min(max_bytes);
    let mut out = head.body_prefix.clone();
    while out.len() < want {
        let mut chunk = vec![0u8; (want - out.len()).min(16 * 1024)];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    out.truncate(want);
    Ok(out)
}

async fn write_json_response(stream: &mut TcpStream, status: u16, reason: &str, value: &serde_json::Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(&body).await
}

fn split_path_and_query(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_connection(mut stream: TcpStream, shared: Arc<GatewayShared>) -> std::io::Result<()> {
    let Some(head) = read_http_head(&mut stream).await? else {
        return Ok(());
    };
    let (pathname, query) = split_path_and_query(&head.target);

    if let Some(rest) = pathname.strip_prefix("/iso-stream/") {
        let iso_id = rest.split('/').next().unwrap_or("");
        if let Some(entry) = shared.isos.get(iso_id) {
            return serve_iso_http(&mut stream, &head.method, head.header("range"), entry).await;
        }
        return write_json_response(
            &mut stream,
            404,
            "Not Found",
            &serde_json::json!({ "error": "ISO stream not found" }),
        )
        .await;
    }

    if pathname == "/desktop/v1/events" && head.is_websocket_upgrade() {
        let tok = query_param(query, "token").unwrap_or_default();
        if !constant_time_eq(&tok, &shared.gateway_token) {
            return write_json_response(
                &mut stream,
                401,
                "Unauthorized",
                &serde_json::json!({ "error": "Invalid desktop gateway token" }),
            )
            .await;
        }
        return handle_desktop_ws(stream, &head, shared).await;
    }

    if pathname.starts_with("/desktop/v1/") {
        return handle_desktop_api(&mut stream, &head, pathname, shared).await;
    }

    let is_proxy_route = pathname.starts_with("/api/")
        || pathname.starts_with("/oauth2/")
        || pathname.starts_with("/.well-known/")
        || pathname.starts_with("/vapi/")
        || pathname.starts_with("/ws/")
        || pathname == "/mcp"
        || pathname == "/metrics";

    if is_proxy_route {
        return proxy_to_active_cluster(stream, head, shared).await;
    }

    if head.method == "GET" || head.method == "HEAD" {
        return serve_embedded_web(&mut stream, &head.method, pathname, &shared).await;
    }

    write_json_response(
        &mut stream,
        404,
        "Not Found",
        &serde_json::json!({ "error": "Route not found" }),
    )
    .await
}

async fn serve_embedded_web(
    stream: &mut TcpStream,
    method: &str,
    pathname: &str,
    shared: &GatewayShared,
) -> std::io::Result<()> {
    let rel = if pathname == "/" {
        "index.html"
    } else {
        pathname.trim_start_matches('/')
    };

    let direct = EMBEDDED_WEB_DIST.iter().find(|(p, _, _)| *p == rel);
    let is_spa_fallback = direct.is_none() && !rel.contains('.');
    let Some((matched_rel, mime, bytes)) = direct.or_else(|| {
        if is_spa_fallback {
            EMBEDDED_WEB_DIST.iter().find(|(p, _, _)| *p == "index.html")
        } else {
            None
        }
    }) else {
        return write_json_response(
            stream,
            404,
            "Not Found",
            &serde_json::json!({ "error": "Static asset not found" }),
        )
        .await;
    };

    if *matched_rel == "index.html" {
        let html = String::from_utf8_lossy(bytes);
        let cfg = shared.config.read().expect("cfg lock").clone();
        let summaries = shared.store.summaries(&cfg);
        let active_summary = cfg
            .active_cluster_id
            .as_ref()
            .and_then(|id| summaries.into_iter().find(|c| &c.id == id));
        let saved_session = cfg
            .active_cluster_id
            .as_ref()
            .and_then(|id| shared.store.read_session(id));

        let bootstrap = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "gatewayToken": shared.gateway_token,
            "activeCluster": active_summary,
        });

        let mut script = format!(
            "<script>window.__OPENSPHERE_DESKTOP__={};",
            serde_json::to_string(&bootstrap).unwrap_or_else(|_| "null".into())
        );
        if let Some(sess) = saved_session {
            let tok_json = serde_json::to_string(&sess.access_token).unwrap_or_else(|_| "\"\"".into());
            let user_str = serde_json::to_string(&sess.user).unwrap_or_else(|_| "{}".into());
            let user_json = serde_json::to_string(&user_str).unwrap_or_else(|_| "\"{}\"".into());
            script.push_str(&format!(
                "if(!sessionStorage.getItem(\"opensphere_token\")){{sessionStorage.setItem(\"opensphere_token\",{tok_json});sessionStorage.setItem(\"opensphere_user\",{user_json});}}"
            ));
        }
        script.push_str("</script>");

        let injected = html.replacen("<head>", &format!("<head>{script}"), 1);
        let out_bytes = injected.as_bytes();
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            out_bytes.len()
        );
        stream.write_all(hdr.as_bytes()).await?;
        if method != "HEAD" {
            stream.write_all(out_bytes).await?;
        }
        return Ok(());
    }

    let cache = if matched_rel.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nCache-Control: {cache}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if method != "HEAD" {
        stream.write_all(bytes).await?;
    }
    Ok(())
}

async fn handle_desktop_ws(
    stream: TcpStream,
    head: &ParsedHttpHead,
    shared: Arc<GatewayShared>,
) -> std::io::Result<()> {
    let Some(ws_key) = head.header("sec-websocket-key") else {
        return Ok(());
    };
    let accept_key = tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let mut raw_stream = stream;
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_key}\r\n\r\n"
    );
    raw_stream.write_all(resp.as_bytes()).await?;

    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        raw_stream,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;

    let init_msg = serde_json::json!({
        "type": "state",
        "state": shared.snapshot_state(),
    });
    let _ = ws
        .send(tokio_tungstenite::tungstenite::Message::Text(
            init_msg.to_string().into(),
        ))
        .await;

    let mut rx = shared.event_tx.subscribe();
    while let Ok(ev) = rx.recv().await {
        let payload = match ev {
            PlatformDesktopEvent::KeyGrabChanged { enabled, reason } => serde_json::json!({
                "type": "keygrab",
                "enabled": enabled,
                "reason": reason,
            }),
            PlatformDesktopEvent::CapturedKey { keysym, down } => serde_json::json!({
                "type": "captured_key",
                "keysym": keysym,
                "down": down,
            }),
        };
        if ws
            .send(tokio_tungstenite::tungstenite::Message::Text(
                payload.to_string().into(),
            ))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddClusterReq {
    name: String,
    url: String,
    ca_pem: Option<String>,
    trust_on_first_use: Option<bool>,
    activate: Option<bool>,
}

#[derive(Deserialize)]
struct SelectClusterReq {
    id: String,
}

#[derive(Deserialize)]
struct WindowActionReq {
    action: String,
}

#[derive(Deserialize)]
struct KeyGrabReq {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareIsoReq {
    file_path: String,
}

#[derive(Deserialize)]
struct SshLaunchReq {
    host: String,
    user: Option<String>,
    port: Option<u16>,
}

async fn handle_desktop_api(
    stream: &mut TcpStream,
    head: &ParsedHttpHead,
    pathname: &str,
    shared: Arc<GatewayShared>,
) -> std::io::Result<()> {
    let supplied = head.header("x-opensphere-desktop-token").unwrap_or("");
    if !constant_time_eq(supplied, &shared.gateway_token) {
        return write_json_response(
            stream,
            401,
            "Unauthorized",
            &serde_json::json!({ "detail": "Missing or invalid X-OpenSphere-Desktop-Token" }),
        )
        .await;
    }

    if pathname == "/desktop/v1/state" && head.method == "GET" {
        let st = shared.snapshot_state();
        let val = serde_json::to_value(st).unwrap_or(serde_json::Value::Null);
        return write_json_response(stream, 200, "OK", &val).await;
    }

    let body = read_full_body(stream, head, 256 * 1024).await?;

    if pathname == "/desktop/v1/clusters" && head.method == "POST" {
        let parsed: AddClusterReq = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return write_json_response(
                    stream,
                    400,
                    "Bad Request",
                    &serde_json::json!({ "detail": format!("Invalid JSON: {e}") }),
                )
                .await;
            }
        };
        let clean_url = match normalize_cluster_url(&parsed.url) {
            Ok(u) => u,
            Err(msg) => {
                return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": msg })).await;
            }
        };

        let mut pinned_pem = parsed.ca_pem.filter(|s| !s.trim().is_empty());
        if pinned_pem.is_none() && clean_url.starts_with("https://") && parsed.trust_on_first_use.unwrap_or(true) {
            match fetch_cluster_openca_pem(&clean_url).await {
                Ok(pem) => pinned_pem = Some(pem),
                Err(msg) => {
                    return write_json_response(
                        stream,
                        502,
                        "Bad Gateway",
                        &serde_json::json!({ "detail": format!("TLS enrollment probe failed: {msg}") }),
                    )
                    .await;
                }
            }
        }

        let fp = match pinned_pem.as_deref() {
            Some(pem) => match compute_pem_fingerprint_sha256(pem) {
                Ok(f) => Some(f),
                Err(msg) => {
                    return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": msg })).await;
                }
            },
            None => None,
        };

        let id = sanitize_slug(&parsed.name);
        let profile = ClusterProfile {
            id: id.clone(),
            name: parsed.name.trim().to_string(),
            url: clean_url,
            ca_pem: pinned_pem,
            ca_fingerprint_sha256: fp,
            last_connected_at: Some(now_iso_timestamp()),
        };

        let save_res = {
            let mut cfg = shared.config.write().expect("cfg lock");
            cfg.clusters.retain(|c| c.id != id);
            cfg.clusters.push(profile);
            if parsed.activate.unwrap_or(true) || cfg.active_cluster_id.is_none() {
                cfg.active_cluster_id = Some(id.clone());
            }
            shared.store.save_config(&cfg)
        };
        if let Err(msg) = save_res {
            return write_json_response(stream, 500, "Internal Server Error", &serde_json::json!({ "detail": msg })).await;
        }

        let st = shared.snapshot_state();
        let active_summary = st
            .clusters
            .iter()
            .find(|c| Some(&c.id) == st.active_cluster_id.as_ref())
            .cloned();
        let saved_session = st
            .active_cluster_id
            .as_ref()
            .and_then(|cid| shared.store.read_session(cid));
        return write_json_response(
            stream,
            200,
            "OK",
            &serde_json::json!({
                "state": st,
                "activeCluster": active_summary,
                "savedSession": saved_session,
            }),
        )
        .await;
    }

    if pathname == "/desktop/v1/clusters/select" && head.method == "POST" {
        let Ok(req) = serde_json::from_slice::<SelectClusterReq>(&body) else {
            return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": "Invalid cluster select payload" })).await;
        };
        let exists = {
            let mut cfg = shared.config.write().expect("cfg lock");
            if let Some(found) = cfg.clusters.iter_mut().find(|c| c.id == req.id) {
                found.last_connected_at = Some(now_iso_timestamp());
                cfg.active_cluster_id = Some(req.id.clone());
                let _ = shared.store.save_config(&cfg);
                true
            } else {
                false
            }
        };
        if !exists {
            return write_json_response(stream, 404, "Not Found", &serde_json::json!({ "detail": "Cluster profile not found" })).await;
        }
        let st = shared.snapshot_state();
        let active_summary = st.clusters.iter().find(|c| c.id == req.id).cloned();
        let saved_session = shared.store.read_session(&req.id);
        return write_json_response(
            stream,
            200,
            "OK",
            &serde_json::json!({
                "state": st,
                "activeCluster": active_summary,
                "savedSession": saved_session,
            }),
        )
        .await;
    }

    if let Some(del_id) = pathname.strip_prefix("/desktop/v1/clusters/") {
        if head.method == "DELETE" {
            let decoded_id = percent_decode(del_id);
            shared.store.clear_session(&decoded_id);
            {
                let mut cfg = shared.config.write().expect("cfg lock");
                cfg.clusters.retain(|c| c.id != decoded_id);
                if cfg.active_cluster_id.as_deref() == Some(decoded_id.as_str()) {
                    cfg.active_cluster_id = cfg.clusters.first().map(|c| c.id.clone());
                }
                let _ = shared.store.save_config(&cfg);
            }
            return write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({ "state": shared.snapshot_state() }),
            )
            .await;
        }
    }

    if pathname == "/desktop/v1/session/save" && head.method == "POST" {
        let Ok(sess) = serde_json::from_slice::<SavedSession>(&body) else {
            return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": "Invalid session payload" })).await;
        };
        if let Some(active) = shared.active_profile() {
            if let Err(msg) = shared.store.save_session(&active.id, &sess) {
                return write_json_response(stream, 500, "Internal Server Error", &serde_json::json!({ "detail": msg })).await;
            }
        }
        return write_json_response(stream, 200, "OK", &serde_json::json!({ "saved": true })).await;
    }

    if pathname == "/desktop/v1/session/clear" && head.method == "POST" {
        if let Some(active) = shared.active_profile() {
            shared.store.clear_session(&active.id);
        }
        return write_json_response(stream, 200, "OK", &serde_json::json!({ "cleared": true })).await;
    }

    if pathname == "/desktop/v1/window" && head.method == "POST" {
        let Ok(req) = serde_json::from_slice::<WindowActionReq>(&body) else {
            return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": "Invalid window action" })).await;
        };
        if let Some(ctl) = &shared.window_ctl {
            let _ = ctl.apply(&req.action);
        }
        let st = shared.snapshot_state();
        let val = serde_json::to_value(st).unwrap_or(serde_json::Value::Null);
        return write_json_response(stream, 200, "OK", &val).await;
    }

    if pathname == "/desktop/v1/keygrab" && head.method == "POST" {
        let Ok(req) = serde_json::from_slice::<KeyGrabReq>(&body) else {
            return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": "Invalid keygrab payload" })).await;
        };
        let active = set_keygrab_active(req.enabled, &shared.event_tx, "operator");
        return write_json_response(
            stream,
            200,
            "OK",
            &serde_json::json!({ "keyGrabActive": active }),
        )
        .await;
    }

    if pathname == "/desktop/v1/iso/pick" && head.method == "POST" {
        let picked = tokio::task::spawn_blocking(pick_local_iso_dialog)
            .await
            .ok()
            .flatten();
        let mut shared_item = None;
        if let Some(p) = picked {
            match shared.isos.register(&p, &shared.base_url()) {
                Ok(summary) => shared_item = Some(summary),
                Err(msg) => {
                    return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": msg })).await;
                }
            }
        }
        return write_json_response(
            stream,
            200,
            "OK",
            &serde_json::json!({
                "state": shared.snapshot_state(),
                "shared": shared_item,
            }),
        )
        .await;
    }

    if pathname == "/desktop/v1/iso/share" && head.method == "POST" {
        let Ok(req) = serde_json::from_slice::<ShareIsoReq>(&body) else {
            return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": "Invalid ISO share payload" })).await;
        };
        let summary = match shared.isos.register(&PathBuf::from(&req.file_path), &shared.base_url()) {
            Ok(s) => s,
            Err(msg) => {
                return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": msg })).await;
            }
        };
        return write_json_response(
            stream,
            200,
            "OK",
            &serde_json::json!({
                "state": shared.snapshot_state(),
                "shared": summary,
            }),
        )
        .await;
    }

    if let Some(iso_id) = pathname.strip_prefix("/desktop/v1/iso/") {
        if head.method == "DELETE" {
            let _ = shared.isos.remove(&percent_decode(iso_id));
            return write_json_response(
                stream,
                200,
                "OK",
                &serde_json::json!({ "state": shared.snapshot_state() }),
            )
            .await;
        }
    }

    if pathname == "/desktop/v1/ssh" && head.method == "POST" {
        let Ok(req) = serde_json::from_slice::<SshLaunchReq>(&body) else {
            return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": "Invalid SSH payload" })).await;
        };
        let user = req.user.as_deref().unwrap_or("root");
        let port = req.port.unwrap_or(22);
        match launch_native_ssh_terminal(&req.host, user, port) {
            Ok(cmd) => {
                return write_json_response(
                    stream,
                    200,
                    "OK",
                    &serde_json::json!({ "launched": true, "command": cmd }),
                )
                .await;
            }
            Err(msg) => {
                return write_json_response(stream, 400, "Bad Request", &serde_json::json!({ "detail": msg })).await;
            }
        }
    }

    write_json_response(
        stream,
        404,
        "Not Found",
        &serde_json::json!({ "detail": "Unknown desktop endpoint" }),
    )
    .await
}

struct ParsedOrigin {
    is_https: bool,
    host_only: String,
    host_header: String,
    port: u16,
    origin: String,
}

fn parse_origin(url: &str) -> Result<ParsedOrigin, String> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Unsupported cluster URL scheme".into());
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host_only, port) = if let Some(bracket_end) = rest.find(']') {
        let ipv6_host = &rest[..=bracket_end];
        let after = &rest[bracket_end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| "Invalid port".to_string())?
        } else {
            default_port
        };
        (ipv6_host.to_string(), p)
    } else if let Some((h, ps)) = rest.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| "Invalid port".to_string())?;
        (h.to_string(), p)
    } else {
        (rest.to_string(), default_port)
    };
    let scheme = if is_https { "https" } else { "http" };
    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host_only.clone()
    } else {
        format!("{host_only}:{port}")
    };
    Ok(ParsedOrigin {
        is_https,
        host_only,
        origin: format!("{scheme}://{host_header}"),
        host_header,
        port,
    })
}

fn build_tls_connector(ca_pem: Option<&str>) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        let mut cursor = std::io::Cursor::new(pem.as_bytes());
        let certs = rustls_pemfile_certs(&mut cursor)?;
        for der in certs {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| format!("Invalid pinned CA cert: {e}"))?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
    }
    let cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn connect_upstream_box(
    parsed: &ParsedOrigin,
    ca_pem: Option<&str>,
) -> Result<Box<dyn AsyncReadWriteUnpin>, String> {
    let clean_host = parsed.host_only.trim_start_matches('[').trim_end_matches(']');
    let tcp = TcpStream::connect((clean_host, parsed.port))
        .await
        .map_err(|e| format!("connect {}:{}: {e}", clean_host, parsed.port))?;
    if !parsed.is_https {
        return Ok(Box::new(tcp));
    }
    let connector = build_tls_connector(ca_pem)?;
    let sni = ServerName::try_from(clean_host.to_string())
        .map_err(|_| format!("Invalid TLS server name: {clean_host}"))?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS handshake failed (verify OpenCA pin): {e}"))?;
    Ok(Box::new(tls_stream))
}

trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

async fn proxy_to_active_cluster(
    mut client: TcpStream,
    head: ParsedHttpHead,
    shared: Arc<GatewayShared>,
) -> std::io::Result<()> {
    let Some(profile) = shared.active_profile() else {
        return write_json_response(
            &mut client,
            503,
            "Service Unavailable",
            &serde_json::json!({
                "title": "No Linux OpenSphere Server Selected",
                "detail": "Click 'Connect Server' in the top bar to enroll a Linux OpenSphere control plane.",
            }),
        )
        .await;
    };

    let parsed = match parse_origin(&profile.url) {
        Ok(p) => p,
        Err(msg) => {
            return write_json_response(&mut client, 502, "Bad Gateway", &serde_json::json!({ "detail": msg })).await;
        }
    };

    let mut upstream = match connect_upstream_box(&parsed, profile.ca_pem.as_deref()).await {
        Ok(u) => u,
        Err(msg) => {
            return write_json_response(&mut client, 502, "Bad Gateway", &serde_json::json!({ "detail": msg })).await;
        }
    };

    let is_ws = head.is_websocket_upgrade();
    let mut out_head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", head.method, head.target, parsed.host_header);
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        if k.eq_ignore_ascii_case("origin") {
            out_head.push_str(&format!("Origin: {}\r\n", parsed.origin));
            continue;
        }
        out_head.push_str(&format!("{k}: {v}\r\n"));
    }
    if is_ws {
        out_head.push_str("Connection: Upgrade\r\n\r\n");
        upstream.write_all(out_head.as_bytes()).await?;
        if !head.body_prefix.is_empty() {
            upstream.write_all(&head.body_prefix).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    out_head.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out_head.as_bytes()).await?;
    let body = read_full_body(&mut client, &head, 64 * 1024 * 1024).await?;
    if !body.is_empty() {
        upstream.write_all(&body).await?;
    }
    upstream.flush().await?;
    let _ = tokio::io::copy(&mut upstream, &mut client).await;
    Ok(())
}

#[derive(Debug)]
struct TofuCertCapture {
    captured_der: Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for TofuCertCapture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.captured_der.lock().expect("tofu lock") = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn fetch_cluster_openca_pem(cluster_url: &str) -> Result<String, String> {
    let parsed = parse_origin(cluster_url)?;
    let clean_host = parsed.host_only.trim_start_matches('[').trim_end_matches(']');
    let tcp = TcpStream::connect((clean_host, parsed.port))
        .await
        .map_err(|e| format!("connect {}:{}: {e}", clean_host, parsed.port))?;

    let capture = Arc::new(TofuCertCapture {
        captured_der: Mutex::new(None),
    });
    let cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let sni = ServerName::try_from(clean_host.to_string())
        .map_err(|_| format!("Invalid host: {clean_host}"))?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS probe failed: {e}"))?;

    let req = format!(
        "GET /api/v1/pki/ca.pem HTTP/1.1\r\nHost: {}\r\nAccept: application/x-pem-file, text/plain, */*\r\nConnection: close\r\n\r\n",
        parsed.host_header
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&resp);
    if let Some(idx) = text.find("-----BEGIN CERTIFICATE-----") {
        let pem = text[idx..].trim().to_string();
        let _ = compute_pem_fingerprint_sha256(&pem)?;
        return Ok(pem);
    }

    let der = capture
        .captured_der
        .lock()
        .expect("tofu lock")
        .clone()
        .ok_or_else(|| "Server presented no X.509 certificate".to_string())?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    let _ = format_sha256_colon(&der);
    Ok(pem)
}
