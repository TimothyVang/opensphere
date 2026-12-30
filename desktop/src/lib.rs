pub mod gateway;
pub mod iso;
pub mod platform;
pub mod store;

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::gateway::{start_gateway, GatewayOptions};
    use crate::iso::parse_byte_range;
    use crate::platform::validate_ssh_target;
    use crate::store::{normalize_cluster_url, ProfileStore, SavedSession};

    #[test]
    fn validates_cluster_urls_and_ssh_targets_strictly() {
        assert_eq!(
            normalize_cluster_url("10.20.0.10:8443/").unwrap(),
            "https://10.20.0.10:8443"
        );
        assert_eq!(
            normalize_cluster_url("http://127.0.0.1:8449/").unwrap(),
            "http://127.0.0.1:8449"
        );
        assert!(normalize_cluster_url("https://evil.example/path").is_err());
        assert!(normalize_cluster_url("https://user@10.0.0.1:8443").is_err());

        // CWE-88 SSH option injection rejection
        assert!(validate_ssh_target("-oProxyCommand=calc.exe", "root").is_err());
        assert!(validate_ssh_target("10.20.100.40", "-o Evil=1").is_err());
        assert_eq!(
            validate_ssh_target("10.20.100.40", "ubuntu").unwrap(),
            ("10.20.100.40".into(), "ubuntu".into())
        );
    }

    #[test]
    fn parses_rfc9110_byte_ranges() {
        assert_eq!(parse_byte_range(None, 1000), Ok(None));
        assert_eq!(parse_byte_range(Some("bytes=0-511"), 1000), Ok(Some((0, 511))));
        assert_eq!(parse_byte_range(Some("bytes=900-"), 1000), Ok(Some((900, 999))));
        assert_eq!(parse_byte_range(Some("bytes=-128"), 1000), Ok(Some((872, 999))));
        assert_eq!(parse_byte_range(Some("bytes=1000-1010"), 1000), Err(()));
        assert_eq!(parse_byte_range(Some("bytes=500-100"), 1000), Err(()));
    }

    #[tokio::test]
    async fn gateway_serves_embedded_ui_proxies_cluster_and_streams_iso_ranges() {
        // 1. Start a mock Linux OpenSphere upstream server
        let upstream_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /api/v1/health") {
                        let body = r#"{"status":"healthy","cluster":"linux-kvm-01"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        // 2. Prepare temp dir + dummy .iso file (8192 bytes)
        let tmp_dir = std::env::temp_dir().join(format!("opensphere-desktop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let iso_path = tmp_dir.join("ubuntu-minimal.iso");
        let iso_bytes: Vec<u8> = (0..8192_u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&iso_path, &iso_bytes).unwrap();

        // 3. Persist keyring session and boot gateway
        let store = ProfileStore::open(tmp_dir.clone(), false).unwrap();
        store
            .save_session(
                "linux-kvm-01",
                &SavedSession {
                    access_token: "jwt_test_token_123".into(),
                    user: serde_json::json!({ "username": "admin", "role": "Administrator" }),
                },
            )
            .unwrap();

        let gw = start_gateway(GatewayOptions {
            data_dir: tmp_dir.clone(),
            bind_port: 0,
            use_os_keyring: false,
            initial_cluster: Some(("linux-kvm-01".into(), format!("http://127.0.0.1:{upstream_port}"))),
            window_ctl: None,
        })
        .await
        .unwrap();

        // 4. Verify GET / injects __OPENSPHERE_DESKTOP__ + saved session token
        let root_resp = raw_http(gw.addr.port(), "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await;
        assert!(root_resp.contains("200 OK"));
        assert!(root_resp.contains("window.__OPENSPHERE_DESKTOP__="));
        assert!(root_resp.contains("jwt_test_token_123"));

        // 5. Verify reverse proxy to Linux cluster /api/v1/health
        let api_resp = raw_http(
            gw.addr.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(api_resp.contains(r#""cluster":"linux-kvm-01""#));

        // 6. Verify unauthenticated /desktop/v1/state is rejected (401)
        let unauth = raw_http(
            gw.addr.port(),
            "GET /desktop/v1/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        // 7. Share local ISO and fetch HTTP 206 byte range [100..=199]
        let share_body = serde_json::json!({ "filePath": iso_path.to_string_lossy() }).to_string();
        let share_req = format!(
            "POST /desktop/v1/iso/share HTTP/1.1\r\nHost: 127.0.0.1\r\nX-OpenSphere-Desktop-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            gw.gateway_token,
            share_body.len(),
            share_body
        );
        let share_resp = raw_http(gw.addr.port(), &share_req).await;
        assert!(share_resp.starts_with("HTTP/1.1 200"));
        let json_part = share_resp.split("\r\n\r\n").nth(1).unwrap();
        let share_val: serde_json::Value = serde_json::from_str(json_part).unwrap();
        let stream_url = share_val["shared"]["streamUrl"].as_str().unwrap();
        let stream_path = stream_url.split_once(&format!(":{}", gw.addr.port())).unwrap().1;

        let range_req = format!(
            "GET {stream_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=100-199\r\nConnection: close\r\n\r\n"
        );
        let raw_range_bytes = raw_http_bytes(gw.addr.port(), &range_req).await;
        let sep = raw_range_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let range_hdr = String::from_utf8_lossy(&raw_range_bytes[..sep]);
        assert!(range_hdr.starts_with("HTTP/1.1 206 Partial Content"));
        assert!(range_hdr.contains("Content-Range: bytes 100-199/8192"));
        assert_eq!(&raw_range_bytes[sep..], &iso_bytes[100..=199]);

        gw.shutdown();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    async fn raw_http(port: u16, req: &str) -> String {
        String::from_utf8_lossy(&raw_http_bytes(port, req).await).into_owned()
    }

    async fn raw_http_bytes(port: u16, req: &str) -> Vec<u8> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        out
    }
}
