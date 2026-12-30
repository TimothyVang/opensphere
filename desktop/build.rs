use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn mime_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("json") | Some("webmanifest") => "application/json",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, &'static str, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_files(root, &p, out);
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                let rel_slash = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel_slash, mime_for(&p), p));
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let web_dist = manifest_dir.join("../apps/web/dist");
    println!("cargo:rerun-if-changed={}", web_dist.display());

    let mut files = Vec::new();
    if web_dist.exists() {
        collect_files(&web_dist, &web_dist, &mut files);
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut generated = String::from("pub static EMBEDDED_WEB_DIST: &[(&str, &str, &[u8])] = &[\n");
    for (rel, mime, full_path) in &files {
        let escaped_path = full_path.to_string_lossy().replace('\\', "/");
        generated.push_str(&format!(
            "    ({rel:?}, {mime:?}, include_bytes!({escaped_path:?})),\n"
        ));
    }
    generated.push_str("];\n");
    fs::write(out_dir.join("web_assets.rs"), generated).expect("write web_assets.rs");

    tauri_build::build();
}
