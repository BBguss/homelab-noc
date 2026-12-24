//! Optional public pages: static files in `site_dir`, shown to visitors who are not signed in.
//! Read from disk on every request, so the pages can change without restarting the hub.
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// `path` below `dir`. `None` for anything but plain names: empty, hidden (`.x`, `..`) and
/// private (`_x`) segments, escapes and backslashes are refused.
fn resolve(dir: &Path, path: &str) -> Option<PathBuf> {
    let mut out = dir.to_path_buf();
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(out);
    }
    for seg in rest.strip_suffix('/').unwrap_or(rest).split('/') {
        let plain = seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !plain || seg.is_empty() || seg.starts_with(['.', '_']) {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

async fn file(path: PathBuf, code: StatusCode, req: &HeaderMap) -> Option<Response> {
    let (body, modified) = tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file())?;
        let name = path.file_name()?.to_str()?.to_owned();
        Some(((std::fs::read(&path).ok()?, name), meta.modified().ok()))
    })
    .await
    .ok()??;
    let (bytes, name) = body;
    let stamp = modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let etag = format!("\"{stamp:x}-{:x}\"", bytes.len());
    let mut r = if code == StatusCode::OK && crate::assets::if_none_match(req, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mime = HeaderValue::from_static(crate::assets::mime_for(&name));
        (code, [(header::CONTENT_TYPE, mime)], bytes).into_response()
    };
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    Some(r)
}

/// The front page, or `None` when no pages are installed. Never stored by caches: a signed-in
/// browser gets the dashboard at the same address.
pub(crate) async fn front(dir: Option<&Path>, req: &HeaderMap) -> Option<Response> {
    let mut r = file(dir?.join("index.html"), StatusCode::OK, req).await?;
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::VARY, HeaderValue::from_static("Cookie"));
    h.remove(header::ETAG);
    Some(r)
}

/// Any other page or file of the site, or its own 404 page for a browser that asked for a page.
pub(crate) async fn page(
    dir: Option<&Path>,
    method: &Method,
    path: &str,
    req: &HeaderMap,
) -> Option<Response> {
    let dir = dir?;
    if !matches!(*method, Method::GET | Method::HEAD) || path.starts_with("/api/") {
        return None;
    }
    if let Some(p) = resolve(dir, path) {
        let index = p.join("index.html");
        if path.ends_with('/') {
            if let Some(r) = file(index, StatusCode::OK, req).await {
                return Some(r);
            }
        } else if let Some(r) = file(p, StatusCode::OK, req).await {
            return Some(r);
        } else if file(index, StatusCode::OK, req).await.is_some() {
            // `resolve` accepted the path, so this stays on the same host.
            return Some(Redirect::permanent(&format!("{path}/")).into_response());
        }
    }
    let wants_page = req
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if !wants_page {
        return None;
    }
    file(dir.join("404.html"), StatusCode::NOT_FOUND, req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_names_leave_the_folder_alone() {
        let d = Path::new("/s");
        assert_eq!(resolve(d, "/"), Some(d.into()));
        assert_eq!(resolve(d, "/img/a-b.webp"), Some("/s/img/a-b.webp".into()));
        assert_eq!(resolve(d, "/privacy/"), Some("/s/privacy".into()));
        for bad in [
            "//evil.example/",
            "/../x",
            "/a/../x",
            "/.git/config",
            "/_headers",
            "/a//b",
            "/%2e%2e/x",
            "/a\\b",
            "x",
            "/a b",
        ] {
            assert_eq!(resolve(d, bad), None, "{bad}");
        }
    }
}
