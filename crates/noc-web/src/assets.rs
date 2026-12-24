use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/"]
#[exclude = "test/*"]
#[exclude = "package.json"]
struct Web;

pub fn html(name: &str) -> Response {
    match Web::get(name) {
        Some(f) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            f.data.into_owned(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Non-HTML static asset from the embedded web UI. `no-cache` makes the browser revalidate on
/// every use; the strong ETag (sha256 of the embedded file, computed by rust-embed at build
/// time) lets that revalidation end in a body-less 304.
pub fn asset(path: &str, req: &HeaderMap) -> Response {
    let path = path.trim_start_matches('/');
    let Some(f) = Web::get(path) else {
        return (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    };
    let etag = etag_of(&f.metadata.sha256_hash());
    let mut r = if if_none_match(req, &etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut r = f.data.into_owned().into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mime_for(path)),
        );
        r
    };
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    r
}

fn etag_of(hash: &[u8; 32]) -> String {
    let mut s = String::with_capacity(66);
    s.push('"');
    for b in hash {
        s.push_str(&format!("{b:02x}"));
    }
    s.push('"');
    s
}

/// If-None-Match (weak comparison, RFC 9110 13.1.2): `*` or any listed tag equal to ours.
pub(crate) fn if_none_match(req: &HeaderMap, etag: &str) -> bool {
    req.get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|t| t == "*" || t.trim_start_matches("W/") == etag)
}

pub(crate) fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "woff2" => "font/woff2",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "png" => "image/png",
        "xml" => "application/xml",
        "json" => "application/json",
        "css" => "text/css; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
