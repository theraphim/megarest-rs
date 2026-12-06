//! Embedded vendored static assets with startup SHA-256 content-digested URLs and immutable caching.

use std::collections::HashMap;
use std::sync::OnceLock;

use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderValue, Method, Response, StatusCode};
use sha2::{Digest, Sha256};

use crate::http::handlers::MegaBody;

use super::proxy::prefixed_path;

pub struct StaticAsset {
    pub logical_name: &'static str,
    pub hashed_rel_path: String,
    pub etag: String,
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

pub struct StaticManifest {
    by_logical: HashMap<&'static str, StaticAsset>,
    by_hashed: HashMap<String, &'static str>,
}

static MANIFEST: OnceLock<StaticManifest> = OnceLock::new();

fn build_asset(
    logical_name: &'static str,
    hashed_prefix: &str,
    hashed_suffix: &str,
    content_type: &'static str,
    bytes: &'static [u8],
) -> StaticAsset {
    let digest = Sha256::digest(bytes);
    let hex12 = hex::encode(&digest[..6]);
    let hashed_rel_path = format!("{hashed_prefix}{hex12}{hashed_suffix}");
    let etag = format!("\"{hex12}\"");
    StaticAsset {
        logical_name,
        hashed_rel_path,
        etag,
        content_type,
        bytes,
    }
}

pub fn manifest() -> &'static StaticManifest {
    MANIFEST.get_or_init(|| {
        let items = [
            build_asset(
                "app.css",
                "app.",
                ".css",
                "text/css; charset=utf-8",
                include_bytes!("../../static/app.css"),
            ),
            build_asset(
                "app.js",
                "app.",
                ".js",
                "application/javascript; charset=utf-8",
                include_bytes!("../../static/app.js"),
            ),
            build_asset(
                "vendor/bootstrap.min.css",
                "vendor/bootstrap.",
                ".min.css",
                "text/css; charset=utf-8",
                include_bytes!("../../static/vendor/bootstrap.min.css"),
            ),
            build_asset(
                "vendor/bootstrap.bundle.min.js",
                "vendor/bootstrap.bundle.",
                ".min.js",
                "application/javascript; charset=utf-8",
                include_bytes!("../../static/vendor/bootstrap.bundle.min.js"),
            ),
            build_asset(
                "vendor/htmx.min.js",
                "vendor/htmx.",
                ".min.js",
                "application/javascript; charset=utf-8",
                include_bytes!("../../static/vendor/htmx.min.js"),
            ),
        ];

        let mut by_logical = HashMap::with_capacity(items.len());
        let mut by_hashed = HashMap::with_capacity(items.len());
        for item in items {
            by_hashed.insert(item.hashed_rel_path.clone(), item.logical_name);
            by_logical.insert(item.logical_name, item);
        }
        StaticManifest {
            by_logical,
            by_hashed,
        }
    })
}

pub fn static_path(logical_name: &str) -> String {
    let m = manifest();
    match m.by_logical.get(logical_name) {
        Some(a) => format!("/static/{}", a.hashed_rel_path),
        None => format!("/static/{logical_name}"),
    }
}

pub fn static_url(base_path: &str, logical_name: &str) -> String {
    prefixed_path(base_path, &static_path(logical_name))
}

/// Serves `GET|HEAD /static/<hashed_rel_path>` with immutable cache headers and `nosniff`.
pub fn serve_static(method: &Method, req_path: &str) -> Response<MegaBody> {
    if *method != Method::GET && *method != Method::HEAD {
        let mut resp = Response::new(MegaBody::full("method not allowed\n"));
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        resp.headers_mut()
            .insert(http::header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return resp;
    }

    let Some(rel) = req_path.strip_prefix("/static/") else {
        let mut resp = Response::new(MegaBody::full("not found\n"));
        *resp.status_mut() = StatusCode::NOT_FOUND;
        return resp;
    };

    let m = manifest();
    let Some(logical) = m.by_hashed.get(rel).copied() else {
        let mut resp = Response::new(MegaBody::full("not found\n"));
        *resp.status_mut() = StatusCode::NOT_FOUND;
        return resp;
    };
    let asset = &m.by_logical[logical];

    let body = if *method == Method::HEAD {
        MegaBody::empty()
    } else {
        MegaBody::full(asset.bytes)
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    if let Ok(cl) = HeaderValue::from_str(&asset.bytes.len().to_string()) {
        h.insert(CONTENT_LENGTH, cl);
    }
    h.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(et) = HeaderValue::from_str(&asset.etag) {
        h.insert(ETAG, et);
    }
    resp
}
