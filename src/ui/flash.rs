//! HttpOnly SameSite=Lax redirect-surviving flash cookie (`megarest_flash`).

use base64::Engine as _;
use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};

use super::proxy::ProxyMeta;

pub const FLASH_COOKIE_NAME: &str = "megarest_flash";
const FLASH_MAX_AGE_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashMessage {
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "m")]
    pub message: String,
}

impl FlashMessage {
    pub fn alert_class(&self) -> &'static str {
        match self.kind.as_str() {
            "success" => "success",
            "warning" => "warning",
            "danger" => "danger",
            _ => "info",
        }
    }
}

pub fn read_cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for hv in headers.get_all(COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let p = pair.trim();
            let Some((k, v)) = p.split_once('=') else {
                continue;
            };
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

pub fn format_cookie_attr(
    name: &str,
    value: &str,
    path: &str,
    max_age_secs: i64,
    is_https: bool,
) -> String {
    let mut s = format!(
        "{name}={value}; Path={path}; Max-Age={max_age_secs}; HttpOnly; SameSite=Lax"
    );
    if is_https {
        s.push_str("; Secure");
    }
    s
}

pub struct FlashStore;

impl FlashStore {
    pub fn set(resp_headers: &mut HeaderMap, proxy: &ProxyMeta, kind: &str, msg: &str) {
        if msg.is_empty() {
            return;
        }
        let Ok(payload) = serde_json::to_vec(&FlashMessage {
            kind: kind.to_string(),
            message: msg.to_string(),
        }) else {
            return;
        };
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
        let cookie_str = format_cookie_attr(
            FLASH_COOKIE_NAME,
            &encoded,
            &proxy.cookie_path(),
            FLASH_MAX_AGE_SECS,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie_str) {
            resp_headers.append(SET_COOKIE, hv);
        }
    }

    pub fn pop(
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        proxy: &ProxyMeta,
    ) -> Option<FlashMessage> {
        let val = read_cookie_value(req_headers, FLASH_COOKIE_NAME)?;
        let clear = format_cookie_attr(
            FLASH_COOKIE_NAME,
            "",
            &proxy.cookie_path(),
            0,
            proxy.is_https,
        );
        if let Ok(hv) = HeaderValue::from_str(&clear) {
            resp_headers.append(SET_COOKIE, hv);
        }

        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(val)
            .ok()?;
        let fm: FlashMessage = serde_json::from_slice(&raw).ok()?;
        if fm.message.is_empty() {
            None
        } else {
            Some(fm)
        }
    }
}
