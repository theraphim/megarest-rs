//! Cross-origin request protection matching Go `net/http.CrossOriginProtection`.

use http::{HeaderMap, Method};
use url::Url;

use super::proxy::{ProxyMeta, effective_host};

pub struct CrossOriginProtection;

impl CrossOriginProtection {
    pub fn check(method: &Method, headers: &HeaderMap, proxy: &ProxyMeta) -> Result<(), &'static str> {
        if *method == Method::GET || *method == Method::HEAD || *method == Method::OPTIONS {
            return Ok(());
        }

        let sec_fetch_vals: Vec<_> = headers.get_all("sec-fetch-site").iter().collect();
        if !sec_fetch_vals.is_empty() {
            for hv in sec_fetch_vals {
                let Ok(val) = hv.to_str() else {
                    return Err("invalid Sec-Fetch-Site header");
                };
                let t = val.trim();
                if !t.eq_ignore_ascii_case("same-origin") && !t.eq_ignore_ascii_case("none") {
                    return Err("cross-origin request blocked by Sec-Fetch-Site");
                }
            }
            return Ok(());
        }

        let origin_vals: Vec<_> = headers.get_all(http::header::ORIGIN).iter().collect();
        if origin_vals.len() > 1 {
            return Err("multiple Origin headers are not permitted");
        }
        if let Some(origin_hv) = origin_vals.first() {
            let Ok(origin_str) = origin_hv.to_str() else {
                return Err("invalid Origin header");
            };
            let origin_url =
                Url::parse(origin_str.trim()).map_err(|_| "malformed Origin header")?;
            let orig_scheme = origin_url.scheme();
            if orig_scheme != "http" && orig_scheme != "https" {
                return Err("unsupported Origin scheme");
            }
            if !origin_url.username().is_empty() || origin_url.password().is_some() {
                return Err("Origin must not carry credentials");
            }
            let Some(orig_host) = origin_url.host_str() else {
                return Err("Origin missing host");
            };

            let expected_scheme = if proxy.is_https { "https" } else { "http" };
            if !orig_scheme.eq_ignore_ascii_case(expected_scheme) {
                return Err("Origin scheme mismatch");
            }

            let Some(host_hdr) = effective_host(headers, proxy.trusted_peer) else {
                return Err("missing Host header for Origin verification");
            };
            if host_hdr.contains(['/', '\\', '@', '?', '#']) {
                return Err("invalid Host header");
            }
            let expected_url = Url::parse(&format!("{expected_scheme}://{host_hdr}"))
                .map_err(|_| "invalid Host header")?;
            let Some(exp_host) = expected_url.host_str() else {
                return Err("Host header missing host");
            };
            if !orig_host.eq_ignore_ascii_case(exp_host) {
                return Err("Origin host mismatch");
            }
            if origin_url.port_or_known_default() != expected_url.port_or_known_default() {
                return Err("Origin port mismatch");
            }
            return Ok(());
        }

        Ok(())
    }
}
