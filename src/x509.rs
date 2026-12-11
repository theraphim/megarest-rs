//! Minimal zero-dependency DER ASN.1 X.509 leaf certificate metadata parser.

use std::net::{Ipv4Addr, Ipv6Addr};

use rustls::sign::CertifiedKey;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsCertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub sig_alg: String,
    pub key_alg: String,
    pub not_before_epoch: i64,
    pub not_after_epoch: i64,
    pub not_before_rfc3339: String,
    pub not_after_rfc3339: String,
    pub sans: Vec<String>,
    pub chain_len: usize,
    pub sha256_fingerprint: String,
}

pub fn from_certified_key(ck: &CertifiedKey) -> Result<TlsCertInfo, String> {
    let leaf = ck
        .cert
        .first()
        .ok_or_else(|| "TLS certificate chain is empty".to_string())?;
    parse_x509_leaf(leaf.as_ref(), ck.cert.len())
}

pub fn parse_x509_leaf(der: &[u8], chain_len: usize) -> Result<TlsCertInfo, String> {
    let fingerprint = hex::encode(Sha256::digest(der));
    let (cert_seq, trailing) = expect_tag(der, 0x30, "Certificate")?;
    if !trailing.is_empty() {
        return Err("unexpected trailing bytes after DER Certificate".to_string());
    }

    let (tbs, _after_tbs) = expect_tag(cert_seq, 0x30, "TBSCertificate")?;
    let mut cur = tbs;

    // Optional [0] EXPLICIT version
    if cur.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_tlv(cur)?;
        cur = rest;
    }

    // serialNumber INTEGER
    let (serial_raw, rest) = expect_tag(cur, 0x02, "serialNumber")?;
    if serial_raw.is_empty() {
        return Err("empty X.509 serialNumber".to_string());
    }
    let serial_trimmed = if serial_raw.len() > 1 && serial_raw[0] == 0x00 {
        &serial_raw[1..]
    } else {
        serial_raw
    };
    let serial_hex = hex::encode(serial_trimmed);
    cur = rest;

    // signature AlgorithmIdentifier
    let (sig_alg_raw, rest) = expect_tag(cur, 0x30, "signature AlgorithmIdentifier")?;
    let sig_alg = parse_sig_algorithm_id(sig_alg_raw)?;
    cur = rest;

    // issuer Name
    let (issuer_raw, rest) = expect_tag(cur, 0x30, "issuer")?;
    let issuer = parse_name(issuer_raw)?;
    cur = rest;

    // validity Validity
    let (validity_raw, rest) = expect_tag(cur, 0x30, "validity")?;
    let (nb_tag, nb_bytes, val_rest) = read_tlv(validity_raw)?;
    let (not_before_epoch, not_before_rfc3339) = parse_asn1_time(nb_tag, nb_bytes)?;
    let (na_tag, na_bytes, val_end) = read_tlv(val_rest)?;
    let (not_after_epoch, not_after_rfc3339) = parse_asn1_time(na_tag, na_bytes)?;
    if !val_end.is_empty() {
        return Err("unexpected trailing bytes in Validity".to_string());
    }
    cur = rest;

    // subject Name
    let (subject_raw, rest) = expect_tag(cur, 0x30, "subject")?;
    let subject = parse_name(subject_raw)?;
    cur = rest;

    // subjectPublicKeyInfo
    let (spki_raw, rest) = expect_tag(cur, 0x30, "subjectPublicKeyInfo")?;
    let key_alg = parse_spki_key_algorithm(spki_raw)?;
    cur = rest;

    let mut sans = Vec::new();
    while !cur.is_empty() {
        let (tag, body, rest) = read_tlv(cur)?;
        cur = rest;
        match tag {
            // Optional [1] issuerUniqueID / [2] subjectUniqueID
            0x81 | 0x82 => {}
            // Optional [3] EXPLICIT extensions
            0xA3 => {
                sans = parse_extensions_for_san(body)?;
            }
            other => {
                return Err(format!("unexpected TBSCertificate trailing tag 0x{other:02x}"));
            }
        }
    }

    Ok(TlsCertInfo {
        subject,
        issuer,
        serial_hex,
        sig_alg,
        key_alg,
        not_before_epoch,
        not_after_epoch,
        not_before_rfc3339,
        not_after_rfc3339,
        sans,
        chain_len,
        sha256_fingerprint: fingerprint,
    })
}

fn common_alg_oid_name(oid: &[u8]) -> Option<&'static str> {
    match oid {
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11] => Some("ML-DSA-44"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12] => Some("ML-DSA-65"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13] => Some("ML-DSA-87"),
        [0x2B, 0x65, 0x70] => Some("Ed25519"),
        [0x2B, 0x65, 0x71] => Some("Ed448"),
        _ => None,
    }
}

fn parse_sig_algorithm_id(alg_body: &[u8]) -> Result<String, String> {
    let (oid, _params) = expect_tag(alg_body, 0x06, "AlgorithmIdentifier.algorithm")?;
    if let Some(common) = common_alg_oid_name(oid) {
        return Ok(common.to_string());
    }
    let name = match oid {
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02] => "ECDSA-SHA256",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03] => "ECDSA-SHA384",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04] => "ECDSA-SHA512",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B] => "RSA-SHA256",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C] => "RSA-SHA384",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D] => "RSA-SHA512",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A] => "RSA-PSS",
        _ => return Ok(format_oid(oid)),
    };
    Ok(name.to_string())
}

fn parse_spki_key_algorithm(spki_body: &[u8]) -> Result<String, String> {
    let (alg_seq, _pub_key_rest) = expect_tag(spki_body, 0x30, "SPKI.algorithm")?;
    let (oid, params) = expect_tag(alg_seq, 0x06, "SPKI.algorithm.oid")?;
    if let Some(common) = common_alg_oid_name(oid) {
        return Ok(common.to_string());
    }
    if oid == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] {
        if let Ok((0x06, curve_oid, _)) = read_tlv(params) {
            return Ok(match curve_oid {
                [0x2B, 0x81, 0x04, 0x00, 0x22] => "ECDSA-P384".to_string(),
                [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => "ECDSA-P256".to_string(),
                [0x2B, 0x81, 0x04, 0x00, 0x23] => "ECDSA-P521".to_string(),
                _ => "ECDSA".to_string(),
            });
        }
        return Ok("ECDSA".to_string());
    }
    if oid == [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] {
        return Ok("RSA".to_string());
    }
    Ok(format_oid(oid))
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err("high-tag-number DER form not supported".to_string());
    }
    let len_b = input[1];
    let (hdr_len, len) = if len_b < 0x80 {
        (2usize, len_b as usize)
    } else if len_b == 0x80 {
        return Err("indefinite DER length not allowed".to_string());
    } else {
        let n_octets = (len_b & 0x7f) as usize;
        if n_octets == 0 || n_octets > 4 || 2 + n_octets > input.len() {
            return Err("invalid DER length octets".to_string());
        }
        if input[2] == 0 {
            return Err("non-minimal DER length encoding".to_string());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + n_octets] {
            val = (val << 8) | (b as usize);
        }
        if val < 128 {
            return Err("non-minimal long-form DER length".to_string());
        }
        (2 + n_octets, val)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("truncated DER value".to_string());
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

fn expect_tag<'a>(input: &'a [u8], expected: u8, what: &str) -> Result<(&'a [u8], &'a [u8]), String> {
    let (tag, body, rest) = read_tlv(input)?;
    if tag != expected {
        return Err(format!(
            "expected DER tag 0x{expected:02x} for {what}, got 0x{tag:02x}"
        ));
    }
    Ok((body, rest))
}

fn parse_name(mut input: &[u8]) -> Result<String, String> {
    let mut rdns = Vec::new();
    while !input.is_empty() {
        let (set_body, rest) = expect_tag(input, 0x31, "RelativeDistinguishedName")?;
        input = rest;
        let mut atvs = Vec::new();
        let mut set_cur = set_body;
        while !set_cur.is_empty() {
            let (atv_body, set_rest) = expect_tag(set_cur, 0x30, "AttributeTypeAndValue")?;
            set_cur = set_rest;
            let (oid_bytes, val_cur) = expect_tag(atv_body, 0x06, "AttributeType OID")?;
            let (val_tag, val_bytes, atv_end) = read_tlv(val_cur)?;
            if !atv_end.is_empty() {
                return Err("trailing bytes in AttributeTypeAndValue".to_string());
            }
            let attr_name = oid_to_short_name(oid_bytes);
            let attr_val = decode_directory_string(val_tag, val_bytes);
            atvs.push(format!("{attr_name}={attr_val}"));
        }
        if !atvs.is_empty() {
            rdns.push(atvs.join("+"));
        }
    }
    Ok(rdns.join(", "))
}

fn oid_to_short_name(oid: &[u8]) -> String {
    match oid {
        [0x55, 0x04, 0x03] => "CN".to_string(),
        [0x55, 0x04, 0x06] => "C".to_string(),
        [0x55, 0x04, 0x07] => "L".to_string(),
        [0x55, 0x04, 0x08] => "ST".to_string(),
        [0x55, 0x04, 0x0A] => "O".to_string(),
        [0x55, 0x04, 0x0B] => "OU".to_string(),
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01] => "emailAddress".to_string(),
        other => format_oid(other),
    }
}

fn format_oid(oid: &[u8]) -> String {
    if oid.is_empty() {
        return String::new();
    }
    let first = oid[0] / 40;
    let second = oid[0] % 40;
    let mut parts = vec![first.to_string(), second.to_string()];
    let mut acc: u64 = 0;
    for &b in &oid[1..] {
        acc = (acc << 7) | ((b & 0x7f) as u64);
        if (b & 0x80) == 0 {
            parts.push(acc.to_string());
            acc = 0;
        }
    }
    parts.join(".")
}

fn decode_directory_string(tag: u8, bytes: &[u8]) -> String {
    match tag {
        // UTF8String, PrintableString, T61String, IA5String, VisibleString
        0x0C | 0x13 | 0x14 | 0x16 | 0x1A => String::from_utf8_lossy(bytes).into_owned(),
        // BMPString (UTF-16BE)
        0x1E => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        // UniversalString (UTF-32BE)
        0x1C => bytes
            .chunks_exact(4)
            .filter_map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
            .collect(),
        _ => hex::encode(bytes),
    }
}

fn parse_extensions_for_san(ext_wrapper: &[u8]) -> Result<Vec<String>, String> {
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

    let (mut exts, wrapper_end) = expect_tag(ext_wrapper, 0x30, "Extensions")?;
    if !wrapper_end.is_empty() {
        return Err("trailing bytes in Extensions wrapper".to_string());
    }

    let mut sans = Vec::new();
    while !exts.is_empty() {
        let (ext_body, next_exts) = expect_tag(exts, 0x30, "Extension")?;
        exts = next_exts;

        let (oid, mut ext_cur) = expect_tag(ext_body, 0x06, "Extension.extnID")?;
        if ext_cur.first().copied() == Some(0x01) {
            let (_, _, after_crit) = read_tlv(ext_cur)?;
            ext_cur = after_crit;
        }
        let (extn_val, ext_end) = expect_tag(ext_cur, 0x04, "Extension.extnValue")?;
        if !ext_end.is_empty() {
            return Err("trailing bytes in Extension".to_string());
        }

        if oid == OID_SAN {
            let (mut gn_cur, gn_end) = expect_tag(extn_val, 0x30, "GeneralNames")?;
            if !gn_end.is_empty() {
                return Err("trailing bytes in SubjectAltName".to_string());
            }
            while !gn_cur.is_empty() {
                let (gn_tag, gn_bytes, next_gn) = read_tlv(gn_cur)?;
                gn_cur = next_gn;
                match gn_tag {
                    // [2] dNSName IA5String
                    0x82 => {
                        let name = std::str::from_utf8(gn_bytes)
                            .map_err(|_| "invalid UTF-8 in SAN dNSName".to_string())?;
                        sans.push(format!("DNS:{name}"));
                    }
                    // [7] iPAddress OCTET STRING
                    0x87 => match gn_bytes.len() {
                        4 => {
                            let arr: [u8; 4] = gn_bytes.try_into().unwrap();
                            sans.push(format!("IP:{}", Ipv4Addr::from(arr)));
                        }
                        16 => {
                            let arr: [u8; 16] = gn_bytes.try_into().unwrap();
                            sans.push(format!("IP:{}", Ipv6Addr::from(arr)));
                        }
                        n => {
                            return Err(format!("invalid SAN iPAddress length {n}"));
                        }
                    },
                    _ => {}
                }
            }
        }
    }
    Ok(sans)
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<(i64, String), String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 ASN.1 time".to_string())?;
    let (year, month, day, hour, min, sec) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (13) or YYMMDDHHMMZ (11)
        0x17 => {
            let b = s.as_bytes();
            if !s.ends_with('Z') || (b.len() != 13 && b.len() != 11) {
                return Err(format!("invalid DER UTCTime {s:?}"));
            }
            let yy: i64 = parse_2d(&s[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_2d(&s[2..4])? as u32;
            let day = parse_2d(&s[4..6])? as u32;
            let hour = parse_2d(&s[6..8])? as i64;
            let min = parse_2d(&s[8..10])? as i64;
            let sec = if b.len() == 13 {
                parse_2d(&s[10..12])? as i64
            } else {
                0
            };
            (year, month, day, hour, min, sec)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ (15)
        0x18 => {
            if !s.ends_with('Z') || s.len() != 15 {
                return Err(format!("invalid DER GeneralizedTime {s:?}"));
            }
            let year: i64 = s[0..4]
                .parse()
                .map_err(|_| format!("invalid year in GeneralizedTime {s:?}"))?;
            let month = parse_2d(&s[4..6])? as u32;
            let day = parse_2d(&s[6..8])? as u32;
            let hour = parse_2d(&s[8..10])? as i64;
            let min = parse_2d(&s[10..12])? as i64;
            let sec = parse_2d(&s[12..14])? as i64;
            (year, month, day, hour, min, sec)
        }
        other => {
            return Err(format!("expected UTCTime/GeneralizedTime tag, got 0x{other:02x}"));
        }
    };

    validate_civil_hms(year, month, day, hour, min, sec)?;
    let days = days_from_civil(year, month, day);
    let epoch = days * 86_400 + hour * 3_600 + min * 60 + sec;
    let rfc3339 = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z");
    Ok((epoch, rfc3339))
}

fn parse_2d(s: &str) -> Result<i64, String> {
    if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected 2 ASCII digits, got {s:?}"));
    }
    s.parse::<i64>()
        .map_err(|_| format!("invalid 2-digit number {s:?}"))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn validate_civil_hms(
    year: i64,
    month: u32,
    day: u32,
    hour: i64,
    min: i64,
    sec: i64,
) -> Result<(), String> {
    if !(1..=12).contains(&month) {
        return Err(format!("invalid month {month}"));
    }
    let dim = days_in_month(year, month);
    if day < 1 || day > dim {
        return Err(format!("invalid day {day} for {year:04}-{month:02}"));
    }
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=59).contains(&sec) {
        return Err(format!("invalid time {hour:02}:{min:02}:{sec:02}"));
    }
    Ok(())
}

/// Howard Hinnant civil-to-days algorithm (inverse of `ranges::format_rfc3339_ns`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::http::load_certified_key_from_pem;

    #[test]
    fn parses_subject_o_ou_cn_ipv6_san_and_generalized_time() {
        crate::http::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("multi.pem");
        let key = dir.path().join("multi.key.pem");
        let ext = dir.path().join("multi.ext");
        std::fs::write(
            &ext,
            "basicConstraints=CA:FALSE\n\
             subjectAltName=DNS:megarest.example.org,DNS:*.megarest.example.org,IP:10.0.0.1,IP:::1\n",
        )
        .unwrap();
        let csr = dir.path().join("multi.csr");
        let st = Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-new",
                "-newkey",
                "ed25519",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-nodes",
                "-subj",
                "/O=MegaRest Org/OU=Storage Team/CN=megarest.example.org",
            ])
            .status()
            .unwrap();
        assert!(st.success());

        // -days 10000 yields ASN.1 GeneralizedTime for notAfter.
        let st2 = Command::new("/usr/bin/openssl")
            .args([
                "x509",
                "-req",
                "-in",
                csr.to_str().unwrap(),
                "-signkey",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "10000",
                "-extfile",
                ext.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st2.success());

        let ck = load_certified_key_from_pem(&cert, &key).unwrap();
        let info = from_certified_key(&ck).unwrap();
        assert_eq!(
            info.subject,
            "O=MegaRest Org, OU=Storage Team, CN=megarest.example.org"
        );
        assert_eq!(info.issuer, info.subject);
        assert_eq!(info.sig_alg, "Ed25519");
        assert_eq!(info.key_alg, "Ed25519");
        assert!(info.not_after_rfc3339.starts_with("205"));
        assert_eq!(
            info.sans,
            vec![
                "DNS:megarest.example.org".to_string(),
                "DNS:*.megarest.example.org".to_string(),
                "IP:10.0.0.1".to_string(),
                "IP:::1".to_string(),
            ]
        );
    }

    #[test]
    fn parses_p384_signature_and_curve_algorithms() {
        crate::http::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("p384.pem");
        let key = dir.path().join("p384.key.pem");
        let st = Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:secp384r1",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-nodes",
                "-days",
                "30",
                "-subj",
                "/CN=p384.example.org",
            ])
            .status()
            .unwrap();
        assert!(st.success());

        let ck = load_certified_key_from_pem(&cert, &key).unwrap();
        let info = from_certified_key(&ck).unwrap();
        assert!(
            info.sig_alg.starts_with("ECDSA-SHA"),
            "unexpected sig_alg: {}",
            info.sig_alg
        );
        assert_eq!(info.key_alg, "ECDSA-P384");
    }

    #[test]
    fn asn1_time_roundtrips_with_format_rfc3339_ns() {
        let (epoch, s) = parse_asn1_time(0x17, b"231114221320Z").unwrap();
        assert_eq!(epoch, 1_700_000_000);
        assert_eq!(s, "2023-11-14T22:13:20Z");
        assert_eq!(
            crate::http::ranges::format_rfc3339_ns(epoch * 1_000_000_000),
            s
        );

        let (epoch2, s2) = parse_asn1_time(0x18, b"20550301040506Z").unwrap();
        assert_eq!(s2, "2055-03-01T04:05:06Z");
        assert_eq!(
            crate::http::ranges::format_rfc3339_ns(epoch2 * 1_000_000_000),
            s2
        );

        assert!(parse_asn1_time(0x17, b"231314221320Z").is_err());
        assert!(parse_asn1_time(0x18, b"20230229000000Z").is_err());
        assert!(parse_x509_leaf(b"\x30\x80\x00\x00", 1).is_err());
        assert!(parse_x509_leaf(b"\x30\x02\x05", 1).is_err());
    }
}
