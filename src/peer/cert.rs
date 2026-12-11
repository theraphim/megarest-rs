//! PQC X.509 certificate and PKCS#8 key generation for mutual-TLS peer authentication.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm};
use base64::Engine as _;
use rand::RngCore;
use rustls::pki_types::alg_id::{ML_DSA_65, ML_DSA_87};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

use crate::storage::unix_now_secs;
use crate::x509::{TlsCertInfo, parse_x509_leaf};

pub const PEER_SAN_DNS: &str = "megarest-peer";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKeyAlg {
    MlDsa65,
    MlDsa87,
}

impl PeerKeyAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    fn signing_alg(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }

    fn oid_tlv(self) -> &'static [u8] {
        match self {
            Self::MlDsa65 => ML_DSA_65.as_ref(),
            Self::MlDsa87 => ML_DSA_87.as_ref(),
        }
    }
}

impl fmt::Display for PeerKeyAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerKeyAlg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" | "ml_dsa_65" => Ok(Self::MlDsa65),
            "ml-dsa-87" | "mldsa87" | "ml_dsa_87" => Ok(Self::MlDsa87),
            other => Err(format!(
                "unsupported peer key algorithm {other:?} (expected ml-dsa-65 or ml-dsa-87)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GeneratedPeerCert {
    pub alg: PeerKeyAlg,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
    pub sha256_hex: String,
    pub info: TlsCertInfo,
}

/// Generates a self-signed ML-DSA X.509 v3 certificate and PKCS#8 v1 private key.
pub fn generate_self_signed_peer_cert(
    alg: PeerKeyAlg,
    common_name: &str,
    validity_days: u32,
) -> Result<GeneratedPeerCert, String> {
    let cn = common_name.trim();
    if cn.is_empty() {
        return Err("certificate common name must not be empty".to_string());
    }
    if validity_days == 0 {
        return Err("certificate validity_days must be >= 1".to_string());
    }

    let keypair = PqdsaKeyPair::generate(alg.signing_alg())
        .map_err(|_| "failed to generate ML-DSA keypair".to_string())?;
    let spki_der = AsDer::as_der(aws_lc_rs::signature::KeyPair::public_key(&keypair))
        .map_err(|_| "failed to export ML-DSA public key SPKI".to_string())?;
    let pkcs8_der = keypair
        .to_pkcs8v1()
        .map_err(|_| "failed to export ML-DSA PKCS#8 private key".to_string())?;

    let mut serial = [0u8; 16];
    rand::rng().fill_bytes(&mut serial);
    // Clear sign bit and force non-zero so INTEGER encoding stays positive with fixed width.
    serial[0] &= 0x7F;
    serial[0] |= 0x01;

    let now = unix_now_secs() as i64;
    let not_before = now.saturating_sub(300);
    let not_after = now.saturating_add(i64::from(validity_days) * 86_400);

    let alg_id_seq = der_seq(alg.oid_tlv());
    let name_der = der_cn_name(cn);
    let validity_der = {
        let mut body = Vec::new();
        body.extend_from_slice(&der_asn1_time(not_before)?);
        body.extend_from_slice(&der_asn1_time(not_after)?);
        der_seq(&body)
    };
    let exts_der = der_peer_extensions(PEER_SAN_DNS);

    let mut tbs_body = Vec::new();
    // version [0] EXPLICIT Version ::= v3 (2)
    tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
    tbs_body.extend_from_slice(&der_tlv(0x02, &serial));
    tbs_body.extend_from_slice(&alg_id_seq);
    tbs_body.extend_from_slice(&name_der); // issuer
    tbs_body.extend_from_slice(&validity_der);
    tbs_body.extend_from_slice(&name_der); // subject
    tbs_body.extend_from_slice(spki_der.as_ref());
    tbs_body.extend_from_slice(&der_tlv(0xA3, &exts_der));
    let tbs_der = der_seq(&tbs_body);

    let sig_len = alg.signing_alg().signature_len();
    let mut sig = vec![0u8; sig_len];
    let written = keypair
        .sign(&tbs_der, &mut sig)
        .map_err(|_| "failed to sign X.509 TBSCertificate with ML-DSA".to_string())?;
    sig.truncate(written);

    let mut cert_body = Vec::with_capacity(tbs_der.len() + alg_id_seq.len() + sig.len() + 16);
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&alg_id_seq);
    cert_body.extend_from_slice(&der_bit_string(0, &sig));
    let cert_der = der_seq(&cert_body);

    let info = parse_x509_leaf(&cert_der, 1)
        .map_err(|e| format!("self-generated X.509 failed DER verification: {e}"))?;
    let key_check = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.as_ref().to_vec()));
    rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_check)
        .map_err(|e| format!("self-generated ML-DSA private key rejected by rustls: {e}"))?;

    let sha256_hex = hex::encode(Sha256::digest(&cert_der));
    let cert_pem = encode_pem("CERTIFICATE", &cert_der);
    let key_pem = encode_pem("PRIVATE KEY", pkcs8_der.as_ref());

    Ok(GeneratedPeerCert {
        alg,
        cert_pem,
        key_pem,
        cert_der,
        sha256_hex,
        info,
    })
}

/// Writes `peer.crt` (`0644`) and `peer.key` (`0600`) inside `out_dir`.
pub fn write_peer_cert_files(
    out_dir: &Path,
    cert: &GeneratedPeerCert,
    force: bool,
) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create output dir {}: {e}", out_dir.display()))?;
    let cert_path = out_dir.join("peer.crt");
    let key_path = out_dir.join("peer.key");

    if !force {
        if cert_path.exists() {
            return Err(format!(
                "refusing to overwrite existing {} (pass --force to replace)",
                cert_path.display()
            ));
        }
        if key_path.exists() {
            return Err(format!(
                "refusing to overwrite existing {} (pass --force to replace)",
                key_path.display()
            ));
        }
    }

    write_file_with_mode(&key_path, cert.key_pem.as_bytes(), 0o600)?;
    write_file_with_mode(&cert_path, cert.cert_pem.as_bytes(), 0o644)?;
    Ok((cert_path, key_path))
}

fn write_file_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", path.display()));
    }
    Ok(())
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let len_bytes = body.len().to_be_bytes();
        let first_nz = len_bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(len_bytes.len() - 1);
        let slice = &len_bytes[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (id-at-commonName)
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
    der_seq(&der_set(&der_seq(&atv)))
}

fn der_peer_extensions(san_dns: &str) -> Vec<u8> {
    let mut exts = Vec::new();

    // 1. basicConstraints (2.5.29.19), critical = true, CA:FALSE
    let mut bc = vec![0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF];
    bc.extend_from_slice(&der_tlv(0x04, &[0x30, 0x00]));
    exts.extend_from_slice(&der_seq(&bc));

    // 2. keyUsage (2.5.29.15), critical = true, digitalSignature (bit 0)
    let mut ku = vec![0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF];
    ku.extend_from_slice(&der_tlv(0x04, &der_bit_string(7, &[0x80])));
    exts.extend_from_slice(&der_seq(&ku));

    // 3. extKeyUsage (2.5.29.37): serverAuth + clientAuth
    let mut eku_oids = Vec::new();
    eku_oids.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    eku_oids.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
    let mut eku = vec![0x06, 0x03, 0x55, 0x1D, 0x25];
    eku.extend_from_slice(&der_tlv(0x04, &der_seq(&eku_oids)));
    exts.extend_from_slice(&der_seq(&eku));

    // 4. subjectAltName (2.5.29.17): dNSName
    let gnames = der_seq(&der_tlv(0x82, san_dns.as_bytes()));
    let mut san = vec![0x06, 0x03, 0x55, 0x1D, 0x11];
    san.extend_from_slice(&der_tlv(0x04, &gnames));
    exts.extend_from_slice(&der_seq(&san));

    der_seq(&exts)
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn der_asn1_time(unix_secs: i64) -> Result<Vec<u8>, String> {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if (1950..2050).contains(&year) {
        let yy = year % 100;
        let formatted = format!("{yy:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        Ok(der_tlv(0x17, formatted.as_bytes()))
    } else if (0..=9999).contains(&year) {
        let formatted = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        Ok(der_tlv(0x18, formatted.as_bytes()))
    } else {
        Err(format!("timestamp year {year} out of X.509 range"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_mldsa65_and_mldsa87_certs_and_permissions() {
        let dir = tempfile::tempdir().unwrap();

        let c65 = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "home-node", 7300).unwrap();
        assert_eq!(c65.info.subject, "CN=home-node");
        assert_eq!(c65.info.issuer, "CN=home-node");
        assert_eq!(c65.info.sig_alg, "ML-DSA-65");
        assert_eq!(c65.info.key_alg, "ML-DSA-65");
        assert_eq!(c65.info.sans, vec!["DNS:megarest-peer".to_string()]);
        assert_eq!(c65.sha256_hex.len(), 64);

        let (cert_p, key_p) = write_peer_cert_files(dir.path(), &c65, false).unwrap();
        assert!(cert_p.is_file());
        assert!(key_p.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Duplicate without --force must fail cleanly.
        assert!(write_peer_cert_files(dir.path(), &c65, false).is_err());

        // --force replaces with ML-DSA-87.
        let c87 = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa87, "colo-node", 3650).unwrap();
        assert_eq!(c87.info.sig_alg, "ML-DSA-87");
        assert_eq!(c87.info.key_alg, "ML-DSA-87");
        write_peer_cert_files(dir.path(), &c87, true).unwrap();
        let reloaded = crate::http::load_certified_key_from_pem(&cert_p, &key_p).unwrap();
        let info = crate::x509::from_certified_key(&reloaded).unwrap();
        assert_eq!(info.sig_alg, "ML-DSA-87");
        assert_eq!(info.key_alg, "ML-DSA-87");
    }
}
