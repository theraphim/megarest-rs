//! Hardware-accelerated SHA-256 helpers backed by `aws-lc-rs`.
//!
//! Avoids pure-scalar fallback in `sha2` on x86_64 CPUs without SHA-NI and on
//! aarch64 targets where `sha2` is compiled without its `asm` feature.

use aws_lc_rs::digest::{Context, SHA256};

/// Streaming SHA-256 hasher backed by `aws_lc_rs::digest::Context`.
pub struct Sha256Hasher {
    ctx: Context,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    #[inline]
    pub fn new() -> Self {
        Self {
            ctx: Context::new(&SHA256),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    #[inline]
    pub fn finalize(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        digest.as_ref().try_into().expect("SHA-256 digest is 32 bytes")
    }
}

/// Computes the SHA-256 digest of a contiguous slice using `aws-lc-rs`.
#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&SHA256, data);
    digest.as_ref().try_into().expect("SHA-256 digest is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn matches_nist_vectors_and_sha2() {
        assert_eq!(
            hex::encode(sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let large: Vec<u8> = (0..(1024 * 1024 + 137))
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let expected: [u8; 32] = Sha256::digest(&large).into();
        assert_eq!(sha256_bytes(&large), expected);

        let mut h = Sha256Hasher::new();
        for chunk in large.chunks(4093) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), expected);
    }
}
