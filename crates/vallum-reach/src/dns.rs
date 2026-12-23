// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Tier 3 PQConnect self-certifying DNS fingerprint advertisements.

use vallum_crypto::CryptoSuite;

use crate::ReachError;

const DNS_FP_DOMAIN: &[u8] = b"vallum:reach:dnsfp:v1";

/// Decoded `_vallum.<domain>` TXT advertisement binding a server's multi-kilobyte
/// `vallum1:` public line to a compact 32-byte cryptographic fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsReachRecord {
    /// 32-byte fingerprint over the trimmed `vallum1:` public line.
    pub fingerprint: [u8; 32],
    /// Server `host:port` dial hint advertised in the TXT record.
    pub endpoint: String,
}

/// Compute the canonical 32-byte fingerprint of a `vallum1:` public line.
pub fn public_line_fingerprint(suite: &dyn CryptoSuite, public_line: &str) -> [u8; 32] {
    suite.hash(DNS_FP_DOMAIN, public_line.trim().as_bytes())
}

/// Render a canonical `_vallum.<domain>` DNS TXT record value (`v=vallum1 fp=... ep=...`).
pub fn format_dns_txt(fp: &[u8; 32], endpoint: &str) -> String {
    let hex = encode_hex(fp);
    format!("v=vallum1 fp={hex} ep={}", endpoint.trim())
}

/// Parse a `_vallum.<domain>` TXT record string (`v=vallum1 fp=<64-hex> ep=<host:port>`).
pub fn parse_dns_txt(txt: &str) -> Result<DnsReachRecord, ReachError> {
    let mut version_ok = false;
    let mut fingerprint: Option<[u8; 32]> = None;
    let mut endpoint: Option<String> = None;

    for token in txt.split_whitespace() {
        if token == "v=vallum1" {
            version_ok = true;
        } else if let Some(hex) = token.strip_prefix("fp=") {
            fingerprint = Some(decode_hex_32(hex)?);
        } else if let Some(ep) = token.strip_prefix("ep=") {
            if !ep.is_empty() {
                endpoint = Some(ep.to_string());
            }
        }
    }

    if !version_ok {
        return Err(ReachError::InvalidDnsRecord("missing v=vallum1 tag"));
    }
    let fingerprint = fingerprint.ok_or(ReachError::InvalidDnsRecord("missing fp= tag"))?;
    let endpoint = endpoint.ok_or(ReachError::InvalidDnsRecord("missing ep= tag"))?;
    Ok(DnsReachRecord {
        fingerprint,
        endpoint,
    })
}

/// Verify a fetched `vallum1:` public line against an advertised [`DnsReachRecord`]
/// using constant-time byte equality.
pub fn verify_public_line(
    suite: &dyn CryptoSuite,
    public_line: &str,
    record: &DnsReachRecord,
) -> Result<(), ReachError> {
    let actual = public_line_fingerprint(suite, public_line);
    let mut diff = 0u8;
    for (&a, &b) in actual.iter().zip(record.fingerprint.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(ReachError::FingerprintMismatch);
    }
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], ReachError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(ReachError::InvalidDnsRecord("fp= must be 64 hex chars"));
    }
    let mut out = [0u8; 32];
    for (idx, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = nibble(hi_b).ok_or(ReachError::InvalidDnsRecord("invalid hex in fp="))?;
        let lo = nibble(lo_b).ok_or(ReachError::InvalidDnsRecord("invalid hex in fp="))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
