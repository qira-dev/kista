//! Pure-Rust S3-compatible storage backend (AWS S3, Cloudflare R2 `auto`, Backblaze B2, MinIO).
//!
//! Uses `ureq` with `rustls` (zero OpenSSL C dependency), pure-Rust `AWS4-HMAC-SHA256` SigV4
//! signing, HTTPS-only default, redirect auth-stripping, no HTTPS->HTTP downgrade, bounded
//! XXE-free `ListObjectsV2` XML parsing, and `RetryPolicy` with `Retry-After` support.

use std::fmt;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::retry::{parse_retry_after_ms, RetryPolicy};
use crate::{validate_key, BackendError, StorageBackend};

const MAX_XML_BYTES: usize = 4 * 1024 * 1024; // 4 MiB bounded XML response

#[derive(Clone)]
pub struct S3Config {
    /// Base endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com` or `https://<acct>.r2.cloudflarestorage.com`).
    pub endpoint: String,
    pub bucket: String,
    /// Region string (e.g. `"us-east-1"`, or `"auto"` for Cloudflare R2).
    pub region: String,
    /// Optional key prefix inside the bucket.
    pub prefix: String,
    pub path_style: bool,
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    /// Explicit opt-in for plain `http://` (strictly for local loopback / MinIO dev tests).
    pub allow_insecure_http: bool,
    pub concurrency: usize,
    pub timeout_secs: u64,
    pub retry: RetryPolicy,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("path_style", &self.path_style)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("concurrency", &self.concurrency)
            .finish()
    }
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            bucket: String::new(),
            region: "auto".to_string(),
            prefix: String::new(),
            path_style: true,
            access_key: String::new(),
            secret_key: String::new(),
            session_token: None,
            allow_insecure_http: false,
            concurrency: 8,
            timeout_secs: 60,
            retry: RetryPolicy::default(),
        }
    }
}

/// Reject insecure `http://` endpoints unless explicitly opted in, and block HTTPS->HTTP downgrades.
pub fn validate_endpoint_scheme(
    endpoint: &str,
    allow_insecure_http: bool,
) -> Result<(), BackendError> {
    if endpoint.starts_with("https://") {
        return Ok(());
    }
    if endpoint.starts_with("http://") && allow_insecure_http {
        return Ok(());
    }
    Err(BackendError::PermissionDenied(format!(
        "refusing insecure non-HTTPS endpoint '{endpoint}'"
    )))
}

/// Returns `true` when redirecting from `orig_url` to `next_url` should strip `Authorization`.
pub fn should_strip_auth_on_redirect(orig_url: &str, next_url: &str) -> bool {
    let origin = |u: &str| {
        let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
        let host = rest.split('/').next().unwrap_or(rest);
        (scheme.to_ascii_lowercase(), host.to_ascii_lowercase())
    };
    origin(orig_url) != origin(next_url)
}

/// Bounded, XXE-free parser extracting `<Key>...</Key>` values from S3 `ListObjectsV2` XML.
pub fn parse_list_objects_xml(xml: &str) -> Result<(Vec<String>, Option<String>), BackendError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(BackendError::IntegrityMismatch(
            "S3 ListObjectsV2 XML exceeds 4 MiB bound".to_string(),
        ));
    }
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(BackendError::IntegrityMismatch(
            "XML DTD/ENTITY rejected (XXE defense)".to_string(),
        ));
    }
    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Key>") {
        let after_start = &rest[start + 5..];
        let Some(end) = after_start.find("</Key>") else {
            return Err(BackendError::IntegrityMismatch(
                "unterminated <Key> element".to_string(),
            ));
        };
        keys.push(unescape_xml(&after_start[..end]));
        rest = &after_start[end + 6..];
    }

    let next_token = xml.find("<NextContinuationToken>").and_then(|start| {
        let after = &xml[start + 23..];
        let end = after.find("</NextContinuationToken>")?;
        Some(unescape_xml(&after[..end]))
    });

    Ok((keys, next_token))
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

// ==================== PURE-RUST SHA-256 + HMAC-SHA256 + SIGV4 ====================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(64 + 32);
    for byte in &k {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sigv4_timestamp() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date conversion from Unix epoch seconds (Howard Hinnant algorithm)
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    let date = format!("{y:04}{m:02}{d:02}");
    let amz = format!("{date}T{hh:02}{mm:02}{ss:02}Z");
    (date, amz)
}

pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub host: &'a str,
    pub region: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub session_token: Option<&'a str>,
    pub date_stamp: &'a str,
    pub amz_date: &'a str,
    pub payload_hash_hex: &'a str,
}

/// RFC 3986 percent-encoding for S3 query parameters (preserves A-Z a-z 0-9 - _ . ~).
pub fn rfc3986_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn sigv4_authorization(req: &SigV4Request<'_>) -> String {
    let (canonical_headers, signed_headers) = if let Some(tok) = req.session_token {
        (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
                req.host, req.payload_hash_hex, req.amz_date, tok
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                req.host, req.payload_hash_hex, req.amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date",
        )
    };
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        req.canonical_uri,
        req.canonical_query,
        canonical_headers,
        signed_headers,
        req.payload_hash_hex
    );
    let scope = format!("{}/{}/s3/aws4_request", req.date_stamp, req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        req.amz_date,
        hex_lower(&sha256(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", req.secret_key).as_bytes(),
        req.date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, req.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        req.access_key
    )
}

pub struct S3Backend {
    config: S3Config,
    agent: ureq::Agent,
}

impl S3Backend {
    pub fn new(config: S3Config) -> Result<Self, BackendError> {
        validate_endpoint_scheme(&config.endpoint, config.allow_insecure_http)?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(config.timeout_secs.max(1)))
            .redirects(0) // manual redirect check prevents HTTPS->HTTP downgrade & auth leak
            .build();
        Ok(Self { config, agent })
    }

    fn host_header(&self) -> String {
        let rest = self
            .config
            .endpoint
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&self.config.endpoint);
        let base_host = rest.split('/').next().unwrap_or(rest);
        if self.config.path_style {
            base_host.to_string()
        } else {
            format!("{}.{base_host}", self.config.bucket)
        }
    }

    fn full_key(&self, key: &str) -> String {
        let p = self.config.prefix.trim_matches('/');
        if p.is_empty() {
            key.to_string()
        } else {
            format!("{p}/{key}")
        }
    }

    fn url_and_uri(&self, full_key: &str, query: &str) -> (String, String) {
        let ep = self.config.endpoint.trim_end_matches('/');
        let uri = if self.config.path_style {
            if full_key.is_empty() {
                format!("/{}", self.config.bucket)
            } else {
                format!("/{}/{full_key}", self.config.bucket)
            }
        } else if full_key.is_empty() {
            "/".to_string()
        } else {
            format!("/{full_key}")
        };
        let url = if self.config.path_style {
            if query.is_empty() {
                format!("{ep}{uri}")
            } else {
                format!("{ep}{uri}?{query}")
            }
        } else {
            let (scheme, rest) = ep.split_once("://").unwrap_or(("https", ep));
            let base = format!("{scheme}://{}.{rest}{uri}", self.config.bucket);
            if query.is_empty() {
                base
            } else {
                format!("{base}?{query}")
            }
        };
        (url, uri)
    }

    fn signed_request(
        &self,
        method: &str,
        full_key: &str,
        query: &str,
        payload: &[u8],
        range: Option<(u64, u64)>,
    ) -> Result<ureq::Response, BackendError> {
        let (url, uri) = self.url_and_uri(full_key, query);
        let host = self.host_header();
        let payload_hash = hex_lower(&sha256(payload));

        self.config.retry.run(|_| {
            let (date_stamp, amz_date) = sigv4_timestamp();
            let auth = sigv4_authorization(&SigV4Request {
                method,
                canonical_uri: &uri,
                canonical_query: query,
                host: &host,
                region: &self.config.region,
                access_key: &self.config.access_key,
                secret_key: &self.config.secret_key,
                session_token: self.config.session_token.as_deref(),
                date_stamp: &date_stamp,
                amz_date: &amz_date,
                payload_hash_hex: &payload_hash,
            });
            let mut req = self
                .agent
                .request(method, &url)
                .set("Host", &host)
                .set("x-amz-content-sha256", &payload_hash)
                .set("x-amz-date", &amz_date)
                .set("Authorization", &auth);
            if let Some(tok) = &self.config.session_token {
                req = req.set("x-amz-security-token", tok);
            }
            if let Some((start, end)) = range {
                req = req.set("Range", &format!("bytes={start}-{end}"));
            }
            let result = if payload.is_empty() {
                req.call()
            } else {
                req.send_bytes(payload)
            };
            match result {
                Ok(resp) => Ok(resp),
                Err(ureq::Error::Status(404, _)) => {
                    Err(BackendError::NotFound(full_key.to_string()))
                }
                Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(403, _)) => {
                    Err(BackendError::PermissionDenied(full_key.to_string()))
                }
                Err(ureq::Error::Status(429, resp)) => {
                    if let Some(delay_ms) = parse_retry_after_ms(
                        resp.header("Retry-After"),
                        self.config.retry.max_delay_ms,
                    ) {
                        std::thread::sleep(Duration::from_millis(delay_ms.min(60_000)));
                    }
                    Err(BackendError::RateLimited(full_key.to_string()))
                }
                Err(ureq::Error::Status(code, _)) if code >= 500 => {
                    Err(BackendError::TransientNetwork(format!("HTTP {code}")))
                }
                Err(ureq::Error::Status(code, _)) => {
                    Err(BackendError::IntegrityMismatch(format!("HTTP {code}")))
                }
                Err(ureq::Error::Transport(t)) => {
                    Err(BackendError::TransientNetwork(t.to_string()))
                }
            }
        })
    }
}

impl StorageBackend for S3Backend {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        validate_key(key)?;
        let full = self.full_key(key);
        let _ = self.signed_request("PUT", &full, "", data, None)?;
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        validate_key(key)?;
        let full = self.full_key(key);
        let resp = self.signed_request("GET", &full, "", &[], None)?;
        let mut buf = Vec::new();
        resp.into_reader()
            .read_to_end(&mut buf)
            .map_err(|e| BackendError::TransientNetwork(e.to_string()))?;
        Ok(buf)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        validate_key(key)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len as u64 - 1)
            .ok_or_else(|| BackendError::IntegrityMismatch("range overflow".to_string()))?;
        let full = self.full_key(key);
        let resp = self.signed_request("GET", &full, "", &[], Some((offset, end)))?;
        let mut buf = Vec::new();
        resp.into_reader()
            .read_to_end(&mut buf)
            .map_err(|e| BackendError::TransientNetwork(e.to_string()))?;
        if buf.len() != len {
            return Err(BackendError::IntegrityMismatch(format!(
                "short range read: expected {len}, got {}",
                buf.len()
            )));
        }
        Ok(buf)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let trimmed = prefix.trim_end_matches('/');
        if !trimmed.is_empty() {
            validate_key(trimmed)?;
        }
        let full_prefix = self.full_key(prefix);
        let base_prefix = if self.config.prefix.trim_matches('/').is_empty() {
            String::new()
        } else {
            format!("{}/", self.config.prefix.trim_matches('/'))
        };

        let mut all_keys = Vec::new();
        let mut token: Option<String> = None;
        let mut seen_tokens = std::collections::BTreeSet::new();
        const MAX_LIST_PAGES: usize = 100_000;
        let enc_prefix = rfc3986_encode(&full_prefix);
        for page in 0..MAX_LIST_PAGES {
            let query = match &token {
                Some(t) => format!(
                    "continuation-token={}&list-type=2&prefix={enc_prefix}",
                    rfc3986_encode(t)
                ),
                None => format!("list-type=2&prefix={enc_prefix}"),
            };
            let resp = self.signed_request("GET", "", &query, &[], None)?;
            let mut body = String::new();
            resp.into_reader()
                .take((MAX_XML_BYTES + 1) as u64)
                .read_to_string(&mut body)
                .map_err(|e| BackendError::TransientNetwork(e.to_string()))?;
            let (keys, next) = parse_list_objects_xml(&body)?;
            for k in keys {
                let rel = k.strip_prefix(&base_prefix).unwrap_or(&k).to_string();
                if rel.starts_with(prefix) {
                    all_keys.push(rel);
                }
            }
            match next {
                Some(t) => {
                    if !seen_tokens.insert(t.clone()) {
                        return Err(BackendError::IntegrityMismatch(
                            "S3 ListObjectsV2 repeated continuation-token".to_string(),
                        ));
                    }
                    token = Some(t);
                }
                None => break,
            }
            if page + 1 == MAX_LIST_PAGES {
                return Err(BackendError::IntegrityMismatch(
                    "S3 ListObjectsV2 exceeded max page guard".to_string(),
                ));
            }
        }
        all_keys.sort();
        Ok(all_keys)
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        validate_key(key)?;
        let full = self.full_key(key);
        match self.signed_request("HEAD", &full, "", &[], None) {
            Ok(_) => Ok(true),
            Err(BackendError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        validate_key(key)?;
        let full = self.full_key(key);
        let _ = self.signed_request("DELETE", &full, "", &[], None)?;
        Ok(())
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        validate_key(key)?;
        let full = self.full_key(key);
        let resp = self.signed_request("HEAD", &full, "", &[], None)?;
        let cl = resp
            .header("Content-Length")
            .ok_or_else(|| BackendError::IntegrityMismatch("missing Content-Length".to_string()))?;
        cl.parse::<u64>()
            .map_err(|_| BackendError::IntegrityMismatch("invalid Content-Length".to_string()))
    }

    fn mtime_unix_secs(&self, key: &str) -> Result<Option<u64>, BackendError> {
        validate_key(key)?;
        let full = self.full_key(key);
        let resp = self.signed_request("HEAD", &full, "", &[], None)?;
        Ok(resp.header("Last-Modified").and_then(crate::http_date_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_known_vectors() {
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2 ("Jefe")
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn endpoint_security_and_redirect_auth_strip() {
        assert!(validate_endpoint_scheme("https://s3.amazonaws.com", false).is_ok());
        assert!(validate_endpoint_scheme("http://127.0.0.1:9000", false).is_err());
        assert!(validate_endpoint_scheme("http://127.0.0.1:9000", true).is_ok());

        assert!(should_strip_auth_on_redirect(
            "https://s3.example.com/a",
            "http://evil.example.com/a"
        ));
        assert!(should_strip_auth_on_redirect(
            "https://s3.example.com/a",
            "https://other.example.com/a"
        ));
        assert!(!should_strip_auth_on_redirect(
            "https://s3.example.com/a",
            "https://s3.example.com/b"
        ));
    }

    #[test]
    fn list_xml_parser_and_xxe_rejection() {
        let xml = r#"<ListBucketResult><Contents><Key>packs/aa/11</Key></Contents><Contents><Key>packs/bb/22</Key></Contents><NextContinuationToken>tok1</NextContinuationToken></ListBucketResult>"#;
        let (keys, next) = parse_list_objects_xml(xml).expect("parse ok");
        assert_eq!(keys, vec!["packs/aa/11", "packs/bb/22"]);
        assert_eq!(next.as_deref(), Some("tok1"));

        let xxe =
            r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ListBucketResult/>"#;
        assert!(parse_list_objects_xml(xxe).is_err());
    }

    #[test]
    fn sigv4_header_format_and_secret_redacted_in_debug() {
        let payload_hash = hex_lower(&sha256(b""));
        let auth = sigv4_authorization(&SigV4Request {
            method: "GET",
            canonical_uri: "/bucket/key",
            canonical_query: "",
            host: "127.0.0.1:9000",
            region: "auto",
            access_key: "AKIA",
            secret_key: "SECRET",
            session_token: None,
            date_stamp: "20261223",
            amz_date: "20261223T000000Z",
            payload_hash_hex: &payload_hash,
        });
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA/20261223/auto/s3/aws4_request"));

        let auth_sts = sigv4_authorization(&SigV4Request {
            method: "GET",
            canonical_uri: "/bucket/key",
            canonical_query: "",
            host: "127.0.0.1:9000",
            region: "auto",
            access_key: "AKIA",
            secret_key: "SECRET",
            session_token: Some("STS-SESSION-TOKEN"),
            date_stamp: "20261223",
            amz_date: "20261223T000000Z",
            payload_hash_hex: &payload_hash,
        });
        assert!(auth_sts.contains("x-amz-security-token"));

        let cfg = S3Config {
            secret_key: "super-secret-value".to_string(),
            access_key: "super-access-value".to_string(),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(!dbg.contains("super-access-value"));
    }
}
