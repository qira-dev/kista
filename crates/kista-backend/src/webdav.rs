//! Optional pure-Rust WebDAV storage backend (`--features backend-webdav`).
//!
//! Uses `ureq` + `rustls` (zero OpenSSL C dependency), HTTPS-only by default,
//! recursive `MKCOL`, atomic `PUT` + `MOVE`, `GET` Range, `HEAD`, `DELETE`,
//! `PROPFIND` (`Depth: 1`) with bounded XXE-free XML parsing, and typed error mapping
//! for `423` (Locked), `507` (Insufficient Storage), and `429` (Rate Limited).

use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::retry::RetryPolicy;
use crate::s3::{should_strip_auth_on_redirect, validate_endpoint_scheme};
use crate::{validate_key, BackendError, StorageBackend};

const MAX_XML_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap
const MAX_PROPFIND_DEPTH: usize = 8;
const MAX_PROPFIND_DIRS: usize = 4096; // covers all 256 packs/xx/ shards cleanly
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct WebDavConfig {
    /// Base URL pointing to the repository root collection (e.g. `https://dav.example.com/kista`).
    pub base_url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub bearer_token: Option<String>,
    /// Explicit opt-in for plain `http://` (strictly for loopback/local dev tests).
    pub allow_insecure_http: bool,
    pub timeout_secs: u64,
    pub retry: RetryPolicy,
}

impl fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("base_url", &self.base_url)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl Default for WebDavConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            username: None,
            password: None,
            bearer_token: None,
            allow_insecure_http: false,
            timeout_secs: 60,
            retry: RetryPolicy::default(),
        }
    }
}

/// Map WebDAV HTTP status codes to typed [`BackendError`] values.
pub fn map_webdav_status(status: u16, key: &str, detail: &str) -> BackendError {
    match status {
        404 => BackendError::NotFound(key.to_string()),
        401 | 403 => BackendError::PermissionDenied(format!("HTTP {status} on '{key}': {detail}")),
        409 | 423 => {
            BackendError::AlreadyExists(format!("HTTP {status} locked/conflict on '{key}'"))
        }
        507 => BackendError::NoSpace(format!("HTTP 507 insufficient storage on '{key}'")),
        429 => BackendError::RateLimited(format!("HTTP 429 rate limited on '{key}'")),
        500..=599 => BackendError::TransientNetwork(format!("HTTP {status} on '{key}': {detail}")),
        other => BackendError::TransientNetwork(format!("HTTP {other} on '{key}': {detail}")),
    }
}

/// Strict, bounded, XXE-free parser for WebDAV `PROPFIND` `multistatus` XML responses.
/// Returns `(href_path, is_collection)` entries stripped of XML namespace prefixes.
pub fn parse_propfind_xml(xml: &str) -> Result<Vec<(String, bool)>, BackendError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(BackendError::IntegrityMismatch(
            "WebDAV PROPFIND XML exceeds 4 MiB bound".to_string(),
        ));
    }
    if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
        return Err(BackendError::IntegrityMismatch(
            "XML DTD/ENTITY rejected (XXE defense)".to_string(),
        ));
    }

    let mut out = Vec::new();
    let mut rest = xml;
    while let Some((block, after)) = next_tag_block(rest, "response") {
        rest = after;
        let Some((href_raw, _)) = next_tag_block(block, "href") else {
            continue;
        };
        let href = percent_decode(&unescape_xml(href_raw.trim()));
        if href.is_empty() {
            continue;
        }
        let is_collection = next_tag_block(block, "collection").is_some()
            || block.contains("<collection/>")
            || block.contains(":collection/>")
            || block.contains("<collection />")
            || block.contains(":collection />")
            || href.ends_with('/');
        out.push((href, is_collection));
    }
    Ok(out)
}

/// Extract the inner content of the first `<[ns:]tag ...>...</[ns:]tag>` element.
fn next_tag_block<'a>(input: &'a str, local_name: &str) -> Option<(&'a str, &'a str)> {
    let mut search_from = 0usize;
    while let Some(rel_lt) = input[search_from..].find('<') {
        let lt = search_from + rel_lt;
        let after_lt = &input[lt + 1..];
        let rel_gt = after_lt.find('>')?;
        let open_tag = &after_lt[..rel_gt];
        let is_closing = open_tag.starts_with('/');
        let is_self_closing = open_tag.ends_with('/');
        let tag_head = open_tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        let tag_local = tag_head.rsplit(':').next().unwrap_or(tag_head);
        if !is_closing && tag_local.eq_ignore_ascii_case(local_name) {
            let content_start = lt + 1 + rel_gt + 1;
            if is_self_closing {
                return Some(("", &input[content_start..]));
            }
            if let Some(close_pos) = find_closing_tag(&input[content_start..], local_name) {
                let (close_start, close_end) = close_pos;
                return Some((
                    &input[content_start..content_start + close_start],
                    &input[content_start + close_end..],
                ));
            }
            return None;
        }
        search_from = lt + 1 + rel_gt + 1;
    }
    None
}

fn find_closing_tag(input: &str, local_name: &str) -> Option<(usize, usize)> {
    let mut pos = 0usize;
    while let Some(rel_lt) = input[pos..].find("</") {
        let lt = pos + rel_lt;
        let after = &input[lt + 2..];
        let rel_gt = after.find('>')?;
        let name = after[..rel_gt].trim();
        let name_local = name.rsplit(':').next().unwrap_or(name);
        if name_local.eq_ignore_ascii_case(local_name) {
            return Some((lt, lt + 2 + rel_gt + 1));
        }
        pos = lt + 2 + rel_gt + 1;
    }
    None
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn extract_path_prefix(url: &str) -> &str {
    let without_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match without_scheme.find('/') {
        Some(idx) => &without_scheme[idx..],
        None => "/",
    }
}

pub struct WebDavBackend {
    cfg: WebDavConfig,
    agent: ureq::Agent,
    base_url: String,
    base_path: String,
}

impl WebDavBackend {
    pub fn new(cfg: WebDavConfig) -> Result<Self, BackendError> {
        validate_endpoint_scheme(&cfg.base_url, cfg.allow_insecure_http)?;
        let base_url = cfg.base_url.trim_end_matches('/').to_string();
        let base_path = extract_path_prefix(&base_url)
            .trim_end_matches('/')
            .to_string();
        let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(timeout)
            .timeout_write(timeout)
            .redirects(0)
            .build();
        Ok(Self {
            cfg,
            agent,
            base_url,
            base_path,
        })
    }

    fn url_for(&self, key: &str) -> Result<String, BackendError> {
        validate_key(key)?;
        Ok(format!("{}/{}", self.base_url, key))
    }

    fn apply_auth(&self, req: ureq::Request) -> ureq::Request {
        if let Some(tok) = &self.cfg.bearer_token {
            req.set("Authorization", &format!("Bearer {tok}"))
        } else if let Some(user) = &self.cfg.username {
            let pass = self.cfg.password.as_deref().unwrap_or("");
            let encoded = base64_encode(format!("{user}:{pass}").as_bytes());
            req.set("Authorization", &format!("Basic {encoded}"))
        } else {
            req
        }
    }

    fn send_error(err: ureq::Error, key: &str) -> BackendError {
        match err {
            ureq::Error::Status(status, resp) => {
                let body = resp.into_string().unwrap_or_default();
                map_webdav_status(status, key, &body)
            }
            ureq::Error::Transport(t) => BackendError::TransientNetwork(format!("{key}: {t}")),
        }
    }

    fn ensure_collection(&self, dir_key: &str) -> Result<(), BackendError> {
        if dir_key.is_empty() {
            return Ok(());
        }
        let mut accum = String::new();
        for seg in dir_key.split('/') {
            if seg.is_empty() {
                continue;
            }
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            let url = format!("{}/{}/", self.base_url, accum);
            let req = self.apply_auth(self.agent.request("MKCOL", &url));
            match req.call() {
                Ok(_) => {}
                Err(ureq::Error::Status(405 | 301 | 200, _)) => {}
                Err(e) => return Err(Self::send_error(e, &accum)),
            }
        }
        Ok(())
    }

    fn propfind_one(&self, rel_dir: &str) -> Result<Vec<(String, bool)>, BackendError> {
        let trimmed = rel_dir.trim_matches('/');
        let url = if trimmed.is_empty() {
            format!("{}/", self.base_url)
        } else {
            format!("{}/{}/", self.base_url, trimmed)
        };
        let req = self
            .apply_auth(self.agent.request("PROPFIND", &url))
            .set("Depth", "1")
            .set("Content-Type", "application/xml; charset=utf-8");
        let body = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;
        let resp = match req.send_string(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(404, _)) => return Ok(Vec::new()),
            Err(e) => return Err(Self::send_error(e, trimmed)),
        };
        let mut xml_bytes = Vec::new();
        resp.into_reader()
            .take((MAX_XML_BYTES + 1) as u64)
            .read_to_end(&mut xml_bytes)
            .map_err(|e| BackendError::TransientNetwork(format!("read PROPFIND body: {e}")))?;
        let xml = String::from_utf8(xml_bytes)
            .map_err(|_| BackendError::IntegrityMismatch("non-UTF-8 PROPFIND XML".to_string()))?;
        let entries = parse_propfind_xml(&xml)?;
        let prefix = if self.base_path.is_empty() {
            "/".to_string()
        } else {
            format!("{}/", self.base_path)
        };
        let mut normalized = Vec::new();
        for (href, is_col) in entries {
            let href_path = extract_path_prefix(&href);
            if let Some(rel) = href_path.strip_prefix(&prefix) {
                let rel_clean = rel.trim_matches('/');
                if !rel_clean.is_empty() && validate_key(rel_clean).is_ok() {
                    normalized.push((rel_clean.to_string(), is_col));
                }
            }
        }
        Ok(normalized)
    }

    /// Expose redirect safety check for callers verifying custom redirect policies.
    pub fn redirect_strips_auth(orig: &str, next: &str) -> bool {
        should_strip_auth_on_redirect(orig, next)
    }
}

impl StorageBackend for WebDavBackend {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        let dest_url = self.url_for(key)?;
        if let Some((parent, _)) = key.rsplit_once('/') {
            self.ensure_collection(parent)?;
        }
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_key = format!("{key}.{}.{seq}.tmp", std::process::id());
        let tmp_url = self.url_for(&tmp_key)?;

        self.cfg.retry.run(|_| {
            let put_req = self
                .apply_auth(self.agent.put(&tmp_url))
                .set("Content-Type", "application/octet-stream");
            put_req
                .send_bytes(data)
                .map_err(|e| Self::send_error(e, &tmp_key))?;

            let is_immutable = key == "config"
                || key.starts_with("packs/")
                || key.starts_with("index/")
                || key.starts_with("snapshots/")
                || key.starts_with("keys/");
            let move_req = self
                .apply_auth(self.agent.request("MOVE", &tmp_url))
                .set("Destination", &dest_url)
                .set("Overwrite", if is_immutable { "F" } else { "T" });
            match move_req.call() {
                Ok(_) => Ok(()),
                Err(e) => {
                    let _ = self.apply_auth(self.agent.delete(&tmp_url)).call();
                    Err(Self::send_error(e, key))
                }
            }
        })
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        let url = self.url_for(key)?;
        self.cfg.retry.run(|_| {
            let resp = self
                .apply_auth(self.agent.get(&url))
                .call()
                .map_err(|e| Self::send_error(e, key))?;
            let mut buf = Vec::new();
            resp.into_reader()
                .read_to_end(&mut buf)
                .map_err(|e| BackendError::TransientNetwork(format!("{key}: {e}")))?;
            Ok(buf)
        })
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let url = self.url_for(key)?;
        let end = offset
            .checked_add(len as u64 - 1)
            .ok_or_else(|| BackendError::IntegrityMismatch("WebDAV range overflow".into()))?;
        let range_hdr = format!("bytes={offset}-{end}");
        self.cfg.retry.run(|_| {
            let resp = self
                .apply_auth(self.agent.get(&url))
                .set("Range", &range_hdr)
                .call()
                .map_err(|e| Self::send_error(e, key))?;
            let max_read = offset
                .checked_add(len as u64)
                .and_then(|v| v.checked_add(1))
                .unwrap_or(u64::MAX);
            let mut buf = Vec::new();
            resp.into_reader()
                .take(max_read)
                .read_to_end(&mut buf)
                .map_err(|e| BackendError::TransientNetwork(format!("{key}: {e}")))?;
            if buf.len() == len {
                Ok(buf)
            } else if buf.len() >= offset as usize + len {
                // Server ignored Range and returned 200 full body
                let start = offset as usize;
                Ok(buf[start..start + len].to_vec())
            } else {
                Err(BackendError::IntegrityMismatch(format!(
                    "short range read on '{key}': expected {len}, got {}",
                    buf.len()
                )))
            }
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        let clean_prefix = prefix.trim_start_matches('/').to_string();
        let start_dir = clean_prefix.trim_end_matches('/').to_string();
        let mut queue = vec![(start_dir, 0usize)];
        let mut visited = BTreeSet::new();
        let mut files = BTreeSet::new();

        while let Some((dir, depth)) = queue.pop() {
            if depth > MAX_PROPFIND_DEPTH
                || visited.len() >= MAX_PROPFIND_DIRS
                || !visited.insert(dir.clone())
            {
                continue;
            }
            let entries = self.cfg.retry.run(|_| self.propfind_one(&dir))?;
            for (rel, is_col) in entries {
                if rel == dir {
                    continue;
                }
                if is_col {
                    if rel.starts_with(clean_prefix.trim_end_matches('/')) {
                        queue.push((rel, depth + 1));
                    }
                } else if rel.starts_with(&clean_prefix) && !rel.ends_with(".tmp") {
                    files.insert(rel);
                }
            }
        }
        Ok(files.into_iter().collect())
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        let url = self.url_for(key)?;
        let req = self.apply_auth(self.agent.head(&url));
        match req.call() {
            Ok(_) => Ok(true),
            Err(ureq::Error::Status(404, _)) => Ok(false),
            Err(e) => Err(Self::send_error(e, key)),
        }
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        let url = self.url_for(key)?;
        match self.apply_auth(self.agent.delete(&url)).call() {
            Ok(_) | Err(ureq::Error::Status(404, _)) => Ok(()),
            Err(e) => Err(Self::send_error(e, key)),
        }
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        let url = self.url_for(key)?;
        let resp = self
            .apply_auth(self.agent.head(&url))
            .call()
            .map_err(|e| Self::send_error(e, key))?;
        let raw = resp.header("Content-Length").ok_or_else(|| {
            BackendError::IntegrityMismatch(format!("missing Content-Length on '{key}'"))
        })?;
        raw.trim()
            .parse::<u64>()
            .map_err(|_| BackendError::IntegrityMismatch(format!("invalid Content-Length '{raw}'")))
    }

    fn mtime_unix_secs(&self, key: &str) -> Result<Option<u64>, BackendError> {
        let url = self.url_for(key)?;
        let resp = self
            .apply_auth(self.agent.head(&url))
            .call()
            .map_err(|e| Self::send_error(e, key))?;
        Ok(resp.header("Last-Modified").and_then(crate::http_date_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::run_conformance_suite;
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn rejects_insecure_http_by_default() {
        let cfg = WebDavConfig {
            base_url: "http://dav.example.com/repo".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            WebDavBackend::new(cfg),
            Err(BackendError::PermissionDenied(_))
        ));
    }

    #[test]
    fn maps_423_507_429_status_codes() {
        assert!(matches!(
            map_webdav_status(423, "k", "locked"),
            BackendError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_webdav_status(507, "k", "full"),
            BackendError::NoSpace(_)
        ));
        assert!(matches!(
            map_webdav_status(429, "k", "slow"),
            BackendError::RateLimited(_)
        ));
        assert!(matches!(
            map_webdav_status(404, "k", "missing"),
            BackendError::NotFound(_)
        ));
    }

    #[test]
    fn rejects_xxe_and_parses_namespaced_propfind() {
        let xxe = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><multistatus/>"#;
        assert!(parse_propfind_xml(xxe).is_err());

        let xml = r#"<?xml version="1.0"?>
        <D:multistatus xmlns:D="DAV:">
          <D:response>
            <D:href>/repo/packs/</D:href>
            <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
          </D:response>
          <D:response>
            <D:href>/repo/packs/aa/0123456789abcdef</D:href>
            <D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat>
          </D:response>
        </D:multistatus>"#;
        let parsed = parse_propfind_xml(xml).expect("valid xml");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], ("/repo/packs/".to_string(), true));
        assert_eq!(
            parsed[1],
            ("/repo/packs/aa/0123456789abcdef".to_string(), false)
        );
    }

    #[test]
    fn webdav_passes_conformance_suite_against_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock webdav");
        let addr = listener.local_addr().expect("addr");
        let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let store_srv = Arc::clone(&store);

        let srv = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_path = parts.next().unwrap_or("/");
                let path = raw_path.trim_start_matches('/').to_string();

                let mut content_len = 0usize;
                let mut dest = String::new();
                let mut range = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let val = v.trim();
                        match kl.as_str() {
                            "content-length" => content_len = val.parse().unwrap_or(0),
                            "destination" => {
                                dest = extract_path_prefix(val).trim_start_matches('/').to_string();
                            }
                            "range" => range = Some(val.to_string()),
                            _ => {}
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }

                let mut out = stream;
                let mut map = store_srv.lock().expect("lock");
                match method {
                    "MKCOL" => {
                        let _ = write!(out, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    "PUT" => {
                        map.insert(path, body);
                        let _ = write!(out, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    "MOVE" => {
                        if let Some(v) = map.remove(&path) {
                            map.insert(dest, v);
                            let _ = write!(out, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        } else {
                            let _ = write!(out, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    "HEAD" => {
                        if let Some(v) = map.get(&path) {
                            let _ = write!(
                                out,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                v.len()
                            );
                        } else {
                            let _ = write!(out, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    "GET" => {
                        if let Some(v) = map.get(&path) {
                            if let Some(r) =
                                range.and_then(|s| s.strip_prefix("bytes=").map(str::to_string))
                            {
                                if let Some((s, e)) = r.split_once('-') {
                                    let start: usize = s.parse().unwrap_or(0);
                                    let end: usize = e.parse().unwrap_or(v.len().saturating_sub(1));
                                    let slice = &v[start..=end.min(v.len().saturating_sub(1))];
                                    let _ = write!(
                                        out,
                                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        slice.len()
                                    );
                                    let _ = out.write_all(slice);
                                    continue;
                                }
                            }
                            let _ = write!(
                                out,
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                v.len()
                            );
                            let _ = out.write_all(v);
                        } else {
                            let _ = write!(out, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    "DELETE" => {
                        map.remove(&path);
                        let _ = write!(out, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    "PROPFIND" => {
                        let prefix = path.trim_end_matches('/');
                        let mut xml =
                            String::from(r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">"#);
                        for k in map.keys() {
                            if prefix.is_empty() || k.starts_with(prefix) {
                                xml.push_str(&format!(
                                    "<d:response><d:href>/{k}</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response>"
                                ));
                            }
                        }
                        xml.push_str("</d:multistatus>");
                        let _ = write!(
                            out,
                            "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            xml.len(),
                            xml
                        );
                    }
                    _ => {
                        let _ = write!(out, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
            }
        });

        let backend = WebDavBackend::new(WebDavConfig {
            base_url: format!("http://{addr}/repo"),
            allow_insecure_http: true,
            retry: RetryPolicy {
                max_attempts: 1,
                base_delay_ms: 1,
                max_delay_ms: 5,
            },
            ..Default::default()
        })
        .expect("init webdav");

        run_conformance_suite(&backend);
        drop(srv);
    }
}
