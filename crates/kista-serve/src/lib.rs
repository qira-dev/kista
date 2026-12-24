#![forbid(unsafe_code)]
//! Append-only HTTP server for `kista` (`--features serve-append`).
//!
//! Security contract:
//! - Binds loopback `127.0.0.1` by default.
//! - Rejects URL-encoded traversal (`%2e`, `%2f`, `%5c`, `..`, `\0`, `//`) before routing.
//! - Strict lowercase hex route allowlist (`packs/<2>/<64>`, `index/<64>`, `snapshots/<64>`,
//!   `keys/<32|64>`, `locks/<32|64>`, `config`).
//! - Constant-time bearer token verification + `X-Kista-Role` separation (`append`, `read`, `admin`).
//! - Returns `403` on DELETE/unauthorized writes, `409` on duplicate immutable PUT.
//! - Streaming temp-file uploads capped at `80 MiB` (`413` if exceeded).
//! - Byte `Range` support (`206 Partial Content` / `416 Range Not Satisfiable`).
//! - Graceful shutdown via atomic stop flag for `SIGTERM` drain.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kista_backend::{BackendError, LocalBackend, StorageBackend};
use thiserror::Error;

pub const MAX_UPLOAD_BYTES: u64 = 80 * 1024 * 1024; // 80 MiB hard cap
pub const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ServeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("backend error: {0}")]
    Backend(#[from] BackendError),
    #[error("invalid server configuration: {0}")]
    Config(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Append,
    Read,
    Admin,
}

impl Role {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "append" => Some(Self::Append),
            "read" => Some(Self::Read),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct ServeConfig {
    pub bind_addr: SocketAddr,
    pub repo_root: PathBuf,
    /// Required bearer token for `append` role.
    pub append_token: String,
    /// Optional separate bearer token for `read` role (defaults to `append_token` if `None`).
    pub read_token: Option<String>,
    /// Optional separate bearer token for `admin` role (allows `DELETE`).
    pub admin_token: Option<String>,
    pub max_upload_bytes: u64,
}

impl fmt::Debug for ServeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeConfig")
            .field("bind_addr", &self.bind_addr)
            .field("repo_root", &self.repo_root)
            .field("append_token", &"<redacted>")
            .field(
                "read_token",
                &self.read_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "<redacted>"),
            )
            .field("max_upload_bytes", &self.max_upload_bytes)
            .finish()
    }
}

impl ServeConfig {
    pub fn localhost(repo_root: PathBuf, append_token: String) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            repo_root,
            append_token,
            read_token: None,
            admin_token: None,
            max_upload_bytes: MAX_UPLOAD_BYTES,
        }
    }
}

/// Constant-time byte-slice equality (zero secret-dependent early return).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Reject URL-encoded traversal before routing and validate strict repository object paths.
pub fn validate_route_key(raw_path: &str) -> Result<String, &'static str> {
    let path_only = raw_path.split('?').next().unwrap_or(raw_path);
    let lower = path_only.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || path_only.contains('\\')
        || path_only.contains('\0')
        || path_only.contains("..")
        || path_only.contains("//")
    {
        return Err("traversal or encoded separator rejected");
    }
    let key = path_only.strip_prefix('/').unwrap_or(path_only);
    if key == "config" {
        return Ok(key.to_string());
    }
    let segs: Vec<&str> = key.split('/').collect();
    match segs.as_slice() {
        ["packs", shard, id] if is_lower_hex(shard, 2) && is_lower_hex(id, 64) => {
            Ok(key.to_string())
        }
        ["index", id] if is_lower_hex(id, 64) => Ok(key.to_string()),
        ["snapshots", id] if is_lower_hex(id, 64) => Ok(key.to_string()),
        ["keys", id] if is_lower_hex(id, 32) || is_lower_hex(id, 64) => Ok(key.to_string()),
        ["locks", id] if is_lower_hex(id, 32) || is_lower_hex(id, 64) => Ok(key.to_string()),
        _ => Err("route does not match strict hex repository allowlist"),
    }
}

fn is_immutable_key(key: &str) -> bool {
    key == "config"
        || key.starts_with("packs/")
        || key.starts_with("index/")
        || key.starts_with("snapshots/")
        || key.starts_with("keys/")
}

/// Render a hardened systemd unit file for `kista serve`.
pub fn render_systemd_unit(exe_path: &str, repo_root: &str, bind: &str) -> String {
    format!(
        "[Unit]\n\
         Description=kista append-only backup repository server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exe_path} serve --repo {repo_root} --bind {bind}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=true\n\
         ProtectSystem=strict\n\
         PrivateTmp=true\n\
         CapabilityBoundingSet=\n\
         AmbientCapabilities=\n\
         UMask=0077\n\
         ReadWritePaths={repo_root}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

fn authenticate(cfg: &ServeConfig, auth_hdr: Option<&str>, role_hdr: Option<&str>) -> Option<Role> {
    let token = auth_hdr?.strip_prefix("Bearer ")?.trim().as_bytes();
    let requested = role_hdr.and_then(Role::parse);

    if let Some(admin) = &cfg.admin_token {
        if constant_time_eq(token, admin.as_bytes())
            && matches!(requested, None | Some(Role::Admin))
        {
            return Some(Role::Admin);
        }
    }
    if constant_time_eq(token, cfg.append_token.as_bytes())
        && matches!(requested, None | Some(Role::Append))
    {
        return Some(Role::Append);
    }
    if let Some(read) = &cfg.read_token {
        if constant_time_eq(token, read.as_bytes()) && matches!(requested, None | Some(Role::Read))
        {
            return Some(Role::Read);
        }
    }
    None
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, cfg: Arc<ServeConfig>, backend: Arc<LocalBackend>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);

    let mut req_line = String::new();
    match reader
        .by_ref()
        .take(MAX_HEADER_LINE_BYTES as u64)
        .read_line(&mut req_line)
    {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }
    let mut parts = req_line.split_whitespace();
    let Some(method) = parts.next() else {
        write_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"bad request\n",
        );
        return;
    };
    let Some(raw_target) = parts.next() else {
        write_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"bad request\n",
        );
        return;
    };

    let mut content_len: Option<u64> = None;
    let mut transfer_encoding: Option<String> = None;
    let mut auth_hdr: Option<String> = None;
    let mut role_hdr: Option<String> = None;
    let mut range_hdr: Option<String> = None;

    for _ in 0..MAX_HEADERS {
        let mut line = String::new();
        match reader
            .by_ref()
            .take(MAX_HEADER_LINE_BYTES as u64)
            .read_line(&mut line)
        {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match kl.as_str() {
                "content-length" => {
                    let Ok(n) = val.parse::<u64>() else {
                        write_response(
                            &mut stream,
                            "400 Bad Request",
                            "text/plain",
                            b"invalid content-length\n",
                        );
                        return;
                    };
                    if let Some(prev) = content_len {
                        if prev != n {
                            write_response(
                                &mut stream,
                                "400 Bad Request",
                                "text/plain",
                                b"conflicting content-length headers\n",
                            );
                            return;
                        }
                    }
                    content_len = Some(n);
                }
                "transfer-encoding" => transfer_encoding = Some(val.to_ascii_lowercase()),
                "authorization" => auth_hdr = Some(val.to_string()),
                "x-kista-role" => role_hdr = Some(val.to_string()),
                "range" => range_hdr = Some(val.to_string()),
                _ => {}
            }
        }
    }

    if transfer_encoding.is_some() && content_len.is_some() {
        write_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"ambiguous transfer-encoding and content-length\n",
        );
        return;
    }

    if raw_target == "/healthz" && (method == "GET" || method == "HEAD") {
        let body = if method == "HEAD" {
            b"".as_slice()
        } else {
            b"ok\n".as_slice()
        };
        write_response(&mut stream, "200 OK", "text/plain", body);
        return;
    }

    let key = match validate_route_key(raw_target) {
        Ok(k) => k,
        Err(msg) => {
            write_response(&mut stream, "400 Bad Request", "text/plain", msg.as_bytes());
            return;
        }
    };

    let Some(role) = authenticate(&cfg, auth_hdr.as_deref(), role_hdr.as_deref()) else {
        write_response(
            &mut stream,
            "401 Unauthorized",
            "text/plain",
            b"unauthorized\n",
        );
        return;
    };

    match method {
        "HEAD" => match backend.len(&key) {
            Ok(sz) => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {sz}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n"
                );
            }
            Err(BackendError::NotFound(_)) => {
                write_response(&mut stream, "404 Not Found", "text/plain", b"not found\n");
            }
            Err(_) => {
                write_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    b"backend error\n",
                );
            }
        },
        "GET" => {
            let total = match backend.len(&key) {
                Ok(sz) => sz,
                Err(BackendError::NotFound(_)) => {
                    write_response(&mut stream, "404 Not Found", "text/plain", b"not found\n");
                    return;
                }
                Err(_) => {
                    write_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain",
                        b"backend error\n",
                    );
                    return;
                }
            };

            if let Some(raw_range) = range_hdr.as_deref() {
                if let Some((start, end)) = parse_byte_range(raw_range, total) {
                    let len = (end - start + 1) as usize;
                    match backend.get_range(&key, start, len) {
                        Ok(slice) => {
                            let _ = write!(
                                stream,
                                "HTTP/1.1 206 Partial Content\r\n\
                                 Content-Type: application/octet-stream\r\n\
                                 Content-Range: bytes {start}-{end}/{total}\r\n\
                                 Content-Length: {}\r\n\
                                 Accept-Ranges: bytes\r\n\
                                 Connection: close\r\n\r\n",
                                slice.len()
                            );
                            let _ = stream.write_all(&slice);
                        }
                        Err(_) => {
                            write_response(
                                &mut stream,
                                "500 Internal Server Error",
                                "text/plain",
                                b"range read error\n",
                            );
                        }
                    }
                } else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 416 Range Not Satisfiable\r\n\
                         Content-Range: bytes */{total}\r\n\
                         Content-Length: 0\r\n\
                         Connection: close\r\n\r\n"
                    );
                }
                return;
            }

            match backend.get(&key) {
                Ok(data) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\n\
                         Content-Type: application/octet-stream\r\n\
                         Content-Length: {}\r\n\
                         Accept-Ranges: bytes\r\n\
                         Connection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(&data);
                }
                Err(_) => {
                    write_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain",
                        b"read error\n",
                    );
                }
            }
        }
        "PUT" => {
            if role == Role::Read {
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"read role cannot PUT\n",
                );
                return;
            }
            if transfer_encoding.is_some() {
                write_response(
                    &mut stream,
                    "501 Not Implemented",
                    "text/plain",
                    b"chunked transfer-encoding not supported\n",
                );
                return;
            }
            let Some(content_len) = content_len else {
                write_response(
                    &mut stream,
                    "411 Length Required",
                    "text/plain",
                    b"content-length required for PUT\n",
                );
                return;
            };
            if content_len == 0 && is_immutable_key(&key) {
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    b"empty immutable object rejected\n",
                );
                return;
            }
            if content_len > cfg.max_upload_bytes {
                write_response(
                    &mut stream,
                    "413 Payload Too Large",
                    "text/plain",
                    b"upload exceeds 80 MiB cap\n",
                );
                return;
            }
            if is_immutable_key(&key) && backend.exists(&key).unwrap_or(false) {
                write_response(
                    &mut stream,
                    "409 Conflict",
                    "text/plain",
                    b"immutable object already exists\n",
                );
                return;
            }
            match stream_upload_to_backend(&mut reader, &cfg.repo_root, &key, content_len) {
                Ok(()) => write_response(&mut stream, "201 Created", "text/plain", b"created\n"),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    write_response(
                        &mut stream,
                        "409 Conflict",
                        "text/plain",
                        b"immutable object already exists\n",
                    );
                }
                Err(_) => write_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    b"upload failed\n",
                ),
            }
        }
        "DELETE" => {
            if role != Role::Admin {
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"append-only server forbids DELETE\n",
                );
                return;
            }
            match backend.delete(&key) {
                Ok(()) => write_response(&mut stream, "204 No Content", "text/plain", b""),
                Err(_) => write_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    b"delete failed\n",
                ),
            }
        }
        _ => write_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            b"method not allowed\n",
        ),
    }
}

fn parse_byte_range(hdr: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = hdr.trim().strip_prefix("bytes=")?;
    let (s_str, e_str) = spec.split_once('-')?;
    let start: u64 = s_str.trim().parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if e_str.trim().is_empty() {
        total - 1
    } else {
        e_str.trim().parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

fn stream_upload_to_backend<R: Read>(
    reader: &mut R,
    repo_root: &Path,
    key: &str,
    content_len: u64,
) -> std::io::Result<()> {
    let dest = repo_root.join(key);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".upload.{}.{seq}.tmp", std::process::id());
    let tmp_path = dest.parent().unwrap_or(repo_root).join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    let copied = std::io::copy(&mut reader.take(content_len), &mut file)?;
    if copied != content_len {
        let _ = fs::remove_file(&tmp_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated upload body",
        ));
    }
    file.sync_all()?;
    drop(file);

    if is_immutable_key(key) {
        // Atomic no-overwrite publish on POSIX: hard_link fails with EEXIST if dest already exists.
        if let Err(e) = fs::hard_link(&tmp_path, &dest) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        let _ = fs::remove_file(&tmp_path);
    } else {
        fs::rename(&tmp_path, &dest)?;
    }
    if let Some(parent) = dest.parent() {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    Ok(())
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Run the append-only HTTP server until `shutdown` becomes `true`.
pub fn run_server(cfg: ServeConfig, shutdown: Arc<AtomicBool>) -> Result<(), ServeError> {
    if cfg.append_token.is_empty() {
        return Err(ServeError::Config("append_token must not be empty".into()));
    }
    let backend = Arc::new(LocalBackend::new(cfg.repo_root.clone()));
    backend.ensure_root()?;

    let listener = TcpListener::bind(cfg.bind_addr)?;
    listener.set_nonblocking(true)?;
    let cfg = Arc::new(cfg);
    let active_conns = Arc::new(AtomicUsize::new(0));

    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    write_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "text/plain",
                        b"server busy\n",
                    );
                    continue;
                }
                let guard = ConnGuard(Arc::clone(&active_conns));
                let c = Arc::clone(&cfg);
                let b = Arc::clone(&backend);
                thread::spawn(move || {
                    let _g = guard;
                    handle_client(stream, c, b);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.write_all(req.as_bytes()).expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("read");
        resp
    }

    #[test]
    fn route_validator_blocks_traversal_and_enforces_hex() {
        let id64 = "a".repeat(64);
        assert!(validate_route_key(&format!("/packs/aa/{id64}")).is_ok());
        assert!(validate_route_key(&format!("/snapshots/{id64}")).is_ok());
        assert!(validate_route_key("/config").is_ok());

        // Traversal & encoded separators MUST be rejected before routing
        assert!(validate_route_key("/packs/aa/../bb").is_err());
        assert!(validate_route_key("/packs/%2e%2e/secret").is_err());
        assert!(validate_route_key("/packs/aa%2fbb").is_err());
        assert!(validate_route_key("/packs/AA/nothex").is_err());
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secres"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
    }

    #[test]
    fn hardened_systemd_unit_contains_sandbox_directives() {
        let unit = render_systemd_unit("/usr/local/bin/kista", "/srv/kista", "127.0.0.1:8080");
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("PrivateTmp=true"));
        assert!(unit.contains("CapabilityBoundingSet="));
        assert!(unit.contains("UMask=0077"));
    }

    #[test]
    fn append_server_enforces_401_403_409_206_416_and_413() {
        let tmp = std::env::temp_dir().join(format!("kista_serve_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let probe = TcpListener::bind("127.0.0.1:0").expect("probe");
        let addr = probe.local_addr().expect("addr");
        drop(probe);

        let mut cfg = ServeConfig::localhost(tmp.clone(), "tok-append".into());
        cfg.bind_addr = addr;
        cfg.read_token = Some("tok-read".into());
        cfg.admin_token = Some("tok-admin".into());
        cfg.max_upload_bytes = 64;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let handle = thread::spawn(move || run_server(cfg, stop_srv));

        // Wait until listener accepts
        for _ in 0..50 {
            if TcpStream::connect(addr).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        // /healthz
        let r = send_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200 OK"), "healthz: {r}");

        let pack_path = format!("/packs/ab/{}", "b".repeat(64));

        // 401 without token
        let r = send_raw(
            addr,
            &format!("GET {pack_path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        );
        assert!(r.starts_with("HTTP/1.1 401"), "expected 401: {r}");

        // 201 PUT with append token
        let body = "0123456789abcdef";
        let r = send_raw(
            addr,
            &format!(
                "PUT {pack_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\nX-Kista-Role: append\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(r.starts_with("HTTP/1.1 201"), "expected 201: {r}");

        // 409 duplicate immutable PUT
        let r = send_raw(
            addr,
            &format!(
                "PUT {pack_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(r.starts_with("HTTP/1.1 409"), "expected 409: {r}");

        // 403 DELETE with append token
        let r = send_raw(
            addr,
            &format!(
                "DELETE {pack_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 403"), "expected 403: {r}");

        // 206 Partial Content Range read
        let r = send_raw(
            addr,
            &format!(
                "GET {pack_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-read\r\nRange: bytes=4-7\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 206"), "expected 206: {r}");
        assert!(r.ends_with("4567"), "range body: {r}");

        // 416 Range Not Satisfiable
        let r = send_raw(
            addr,
            &format!(
                "GET {pack_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-read\r\nRange: bytes=999-1000\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 416"), "expected 416: {r}");

        // 413 Payload Too Large (>64B test cap)
        let big_path = format!("/packs/cd/{}", "c".repeat(64));
        let r = send_raw(
            addr,
            &format!(
                "PUT {big_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\nContent-Length: 999\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 413"), "expected 413: {r}");

        // 204 DELETE with admin token
        let r = send_raw(
            addr,
            &format!(
                "DELETE {pack_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-admin\r\nX-Kista-Role: admin\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 204"), "expected 204: {r}");

        // Batch 1: reject missing Content-Length (411), chunked (501), and ambiguous CL+TE (400)
        let bad_path = format!("/packs/ef/{}", "e".repeat(64));
        let r = send_raw(
            addr,
            &format!(
                "PUT {bad_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 411"), "expected 411: {r}");
        let r = send_raw(
            addr,
            &format!(
                "PUT {bad_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 501"), "expected 501: {r}");
        let r = send_raw(
            addr,
            &format!(
                "PUT {bad_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-append\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\ntest"
            ),
        );
        assert!(r.starts_with("HTTP/1.1 400"), "expected 400: {r}");
        assert!(!tmp.join(bad_path.trim_start_matches('/')).exists());

        stop.store(true, Ordering::Release);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&tmp);
    }
}
