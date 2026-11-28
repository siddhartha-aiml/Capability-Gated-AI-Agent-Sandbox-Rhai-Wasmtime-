use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::PolicyDenied;
use crate::types::{AuditEvent, AuditOutcome, Capability, EnvPair, Policy};

const MAX_HOST_ARG: usize = 64 * 1024;

/// Capability checks, filesystem jail, and the audit log shared by both engines.
pub struct HostBridge {
    policy: Policy,
    env: Vec<EnvPair>,
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    audit: Vec<AuditEvent>,
}

impl HostBridge {
    pub fn prepare(
        policy: &Policy,
        env: &[EnvPair],
        jail: Option<&Path>,
    ) -> Result<Self, crate::error::SandboxError> {
        let read_roots = canonicalize_roots(&policy.fs_read_roots, jail)?;
        let write_roots = canonicalize_roots(&policy.fs_write_roots, jail)?;
        Ok(Self {
            policy: policy.clone(),
            env: env.to_vec(),
            read_roots,
            write_roots,
            audit: Vec::new(),
        })
    }

    pub fn audit_mut(&mut self) -> &mut Vec<AuditEvent> {
        &mut self.audit
    }

    pub fn into_audit(self) -> Vec<AuditEvent> {
        self.audit
    }

    pub fn read_roots(&self) -> &[PathBuf] {
        &self.read_roots
    }

    pub fn write_roots(&self) -> &[PathBuf] {
        &self.write_roots
    }

    pub fn log(&mut self, message: &str) -> Result<(), PolicyDenied> {
        let detail = truncate(message, 200);
        self.gate(Capability::Log, "log", &detail)?;
        self.record("log", AuditOutcome::Allowed, &detail);
        Ok(())
    }

    pub fn now_ms(&mut self) -> Result<i64, PolicyDenied> {
        self.gate(Capability::Clock, "now_ms", "wall clock")?;
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.record("now_ms", AuditOutcome::Allowed, "wall clock");
        Ok(ms)
    }

    pub fn random_u64(&mut self) -> Result<u64, PolicyDenied> {
        self.gate(Capability::Random, "random_u64", "os entropy")?;
        let mut bytes = [0u8; 8];
        let mut file = match fs::File::open("/dev/urandom") {
            Ok(file) => file,
            Err(err) => return self.deny("random_u64", &err.to_string()),
        };
        if let Err(err) = file.read_exact(&mut bytes) {
            return self.deny("random_u64", &err.to_string());
        }
        self.record("random_u64", AuditOutcome::Allowed, "os entropy");
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn env_get(&mut self, key: &str) -> Result<String, PolicyDenied> {
        self.gate(Capability::Env, "env", key)?;
        if !self.policy.env_allow.iter().any(|allowed| allowed == key) {
            return self.deny("env", &format!("key {key} is not allowlisted"));
        }
        let value = self
            .env
            .iter()
            .find(|pair| pair.key == key)
            .map(|pair| pair.value.clone());
        match value {
            Some(value) => {
                self.record("env", AuditOutcome::Allowed, key);
                Ok(value)
            }
            None => self.deny("env", &format!("key {key} was not provided")),
        }
    }

    pub fn read_text(&mut self, path: &str) -> Result<String, PolicyDenied> {
        self.gate(Capability::FsRead, "read_text", path)?;
        if self.read_roots.is_empty() {
            return self.deny("read_text", "no read roots are granted");
        }
        let roots = self.read_roots.clone();
        let full = self.resolve(&roots, path, false)?;
        let mut file = open_nofollow(&full, false).map_err(|err| {
            self.record("read_text", AuditOutcome::Denied, &err);
            PolicyDenied(err)
        })?;
        let cap = self.policy.max_output_bytes as usize;
        let mut buf = vec![0u8; cap + 1];
        let n = file.read(&mut buf).map_err(|err| {
            let message = err.to_string();
            self.record("read_text", AuditOutcome::Denied, &message);
            PolicyDenied(message)
        })?;
        if n > cap {
            return self.deny("read_text", "file exceeds max_output_bytes");
        }
        buf.truncate(n);
        let text = String::from_utf8(buf).map_err(|_| {
            self.record("read_text", AuditOutcome::Denied, "file is not utf-8");
            PolicyDenied("file is not utf-8".to_string())
        })?;
        self.record(
            "read_text",
            AuditOutcome::Allowed,
            &format!("{} ({} bytes)", full.display(), text.len()),
        );
        Ok(text)
    }

    pub fn write_text(&mut self, path: &str, data: &str) -> Result<(), PolicyDenied> {
        self.gate(Capability::FsWrite, "write_text", path)?;
        if data.len() > self.policy.max_output_bytes as usize {
            return self.deny("write_text", "payload exceeds max_output_bytes");
        }
        if self.write_roots.is_empty() {
            return self.deny("write_text", "no write roots are granted");
        }
        let roots = self.write_roots.clone();
        let full = self.resolve(&roots, path, true)?;
        let mut file = open_nofollow(&full, true).map_err(|err| {
            self.record("write_text", AuditOutcome::Denied, &err);
            PolicyDenied(err)
        })?;
        file.write_all(data.as_bytes()).map_err(|err| {
            let message = err.to_string();
            self.record("write_text", AuditOutcome::Denied, &message);
            PolicyDenied(message)
        })?;
        self.record(
            "write_text",
            AuditOutcome::Allowed,
            &format!("{} ({} bytes)", full.display(), data.len()),
        );
        Ok(())
    }

    pub fn http_get(&mut self, url: &str) -> Result<String, PolicyDenied> {
        let preview = truncate(url, 200);
        self.gate(Capability::Net, "http_get", &preview)?;
        let target = parse_http_url(url).map_err(|err| {
            self.record("http_get", AuditOutcome::Denied, &err);
            PolicyDenied(err)
        })?;
        if !host_allowed(&self.policy.allowed_hosts, &target.host, target.port) {
            return self.deny(
                "http_get",
                &format!("{}:{} is not an allowed host", target.host, target.port),
            );
        }
        let addr = resolve_public(&target.host, target.port, self.policy.allow_private_network)
            .map_err(|err| {
                self.record("http_get", AuditOutcome::Denied, &err);
                PolicyDenied(err)
            })?;
        let body =
            http_get_once(&target, addr, self.policy.max_output_bytes as usize).map_err(|err| {
                self.record("http_get", AuditOutcome::Denied, &err);
                PolicyDenied(err)
            })?;
        self.record(
            "http_get",
            AuditOutcome::Allowed,
            &format!("{}:{} {} bytes", target.host, target.port, body.len()),
        );
        Ok(body)
    }

    fn gate(
        &mut self,
        capability: Capability,
        function: &str,
        detail: &str,
    ) -> Result<(), PolicyDenied> {
        if self.policy.allows(capability) {
            Ok(())
        } else {
            self.deny(
                function,
                &format!("{function} requires {capability:?} ({detail})"),
            )
        }
    }

    fn deny<T>(&mut self, function: &str, detail: &str) -> Result<T, PolicyDenied> {
        self.record(function, AuditOutcome::Denied, detail);
        Err(PolicyDenied(detail.to_string()))
    }

    fn record(&mut self, function: &str, outcome: AuditOutcome, detail: &str) {
        self.audit.push(AuditEvent {
            ts_ms: unix_ms(),
            function: function.to_string(),
            outcome,
            detail: truncate(detail, 240),
        });
    }

    fn resolve(
        &mut self,
        roots: &[PathBuf],
        user_path: &str,
        writing: bool,
    ) -> Result<PathBuf, PolicyDenied> {
        if user_path.len() > 4096 || user_path.contains('\0') {
            return self.deny("fs", "path is empty, too long, or contains NUL");
        }
        for root in roots {
            if let Ok(found) = resolve_under(root, user_path, writing) {
                return Ok(found);
            }
        }
        self.deny("fs", "path is outside the granted roots")
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn canonicalize_roots(
    roots: &[String],
    jail: Option<&Path>,
) -> Result<Vec<PathBuf>, crate::error::SandboxError> {
    let mut out = Vec::with_capacity(roots.len());
    for root in roots {
        let path = Path::new(root);
        let canon = fs::canonicalize(path).map_err(|err| {
            crate::error::SandboxError::Invalid(format!("filesystem root {root}: {err}"))
        })?;
        if !canon.is_dir() {
            return Err(crate::error::SandboxError::Invalid(format!(
                "filesystem root {} is not a directory",
                canon.display()
            )));
        }
        if canon == Path::new("/") {
            return Err(crate::error::SandboxError::Invalid(
                "filesystem root `/` is refused".to_string(),
            ));
        }
        if let Some(jail) = jail {
            if !canon.starts_with(jail) {
                return Err(crate::error::SandboxError::Invalid(format!(
                    "filesystem root {} is outside the sandbox jail {}",
                    canon.display(),
                    jail.display()
                )));
            }
        }
        if !out.iter().any(|existing: &PathBuf| existing == &canon) {
            out.push(canon);
        }
    }
    Ok(out)
}

fn resolve_under(root: &Path, user_path: &str, writing: bool) -> Result<PathBuf, String> {
    let rel = relative_to_root(root, user_path)?;
    let components: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err("path components '.' and '..' are not allowed".to_string()),
        })
        .collect::<Result<_, _>>()?;
    if components.is_empty() {
        return Err("path names a root, not a file".to_string());
    }

    let mut current = root.to_path_buf();
    for (index, name) in components.iter().enumerate() {
        let next = current.join(name);
        let last = index + 1 == components.len();
        match fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("symlinks are not allowed".to_string());
                }
                if last {
                    if writing && meta.is_dir() {
                        return Err("refusing to write a directory".to_string());
                    }
                    if !writing && !meta.is_file() {
                        return Err("path is not a file".to_string());
                    }
                } else if !meta.is_dir() {
                    return Err("not a directory".to_string());
                }
                current = next;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && last && writing => {
                current = next;
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(current)
}

fn relative_to_root(root: &Path, user_path: &str) -> Result<PathBuf, String> {
    let user = Path::new(user_path);
    let rel = if user.is_absolute() {
        user.strip_prefix(root)
            .map_err(|_| "path is outside a granted root".to_string())?
            .to_path_buf()
    } else {
        user.to_path_buf()
    };
    for component in rel.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err("path components '.' and '..' are not allowed".to_string());
        }
    }
    Ok(rel)
}

fn open_nofollow(path: &Path, write: bool) -> Result<fs::File, String> {
    let mut options = OpenOptions::new();
    if write {
        options.write(true).create(true).truncate(true);
    } else {
        options.read(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux O_NOFOLLOW. The walk already refuses symlinks; this closes the
        // window where the final component is replaced by a symlink.
        options.custom_flags(0x20000);
    }
    options.open(path).map_err(|err| err.to_string())
}

struct HttpTarget {
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(raw: &str) -> Result<HttpTarget, String> {
    if raw.len() > MAX_HOST_ARG {
        return Err("url is too long".to_string());
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return Err("only http:// URLs are supported".to_string());
    };
    if rest.contains('@') || rest.contains('\\') || rest.contains('#') {
        return Err("userinfo, fragments, and backslashes are not allowed".to_string());
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || path.contains("://") {
        return Err("malformed url".to_string());
    }
    let (host, port) = split_host_port(authority)?;
    if host.is_empty() || host.len() > 253 {
        return Err("invalid host".to_string());
    }
    Ok(HttpTarget { host, port, path })
}

fn split_host_port(authority: &str) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or_else(|| "malformed ipv6 host".to_string())?;
        let port = if let Some(port) = tail.strip_prefix(':') {
            parse_port(port)?
        } else if tail.is_empty() {
            80
        } else {
            return Err("malformed ipv6 host".to_string());
        };
        return Ok((addr.to_string(), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("malformed host".to_string());
        }
        return Ok((host.to_string(), parse_port(port)?));
    }
    Ok((authority.to_string(), 80))
}

fn parse_port(text: &str) -> Result<u16, String> {
    let port: u16 = text.parse().map_err(|_| "invalid port".to_string())?;
    if port == 0 {
        return Err("port 0 is not allowed".to_string());
    }
    Ok(port)
}

fn host_allowed(allowed: &[String], host: &str, port: u16) -> bool {
    let host_port = format!("{host}:{port}");
    allowed
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(host) || entry.eq_ignore_ascii_case(&host_port))
}

fn resolve_public(host: &str, port: u16, allow_private: bool) -> Result<SocketAddr, String> {
    let mut last_block = String::from("host did not resolve");
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("dns failed: {err}"))?;
    for addr in addrs {
        if ip_blocked(addr.ip(), allow_private) {
            last_block = format!("{} is a blocked address", addr.ip());
            continue;
        }
        return Ok(addr);
    }
    Err(last_block)
}

fn ip_blocked(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if octets[0] == 0 || v4.is_broadcast() || v4.is_link_local() || v4.is_multicast() {
                return true;
            }
            if v4.is_documentation() || v4.is_unspecified() {
                return true;
            }
            // Carrier-grade NAT, 100.64.0.0/10.
            if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
                return true;
            }
            if !allow_private && (v4.is_private() || v4.is_loopback()) {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return ip_blocked(IpAddr::V4(mapped), allow_private);
            }
            let first = v6.segments()[0];
            // fe80::/10 and fc00::/7.
            if (first & 0xffc0) == 0xfe80
                || (first & 0xfe00) == 0xfc00
                || v6.is_unspecified()
                || v6.is_multicast()
            {
                return true;
            }
            if !allow_private && v6.is_loopback() {
                return true;
            }
            false
        }
    }
}

fn http_get_once(
    target: &HttpTarget,
    addr: SocketAddr,
    max_bytes: usize,
) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|err| format!("connect failed: {err}"))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(800)))
        .map_err(|err| err.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_millis(800)))
        .map_err(|err| err.to_string())?;
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: agent-sandbox\r\nAccept: text/plain, application/json\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("write failed: {err}"))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        if raw.len() > max_bytes.saturating_add(4096) {
            return Err("response exceeds max_output_bytes".to_string());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(err) => return Err(format!("read failed: {err}")),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "response has no header terminator".to_string())?;
    let status = head
        .lines()
        .next()
        .ok_or_else(|| "response has no status line".to_string())?;
    let code = status
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "response status is malformed".to_string())?;
    if !code.starts_with('2') {
        return Err(format!("upstream returned {code}"));
    }
    if body.len() > max_bytes {
        return Err("response body exceeds max_output_bytes".to_string());
    }
    Ok(body.to_string())
}
