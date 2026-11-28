use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::error::SandboxError;
use crate::types::{ExecuteRequest, ExecuteResponse};

/// Posts a request to a running `agent-sandbox` HTTP service.
pub fn execute_remote(
    base_url: &str,
    request: &ExecuteRequest,
    timeout: Duration,
) -> Result<ExecuteResponse, SandboxError> {
    let target = parse_base(base_url)?;
    let body = serde_json::to_vec(request)
        .map_err(|err| SandboxError::Invalid(format!("encode request: {err}")))?;
    let mut stream = TcpStream::connect_timeout(&target.addr, timeout)
        .map_err(|err| SandboxError::Internal(format!("connect {}: {err}", target.authority)))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| SandboxError::Internal(err.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| SandboxError::Internal(err.to_string()))?;
    let header = format!(
        "POST /v1/execute HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        target.authority,
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .map_err(|err| SandboxError::Internal(format!("write request: {err}")))?;

    let (status, payload) = read_http_message(&mut stream)?;
    if status != 200 {
        return Err(SandboxError::Invalid(format!(
            "sandbox returned HTTP {status}: {}",
            payload.trim()
        )));
    }
    serde_json::from_str(payload.trim())
        .map_err(|err| SandboxError::Internal(format!("decode response: {err}; body: {payload}")))
}

/// Reads one HTTP response. Stops at Content-Length so a keep-alive socket cannot stall the caller.
fn read_http_message(stream: &mut TcpStream) -> Result<(u16, String), SandboxError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() > 1024 * 1024 {
            return Err(SandboxError::Internal(
                "HTTP headers are too large".to_string(),
            ));
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|err| SandboxError::Internal(format!("read response: {err}")))?;
        if n == 0 {
            return Err(SandboxError::Internal(
                "HTTP response was truncated".to_string(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    if let Some(length) = content_length(&head) {
        while body.len() < length {
            let n = stream
                .read(&mut tmp)
                .map_err(|err| SandboxError::Internal(format!("read body: {err}")))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(length);
    }
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn content_length(headers: &str) -> Option<usize> {
    headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse().ok()
        } else {
            None
        }
    })
}

struct Target {
    authority: String,
    addr: std::net::SocketAddr,
}

fn parse_base(base_url: &str) -> Result<Target, SandboxError> {
    let rest = base_url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .ok_or_else(|| {
            SandboxError::Invalid("remote sandbox URL must start with http://".to_string())
        })?;
    if rest.contains('/') {
        return Err(SandboxError::Invalid(
            "remote sandbox URL must be an origin, for example http://127.0.0.1:8080".to_string(),
        ));
    }
    let (host, port) = if let Some((host, port)) = rest.rsplit_once(':') {
        let port: u16 = port
            .parse()
            .map_err(|_| SandboxError::Invalid("invalid port".to_string()))?;
        (host.to_string(), port)
    } else {
        (rest.to_string(), 80)
    };
    let addr = (host.as_str(), port)
        .to_socket_addrs_first()
        .map_err(|err| SandboxError::Internal(format!("resolve {host}: {err}")))?;
    Ok(Target {
        authority: format!("{host}:{port}"),
        addr,
    })
}

trait ResolveFirst {
    fn to_socket_addrs_first(&self) -> std::io::Result<std::net::SocketAddr>;
}

impl ResolveFirst for (&str, u16) {
    fn to_socket_addrs_first(&self) -> std::io::Result<std::net::SocketAddr> {
        use std::net::ToSocketAddrs;
        self.to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address"))
    }
}
