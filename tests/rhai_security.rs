use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use agent_sandbox::{
    Capability, EngineKind, EnvPair, ExecStatus, ExecuteRequest, Policy, Sandbox, SandboxError,
    SourceEncoding,
};
use serde_json::json;

fn sandbox() -> Sandbox {
    Sandbox::with_jail(None).expect("sandbox")
}

fn run(source: &str, policy: Policy, input: serde_json::Value) -> agent_sandbox::ExecuteResponse {
    sandbox()
        .execute(ExecuteRequest {
            engine: EngineKind::Rhai,
            source: source.to_string(),
            encoding: SourceEncoding::Text,
            entry: None,
            input,
            wasm_args: Vec::new(),
            stdin: None,
            env: Vec::new(),
            policy,
            request_id: None,
        })
        .expect("request accepted")
}

fn tight() -> Policy {
    let mut policy = Policy::default();
    policy.capabilities.clear();
    policy.timeout_ms = 2_000;
    policy
}

#[test]
fn evaluates_integer_expression() {
    let response = run("40 + 2", tight(), json!(null));
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_eq!(response.value, json!(42));
}

#[test]
fn filters_rows_from_input() {
    let source = r#"
        let rows = input;
        let kept = [];
        for row in rows {
            if row.score > 10 {
                kept.push(row);
            }
        }
        kept
    "#;
    let response = run(
        source,
        tight(),
        json!([{"name": "a", "score": 3}, {"name": "b", "score": 12}]),
    );
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_eq!(response.value, json!([{"name": "b", "score": 12}]));
}

#[test]
fn fuel_stops_an_infinite_loop() {
    let mut policy = tight();
    policy.fuel = 2_000;
    policy.timeout_ms = 5_000;
    let response = run("let x = 0; loop { x += 1; }", policy, json!(null));
    assert_eq!(
        response.status,
        ExecStatus::FuelExhausted,
        "{:?}",
        response.error
    );
}

#[test]
fn wall_clock_stops_a_loop_before_the_fuel_ceiling() {
    let mut policy = tight();
    policy.fuel = 50_000_000;
    policy.timeout_ms = 200;
    let response = run("let x = 0; loop { x += 1; }", policy, json!(null));
    assert_eq!(
        response.status,
        ExecStatus::TimedOut,
        "{:?}",
        response.error
    );
    assert!(response.telemetry.timed_out);
}

#[test]
fn eval_is_disabled() {
    let response = run(r#"eval("1 + 1")"#, tight(), json!(null));
    assert_ne!(response.status, ExecStatus::Ok);
    assert_ne!(response.value, json!(2));
}

#[test]
fn fractional_json_numbers_are_rejected() {
    let response = run("input", tight(), json!(1.5));
    assert_eq!(
        response.status,
        ExecStatus::Rejected,
        "{:?}",
        response.error
    );
}

#[test]
fn filesystem_read_is_denied_without_capability() {
    let response = run(r#"read_text("/etc/passwd")"#, tight(), json!(null));
    assert_eq!(response.status, ExecStatus::Denied, "{:?}", response.error);
    assert!(
        response
            .audit
            .iter()
            .any(|event| event.outcome == agent_sandbox::AuditOutcome::Denied)
    );
}

#[test]
fn filesystem_read_stays_inside_the_root() {
    let dir = temp_dir("read");
    std::fs::write(dir.join("note.txt"), "hello").unwrap();
    let outside = dir
        .parent()
        .unwrap()
        .join(format!("secret-{}", std::process::id()));
    std::fs::write(&outside, "classified").unwrap();

    let mut policy = tight();
    policy.capabilities.push(Capability::FsRead);
    policy.fs_read_roots.push(dir.to_string_lossy().to_string());

    let ok = run(r#"read_text("note.txt")"#, policy.clone(), json!(null));
    assert_eq!(ok.status, ExecStatus::Ok, "{:?}", ok.error);
    assert_eq!(ok.value, json!("hello"));

    let escape = run(r#"read_text("../secret")"#, policy.clone(), json!(null));
    assert_eq!(escape.status, ExecStatus::Denied, "{:?}", escape.error);

    let absolute = dir.join("note.txt");
    let linked = dir.join("alias");
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    let via_link = run(r#"read_text("alias")"#, policy, json!(null));
    assert_eq!(via_link.status, ExecStatus::Denied, "{:?}", via_link.error);
    let _ = absolute;
    let _ = std::fs::remove_file(&outside);
}

#[test]
fn filesystem_write_requires_capability_and_rejects_escape() {
    let dir = temp_dir("write");
    let mut denied = tight();
    denied
        .fs_write_roots
        .push(dir.to_string_lossy().to_string());
    let blocked = run(r#"write_text("out.txt", "x")"#, denied, json!(null));
    assert_eq!(blocked.status, ExecStatus::Denied, "{:?}", blocked.error);
    assert!(!dir.join("out.txt").exists());

    let mut policy = tight();
    policy.capabilities.push(Capability::FsWrite);
    policy
        .fs_write_roots
        .push(dir.to_string_lossy().to_string());
    let ok = run(
        r#"write_text("out.txt", "kept")"#,
        policy.clone(),
        json!(null),
    );
    assert_eq!(ok.status, ExecStatus::Ok, "{:?}", ok.error);
    assert_eq!(
        std::fs::read_to_string(dir.join("out.txt")).unwrap(),
        "kept"
    );

    let escape = run(r#"write_text("../escaped.txt", "no")"#, policy, json!(null));
    assert_eq!(escape.status, ExecStatus::Denied, "{:?}", escape.error);
}

#[test]
fn env_and_clock_are_capability_gated() {
    let missing = run(r#"env("TOKEN")"#, tight(), json!(null));
    assert_eq!(missing.status, ExecStatus::Denied, "{:?}", missing.error);
    let no_clock = run("now_ms()", tight(), json!(null));
    assert_eq!(no_clock.status, ExecStatus::Denied, "{:?}", no_clock.error);

    let mut policy = tight();
    policy.capabilities.push(Capability::Env);
    policy.env_allow.push("TOKEN".to_string());
    let mut request_policy = policy;
    let response = sandbox()
        .execute(ExecuteRequest {
            engine: EngineKind::Rhai,
            source: r#"env("TOKEN")"#.to_string(),
            encoding: SourceEncoding::Text,
            entry: None,
            input: json!(null),
            wasm_args: Vec::new(),
            stdin: None,
            env: vec![EnvPair {
                key: "TOKEN".to_string(),
                value: "from-request".to_string(),
            }],
            policy: request_policy.clone(),
            request_id: None,
        })
        .unwrap();
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_eq!(response.value, json!("from-request"));

    request_policy.env_allow.clear();
    let hidden = sandbox()
        .execute(ExecuteRequest {
            engine: EngineKind::Rhai,
            source: r#"env("TOKEN")"#.to_string(),
            encoding: SourceEncoding::Text,
            entry: None,
            input: json!(null),
            wasm_args: Vec::new(),
            stdin: None,
            env: vec![EnvPair {
                key: "TOKEN".to_string(),
                value: "from-request".to_string(),
            }],
            policy: request_policy,
            request_id: None,
        })
        .unwrap();
    assert_eq!(hidden.status, ExecStatus::Denied, "{:?}", hidden.error);
}

#[test]
fn string_growth_is_capped() {
    let mut policy = tight();
    policy.max_string_bytes = 64;
    policy.fuel = 100_000;
    let response = run(
        r#"
            let s = "";
            loop { s += "0123456789abcdef"; }
        "#,
        policy,
        json!(null),
    );
    assert_ne!(response.status, ExecStatus::Ok, "string growth must stop");
}

#[test]
fn http_get_blocks_loopback_unless_private_access_is_granted() {
    let port = spawn_http_fixture();
    let url = format!(r#"http_get("http://127.0.0.1:{port}/item")"#);

    let mut listed = tight();
    listed.capabilities.push(Capability::Net);
    listed.allowed_hosts.push(format!("127.0.0.1:{port}"));
    let blocked = run(&url, listed.clone(), json!(null));
    assert_eq!(blocked.status, ExecStatus::Denied, "{:?}", blocked.error);

    listed.allow_private_network = true;
    let allowed = run(&url, listed, json!(null));
    assert_eq!(allowed.status, ExecStatus::Ok, "{:?}", allowed.error);
    assert_eq!(allowed.value, json!("ok"));
}

#[test]
fn hard_fuel_ceiling_is_rejected() {
    let mut policy = tight();
    policy.fuel = u64::MAX;
    let err = sandbox()
        .execute(ExecuteRequest {
            engine: EngineKind::Rhai,
            source: "1".to_string(),
            encoding: SourceEncoding::Text,
            entry: None,
            input: json!(null),
            wasm_args: Vec::new(),
            stdin: None,
            env: Vec::new(),
            policy,
            request_id: None,
        })
        .unwrap_err();
    assert!(matches!(err, SandboxError::Invalid(_)));
}

#[test]
fn root_filesystem_is_refused() {
    let mut policy = tight();
    policy.capabilities.push(Capability::FsRead);
    policy.fs_read_roots.push("/".to_string());
    let err = sandbox()
        .execute(ExecuteRequest {
            engine: EngineKind::Rhai,
            source: "1".to_string(),
            encoding: SourceEncoding::Text,
            entry: None,
            input: json!(null),
            wasm_args: Vec::new(),
            stdin: None,
            env: Vec::new(),
            policy,
            request_id: None,
        })
        .unwrap_err();
    assert!(matches!(err, SandboxError::Invalid(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_api_executes_rhai() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sandbox = sandbox();
    tokio::spawn(async move {
        let err = agent_sandbox::serve_listener(sandbox, listener).await;
        panic!("server stopped: {err:?}");
    });

    let health = tokio::time::timeout(Duration::from_secs(2), async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    })
    .await
    .expect("health request timed out");
    assert!(
        health.contains("\"status\":\"ok\""),
        "health body was {health:?}"
    );

    let response = agent_sandbox::execute_remote(
        &format!("http://{addr}"),
        &ExecuteRequest {
            engine: EngineKind::Rhai,
            source: "input + 1".to_string(),
            encoding: SourceEncoding::Text,
            entry: None,
            input: json!(41),
            wasm_args: Vec::new(),
            stdin: None,
            env: Vec::new(),
            policy: tight(),
            request_id: Some("api".to_string()),
        },
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(response.status, ExecStatus::Ok, "{:?}", response.error);
    assert_eq!(response.value, json!(42));
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "agent-sandbox-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn spawn_http_fixture() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf);
        let _ = socket
            .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    port
}
