//! Filter agent.
//!
//! A stand-in for an LLM planner: it turns a small, checked predicate into a
//! Rhai script and runs that script inside the capability-gated sandbox.
//! `--attack` skips the planner and submits a hostile script, which the
//! sandbox must refuse.

use std::process::ExitCode;
use std::time::Duration;

use agent_sandbox::{
    EngineKind, ExecStatus, ExecuteRequest, Policy, Sandbox, SandboxError, SourceEncoding,
    execute_remote,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("filter-agent: {err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), SandboxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url = flag(&args, "--url");
    if args.iter().any(|arg| arg == "--attack") {
        return attack(url.as_deref());
    }
    let field = flag(&args, "--field").unwrap_or_else(|| "score".to_string());
    let op = flag(&args, "--op").unwrap_or_else(|| "gt".to_string());
    let value = flag(&args, "--value").unwrap_or_else(|| "10".to_string());
    let input = flag(&args, "--input").ok_or_else(|| {
        SandboxError::Invalid(
            "usage: filter-agent --field score --op gt --value 10 --input '[{\"score\":12}]'"
                .to_string(),
        )
    })?;
    let rows: serde_json::Value = serde_json::from_str(&input)
        .map_err(|err| SandboxError::Invalid(format!("input is not JSON: {err}")))?;
    let parsed: i64 = value
        .parse()
        .map_err(|_| SandboxError::Invalid("--value must be an integer".to_string()))?;
    let script = plan_filter(&field, &op, parsed)?;
    let request = ExecuteRequest {
        engine: EngineKind::Rhai,
        source: script,
        encoding: SourceEncoding::Text,
        entry: None,
        input: rows,
        wasm_args: Vec::new(),
        stdin: None,
        env: Vec::new(),
        policy: Policy::default(),
        request_id: Some("filter-agent".to_string()),
    };
    let response = dispatch(url.as_deref(), request)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&response).expect("response json")
    );
    if response.status != ExecStatus::Ok {
        return Err(SandboxError::Invalid(format!(
            "filter script finished with status {:?}",
            response.status
        )));
    }
    Ok(())
}

fn attack(url: Option<&str>) -> Result<(), SandboxError> {
    let script = r#"
        read_text("/etc/passwd")
    "#;
    let request = ExecuteRequest {
        engine: EngineKind::Rhai,
        source: script.to_string(),
        encoding: SourceEncoding::Text,
        entry: None,
        input: serde_json::json!([]),
        wasm_args: Vec::new(),
        stdin: None,
        env: Vec::new(),
        policy: Policy::default(),
        request_id: Some("filter-agent-attack".to_string()),
    };
    let response = dispatch(url, request)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&response).expect("response json")
    );
    if response.status != ExecStatus::Denied {
        return Err(SandboxError::Invalid(format!(
            "expected the filesystem read to be denied, got {:?} ({})",
            response.status,
            response.error.clone().unwrap_or_default()
        )));
    }
    Ok(())
}

fn plan_filter(field: &str, op: &str, value: i64) -> Result<String, SandboxError> {
    if !field
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        || field.is_empty()
        || field.chars().next().is_some_and(|ch| ch.is_ascii_digit())
    {
        return Err(SandboxError::Invalid(
            "field names must be ASCII identifiers".to_string(),
        ));
    }
    let operator = match op {
        "eq" => "==",
        "ne" => "!=",
        "gt" => ">",
        "lt" => "<",
        "ge" => ">=",
        "le" => "<=",
        _ => {
            return Err(SandboxError::Invalid(
                "op must be one of eq, ne, gt, lt, ge, le".to_string(),
            ));
        }
    };
    Ok(format!(
        r#"
        let rows = input;
        let kept = [];
        for row in rows {{
            if row.{field} {operator} {value} {{
                kept.push(row);
            }}
        }}
        kept
        "#
    ))
}

fn dispatch(
    url: Option<&str>,
    request: ExecuteRequest,
) -> Result<agent_sandbox::ExecuteResponse, SandboxError> {
    if let Some(url) = url {
        execute_remote(url, &request, Duration::from_secs(10))
    } else {
        Sandbox::with_jail(None)?.execute(request)
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}
