use std::sync::{Once, OnceLock};
use std::time::{Duration, Instant};

use wasmtime::{Caller, Engine, Linker, Module, Store, Val, ValType};
use wasmtime::{Memory, ResourceLimiter};
use wasmtime_wasi::p1::WasiP1Ctx;
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{Deterministic, FsPerms, HostMonotonicClock, HostWallClock, WasiCtxBuilder};

use crate::engines::{EngineResources, SandboxEngine};
use crate::error::{PolicyDenied, SandboxError};
use crate::host_bridge::{HostBridge, truncate};
use crate::types::{
    Capability, EngineKind, ExecStatus, ExecuteRequest, ExecuteResponse, SourceEncoding, Telemetry,
};
use serde_json::Value;

pub struct WasmEngine;

const EPOCH_TICK: Duration = Duration::from_millis(10);

pub fn shared_engine() -> Result<&'static Engine, SandboxError> {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    if let Some(engine) = ENGINE.get() {
        return Ok(engine);
    }
    let mut config = wasmtime::Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.cranelift_nan_canonicalization(true);
    config.max_wasm_stack(256 * 1024);
    config.wasm_threads(false);
    config.wasm_relaxed_simd(false);
    config.wasm_memory64(false);
    config.wasm_tail_call(false);
    config.parallel_compilation(false);
    let built = Engine::new(&config).map_err(|err| SandboxError::Internal(err.to_string()))?;
    let engine = ENGINE.get_or_init(|| built);
    static TICK: Once = Once::new();
    TICK.call_once(|| {
        let engine = engine.clone();
        let _ = std::thread::Builder::new()
            .name("wasm-epoch".to_string())
            .spawn(move || {
                loop {
                    std::thread::sleep(EPOCH_TICK);
                    engine.increment_epoch();
                }
            });
    });
    Ok(engine)
}

struct MemLimits {
    memory_bytes: usize,
    peak: usize,
}

impl ResourceLimiter for MemLimits {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.memory_bytes {
            return Ok(false);
        }
        self.peak = self.peak.max(desired);
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        const MAX_TABLE: usize = 1_024;
        Ok(desired <= MAX_TABLE)
    }

    fn instances(&self) -> usize {
        1
    }

    fn memories(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        2
    }
}

struct WasmState {
    wasi: WasiP1Ctx,
    limits: MemLimits,
    bridge: HostBridge,
    stdout: MemoryOutputPipe,
    stderr: MemoryOutputPipe,
}

struct FrozenWall;

impl HostWallClock for FrozenWall {
    fn resolution(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

struct FrozenMono;

impl HostMonotonicClock for FrozenMono {
    fn resolution(&self) -> u64 {
        1_000_000_000
    }
    fn now(&self) -> u64 {
        0
    }
}

impl SandboxEngine for WasmEngine {
    fn run(
        &self,
        request: &ExecuteRequest,
        bridge: HostBridge,
        resources: &EngineResources<'_>,
    ) -> ExecuteResponse {
        let started = Instant::now();
        match run_module(request, bridge, resources, started) {
            Ok(response) => response,
            Err(err) => rejected(request, started, err.to_string()),
        }
    }
}

fn run_module(
    request: &ExecuteRequest,
    bridge: HostBridge,
    resources: &EngineResources<'_>,
    started: Instant,
) -> Result<ExecuteResponse, SandboxError> {
    let bytes = decode_source(request)?;
    let module = match Module::new(resources.wasm_engine, &bytes) {
        Ok(module) => module,
        Err(err) => {
            return Ok(rejected(
                request,
                started,
                truncate(&err.to_string(), 2_000),
            ));
        }
    };

    let cap = request.policy.max_output_bytes as usize;
    let stdout = MemoryOutputPipe::new(cap);
    let stderr = MemoryOutputPipe::new(cap);
    let stdin = MemoryInputPipe::new(request.stdin.clone().unwrap_or_default().into_bytes());

    let mut builder = WasiCtxBuilder::new();
    builder
        .stdin(stdin)
        .stdout(stdout.clone())
        .stderr(stderr.clone())
        .args(&["guest"])
        .allow_tcp(false)
        .allow_udp(false)
        .allow_ip_name_lookup(false);

    if !request.policy.allows(Capability::Random) {
        builder
            .secure_random(Deterministic::new(vec![0xA5]))
            .insecure_random(Deterministic::new(vec![0x5A]))
            .insecure_random_seed(0);
    }
    if !request.policy.allows(Capability::Clock) {
        builder.wall_clock(FrozenWall).monotonic_clock(FrozenMono);
    }
    if request.policy.allows(Capability::Env) {
        for key in &request.policy.env_allow {
            if let Some(pair) = request.env.iter().find(|pair| &pair.key == key) {
                builder.env(&pair.key, &pair.value);
            }
        }
    }

    let mut write_roots: Vec<std::path::PathBuf> = bridge.write_roots().to_vec();
    for root in bridge.read_roots() {
        if write_roots.iter().any(|write| write == root) {
            continue;
        }
        let guest = root.to_string_lossy().to_string();
        builder
            .preopened_dir(root, &guest, FsPerms::ReadOnly)
            .map_err(|err| SandboxError::Invalid(format!("read preopen: {err}")))?;
    }
    for root in &write_roots {
        let guest = root.to_string_lossy().to_string();
        builder
            .preopened_dir(root, &guest, FsPerms::ReadWrite)
            .map_err(|err| SandboxError::Invalid(format!("write preopen: {err}")))?;
    }
    // Silence unused mut if the compiler considers the vec consumed.
    write_roots.clear();

    let wasi = builder.build_p1();
    let mut store = Store::new(
        resources.wasm_engine,
        WasmState {
            wasi,
            limits: MemLimits {
                memory_bytes: request.policy.memory_bytes as usize,
                peak: 0,
            },
            bridge,
            stdout,
            stderr,
        },
    );
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(request.policy.fuel)
        .map_err(|err| SandboxError::Internal(err.to_string()))?;
    let tick_ms = resources.epoch_tick.as_millis().max(1) as u64;
    let ticks = request.policy.timeout_ms.div_ceil(tick_ms).max(1);
    store.set_epoch_deadline(ticks);

    let mut linker = Linker::new(resources.wasm_engine);
    wasmtime_wasi::p1::add_to_linker_sync(&mut linker, |state: &mut WasmState| &mut state.wasi)
        .map_err(|err| SandboxError::Internal(err.to_string()))?;
    link_sandbox(&mut linker).map_err(|err| SandboxError::Internal(err.to_string()))?;

    let instance = match linker.instantiate(&mut store, &module) {
        Ok(instance) => instance,
        Err(err) => return Ok(finish_store(request, started, store, Err(err), Value::Null)),
    };

    let entry = select_entry(&instance, &mut store, request);
    let Some(func) = instance.get_func(&mut store, &entry) else {
        return Ok(finish_store(
            request,
            started,
            store,
            Err(wasmtime::Error::msg(format!(
                "export `{entry}` was not found"
            ))),
            Value::Null,
        ));
    };

    let ty = func.ty(&store);
    let params: Vec<ValType> = ty.params().collect();
    let results: Vec<ValType> = ty.results().collect();
    let args = match build_args(&params, &request.wasm_args) {
        Ok(args) => args,
        Err(err) => {
            return Ok(rejected_with_store(request, started, store, err));
        }
    };
    if results
        .iter()
        .any(|ty| !matches!(ty, ValType::I32 | ValType::I64))
    {
        return Ok(rejected_with_store(
            request,
            started,
            store,
            "only i32 and i64 results are supported".to_string(),
        ));
    }
    let mut outs: Vec<Val> = results
        .iter()
        .map(|ty| match ty {
            ValType::I64 => Val::I64(0),
            _ => Val::I32(0),
        })
        .collect();

    let call_result = func.call(&mut store, &args, &mut outs);
    let value = if call_result.is_ok() {
        vals_to_json(&outs)
    } else {
        Value::Null
    };
    Ok(finish_store(request, started, store, call_result, value))
}

fn link_sandbox(linker: &mut Linker<WasmState>) -> wasmtime::Result<()> {
    linker.func_wrap(
        "sandbox",
        "log",
        |mut caller: Caller<'_, WasmState>, ptr: i32, len: i32| -> Result<(), wasmtime::Error> {
            let text = read_guest(&mut caller, ptr, len)?;
            caller
                .data_mut()
                .bridge
                .log(&text)
                .map_err(wasmtime::Error::from)
        },
    )?;
    linker.func_wrap(
        "sandbox",
        "now_ms",
        |mut caller: Caller<'_, WasmState>| -> Result<i64, wasmtime::Error> {
            caller
                .data_mut()
                .bridge
                .now_ms()
                .map_err(wasmtime::Error::from)
        },
    )?;
    linker.func_wrap(
        "sandbox",
        "random_i64",
        |mut caller: Caller<'_, WasmState>| -> Result<i64, wasmtime::Error> {
            caller
                .data_mut()
                .bridge
                .random_u64()
                .map(|value| value as i64)
                .map_err(wasmtime::Error::from)
        },
    )?;
    linker.func_wrap(
        "sandbox",
        "env",
        |mut caller: Caller<'_, WasmState>,
         key_ptr: i32,
         key_len: i32,
         out_ptr: i32,
         out_cap: i32|
         -> Result<i32, wasmtime::Error> {
            let key = read_guest(&mut caller, key_ptr, key_len)?;
            let value = caller
                .data_mut()
                .bridge
                .env_get(&key)
                .map_err(wasmtime::Error::from)?;
            write_guest(&mut caller, out_ptr, out_cap, value.as_bytes())
        },
    )?;
    linker.func_wrap(
        "sandbox",
        "read_text",
        |mut caller: Caller<'_, WasmState>,
         path_ptr: i32,
         path_len: i32,
         out_ptr: i32,
         out_cap: i32|
         -> Result<i32, wasmtime::Error> {
            let path = read_guest(&mut caller, path_ptr, path_len)?;
            let text = caller
                .data_mut()
                .bridge
                .read_text(&path)
                .map_err(wasmtime::Error::from)?;
            write_guest(&mut caller, out_ptr, out_cap, text.as_bytes())
        },
    )?;
    linker.func_wrap(
        "sandbox",
        "write_text",
        |mut caller: Caller<'_, WasmState>,
         path_ptr: i32,
         path_len: i32,
         data_ptr: i32,
         data_len: i32|
         -> Result<(), wasmtime::Error> {
            let path = read_guest(&mut caller, path_ptr, path_len)?;
            let data = read_guest(&mut caller, data_ptr, data_len)?;
            caller
                .data_mut()
                .bridge
                .write_text(&path, &data)
                .map_err(wasmtime::Error::from)
        },
    )?;
    linker.func_wrap(
        "sandbox",
        "http_get",
        |mut caller: Caller<'_, WasmState>,
         url_ptr: i32,
         url_len: i32,
         out_ptr: i32,
         out_cap: i32|
         -> Result<i32, wasmtime::Error> {
            let url = read_guest(&mut caller, url_ptr, url_len)?;
            let body = caller
                .data_mut()
                .bridge
                .http_get(&url)
                .map_err(wasmtime::Error::from)?;
            write_guest(&mut caller, out_ptr, out_cap, body.as_bytes())
        },
    )?;
    Ok(())
}

fn read_guest(
    caller: &mut Caller<'_, WasmState>,
    ptr: i32,
    len: i32,
) -> Result<String, wasmtime::Error> {
    if ptr < 0 || len < 0 || len as usize > 64 * 1024 {
        return Err(wasmtime::Error::msg("guest pointer is out of range"));
    }
    let memory = guest_memory(caller)?;
    let mut buf = vec![0u8; len as usize];
    memory
        .read(&mut *caller, ptr as usize, &mut buf)
        .map_err(|err| wasmtime::Error::msg(err.to_string()))?;
    String::from_utf8(buf).map_err(|_| wasmtime::Error::msg("guest string is not utf-8"))
}

fn write_guest(
    caller: &mut Caller<'_, WasmState>,
    ptr: i32,
    cap: i32,
    bytes: &[u8],
) -> Result<i32, wasmtime::Error> {
    if ptr < 0 || cap < 0 {
        return Err(wasmtime::Error::msg("guest pointer is out of range"));
    }
    if bytes.len() > cap as usize {
        return Err(wasmtime::Error::msg("guest output buffer is too small"));
    }
    let memory = guest_memory(caller)?;
    memory
        .write(&mut *caller, ptr as usize, bytes)
        .map_err(|err| wasmtime::Error::msg(err.to_string()))?;
    Ok(bytes.len() as i32)
}

fn guest_memory(caller: &mut Caller<'_, WasmState>) -> Result<Memory, wasmtime::Error> {
    caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("guest must export a memory named `memory`"))
}

fn select_entry(
    instance: &wasmtime::Instance,
    store: &mut Store<WasmState>,
    request: &ExecuteRequest,
) -> String {
    if let Some(entry) = &request.entry {
        return entry.clone();
    }
    if instance.get_func(&mut *store, "_start").is_some() {
        "_start".to_string()
    } else {
        "run".to_string()
    }
}

fn build_args(params: &[ValType], wasm_args: &[i64]) -> Result<Vec<Val>, String> {
    if params.len() != wasm_args.len() {
        return Err(format!(
            "export expects {} argument(s), got {}",
            params.len(),
            wasm_args.len()
        ));
    }
    params
        .iter()
        .zip(wasm_args)
        .map(|(ty, arg)| match ty {
            ValType::I64 => Ok(Val::I64(*arg)),
            ValType::I32 => i32::try_from(*arg)
                .map(Val::I32)
                .map_err(|_| "i32 argument is out of range".to_string()),
            _ => Err("only i32 and i64 parameters are supported".to_string()),
        })
        .collect()
}

fn vals_to_json(vals: &[Val]) -> Value {
    let numbers: Vec<Value> = vals
        .iter()
        .map(|val| match val {
            Val::I32(value) => Value::from(*value),
            Val::I64(value) => Value::from(*value),
            _ => Value::Null,
        })
        .collect();
    match numbers.as_slice() {
        [] => Value::Null,
        [one] => one.clone(),
        _ => Value::Array(numbers),
    }
}

fn decode_source(request: &ExecuteRequest) -> Result<Vec<u8>, SandboxError> {
    match request.encoding {
        SourceEncoding::Text => Ok(request.source.as_bytes().to_vec()),
        SourceEncoding::Base64 => base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            request.source.trim(),
        )
        .map_err(|err| SandboxError::Invalid(format!("base64: {err}"))),
    }
}

fn finish_store(
    request: &ExecuteRequest,
    started: Instant,
    store: Store<WasmState>,
    call_result: Result<(), wasmtime::Error>,
    value: Value,
) -> ExecuteResponse {
    let remaining = store.get_fuel().ok();
    let cap = request.policy.max_output_bytes as usize;
    let stdout_raw = store.data().stdout.contents();
    let stderr_raw = store.data().stderr.contents();
    let peak = store.data().limits.peak;
    let stdout_truncated = stdout_raw.len() >= cap && cap > 0;
    let stdout = String::from_utf8_lossy(&stdout_raw).to_string();
    let stderr = String::from_utf8_lossy(&stderr_raw).to_string();
    let audit = store.into_data().bridge.into_audit();
    let fuel_consumed = remaining.map(|left| request.policy.fuel.saturating_sub(left));

    let (status, error) = match call_result {
        Ok(()) => (ExecStatus::Ok, None),
        Err(err) => classify_wasm(&err),
    };
    let status = if status == ExecStatus::Ok && stderr.contains("unreachable") {
        ExecStatus::Trapped
    } else {
        status
    };
    ExecuteResponse::finished(
        status,
        if status.is_ok() { value } else { Value::Null },
        stdout.clone(),
        stderr,
        error.map(|text| truncate(&text, 2_000)),
        audit,
        Telemetry {
            engine: EngineKind::Wasm,
            duration_us: started.elapsed().as_micros() as u64,
            fuel_limit: request.policy.fuel,
            fuel_consumed: if status == ExecStatus::FuelExhausted {
                Some(request.policy.fuel)
            } else {
                fuel_consumed
            },
            memory_limit_bytes: request.policy.memory_bytes,
            memory_peak_bytes: Some(peak as u64),
            stdout_bytes: stdout.len(),
            stdout_truncated,
            timed_out: status == ExecStatus::TimedOut,
        },
        request.request_id.clone(),
    )
}

fn rejected_with_store(
    request: &ExecuteRequest,
    started: Instant,
    store: Store<WasmState>,
    message: String,
) -> ExecuteResponse {
    finish_store(
        request,
        started,
        store,
        Err(wasmtime::Error::msg(message)),
        Value::Null,
    )
}

fn classify_wasm(err: &wasmtime::Error) -> (ExecStatus, Option<String>) {
    if let Some(exit) = err.downcast_ref::<wasmtime_wasi::I32Exit>() {
        if exit.0 == 0 {
            return (ExecStatus::Ok, None);
        }
        return (
            ExecStatus::Trapped,
            Some(format!("wasm exited with status {}", exit.0)),
        );
    }
    for cause in err.chain() {
        if cause.downcast_ref::<PolicyDenied>().is_some() {
            return (ExecStatus::Denied, Some(cause.to_string()));
        }
        if let Some(trap) = cause.downcast_ref::<wasmtime::Trap>() {
            let detail = format!("{trap}");
            return match trap {
                wasmtime::Trap::OutOfFuel => (ExecStatus::FuelExhausted, Some(detail)),
                wasmtime::Trap::Interrupt => (ExecStatus::TimedOut, Some(detail)),
                _ => (ExecStatus::Trapped, Some(detail)),
            };
        }
    }
    let text = err.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("not found")
        || lower.contains("expected")
        || lower.contains("argument")
        || lower.contains("expects")
        || lower.contains("supported")
        || lower.contains("resource limit")
    {
        return (ExecStatus::Rejected, Some(text));
    }
    (ExecStatus::Trapped, Some(text))
}

fn rejected(request: &ExecuteRequest, started: Instant, message: String) -> ExecuteResponse {
    ExecuteResponse::finished(
        ExecStatus::Rejected,
        Value::Null,
        String::new(),
        String::new(),
        Some(message),
        Vec::new(),
        Telemetry {
            engine: EngineKind::Wasm,
            duration_us: started.elapsed().as_micros() as u64,
            fuel_limit: request.policy.fuel,
            fuel_consumed: Some(0),
            memory_limit_bytes: request.policy.memory_bytes,
            memory_peak_bytes: None,
            stdout_bytes: 0,
            stdout_truncated: false,
            timed_out: false,
        },
        request.request_id.clone(),
    )
}
