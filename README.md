# agent-sandbox

A memory-safe Rust library and HTTP service that runs untrusted, AI-generated code inside a capability-gated sandbox.

Two backends share one request and policy model:

| Backend | Use it for | What bounds it |
| --- | --- | --- |
| **Rhai** | Short scripts written on the fly: filters, branches, tool chains | Operation fuel, wall-clock progress checks, string and collection caps, `eval` disabled, no module import |
| **Wasmtime** | Compiled `.wasm` plugins and other-language guests | CPU fuel, epoch interruption, linear-memory limiter, 256 KiB Wasm stack, WASI with no ambient authority |

Host functions are the same idea on both sides. A call runs only when the policy lists the capability. Everything else is refused and written to the audit log.

## Threat model

The **guest code is untrusted**. The **policy author is trusted**: the orchestrator decides which capabilities, directories, and hosts a task may use. The service still enforces hard ceilings (fuel, memory, timeout, output size, source size) so a request cannot ask for an unbounded sandbox.

Filesystem access:

- Roots must be existing directories, and `/` is refused.
- If `AGENT_SANDBOX_JAIL` is set, every root must live inside that directory.
- Guest paths may not contain `.` or `..`.
- Symlinks are refused, including a last-component swap (`O_NOFOLLOW` on Linux).
- The process environment is never copied into the guest. `env` reads only names listed in `env_allow`, and only values sent on that request.

Network access:

- WASI sockets stay disabled. The only network path is the `http_get` host function.
- URLs must be `http://` (no userinfo, no redirects).
- The host must be on `allowed_hosts`.
- Link-local, documentation, multicast, and carrier-grade NAT addresses are always refused.
- Loopback and private addresses are refused unless `allow_private_network` is true.
- The connection is made to the address that passed that check.

Wasm guests see a frozen clock and a deterministic RNG unless `clock` or `random` is granted.

## Layout

```text
src/lib.rs                 public API
src/main.rs                HTTP server and process entry
src/types.rs               request, policy, audit, telemetry
src/error.rs
src/limits.rs              hard ceilings
src/host_bridge.rs         capability checks, filesystem jail, HTTP
src/server.rs              GET /health, POST /v1/execute
src/client.rs              small HTTP client used by the agents
src/engines/               SandboxEngine, Rhai, Wasmtime
agents/filter_agent.rs     planner that emits a Rhai filter
agents/plugin_agent.rs     runner for benign and hostile Wasm plugins
tests/rhai_security.rs
tests/wasm_security.rs
deploy/                    Podman image and run script
```

## Run the service

```bash
cargo run --bin agent-sandbox
```

`AGENT_SANDBOX_BIND` defaults to `0.0.0.0:8080`. `RUST_LOG` selects the tracing filter.

```bash
curl -s localhost:8080/health
curl -s localhost:8080/v1/execute \
  -H 'content-type: application/json' \
  -d '{"engine":"rhai","source":"40 + 2"}'
```

A denied host call is still HTTP 200. The body says the sandbox decided:

```json
{"ok":false,"status":"denied","error":"policy denied: ...","audit":[...]}
```

Malformed requests (bad base64, fuel above the hard ceiling, filesystem root `/`) are HTTP 400.

### Policy

| Field | Default | Hard range |
| --- | --- | --- |
| `fuel` | 1_000_000 | 1 … 100_000_000 |
| `memory_bytes` | 8 MiB | 64 KiB … 64 MiB |
| `timeout_ms` | 1000 | 1 … 10_000 |
| `max_output_bytes` | 64 KiB | 1 … 1 MiB |
| `capabilities` | none | `log`, `clock`, `fs_read`, `fs_write`, `net`, `env`, `random` |

Rhai receives `input` as a variable. Numbers must be integers (`only_i64`). Wasm calls an export (`entry`, or `_start`, or `run`) and takes `wasm_args` as `i32`/`i64`. Compiled modules are sent as `encoding: "base64"`. WebAssembly text can be sent as `encoding: "text"`.

Wasm host imports, all in the `sandbox` module:

| Function | Signature |
| --- | --- |
| `log` | `(ptr, len) -> ()` |
| `now_ms` | `() -> i64` |
| `random_i64` | `() -> i64` |
| `env` | `(key_ptr, key_len, out_ptr, out_cap) -> i32` |
| `read_text` | `(path_ptr, path_len, out_ptr, out_cap) -> i32` |
| `write_text` | `(path_ptr, path_len, data_ptr, data_len) -> ()` |
| `http_get` | `(url_ptr, url_len, out_ptr, out_cap) -> i32` |

Guests that use those imports must export their linear memory as `memory`. A denied call traps; the response status is `denied`.

## Agents

Both agents call the library in-process. Pass `--url http://127.0.0.1:8080` to use a running server instead.

The filter agent is a stand-in for a model that writes a script. It only interpolates an identifier, a comparison operator, and an integer, then the sandbox runs the script with no capabilities:

```bash
cargo run --bin filter-agent -- \
  --field score --op gt --value 10 \
  --input '[{"name":"a","score":3},{"name":"b","score":12}]'
```

`--attack` submits `read_text("/etc/passwd")` under the same empty policy. The sandbox denies it.

The plugin agent runs five Wasm guests: an `i64` add, a spin loop, a 64 MiB initial memory, a host `log` without the capability, and the same `log` after the capability is granted.

```bash
cargo run --bin plugin-agent
```

## Podman

```bash
deploy/run.sh
deploy/smoke.sh
```

`deploy/run.sh` builds `deploy/Containerfile` and starts a read-only container with all capabilities dropped, a 512 MiB memory cap, and port 8080 published. `deploy/podman-compose.yml` is the same shape for `podman compose`.

The image listens on `0.0.0.0:8080` as uid 65534. Set `AGENT_SANDBOX_JAIL` only if you also mount a directory the guest is allowed to touch; the default image grants no filesystem roots.

## Tests

```bash
cargo test
```

The Rhai tests cover fuel, the wall-clock deadline, disabled `eval`, filesystem escape and symlinks, env and clock gates, the string cap, loopback HTTP (blocked, then allowed only with `allow_private_network`), and the HTTP API. The Wasm tests cover fuel, epoch interruption, the memory limiter, host-call denial, base64 modules, and WASI preopen traversal.
