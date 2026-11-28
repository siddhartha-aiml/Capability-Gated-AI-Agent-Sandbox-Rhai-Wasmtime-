#!/bin/sh
# Build and start the sandbox with Podman.
# Usage: deploy/run.sh
set -eu
cd "$(dirname "$0")/.."

podman build -f deploy/Containerfile -t agent-sandbox:local .
podman rm -f agent-sandbox >/dev/null 2>&1 || true
podman run -d \
    --name agent-sandbox \
    --read-only \
    --tmpfs /tmp:size=64m \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --memory=512m \
    --pids-limit=256 \
    -p 8080:8080 \
    -e AGENT_SANDBOX_BIND=0.0.0.0:8080 \
    -e RUST_LOG=info \
    agent-sandbox:local

echo "agent-sandbox is listening on http://127.0.0.1:8080"
echo "health:  curl -s http://127.0.0.1:8080/health"
echo "logs:    podman logs -f agent-sandbox"
