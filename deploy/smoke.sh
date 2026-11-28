#!/bin/sh
# Exercise a running sandbox. Defaults to http://127.0.0.1:8080.
set -eu
BASE="${1:-http://127.0.0.1:8080}"

echo "health"
curl -fsS "$BASE/health"
echo

echo "rhai add"
curl -fsS "$BASE/v1/execute" \
    -H 'content-type: application/json' \
    -d '{"engine":"rhai","source":"40 + 2","policy":{"capabilities":[]}}'
echo

echo "rhai denied filesystem read"
curl -fsS "$BASE/v1/execute" \
    -H 'content-type: application/json' \
    -d '{"engine":"rhai","source":"read_text(\"/etc/passwd\")","policy":{"capabilities":[],"timeout_ms":1000,"fuel":100000}}'
echo
