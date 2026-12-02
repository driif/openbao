#!/usr/bin/env bash
# Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
# SPDX-License-Identifier: MPL-2.0
#
# KMIP debug helper. Unlike ../run.sh it does NOT start the server and
# never deletes anything: you start `bao server` yourself under a debugger,
# and every generated file stays in $WORK.
#
#   ./kmip-debug.sh gen         certs, config.hcl, launch.json, env.sh in $WORK
#   ./kmip-debug.sh configure   init (first run) or unseal, then set up
#                               transit + cert auth + policy (idempotent)
#   ./kmip-debug.sh client      run the PoC KMIP client against :5696
#   ./kmip-debug.sh env         print the exports for BAO_ADDR / token / CA
#
# Environment:
#   WORK=<dir>   working directory (default: $HOME/bao-kmip-debug)
#   FORCE=1      gen: regenerate certificates even if they exist
#   BUILD=1      configure: rebuild the bao CLI binary
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../../../.." && pwd)"
WORK="${WORK:-$HOME/bao-kmip-debug}"
BAO="$WORK/bao"

log() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

gen_certs() {
  if [[ -f "$WORK/ca.pem" && "${FORCE:-0}" != "1" ]]; then
    log "certificates already exist in $WORK (FORCE=1 to regenerate)"
    return
  fi
  log "generating CA, server and client certificates (valid 365 days)"
  (
    cd "$WORK"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
      -subj "/CN=bao-kmip-debug-ca" -keyout ca.key -out ca.pem 2>/dev/null

    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \
      -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth") \
      -out server.pem 2>/dev/null

    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=kmip-debug-client" -keyout client.key -out client.csr 2>/dev/null
    openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \
      -extfile <(printf "extendedKeyUsage=clientAuth") \
      -out client.pem 2>/dev/null
  )
}

gen_config() {
  log "writing $WORK/config.hcl"
  mkdir -p "$WORK/data"
  cat >"$WORK/config.hcl" <<EOF
# Persistent raft storage: state survives debugger restarts (only unseal
# needed). Delete $WORK/data and $WORK/init.json to start from scratch.
storage "raft" {
  path    = "$WORK/data"
  node_id = "kmip-debug"
}

# The HTTP listener must come first: the server derives its API address from
# the first listener.
listener "tcp" {
  address       = "127.0.0.1:8200"
  tls_cert_file = "$WORK/server.pem"
  tls_key_file  = "$WORK/server.key"
}

listener "kmip" {
  address            = "127.0.0.1:5696"
  tls_cert_file      = "$WORK/server.pem"
  tls_key_file       = "$WORK/server.key"
  kmip_transit_mount = "transit"
  kmip_auth_mount    = "cert"
  kmip_auth_role     = "kmip"
}

api_addr     = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
log_level    = "trace"

audit "file" "debug" {
  options {
    file_path = "$WORK/audit.log"
    # Debug only: writes request/response values unhashed.
    log_raw   = "true"
  }
}
EOF
}

gen_launch() {
  log "writing $WORK/launch.json (copy into .vscode/launch.json)"
  cat >"$WORK/launch.json" <<EOF
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "bao server (KMIP debug)",
      "type": "go",
      "request": "launch",
      "mode": "debug",
      "program": "\${workspaceFolder}",
      "args": ["server", "-config=$WORK/config.hcl"]
    },
    {
      "name": "KMIP PoC client",
      "type": "go",
      "request": "launch",
      "mode": "debug",
      "program": "\${workspaceFolder}/internal/kmip/poc/kmip-poc-run/client",
      "args": ["-addr", "127.0.0.1:5696", "-ca", "$WORK/ca.pem",
               "-cert", "$WORK/client.pem", "-key", "$WORK/client.key"]
    },
    {
      "name": "attach dlv :2345",
      "type": "go",
      "request": "attach",
      "mode": "remote",
      "port": 2345
    }
  ]
}
EOF
}

write_env() {
  local token=""
  [[ -f "$WORK/init.json" ]] && token="$(tr -d '\n ' <"$WORK/init.json" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')"
  cat >"$WORK/env.sh" <<EOF
export BAO_ADDR="https://127.0.0.1:8200"
export BAO_CACERT="$WORK/ca.pem"
export BAO_TOKEN="$token"
export PATH="$WORK:\$PATH"
EOF
}

cmd_gen() {
  mkdir -p "$WORK"
  gen_certs
  gen_config
  gen_launch
  write_env
  log "done. Next: start the server under the debugger, e.g."
  echo "    cd $ROOT && dlv debug . --headless --listen=:2345 --api-version=2 --accept-multiclient -- server -config=$WORK/config.hcl"
  echo "  or use the 'bao server (KMIP debug)' config from $WORK/launch.json"
  echo "  then: $0 configure"
}

ensure_cli() {
  if [[ ! -x "$BAO" || "${BUILD:-0}" == "1" ]]; then
    log "building bao CLI into $BAO"
    (cd "$ROOT" && go build -o "$BAO" .)
  fi
}

cmd_configure() {
  [[ -f "$WORK/config.hcl" ]] || die "run '$0 gen' first"
  ensure_cli
  export BAO_ADDR="https://127.0.0.1:8200" BAO_CACERT="$WORK/ca.pem"

  log "waiting for server on $BAO_ADDR"
  local rc
  for _ in $(seq 1 100); do
    rc=0; "$BAO" status >/dev/null 2>&1 || rc=$?
    [[ $rc -eq 0 || $rc -eq 2 ]] && break
    sleep 0.3
  done
  [[ $rc -eq 0 || $rc -eq 2 ]] || die "server not reachable (is it running / paused at a breakpoint?)"

  rc=0; "$BAO" operator init -status >/dev/null 2>&1 || rc=$?
  if [[ $rc -eq 2 ]]; then
    log "initializing (keys saved to $WORK/init.json)"
    "$BAO" operator init -key-shares=1 -key-threshold=1 -format=json >"$WORK/init.json"
  fi
  [[ -f "$WORK/init.json" ]] || die "server is initialized but $WORK/init.json is missing; wipe $WORK/data to start over"

  local unseal token
  unseal="$(tr -d '\n ' <"$WORK/init.json" | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')"
  token="$(tr -d '\n ' <"$WORK/init.json" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')"

  rc=0; "$BAO" status >/dev/null 2>&1 || rc=$?
  if [[ $rc -eq 2 ]]; then
    log "unsealing"
    "$BAO" operator unseal "$unseal" >/dev/null
  fi
  export BAO_TOKEN="$token"
  write_env

  if ! "$BAO" secrets list -format=json | grep -q '"transit/"'; then
    log "enabling transit"
    "$BAO" secrets enable transit >/dev/null
  fi
  if ! "$BAO" auth list -format=json | grep -q '"cert/"'; then
    log "enabling cert auth"
    "$BAO" auth enable cert >/dev/null
  fi

  log "writing kmip policy and cert role"
  "$BAO" policy write kmip - >/dev/null <<'EOF'
path "transit/kmip/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
EOF
  # Long TTL so pausing at breakpoints does not expire the session token.
  "$BAO" write auth/cert/certs/kmip \
    certificate=@"$WORK/ca.pem" \
    token_policies=kmip \
    token_type=batch \
    token_ttl=8h >/dev/null

  log "ready. Load the CLI env with:  source $WORK/env.sh"
}

cmd_client() {
  [[ -f "$WORK/client.pem" ]] || die "run '$0 gen' first"
  (cd "$ROOT" && go run ./internal/kmip/poc/kmip-poc-run/client \
    -addr 127.0.0.1:5696 \
    -ca "$WORK/ca.pem" -cert "$WORK/client.pem" -key "$WORK/client.key")
}

case "${1:-}" in
  gen) cmd_gen ;;
  configure) cmd_configure ;;
  client) cmd_client ;;
  env) [[ -f "$WORK/env.sh" ]] || write_env; cat "$WORK/env.sh" ;;
  *) sed -n '5,19p' "$0"; exit 1 ;;
esac
