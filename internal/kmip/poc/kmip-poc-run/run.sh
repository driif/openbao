#!/usr/bin/env bash
# Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
# SPDX-License-Identifier: MPL-2.0
#
# PoC runner: builds bao, starts a server with an HTTPS listener (8200) and a
# KMIP listener (5696), configures transit + cert auth + a file audit device,
# then drives every KMIP version (1.0-1.4) with the OVH kmip-go client.
#
#   ./run.sh            run the scenario, then stop the server
#   KEEP=1 ./run.sh     leave the server running for other KMIP clients
#   WORK=/tmp/x ./run.sh  use a fixed work directory
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
WORK="${WORK:-$(mktemp -d -t bao-kmip-poc)}"
mkdir -p "$WORK"
cd "$WORK"

log() { printf '\n==> %s\n' "$*"; }

log "work dir: $WORK"

log "building bao"
(cd "$ROOT" && go build -o "$WORK/bao" .)
BAO="$WORK/bao"

log "generating CA, server and client certificates"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=bao-kmip-poc-ca" -keyout ca.key -out ca.pem 2>/dev/null

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
  -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth") \
  -out server.pem 2>/dev/null

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=kmip-poc-client" -keyout client.key -out client.csr 2>/dev/null
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
  -extfile <(printf "extendedKeyUsage=clientAuth") \
  -out client.pem 2>/dev/null

cat > config.hcl <<EOF
storage "inmem" {}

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

api_addr = "https://127.0.0.1:8200"

audit "file" "poc" {
  options {
    file_path = "$WORK/audit.log"
  }
}
EOF

log "starting server (log: $WORK/server.log)"
"$BAO" server -config=config.hcl >server.log 2>&1 &
SERVER_PID=$!
cleanup() {
  if [[ "${KEEP:-0}" != "1" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

export BAO_ADDR="https://127.0.0.1:8200"
export BAO_CACERT="$WORK/ca.pem"

for _ in $(seq 1 50); do
  if "$BAO" status >/dev/null 2>&1 || [[ $? -eq 2 ]]; then break; fi
  sleep 0.2
done

log "initializing and unsealing"
"$BAO" operator init -key-shares=1 -key-threshold=1 -format=json >init.json
UNSEAL_KEY="$(sed -n 's/.*"unseal_keys_b64": *\[ *"\([^"]*\)".*/\1/p' init.json | head -1)"
if [[ -z "$UNSEAL_KEY" ]]; then
  UNSEAL_KEY="$(tr -d '\n ' <init.json | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')"
fi
ROOT_TOKEN="$(tr -d '\n ' <init.json | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')"
"$BAO" operator unseal "$UNSEAL_KEY" >/dev/null
export BAO_TOKEN="$ROOT_TOKEN"

log "configuring transit, cert auth and policy"
"$BAO" secrets enable transit >/dev/null
"$BAO" auth enable cert >/dev/null

"$BAO" policy write kmip - >/dev/null <<'EOF'
# Full KMIP access to the transit mount's managed objects.
path "transit/kmip/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
EOF

# Batch tokens: one login per KMIP connection without storage writes.
"$BAO" write auth/cert/certs/kmip \
  certificate=@"$WORK/ca.pem" \
  token_policies=kmip \
  token_type=batch \
  token_ttl=1h >/dev/null

log "running KMIP client against all protocol versions"
(cd "$ROOT" && go run ./internal/kmip/poc/kmip-poc-run/client \
  -addr 127.0.0.1:5696 \
  -ca "$WORK/ca.pem" -cert "$WORK/client.pem" -key "$WORK/client.key")

log "KMIP objects as seen through the HTTP API"
"$BAO" list transit/kmip/object
FIRST_ID="$("$BAO" list -format=json transit/kmip/object | tr -d '[]" \n' | cut -d, -f1)"
"$BAO" read "transit/kmip/object/$FIRST_ID"

log "audit log: KMIP requests per path"
grep -o '"path":"[^"]*"' audit.log | sort | uniq -c | sort -rn | head -20

if [[ "${KEEP:-0}" == "1" ]]; then
  log "server left running (pid $SERVER_PID). Connect a KMIP client to 127.0.0.1:5696 with:"
  echo "    CA:          $WORK/ca.pem"
  echo "    client cert: $WORK/client.pem"
  echo "    client key:  $WORK/client.key"
  echo "    BAO_ADDR=$BAO_ADDR BAO_CACERT=$BAO_CACERT BAO_TOKEN=$ROOT_TOKEN"
  trap - EXIT
fi
