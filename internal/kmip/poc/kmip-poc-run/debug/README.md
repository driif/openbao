# Debugging the KMIP listener

`kmip-debug.sh` prepares a persistent environment for running `bao server`
under a debugger. It never starts the server and never deletes files.
Everything it generates goes to `$WORK`, which defaults to
`~/bao-kmip-debug`.

| File | Purpose |
|------|---------|
| `ca.pem` / `ca.key` | CA for the server and client certificates (365 days) |
| `server.pem` / `server.key` | TLS certificate for both listeners, valid for `localhost` and `127.0.0.1` |
| `client.pem` / `client.key` | KMIP client certificate, accepted by cert auth role `kmip` |
| `config.hcl` | HTTPS listener on `:8200`, KMIP listener on `:5696`, raft storage, trace logging, raw file audit |
| `launch.json` | VS Code launch configs: server, PoC client and dlv attach |
| `init.json` | Unseal key and root token, written on the first `configure` |
| `env.sh` | `BAO_ADDR`, `BAO_CACERT`, `BAO_TOKEN` and `PATH` for the CLI |
| `audit.log` | Every KMIP operation as a `transit/kmip/...` request, unhashed |
| `data/` | Raft storage, which persists across restarts |

## Workflow

```sh
cd internal/kmip/poc/kmip-poc-run/debug

# 1. Generate certificates, config and launch.json. Run once; FORCE=1 regenerates certificates.
./kmip-debug.sh gen

# 2. Start the server under the debugger (pick one).
#    a) VS Code: copy ~/bao-kmip-debug/launch.json into .vscode/launch.json,
#       then run "bao server (KMIP debug)".
#    b) Terminal, headless Delve, then attach with VS Code "attach dlv :2345"
#       or with `dlv connect :2345`:
(cd ../../../../.. && dlv debug . --headless --listen=:2345 --api-version=2 \
   --accept-multiclient -- server -config=$HOME/bao-kmip-debug/config.hcl)

# 3. Initialize on the first run, otherwise unseal, then configure transit,
#    cert auth, the policy and the role. Safe to re-run after every restart.
./kmip-debug.sh configure

# 4. Send KMIP traffic.
./kmip-debug.sh client          # PoC client, KMIP versions 1.0 to 1.4
# Or one operation at a time, which is better for breakpoints; see ../kmipctl/README.md:
#   kmipctl create -name demo ; kmipctl activate <id> ; kmipctl get <id> ...
# Or debug the client too, with "KMIP PoC client" in launch.json.

# 5. Inspect state through the HTTP API.
source ~/bao-kmip-debug/env.sh
bao list transit/kmip/object
bao read transit/kmip/object/<id>
tail -f ~/bao-kmip-debug/audit.log | jq 'select(.request.path|startswith("transit/kmip"))'
```

To start from scratch, delete `~/bao-kmip-debug/data` and
`~/bao-kmip-debug/init.json`. The certificates can stay.

## How a KMIP request flows (breakpoints)

KMIP traffic doesn't go through `internal/http`. The KMIP front end turns
each operation into a `logical.Request` and calls `Core.HandleRequest`
directly, so it goes through the same ACL, audit and routing as HTTP.

| # | Step | Location |
|---|------|----------|
| 1 | The server splits `kmip` listeners from HTTP listeners | `internal/command/server_kmip.go` `partitionKMIPListeners` |
| 2 | One KMIP server is started per listener | `internal/command/server_kmip.go` `startKMIPServers` |
| 3 | TLS connection accepted; client certificate required | `internal/kmip/server.go` `(*Server).onConnect` |
| 4 | Cert auth login (`auth/cert/login`, role `kmip`) | `internal/kmip/server.go` `(*Server).login` |
| 5 | Operation dispatch table | `internal/kmip/operations.go` `(*Server).routes` |
| 6 | Per-operation handlers | `internal/kmip/operations.go` `create`, `register`, `get`, `locate`, `activate`, `revoke`, `destroy`, `addAttribute`, ... |
| 7 | KMIP to Transit bridge: builds the request, calls core and maps errors | `internal/kmip/server.go` `(*Server).transit` → `toKMIPError` |
| 8 | Core: token check, ACL and audit | `internal/vault/request_handling.go` `HandleRequest` → `CheckToken` → `handleRequest` |
| 9 | Mount routing | `internal/vault/routing/router.go` `routeCommon` |
| 10 | Transit KMIP paths | `internal/builtin/logical/transit/path_kmip.go` `pathKMIPCreateWrite`, `pathKMIPObjectMaterialRead`, `pathKMIPLocateWrite`, `mutateKMIPObject`, ... |
| 11 | Object storage | `internal/builtin/logical/transit/kmip_object.go` `loadKMIPObject` / `storeKMIPObject` |
| 12 | Session teardown (revokes service tokens) | `internal/kmip/server.go` `(*Server).onTerminate` |

Core is shared with HTTP traffic, so a plain breakpoint in step 8 or 9 also
fires for CLI calls. Make it conditional, for example
`strings.HasPrefix(req.Path, "transit/kmip")` or
`req.Path == "auth/cert/login"`.

## Common failures

| Symptom | Where to look |
|---------|---------------|
| TLS handshake fails or the client gets EOF | `onConnect`: no client certificate, or the client doesn't trust `ca.pem` (server name must be `localhost`) |
| `Authentication Not Successful` | `login`: the cert auth role `kmip` is missing (re-run `configure`), or the client certificate isn't signed by `ca.pem` |
| `Permission Denied` | Policy `kmip` must cover `transit/kmip/*`; the audit log shows the denied path |
| `Item Not Found` | `resolveID`, `loadKMIPObject`; check `bao list transit/kmip/object` |
| `Wrong Key Lifecycle State` | `wrongState` / `applyTimeTransitions` in transit |
| Server log says `KMIP client authentication failed` | Logged at WARN with the reason; with `log_level = "trace"`, successful logins are also logged |

## Tips

- **Client timeouts while paused.** Stopping at a breakpoint stalls the
  KMIP connection, so the client may give up while you step. Re-run the
  client after you continue.
- **Token expiry while paused.** The role uses `token_ttl=8h` so that long
  debugging sessions don't hit re-login (`sessionToken`). To debug re-login
  itself, set the TTL low with
  `bao write auth/cert/certs/kmip ... token_ttl=30s`.
- **Unit tests are faster than a live server.** Run
  `dlv test ./internal/kmip -- -test.run <Name>` or
  `dlv test ./internal/builtin/logical/transit -- -test.run KMIP`.
- **Other clients.** PyKMIP and similar clients can use `ca.pem`,
  `client.pem` and `client.key` against `127.0.0.1:5696`.
- **Raw audit log.** `audit.log` uses `log_raw`, so key material appears
  in plain text. Use it for local debugging only.
