# kmipctl: run KMIP operations one at a time

`kmipctl` sends exactly one KMIP operation per invocation to the OpenBao
KMIP listener. Use it to trace or debug a single operation end to end, in
place of the all-in-one PoC client in [`../client`](../client/main.go).

It covers every operation the server supports:

| Operation | Command |
|---|---|
| Discover Versions | `discover-versions` |
| Query | `query` |
| Create | `create` |
| Register | `register` |
| Get | `get` |
| Get Attributes | `get-attributes` |
| Get Attribute List | `get-attribute-list` |
| Locate | `locate` |
| Activate | `activate` |
| Revoke | `revoke` |
| Destroy | `destroy` |
| Add Attribute | `add-attribute` |
| Modify Attribute | `modify-attribute` |
| Delete Attribute | `delete-attribute` |

Only AES Symmetric Keys (128 and 256 bits) are supported by the server.

## 0. Prerequisites

Set up and start the server as described in [`../debug/README.md`](../debug/README.md):

```sh
cd internal/kmip/poc/kmip-poc-run
./debug/kmip-debug.sh gen
# start `bao server -config=~/bao-kmip-debug/config.hcl` (VS Code or dlv)
./debug/kmip-debug.sh configure
```

Build `kmipctl` into the debug directory. `env.sh` puts that directory on
your `PATH`:

```sh
go build -o ~/bao-kmip-debug/kmipctl ./internal/kmip/poc/kmip-poc-run/kmipctl   # from repo root
source ~/bao-kmip-debug/env.sh
kmipctl help
```

By default `kmipctl` uses `127.0.0.1:5696` and the certificates in
`~/bao-kmip-debug`. To change that, set `WORK=<dir>` or use the global
flags and environment variables:

| Flag | Env | Default |
|---|---|---|
| `-addr` | `KMIP_ADDR` | `127.0.0.1:5696` |
| `-ca` | `KMIP_CA` | `$WORK/ca.pem` |
| `-cert` | `KMIP_CERT` | `$WORK/client.pem` |
| `-key` | `KMIP_KEY` | `$WORK/client.key` |
| `-version` | | negotiated; force one of `1.0` to `1.4` |
| `-timeout` | | `5m`, long enough to sit at breakpoints |

Global flags go **before** the operation, as in
`kmipctl -version 1.2 get <id>`. The object ID can be passed positionally
or with `-id`, before or after the operation flags. Diagnostics such as
`# connected to ...` go to stderr, so stdout can be captured.

## 1. Server capabilities

```sh
kmipctl discover-versions      # protocol versions the server offers
kmipctl query                  # vendor, supported operations and object types
```

## 2. Create a key

```sh
ID=$(kmipctl create -name demo-key -group payments \
       -contact ops@example.com -attr x-owner=alice \
       -length 256 -usage encrypt,decrypt)
echo $ID
```

| Flag | Meaning |
|---|---|
| `-length` | `128` or `256` (default `256`) |
| `-usage` | Comma list of `encrypt`, `decrypt`, `wrap`, `unwrap`, `sign`, `verify`, `export`, `mac-generate`, `mac-verify`, `derive`, or a number |
| `-name`, `-group` | Name and Object Group; repeatable |
| `-attr x-k=v` | Custom attribute; repeatable; must start with `x-` |
| `-contact` | Contact Information |
| `-activation-date` | `now`, `+1h` or RFC 3339. Without it the key starts **PreActive** |

## 3. Register client-supplied key material

```sh
R1=$(kmipctl register -key-hex 00112233445566778899aabbccddeeff -name imported)
R2=$(kmipctl register -key-b64 "$(openssl rand -base64 32)")
R3=$(kmipctl register -random 256 -name generated)  # prints the key to stderr
```

`register` takes the same `-usage`, `-name`, `-group`, `-attr` and
`-contact` flags as `create`.

## 4. Activate

```sh
kmipctl get-attributes $ID -attr State     # PreActive
kmipctl activate $ID
kmipctl get-attributes $ID -attr State     # Active
```

## 5. Get key material

```sh
kmipctl get $ID                    # hex
kmipctl get $ID -encoding base64
```

## 6. Read attributes

```sh
kmipctl get-attribute-list $ID                          # names only
kmipctl get-attributes $ID                              # all values
kmipctl get-attributes $ID -attr State -attr x-owner    # selected values
kmipctl get-attributes $ID -attr "Cryptographic Usage Mask"
```

Multi-valued attributes such as Name, Object Group and `x-*` are printed
with their index, for example `Name[1]`.

## 7. Locate

All filters are combined with AND.

```sh
kmipctl locate -name demo-key
kmipctl locate -group payments -state active -length 256
kmipctl locate -attr x-owner=alice
kmipctl locate -usage encrypt,decrypt
kmipctl locate -state preactive -max 10 -offset 10      # paging; offset needs KMIP 1.3+
kmipctl locate                                          # everything
```

States: `preactive`, `active`, `deactivated`, `compromised`, `destroyed`,
`destroyed-compromised`. The total match count is printed to stderr.

## 8. Change attributes

Only Name, Object Group, Contact Information and `x-*` attributes can be
changed by the client.

```sh
kmipctl add-attribute    $ID -attr Name    -value demo-key-alias   # → Name[1]
kmipctl add-attribute    $ID -attr x-owner -value bob              # → x-owner[1]
kmipctl modify-attribute $ID -attr x-owner -index 1 -value carol
kmipctl modify-attribute $ID -attr "Contact Information" -value sec@example.com
kmipctl delete-attribute $ID -attr x-owner -index 1
kmipctl get-attributes   $ID -attr Name -attr x-owner -attr "Contact Information"
```

If `-index` is omitted it defaults to `0`.

## 9. Revoke

```sh
# Normal retirement → Deactivated
kmipctl revoke $ID -reason cessation -message "rotated"

# Compromise → Compromised (records Compromise Occurrence Date)
kmipctl revoke $ID -reason key-compromise -compromise-date -1h -message leaked

kmipctl get-attributes $ID -attr State -attr "Revocation Reason"
```

Reasons: `unspecified`, `key-compromise`, `ca-compromise`,
`affiliation-changed`, `superseded`, `cessation`, `privilege-withdrawn`.

A non-compromise revoke needs an **Active** object (Active → Deactivated).
A compromise revoke works from PreActive, Active or Deactivated
(→ Compromised) and from Destroyed (→ DestroyedCompromised).

## 10. Destroy

```sh
kmipctl destroy $ID       # an Active object must be revoked first
kmipctl get $ID           # fails: ItemNotFound, key material destroyed
kmipctl get-attributes $ID -attr State     # Destroyed / DestroyedCompromised
```

## 11. Forcing a protocol version

```sh
for v in 1.0 1.1 1.2 1.3 1.4; do kmipctl -version $v get $R1 | tail -1; done
```

## Debugging one operation

1. Start the server under the debugger. Set a breakpoint on the handler in
   `internal/kmip/operations.go`, for example `(*Server).revoke`, and on the
   matching transit path in `internal/builtin/logical/transit/path_kmip.go`,
   for example `pathKMIPObjectRevokeWrite`.
2. Run the single command, for example `kmipctl revoke $ID -reason cessation`.
3. Each invocation opens a new TLS connection. Expect `onConnect` and
   `login` (cert auth) to fire first, then the operation, then
   `onTerminate`.
4. The `-timeout` of 5 minutes lets you step through without the client
   giving up. Use `-timeout 30m` for longer sessions.
5. Check the result with `bao read transit/kmip/object/$ID` and in
   `~/bao-kmip-debug/audit.log`.

To debug the client side as well, use the "KMIP PoC client" launch config
pattern from `launch.json`: point `program` at this directory and set
`args` to an operation, for example `["get", "<id>"]`.

## Notes

- `kmipctl <operation> -h` dials the server before it prints the
  operation's flags, so the server must be reachable.
- Without `-version`, every connection currently negotiates **KMIP 1.0**.
  The server's Discover Versions response lists `SupportedVersions` in
  ascending order (`internal/kmip/server.go`), and clients pick the first
  entry. KMIP expects the most-preferred version first, so reversing that
  list makes clients negotiate 1.4.
