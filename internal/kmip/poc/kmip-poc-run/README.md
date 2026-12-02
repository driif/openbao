# KMIP for Transit PoC runner

`run.sh` builds `bao` from this tree and generates a throwaway CA plus server
and client certificates. It then starts `bao server` with:

- an HTTPS listener on `127.0.0.1:8200`;
- a `kmip` listener on `127.0.0.1:5696`;
- a file audit device.

The script initializes and unseals the server, mounts `transit`, and
configures cert auth with a batch-token role. It finishes by running
[`client/`](client/main.go) against every KMIP version from 1.0 to 1.4.

```sh
./run.sh                 # run the scenario, then stop the server
KEEP=1 ./run.sh          # leave the server running for other KMIP clients
WORK=/tmp/kmip ./run.sh  # keep generated files in a fixed directory
```

Requirements: Go and `openssl`.

## What the client does (per protocol version)

1. Create an AES-256 key with a Name.
2. Activate it and Get it (Raw format).
3. Locate it by Name.
4. Add the custom attribute `x-owner` and check the State through Get
   Attributes.
5. Revoke it (Cessation of Operation) and Destroy it, then confirm that Get
   now fails.
6. Register a client-supplied AES-128 key and Get it back.
7. Run Query (Operations, Objects).

After the client finishes, the script lists the KMIP objects through the
HTTP API and counts audit-log entries per request path. Every KMIP
operation appears as a `transit/kmip/...` request, and key material is
HMAC'd in the audit log.

## Using another KMIP client

Run with `KEEP=1`. The script then prints the CA and client certificate
paths. Point any KMIP 1.x client at `127.0.0.1:5696` with those files; for
example, PyKMIP's `pykmip.conf` takes `certfile`, `keyfile` and
`ca_certs`.

## Limitations

- Only Symmetric Keys (AES-128 and AES-256) are supported. Locate scans all
  objects, KMIP is not served on standby nodes, and the KMIP listener has
  no rate-limit quotas.
- The `kmip` listener must not be the first listener in the config, because
  the server derives its API address from the first listener.

The [RFC draft](../../../../website/content/community/rfcs/transit-kmip.mdx)
lists the full set of open points.
