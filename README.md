# out-of-band-secret-proxy

Mandatory **egress choke point** for untrusted agent sandboxes: domain allowlist, out-of-band secret injection, destination logging. The agent process has **zero** API keys in its environment or filesystem; the proxy injects credentials on allowlisted HTTPS requests.

Implements MVP: *Mandatory Egress Proxy (domain allowlist + inject secrets + basic logging)* and *Secrets never live inside the agent environment.*

```text
┌─────────────────────────┐         agent-net (internal)        ┌──────────────────────┐
│  agent-sandbox          │  HTTPS_PROXY=http://egress-proxy    │  egress-proxy        │
│  (no secrets)           │ ──────────────────────────────────► │  allowlist + MITM    │
│  curl / python / agent  │                                     │  inject Authorization│
└─────────────────────────┘                                     │  secrets from env    │
                                                                └──────────┬───────────┘
                                                                           │ edge network
                                                                           ▼
                                                                    Public APIs
                                                              (OpenAI, GitHub, …)
```

## Features

| Capability | Behavior |
|------------|----------|
| Forward proxy | HTTP + HTTPS (`CONNECT`) on one listen address |
| Default-deny | Only hosts present in config with `"allow": true` |
| OOB injection | Per-host header map; values from `${ENV}` at proxy boot |
| Client override block | Injected headers always replace client-supplied values |
| MITM TLS | Local CA mints leaf certs so the proxy can rewrite HTTPS |
| Logging | JSON access lines: host, path, status — **never** secret values |
| Response strip | Optional `strip_response_headers` |
| Network split | Compose: sandbox on `internal` network; only proxy has egress |

## Quickstart (demo)

Requirements: Docker Compose, optional Go 1.22+ for local unit tests.

```bash
# Boot proxy + zero-secret sandbox
docker compose up --build -d

# Full proof script
./scripts/demo.sh
```

Manual checks:

```bash
# Sandbox has no secrets
docker compose exec agent-sandbox env | grep -iE 'key|token|secret' || echo none

# Allowlisted call — httpbin echoes headers the proxy injected
docker compose exec agent-sandbox \
  curl -sS https://httpbin.org/headers

# Denied host
docker compose exec agent-sandbox \
  curl -sS -o /dev/null -w '%{http_code}\n' https://example.org/ || true

# Proxy logs (destinations only)
docker compose logs egress-proxy
```

Expected: `Authorization: Bearer sk-demo-oob-not-in-sandbox` appears in the httpbin response even though that value is **not** in the sandbox environment (`DEMO_API_KEY` is set only on `egress-proxy`).

## Configuration

JSON file (see `config/config.example.json` and `config/config.demo.json`):

```json
{
  "listen_addr": ":8080",
  "ca_cert_file": "/data/certs/ca.crt",
  "ca_key_file": "/data/certs/ca.key",
  "default_deny": true,
  "rules": {
    "api.openai.com": {
      "allow": true,
      "inject": {
        "Authorization": "Bearer ${OPENAI_API_KEY}"
      },
      "strip_request_headers": ["Authorization"]
    },
    "*.github.com": {
      "allow": true,
      "inject": {
        "Authorization": "Bearer ${GITHUB_TOKEN}"
      }
    }
  }
}
```

- **Exact host** or **`*.suffix`** wildcard patterns.
- Inject values expand `${ENV_NAME}` from the **proxy** process environment (fail-fast if missing/empty).
- Sandbox must trust the MITM CA (`sandbox/entrypoint.sh` installs `/certs/ca.crt`).
- Clients use standard `HTTP_PROXY` / `HTTPS_PROXY`.

### Standalone binary

```bash
make build genca
export DEMO_API_KEY=sk-test
./bin/oob-proxy -config config/config.demo.json
# elsewhere:
export HTTPS_PROXY=http://127.0.0.1:8080
export SSL_CERT_FILE=$PWD/certs/ca.crt
curl -sS https://httpbin.org/headers
```

## Plug into PoC 1 (`agent-remote-exec`)

See `scripts/poc1-snippet.yml`. Summary:

1. Attach `agent-sandbox` only to an **internal** bridge (`agent-net`).
2. Run `egress-proxy` on `agent-net` + `edge` (uplink).
3. Set sandbox `HTTP(S)_PROXY=http://egress-proxy:8080` and trust the shared CA volume.
4. Keep API keys exclusively on the proxy service / secret store.
5. Gateway SSH path unchanged; agent tools that call out use the proxy automatically when env is set.

## Security model (PoC limits)

**Enforced here**

- Secrets never mounted into or env-injected into `agent-sandbox`.
- Destination allowlist default-deny at the proxy application layer.
- Internal Docker network prevents sandbox from bypassing the proxy via direct routing (no default gateway to WAN).

**Not a full production control plane**

- MITM CA private key is as sensitive as the API keys; protect `/data/certs`.
- Agents that ignore `HTTPS_PROXY` still cannot route out on `internal` networks, but host-level iptables/egress policies are recommended in production.
- No per-tenant auth on the proxy listen port — rely on network isolation (bridge only reachable from sandbox).
- HTTP/2 to origin is forced down to HTTP/1.1 on the MITM leg.
- Do not log inject maps or env secrets (access log is destination metadata only).

## Layout

```text
cmd/proxy/           Main proxy binary
cmd/genca/           MITM CA helper
internal/config/     JSON config + allowlist match
internal/certs/      CA load/generate + leaf mint
internal/proxy/      CONNECT MITM + HTTP forward + inject
config/              Example + demo rule maps
sandbox/             Zero-secret agent image (trusts CA)
scripts/demo.sh      End-to-end proof
scripts/poc1-snippet.yml
docker-compose.yml   edge + internal agent-net
```

## Tests

```bash
make test
```

## License

MIT — see `LICENSE`.
