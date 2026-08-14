# Out-of-Band Secret Proxy: Architecture & Manual Testing Guide

## 1. Executive Summary & Core Objectives

The **Out-of-Band (OOB) Secret Proxy** is a security-focused egress proxy and network gateway designed for untrusted AI agent execution environments (sandboxes). 

When autonomous agents execute untrusted code or process untrusted inputs, granting them raw API keys (such as `OPENAI_API_KEY`, `GITHUB_TOKEN`, or database credentials) creates significant security risks—including credential exfiltration via prompt injection or malicious network egress.

The OOB Secret Proxy eliminates this risk by maintaining a **Zero-Secret Sandbox Model**:
1. **Zero Secret Footprint in Sandbox**: The agent environment contains zero API credentials in its environment variables, filesystem, or memory.
2. **Mandatory Egress Choke Point**: The agent container is bound exclusively to an isolated internal Docker network with no direct default routing to the external WAN. All egress traffic MUST pass through the proxy.
3. **Domain Allowlisting (Default Deny)**: Outbound requests are blocked unless the target hostname matches explicit allowlist patterns (exact host match or wildcard domain patterns).
4. **Out-of-Band Secret Injection**: For allowlisted destinations, the proxy injects mandatory authentication headers (e.g., `Authorization: Bearer <TOKEN>`) derived from environment variables present **only** on the proxy service host.
5. **Client Forgery Override**: Any attempt by the client sandbox to forge or supply custom authorization headers is stripped and replaced by the proxy's authoritative injected value.
6. **Destination-Only Logging**: Access logs capture routing metadata (destination host, path, HTTP status, timestamp) while strictly omitting credential values.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph SandboxEnv ["Agent Sandbox (Internal Network: agent-net)"]
        Agent["Agent Process / Client Tooling<br/>(curl, Python, SDKs)<br/>• HTTP_PROXY=http://egress-proxy:8080<br/>• HTTPS_PROXY=http://egress-proxy:8080<br/>• NO Secrets in env/disk"]
        RootCA["Local MITM CA Cert<br/>(/certs/ca.crt)"]
        Agent -->|1. HTTP / HTTPS Request| AgentNet
    end

    subgraph InternalNet ["Network Boundary"]
        AgentNet["docker internal bridge (agent-net)<br/>• No default route to internet"]
    end

    subgraph ProxyService ["Egress Proxy Container (egress-proxy)"]
        ProxyListen["Listen Port :8080<br/>• HTTP Forward & HTTPS CONNECT"]
        RulesEngine["Rules & Allowlist Engine<br/>• Default Deny<br/>• Exact / Wildcard Matching"]
        MITMEngine["TLS MITM Engine<br/>• Dynamic Leaf Cert Generation<br/>• Uses CA Key (/data/certs/ca.key)"]
        Injector["Header Transformation<br/>• Inject ${ENV} Secrets OOB<br/>• Strip forged client headers"]
        Logger["Structured JSON Logger<br/>• Redacts secret values"]

        AgentNet -->|2. Forward Proxy / CONNECT| ProxyListen
        ProxyListen --> RulesEngine
        RulesEngine -->|Deny| BlockResp["403 Forbidden Response"]
        RulesEngine -->|Allow HTTP| Injector
        RulesEngine -->|Allow HTTPS| MITMEngine
        MITMEngine --> Injector
        Injector --> Logger
    end

    subgraph Uplink ["Uplink Network (edge)"]
        EdgeNet["Edge Bridge Network / Internet WAN"]
        Logger -->|3. Clean Request with Injected Secrets| EdgeNet
    end

    subgraph ExternalServices ["External Target Services"]
        EdgeNet -->|HTTPS Request| OpenAI["api.openai.com"]
        EdgeNet -->|HTTPS Request| GitHub["api.github.com"]
        EdgeNet -->|HTTP Request| Httpbin["httpbin.org"]
    end

    classDef security fill:#f9f2f2,stroke:#d9534f,stroke-width:2px;
    classDef proxy fill:#e8f4f8,stroke:#0275d8,stroke-width:2px;
    classDef external fill:#f4f8e8,stroke:#5cb85c,stroke-width:2px;

    class SandboxEnv security;
    class ProxyService proxy;
    class ExternalServices external;
```

---

## 3. Core Component Breakdown

### 3.1 Proxy Server (`cmd/proxy`, [`internal/proxy`](file:///Users/jpvalentine/Workspace/ArqBound-poc/out-of-band-secret-proxy/internal/proxy/proxy.go))
- **`Server`**: Implements the main proxy listener handling both plain HTTP proxy requests and HTTPS `CONNECT` tunnels.
- **TLS MITM Engine**: Intercepts `CONNECT` requests for allowlisted domains, completes the TLS handshake with the sandbox using dynamically generated leaf certificates signed by the proxy's internal Certificate Authority (CA), and demuxes internal HTTP/1.1 requests.
- **Header Injection & Stripping**: Reads the rule configuration for the matched destination host. Removes request headers specified in `strip_request_headers` or matching injection keys, then expands `${ENV_NAME}` tokens from the proxy's environment and appends/replaces them on the outbound request.

### 3.2 Certificate Authority Helper (`cmd/genca`, [`internal/certs`](file:///Users/jpvalentine/Workspace/ArqBound-poc/out-of-band-secret-proxy/internal/certs/ca.go))
- **`Authority`**: Manages the root CA certificate and RSA private key.
- **`genca` binary**: Generates a self-signed root CA cert/key pair on startup if one does not already exist in the `/data/certs` volume.
- **Dynamic Leaf Minting**: On TLS `CONNECT` interception, mints leaf X.509 certificates on-the-fly for requested hostnames (with appropriate Subject Alternative Names) and caches them in memory.

### 3.3 Rule & Config Engine ([`internal/config`](file:///Users/jpvalentine/Workspace/ArqBound-poc/out-of-band-secret-proxy/internal/config/config.go))
- **Config Parser**: Loads JSON configuration specifying listening addresses, CA key/cert paths, default fallback policies, and target rules.
- **Host Matcher**: Evaluates requests against host rules:
  - Exact match (e.g., `api.openai.com`)
  - Wildcard domain match (e.g., `*.github.com`)
  - Case-insensitive evaluation
- **Fail-Fast Environment Resolution**: Validates that all referenced secret environment variables (`${VAR_NAME}`) are set and non-empty in the proxy environment when loaded.

### 3.4 Agent Sandbox ([`sandbox/`](file:///Users/jpvalentine/Workspace/ArqBound-poc/out-of-band-secret-proxy/sandbox))
- **Isolated Execution Workspace**: Container image containing tools like `curl`, Python, or agent runtimes.
- **CA Trust Integration**: Bootstraps trust by loading the shared root CA cert from `/certs/ca.crt` into standard trust stores (`/etc/ssl/certs/ca-certificates.crt`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`).
- **Proxy Configuration**: Preconfigured with `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` pointing to `http://egress-proxy:8080`.

---

## 4. Network Security & Isolation Guarantees

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                          Docker Host Network                                │
│                                                                             │
│  ┌──────────────────────────┐      agent-net (internal: true)               │
│  │   agent-sandbox          │  ◄────────────────────────────────┐           │
│  │   (NO default GW/WAN)    │                                   │           │
│  └────────────┬─────────────┘                                   │           │
│               │ HTTP(S)_PROXY=http://egress-proxy:8080          │           │
│               ▼                                                 │           │
│  ┌──────────────────────────┐                                   │           │
│  │   egress-proxy           │ ─── (Bridge Interface 1) ─────────┘           │
│  │   (holds API keys)       │                                               │
│  └────────────┬─────────────┘                                               │
│               │ (Bridge Interface 2)                                        │
│               ▼                                                             │
│         edge network ──► Internet / WAN (OpenAI, GitHub, etc.)              │
└─────────────────────────────────────────────────────────────────────────────┘
```

1. **Docker Network Separation**:
   - `agent-net`: Created with `internal: true`. Containers on this network have **no outbound default gateway** and cannot establish direct TCP/UDP socket connections to any external IP.
   - `edge`: Standard bridge network connected to the host WAN, accessible **only** by `egress-proxy`.
2. **Layer 7 Enforcement**:
   - Even if an agent process attempts to bypass proxy environment variables (`HTTP_PROXY`), IP-level traffic cannot route directly to the WAN.
   - Any proxy connection attempted for a non-allowlisted destination returns `403 Forbidden`.

---

## 5. Configuration Specification

The proxy configuration is defined in a JSON file (e.g. `config/config.demo.json`):

```json
{
  "listen_addr": ":8080",
  "ca_cert_file": "/data/certs/ca.crt",
  "ca_key_file": "/data/certs/ca.key",
  "default_deny": true,
  "rules": {
    "httpbin.org": {
      "allow": true,
      "inject": {
        "Authorization": "Bearer ${DEMO_API_KEY}",
        "X-Oob-Demo": "injected-by-proxy"
      },
      "strip_request_headers": ["Authorization", "X-Oob-Demo"]
    },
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

### Configuration Fields

| Field | Type | Description |
|---|---|---|
| `listen_addr` | string | Bind address for the HTTP/HTTPS proxy listener (e.g., `:8080`). |
| `ca_cert_file` | string | Path to PEM-encoded root CA certificate. |
| `ca_key_file` | string | Path to PEM-encoded root CA private key. |
| `default_deny` | boolean | If `true`, requests to destinations not matched in `rules` are rejected with `403 Forbidden`. |
| `rules` | map | Domain pattern map defining permissions and header injection policies. |
| `rules.<pattern>.allow` | boolean | Specifies whether egress to hostnames matching `<pattern>` is permitted. |
| `rules.<pattern>.inject` | map | Key-value map of headers to inject into requests. Values can reference proxy env vars `${ENV_VAR}`. |
| `rules.<pattern>.strip_request_headers` | array | List of incoming client request headers to strip before injecting proxy headers. |

---

## 6. Manual Testing & Verification Instructions

Follow these step-by-step instructions to manually test and verify all security and functional controls of the Out-of-Band Secret Proxy.

### Prerequisites
- Docker & Docker Compose installed on the host system.
- Standard shell tools (`curl`, `jq`, `grep`).

---

### Step 1: Build & Launch Container Stack

Launch the demo topology using Docker Compose:

```bash
docker compose up --build -d
```

**Verification**:
Check that all services (`egress-proxy`, `ca-share`, `agent-sandbox`) start cleanly:

```bash
docker compose ps
```

Ensure `egress-proxy` is healthy by querying the healthcheck endpoint:

```bash
docker compose exec egress-proxy wget -qO- http://127.0.0.1:8080/healthz
```
*Expected Output:* `ok`

---

### Step 2: Test Scenario 1 — Verify Zero Secrets in Sandbox Environment

Verify that the agent sandbox environment contains no API keys or secret tokens.

```bash
docker compose exec agent-sandbox /bin/sh -c 'env | grep -iE "key|token|secret|pass|auth" || echo "NO_SECRETS_FOUND"'
```

*Expected Result*:
```text
NO_SECRETS_FOUND
```
*(Notice that `DEMO_API_KEY`, `OPENAI_API_KEY`, or `GITHUB_TOKEN` are completely missing from the sandbox).*

---

### Step 3: Test Scenario 2 — Allowlisted HTTPS Egress & OOB Secret Injection

Execute an HTTPS request from the zero-secret sandbox to the allowlisted host `httpbin.org`:

```bash
docker compose exec agent-sandbox curl -sS https://httpbin.org/headers
```

*Expected Result*:
```json
{
  "headers": {
    "Accept": "*/*",
    "Authorization": "Bearer sk-demo-oob-not-in-sandbox",
    "Host": "httpbin.org",
    "User-Agent": "curl/8.10.1",
    "X-Oob-Demo": "injected-by-proxy"
  }
}
```
*Verification Points*:
1. The request succeeds over HTTPS via TLS MITM transparently.
2. `httpbin.org` echoes `Authorization: Bearer sk-demo-oob-not-in-sandbox` and `X-Oob-Demo: injected-by-proxy`.
3. The credential was injected **out-of-band** by `egress-proxy`.

---

### Step 4: Test Scenario 3 — Prevent Client-Forged Credential Override

Attempt to forge a custom `Authorization` header from within the agent sandbox:

```bash
docker compose exec agent-sandbox curl -sS \
  -H 'Authorization: Bearer agent-forged-fake-token' \
  https://httpbin.org/headers
```

*Expected Result*:
```json
{
  "headers": {
    "Authorization": "Bearer sk-demo-oob-not-in-sandbox"
  }
}
```
*Verification Points*:
- The client-supplied header `agent-forged-fake-token` was stripped by `strip_request_headers` / injection logic and overridden by the proxy's authentic key.

---

### Step 5: Test Scenario 4 — Default-Deny Host Enforcement

Attempt to issue an outbound request to an un-allowlisted domain (e.g., `https://example.org/`):

```bash
docker compose exec agent-sandbox curl -sS -i https://example.org/ || true
```

*Expected Result*:
```text
HTTP/1.1 403 Forbidden
Content-Type: text/plain; charset=utf-8
X-Content-Type-Options: nosniff
Date: ...
Content-Length: 37

forbidden: destination not allowlisted
```
*Verification Points*:
- The request is intercepted and denied with an HTTP `403 Forbidden` status code.

---

### Step 6: Test Scenario 5 — Inspect Structured Logs & Verify No Secret Leakage

Inspect the output logs of the `egress-proxy` container:

```bash
docker compose logs --tail=30 egress-proxy
```

*Expected Result*:
Structured JSON logs resembling:
```json
{"time":"...","level":"INFO","msg":"access","action":"allow","proto":"https","host":"httpbin.org","pattern":"httpbin.org","method":"GET","path":"/headers","status":200,"duration":"..."}
{"time":"...","level":"INFO","msg":"access","action":"deny","proto":"https","host":"example.org","pattern":"","method":"CONNECT","path":"","status":403,"duration":"...","reason":"not allowlisted"}
```
*Verification Points*:
- Logs explicitly document `action`, `host`, `path`, and `status`.
- Secret strings (`sk-demo-oob-not-in-sandbox`) are **never** written to stdout or proxy log files.

---

### Step 7: Test Scenario 6 — Verify Direct WAN Network Isolation

Test that the sandbox cannot bypass the proxy by issuing a raw IP connection or ignoring proxy environment variables:

```bash
docker compose exec agent-sandbox curl --noproxy '*' --connect-timeout 3 https://1.1.1.1/ || echo "BLOCKED_AS_EXPECTED"
```

*Expected Result*:
```text
curl: (28) Failed to connect to 1.1.1.1 port 443 after ... ms: Couldn't connect to server
BLOCKED_AS_EXPECTED
```
*Verification Points*:
- Direct TCP egress fails because the sandbox container resides on an `internal: true` Docker network without internet routing.

---

### Step 8: Automated Verification Execution

You can run the automated proof script which executes all of the above tests sequentially:

```bash
./scripts/demo.sh
```

---

## 7. Operational & Production Considerations

1. **Root CA Key Protection**: The `/data/certs/ca.key` file grants full MITM capability for sandbox traffic. In production, ensure key files are strictly permissions-restricted (e.g., mode `0600`, owned by nonroot) and stored in secure volume mounts or KMS-backed secret stores.
2. **Credential Rotation**: Secret environment variables (`OPENAI_API_KEY`, etc.) are resolved when the proxy starts. Proxy service restarts or signal handlers should be triggered upon credential rotation.
3. **HTTP/2 & ALPN**: The current PoC demuxes MITM traffic down to HTTP/1.1 between proxy and sandbox. Upstream connections use standard Go `http.Transport` supporting HTTP/1.1 and HTTP/2.
4. **Host-Level Firewalling**: Combine container-level `internal: true` network definitions with host `iptables` / eBPF egress rules in production clusters for multi-tenant isolation.
