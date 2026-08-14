#!/usr/bin/env bash
# Prove: sandbox has zero secrets; allowlisted HTTPS works via proxy injection;
# non-allowlisted destinations are denied.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Building and starting stack"
docker compose up --build -d

echo "==> Waiting for proxy health"
for i in $(seq 1 30); do
  if docker compose exec -T egress-proxy wget -qO- http://127.0.0.1:8080/healthz 2>/dev/null | grep -q ok; then
    break
  fi
  sleep 1
done

echo ""
echo "==> 1) Sandbox env has NO secrets"
docker compose exec -T agent-sandbox /bin/sh -c \
  'echo "DEMO_API_KEY=${DEMO_API_KEY:-<unset>}"; env | grep -iE "key|token|secret" || echo "(no key/token/secret env vars)"'

echo ""
echo "==> 2) Allowlisted HTTPS (httpbin) — proxy injects Authorization out-of-band"
docker compose exec -T agent-sandbox \
  curl -sS -x http://egress-proxy:8080 https://httpbin.org/headers | tee /tmp/oob-headers.json
echo ""
if grep -q 'sk-demo-oob-not-in-sandbox\|Bearer' /tmp/oob-headers.json 2>/dev/null; then
  echo "OK: injected Authorization visible to upstream (echoed by httpbin)"
else
  echo "NOTE: check JSON above for Authorization / X-Oob-Demo headers"
fi

echo ""
echo "==> 3) Client-forged Authorization is replaced by proxy"
docker compose exec -T agent-sandbox \
  curl -sS -x http://egress-proxy:8080 \
    -H 'Authorization: Bearer forged-by-agent' \
    https://httpbin.org/headers | jq -r '.headers.Authorization // .headers.authorization // empty'

echo ""
echo "==> 4) Default-deny: non-allowlisted host fails"
set +e
docker compose exec -T agent-sandbox \
  curl -sS -o /tmp/deny.out -w "HTTP %{http_code}\n" -x http://egress-proxy:8080 \
  https://example.org/ 2>/tmp/deny.err
deny_ec=$?
set -e
echo "curl exit=$deny_ec"
cat /tmp/deny.err 2>/dev/null || true
docker compose exec -T agent-sandbox cat /tmp/deny.out 2>/dev/null || true

echo ""
echo "==> 5) Proxy access log (destinations only, no secrets)"
docker compose logs --tail=20 egress-proxy

echo ""
echo "Demo complete."
