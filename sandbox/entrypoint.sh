#!/bin/bash
set -euo pipefail

CA_SRC="${OOB_CA_CERT:-/certs/ca.crt}"
if [[ -f "$CA_SRC" ]]; then
  cp "$CA_SRC" /usr/local/share/ca-certificates/oob-proxy-ca.crt
  # Alpine update-ca-certificates needs root
  update-ca-certificates 2>/dev/null || true
  # Also export for Python/requests and curl explicit trust if needed
  export SSL_CERT_FILE="${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}"
  export REQUESTS_CA_BUNDLE="${REQUESTS_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
  export CURL_CA_BUNDLE="${CURL_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
  echo "[sandbox] trusted OOB proxy CA from $CA_SRC"
else
  echo "[sandbox] WARNING: no CA at $CA_SRC — HTTPS via MITM proxy will fail TLS verify" >&2
fi

exec "$@"
