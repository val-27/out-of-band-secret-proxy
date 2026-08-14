FROM alpine:3.20

RUN apk add --no-cache \
    bash \
    curl \
    ca-certificates \
    python3 \
    py3-pip \
    jq \
    bind-tools

# MITM CA is mounted at runtime and installed by entrypoint.
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

WORKDIR /workspace

# Zero secrets in image or default env. Proxy endpoint only.
ENV HTTP_PROXY=http://egress-proxy:8080 \
    HTTPS_PROXY=http://egress-proxy:8080 \
    http_proxy=http://egress-proxy:8080 \
    https_proxy=http://egress-proxy:8080 \
    NO_PROXY=localhost,127.0.0.1 \
    no_proxy=localhost,127.0.0.1

ENTRYPOINT ["/entrypoint.sh"]
CMD ["tail", "-f", "/dev/null"]
