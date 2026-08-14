FROM golang:1.22-alpine AS build
WORKDIR /src
RUN apk add --no-cache git ca-certificates
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/oob-proxy ./cmd/proxy \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/genca ./cmd/genca

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata wget \
 && adduser -D -H -u 65532 nonroot
WORKDIR /app
COPY --from=build /out/oob-proxy /app/oob-proxy
COPY --from=build /out/genca /app/genca
COPY config/config.demo.json /etc/oob-proxy/config.json
RUN mkdir -p /data/certs && chown -R nonroot:nonroot /data /app
USER nonroot
EXPOSE 8080
ENV OOB_CONFIG=/etc/oob-proxy/config.json
ENTRYPOINT ["/app/oob-proxy"]
CMD ["-config", "/etc/oob-proxy/config.json"]
