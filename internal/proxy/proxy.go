package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/arqbound/out-of-band-secret-proxy/internal/certs"
	"github.com/arqbound/out-of-band-secret-proxy/internal/config"
)

// Server is an HTTP/HTTPS forward proxy with domain allowlist and OOB injection.
type Server struct {
	cfg    *config.Config
	ca     *certs.Authority
	log    *slog.Logger
	client *http.Client
}

// New creates a proxy server.
func New(cfg *config.Config, ca *certs.Authority, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg: cfg,
		ca:  ca,
		log: logger,
		client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy:                 nil,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          100,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				DialContext: (&net.Dialer{
					Timeout:   15 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
			},
		},
	}
}

// Handler returns the http.Handler for the proxy listener.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	// Liveness: direct origin-form GET /healthz (not absolute-form proxy requests).
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" && r.URL.Host == "" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}

	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	host := r.URL.Hostname()
	if host == "" {
		host = stripPort(r.Host)
	}
	host = strings.ToLower(host)

	rule, pattern, allowed := s.cfg.MatchRule(host)
	if !allowed {
		s.logAccess("deny", "http", host, pattern, r.Method, r.URL.Path, http.StatusForbidden, time.Since(start), "not allowlisted")
		http.Error(w, "forbidden: destination not allowlisted", http.StatusForbidden)
		return
	}

	target := r.URL
	if !target.IsAbs() {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		target = &url.URL{
			Scheme:   scheme,
			Host:     r.Host,
			Path:     r.URL.Path,
			RawQuery: r.URL.RawQuery,
		}
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	applyInjection(outReq.Header, rule)
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")
	removeHopByHop(outReq.Header)

	resp, err := s.client.Do(outReq)
	if err != nil {
		s.logAccess("error", "http", host, pattern, r.Method, r.URL.Path, 0, time.Since(start), err.Error())
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripResponse(resp.Header, rule)
	removeHopByHop(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	s.logAccess("allow", "http", host, pattern, r.Method, r.URL.Path, resp.StatusCode, time.Since(start), fmt.Sprintf("bytes=%d inject=%d", n, len(rule.Inject)))
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hostPort := r.Host
	if hostPort == "" {
		hostPort = r.URL.Host
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		port = "443"
		hostPort = net.JoinHostPort(host, port)
	}
	host = strings.ToLower(host)

	rule, pattern, allowed := s.cfg.MatchRule(host)
	if !allowed {
		s.logAccess("deny", "connect", host, pattern, r.Method, "", http.StatusForbidden, time.Since(start), "not allowlisted")
		http.Error(w, "forbidden: destination not allowlisted", http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}

	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		s.log.Error("hijack failed", "err", err)
		return
	}

	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close()
		return
	}
	if err := bufrw.Flush(); err != nil {
		clientConn.Close()
		return
	}

	leaf, err := s.ca.CertificateFor(host)
	if err != nil {
		s.log.Error("mint cert failed", "host", host, "err", err)
		clientConn.Close()
		return
	}

	tlsClient := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"}, // MITM relay is HTTP/1.1 only
	})
	if err := tlsClient.Handshake(); err != nil {
		s.logAccess("error", "connect", host, pattern, r.Method, "", 0, time.Since(start), "client tls: "+err.Error())
		tlsClient.Close()
		return
	}
	defer tlsClient.Close()

	upstream, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 15 * time.Second},
		"tcp",
		hostPort,
		&tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		},
	)
	if err != nil {
		s.logAccess("error", "connect", host, pattern, r.Method, "", 0, time.Since(start), "upstream dial: "+err.Error())
		return
	}
	defer upstream.Close()

	s.relayMITM(tlsClient, upstream, host, pattern, rule, start)
}

func (s *Server) relayMITM(client, upstream net.Conn, host, pattern string, rule config.HostRule, start time.Time) {
	clientReader := bufio.NewReader(client)
	upstreamReader := bufio.NewReader(upstream)

	for {
		req, err := http.ReadRequest(clientReader)
		if err != nil {
			return
		}

		req.URL.Scheme = "https"
		req.URL.Host = host
		req.RequestURI = ""
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		applyInjection(req.Header, rule)
		removeHopByHop(req.Header)

		if err := req.Write(upstream); err != nil {
			s.logAccess("error", "https", host, pattern, req.Method, req.URL.Path, 0, time.Since(start), "write upstream: "+err.Error())
			_ = req.Body.Close()
			return
		}
		_ = req.Body.Close()

		resp, err := http.ReadResponse(upstreamReader, req)
		if err != nil {
			s.logAccess("error", "https", host, pattern, req.Method, req.URL.Path, 0, time.Since(start), "read upstream: "+err.Error())
			return
		}

		stripResponse(resp.Header, rule)
		removeHopByHop(resp.Header)

		if err := resp.Write(client); err != nil {
			_ = resp.Body.Close()
			s.logAccess("error", "https", host, pattern, req.Method, req.URL.Path, resp.StatusCode, time.Since(start), "write client: "+err.Error())
			return
		}
		_ = resp.Body.Close()

		s.logAccess("allow", "https", host, pattern, req.Method, req.URL.Path, resp.StatusCode, time.Since(start), fmt.Sprintf("inject=%d", len(rule.Inject)))

		if resp.Close || req.Close || resp.ProtoMajor < 1 || (resp.ProtoMajor == 1 && resp.ProtoMinor == 0) {
			return
		}
		start = time.Now()
	}
}

func applyInjection(h http.Header, rule config.HostRule) {
	for _, k := range rule.StripRequestHeaders {
		h.Del(k)
	}
	for name := range rule.Inject {
		h.Del(name)
	}
	for name, val := range rule.Inject {
		h.Set(name, val)
	}
}

func stripResponse(h http.Header, rule config.HostRule) {
	for _, k := range rule.StripResponseHeaders {
		h.Del(k)
	}
}

var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHop(h http.Header) {
	for _, f := range h["Connection"] {
		for _, sf := range strings.Split(f, ",") {
			if v := strings.TrimSpace(sf); v != "" {
				h.Del(v)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func stripPort(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

func (s *Server) logAccess(action, proto, host, rule, method, path string, status int, d time.Duration, detail string) {
	// Destinations and metadata only — never secret values.
	s.log.Info("access",
		"action", action,
		"proto", proto,
		"host", host,
		"rule", rule,
		"method", method,
		"path", path,
		"status", status,
		"duration_ms", fmt.Sprintf("%.2f", float64(d.Microseconds())/1000.0),
		"detail", detail,
	)
}

// ListenAndServe runs until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.log.Info("egress proxy listening", "addr", s.cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		return err
	}
}
