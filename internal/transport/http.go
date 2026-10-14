// SPDX-License-Identifier: BSD-3-Clause
// Package transport exposes the admitted literal-loopback mutual-TLS contract.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/wire"
)

func loopback(address string) error {
	a, e := netip.ParseAddrPort(address)
	if e != nil || !a.Addr().IsLoopback() {
		return errors.New("literal loopback address required")
	}
	return nil
}
func Handler(s *store.Store, clock func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ""
		fail := func(e error) {
			status := 503
			category := "unavailable"
			var f *wire.Fault
			if errors.As(e, &f) {
				status = f.Status
				category = f.Category
			}
			reason := category
			next := "refresh-current-preconditions"
			response := wire.Response{Category: category, Data: []byte("null"), NextAction: &next, Reason: &reason, RequestID: id, Schema: "codevium.responses/v1"}
			body, _ := source.Canonical(response)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			fail(wire.Fail(401, "identity-rejected"))
			return
		}
		cert := r.TLS.PeerCertificates[0]
		if e := s.Authenticate(cert, clock()); e != nil {
			fail(e)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/commands" || r.URL.RawQuery != "" || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Header.Get("Content-Type") != "application/json" {
			fail(wire.Fail(400, "invalid-envelope"))
			return
		}
		size := 0
		for k, values := range r.Header {
			for _, v := range values {
				size += len(k) + len(v) + 4
			}
		}
		if size > 16384 {
			fail(wire.Fail(413, "limit-exceeded"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, wire.MaxCommand))
		if e != nil {
			fail(wire.Fail(413, "limit-exceeded"))
			return
		}
		c, e := wire.Parse(body)
		if e != nil {
			fail(e)
			return
		}
		id = c.RequestID
		response, e := s.Execute(ctx, cert, c, clock)
		if e != nil {
			fail(e)
			return
		}
		encoded, e := source.Canonical(response)
		if e != nil || len(encoded) > wire.MaxResponse {
			fail(wire.Fail(413, "limit-exceeded"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(encoded)
	})
}

type Server struct {
	Endpoint string
	http     *http.Server
	listener net.Listener
	done     chan error
}

func Listen(s *store.Store, address string, clock func() time.Time) (*Server, error) {
	if e := loopback(address); e != nil {
		return nil, e
	}
	if clock == nil {
		clock = time.Now
	}
	ca, cert, key, e := s.ServerIdentity()
	if e != nil {
		return nil, e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid local CA")
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, e
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "codevium.local", CurrentTime: clock(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return nil, e
	}
	listener, e := net.Listen("tcp", address)
	if e != nil {
		return nil, e
	}
	if _, e = s.Activate(); e != nil {
		listener.Close()
		return nil, e
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, Time: clock}
	server := &http.Server{Handler: Handler(s, clock), TLSConfig: config, ReadHeaderTimeout: time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	result := &Server{Endpoint: "https://" + listener.Addr().String(), http: server, listener: listener, done: make(chan error, 1)}
	go func() {
		e := server.Serve(tls.NewListener(listener, config))
		if errors.Is(e, http.ErrServerClosed) {
			e = nil
		}
		result.done <- e
	}()
	return result, nil
}
func (s *Server) Close(ctx context.Context) error {
	e := s.http.Shutdown(ctx)
	if e != nil {
		_ = s.http.Close()
	}
	serveErr := <-s.done
	if e != nil {
		return e
	}
	return serveErr
}

type Client struct {
	endpoint  string
	HTTP      *http.Client
	transport *http.Transport
}

func NewClient(endpoint string, credential security.Credential, clock func() time.Time) (*Client, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("invalid endpoint")
	}
	if e = loopback(u.Host); e != nil {
		return nil, e
	}
	config, e := credential.TLS(clock)
	if e != nil {
		return nil, e
	}
	t := &http.Transport{TLSClientConfig: config, Proxy: nil, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}, MaxConnsPerHost: 4, MaxIdleConnsPerHost: 4, ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: 30 * time.Second}
	return &Client{endpoint: "https://" + u.Host + "/v1/commands", transport: t, HTTP: &http.Client{Transport: t, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Close() { c.transport.CloseIdleConnections() }
func (c *Client) Do(ctx context.Context, command wire.Command) (wire.Response, error) {
	var response wire.Response
	b, e := source.Canonical(command)
	if e != nil {
		return response, e
	}
	parsed, e := wire.Parse(b)
	if e != nil {
		return response, e
	}
	_ = parsed
	request, e := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(b))
	if e != nil {
		return response, e
	}
	request.Header.Set("Content-Type", "application/json")
	reply, e := c.HTTP.Do(request)
	if e != nil {
		return response, e
	}
	defer reply.Body.Close()
	body, e := io.ReadAll(io.LimitReader(reply.Body, wire.MaxResponse+1))
	if e != nil {
		return response, e
	}
	if len(body) > wire.MaxResponse {
		return response, wire.Fail(413, "limit-exceeded")
	}
	if e = source.DecodeCanonical(body, &response); e != nil {
		return response, e
	}
	if response.Schema != "codevium.responses/v1" || response.RequestID != command.RequestID && !(reply.StatusCode != 200 && response.RequestID == "") {
		return response, errors.New("mismatched command response")
	}
	if reply.StatusCode != 200 {
		return response, wire.Fail(reply.StatusCode, response.Category)
	}
	return response, nil
}
