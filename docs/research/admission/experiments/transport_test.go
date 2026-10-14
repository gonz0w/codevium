// SPDX-License-Identifier: BSD-3-Clause
package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type authority struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pool *x509.CertPool
}

func makeAuthority(t *testing.T, now time.Time) authority {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic fixture root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return authority{cert, key, pool}
}
func (a authority) issue(t *testing.T, now time.Time, serial int64, principal string, server bool) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		template.NotAfter = now.Add(24 * time.Hour)
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.DNSNames = []string{"localhost"}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		u, err := url.Parse("urn:codevium:principal:" + principal)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{u}
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, a.cert, pub, a.key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

type registryEntry struct {
	Principal string
	Epoch     int
	Revoked   bool
}
type registry struct {
	mu      sync.Mutex
	entries map[string]registryEntry
	roots   *x509.CertPool
	now     *atomic.Int64
}

func (r *registry) check(cs tls.ConnectionState) (registryEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 {
		return registryEntry{}, errors.New("verified TLS identity missing")
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: r.roots, CurrentTime: time.Unix(r.now.Load(), 0), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return registryEntry{}, err
	}
	entry, ok := r.entries[hash(string(leaf.Raw))]
	if !ok || entry.Revoked || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "urn:codevium:principal:"+entry.Principal {
		return registryEntry{}, errors.New("unregistered-or-revoked")
	}
	return entry, nil
}
func (r *registry) register(c tls.Certificate, principal string, epoch int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[hash(string(c.Certificate[0]))] = registryEntry{principal, epoch, false}
}
func (r *registry) revoke(c tls.Certificate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := hash(string(c.Certificate[0]))
	e := r.entries[k]
	e.Revoked = true
	r.entries[k] = e
}
func newTLSFixture(t *testing.T) (*httptest.Server, *registry, authority, time.Time) {
	t.Helper()
	now := time.Unix(1792000000, 0)
	a := makeAuthority(t, now)
	clock := &atomic.Int64{}
	clock.Store(now.Unix())
	registry := &registry{entries: map[string]registryEntry{}, roots: a.pool, now: clock}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		// Revalidate every request: TLS authentication alone does not handle an already-open connection after revocation/expiry.
		entry, err := registry.check(*request.TLS)
		if err != nil {
			http.Error(w, "identity-rejected", http.StatusUnauthorized)
			return
		}
		if request.Method != "POST" || request.URL.Path != "/v1/commands" {
			http.Error(w, "unsupported", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(entry)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Config.ReadHeaderTimeout = time.Second
	server.Config.ReadTimeout = 2 * time.Second
	server.Config.WriteTimeout = 2 * time.Second
	server.Config.MaxHeaderBytes = 16 << 10
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{a.issue(t, now, 2, "", true)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: a.pool, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, Time: func() time.Time { return time.Unix(clock.Load(), 0) }, VerifyConnection: func(cs tls.ConnectionState) error { _, err := registry.check(cs); return err }}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, registry, a, now
}
func newClient(t *testing.T, a authority, c *tls.Certificate) *http.Client {
	t.Helper()
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: a.pool, ServerName: "localhost", Time: func() time.Time { return time.Unix(1792000000, 0) }}
	if c != nil {
		config.Certificates = []tls.Certificate{*c}
	}
	transport := &http.Transport{TLSClientConfig: config, MaxConnsPerHost: 1, ResponseHeaderTimeout: time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}
}
func requestIdentity(t *testing.T, client *http.Client, endpoint string) (registryEntry, int, bool, error) {
	t.Helper()
	reused := false
	request, err := http.NewRequest("POST", endpoint+"/v1/commands", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Agent-Key", "forged-controller")
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}))
	result, err := client.Do(request)
	if err != nil {
		return registryEntry{}, 0, reused, err
	}
	defer result.Body.Close()
	body, err := io.ReadAll(result.Body)
	if err != nil {
		return registryEntry{}, result.StatusCode, reused, err
	}
	var entry registryEntry
	if result.StatusCode == 200 {
		err = json.Unmarshal(body, &entry)
	}
	return entry, result.StatusCode, reused, err
}
func TestMutualTLSCurrentIdentityAndConnectionRevocation(t *testing.T) {
	server, r, a, now := newTLSFixture(t)
	cert := a.issue(t, now, 3, "agent", false)
	r.register(cert, "agent", 1)
	client := newClient(t, a, &cert)
	entry, status, _, err := requestIdentity(t, client, server.URL)
	if err != nil || status != 200 || entry.Principal != "agent" || entry.Epoch != 1 {
		t.Fatal("identity not derived from certificate", entry, status, err)
	}
	r.revoke(cert)
	_, status, reused, err := requestIdentity(t, client, server.URL)
	if err != nil || status != 401 || !reused {
		t.Fatal("revoked persistent connection accepted or not exercised", status, reused, err)
	}
	replacement := a.issue(t, now, 4, "agent", false)
	r.register(replacement, "agent", 2)
	entry, status, _, err = requestIdentity(t, newClient(t, a, &replacement), server.URL)
	if err != nil || status != 200 || entry.Epoch != 2 {
		t.Fatal("rotation failed", status, err)
	}
	if _, _, _, err = requestIdentity(t, newClient(t, a, &cert), server.URL); err == nil {
		t.Fatal("revoked new connection authenticated")
	}
}
func TestMutualTLSRejectsMissingForeignUnknownAndAliasedIdentity(t *testing.T) {
	server, r, a, now := newTLSFixture(t)
	unknown := a.issue(t, now, 3, "unknown", false)
	aliased := a.issue(t, now, 4, "controller", false)
	r.register(aliased, "agent", 1)
	foreign := makeAuthority(t, now).issue(t, now, 3, "agent", false)
	for name, cert := range map[string]*tls.Certificate{"missing": nil, "unregistered": &unknown, "aliased": &aliased, "foreign-ca": &foreign} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := requestIdentity(t, newClient(t, a, cert), server.URL); err == nil {
				t.Fatal("untrusted transport authenticated")
			}
		})
	}
}
func TestMutualTLSRejectsExpiredIdentityOnReusedConnection(t *testing.T) {
	server, r, a, now := newTLSFixture(t)
	cert := a.issue(t, now, 3, "agent", false)
	r.register(cert, "agent", 1)
	client := newClient(t, a, &cert)
	if _, status, _, err := requestIdentity(t, client, server.URL); err != nil || status != 200 {
		t.Fatal(err)
	}
	r.now.Store(now.Add(2 * time.Minute).Unix())
	_, status, reused, err := requestIdentity(t, client, server.URL)
	if err != nil || status != 401 || !reused {
		t.Fatal("expired persistent identity accepted", status, reused, err)
	}
}

func TestMutualTLSRejectsTLS12(t *testing.T) {
	server, r, a, now := newTLSFixture(t)
	cert := a.issue(t, now, 3, "agent", false)
	r.register(cert, "agent", 1)
	client := newClient(t, a, &cert)
	client.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
	client.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	if _, _, _, err := requestIdentity(t, client, server.URL); err == nil {
		t.Fatal("TLS 1.2 authenticated")
	}
}
