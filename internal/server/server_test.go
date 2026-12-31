// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	cert, key := issueTestCA(t, "Codevium disposable server test CA", time.Now().Add(time.Hour), nil, nil)
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func issueTestCA(t *testing.T, name string, until time.Time, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: until}
	if parent == nil {
		parent, signer = template, key
	}
	der, e := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return cert, key
}
func TestExplicitDatabaseTransportRejectsAmbientRoutingAndTLS(t *testing.T) {
	_, _, root := testCA(t)
	for key, value := range map[string]string{"PGHOST": "attacker.invalid", "PGPORT": "1", "PGDATABASE": "foreign", "PGUSER": "postgres", "PGPASSWORD": "foreign-secret", "PGSSLMODE": "disable", "PGSERVICE": "foreign", "PGSERVICEFILE": "/does/not/exist", "PGPASSFILE": "/does/not/exist", "PGOPTIONS": "-c search_path=public"} {
		t.Setenv(key, value)
	}
	c := DatabaseConfig{Host: "127.0.0.1", Port: 5432, Database: "owned", User: "codevium_api", Password: "private-test-value", ServerName: "postgres.codevium.test", RootCA: root}
	if _, e := poolConfig(c); e == nil || strings.Contains(e.Error(), "foreign-secret") {
		t.Fatal("ambient routing accepted or secret exposed")
	}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") {
			t.Setenv(key, "")
		}
	}
	cfg, e := poolConfig(c)
	if e != nil {
		t.Fatal(e)
	}
	if cfg.ConnConfig.Host != c.Host || cfg.ConnConfig.Port != c.Port || cfg.ConnConfig.Database != c.Database || cfg.ConnConfig.User != c.User || cfg.ConnConfig.Password != c.Password || cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify || cfg.ConnConfig.TLSConfig.ServerName != c.ServerName || len(cfg.ConnConfig.Fallbacks) != 0 || cfg.ConnConfig.RuntimeParams["search_path"] != "pg_catalog" || cfg.MaxConns != 16 {
		t.Fatal("ambient input changed explicit authority or transport")
	}
	bad := c
	bad.RootCA = nil
	if _, e = poolConfig(bad); e == nil {
		t.Fatal("missing root accepted")
	}
	bad = c
	bad.User = "postgres"
	if _, e = poolConfig(bad); e == nil {
		t.Fatal("privileged login accepted")
	}
	_, e = Open(context.Background(), c, "invalid-nonce")
	if e == nil || strings.Contains(e.Error(), c.Password) {
		t.Fatal("invalid activation accepted or secret leaked")
	}
}
func TestAdmissionBoundsAndByteReservations(t *testing.T) {
	s := newServer(nil, strings.Repeat("1", 32))
	for range 16 {
		if !s.admit("one") {
			t.Fatal("early project rejection")
		}
	}
	if s.admit("one") {
		t.Fatal("project limit ignored")
	}
	for i := 16; i < 128; i++ {
		if !s.admit("different" + strings.Repeat("x", i)) {
			t.Fatal("early aggregate rejection")
		}
	}
	if s.admit("extra") {
		t.Fatal("global limit ignored")
	}
	for range 16 {
		s.release("one")
	}
	for i := 16; i < 128; i++ {
		s.release("different" + strings.Repeat("x", i))
	}
	if s.active != 0 || len(s.projects) != 0 {
		t.Fatal("admission state retained")
	}
	if !s.reserve(32<<20) || s.reserve(1) || s.reserve(-1) || s.reserve((32<<20)+1) {
		t.Fatal("byte reservation cap ignored")
	}
	s.unreserve(32 << 20)
	if s.reserved != 0 {
		t.Fatal("byte reservation leaked")
	}
}
func TestPlaintextRequestCannotSupplyIdentityHeaders(t *testing.T) {
	s := newServer(nil, strings.Repeat("1", 32))
	r := httptest.NewRequest("GET", "http://localhost/v1/projects", nil)
	r.Header.Set("X-Client-Cert", "agent")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("plaintext identity accepted")
	}
}

func TestHandshakeAdmissionPrecedesDatabaseWait(t *testing.T) {
	s := newServer(nil, strings.Repeat("1", 32))
	for range 128 {
		if !s.admit("") {
			t.Fatal("early admission rejection")
		}
	}
	config := s.TLSConfig(tls.Certificate{})
	if e := config.VerifyConnection(tls.ConnectionState{}); e == nil || e.Error() != "client admission unavailable" {
		t.Fatal("handshake bypassed bounded admission")
	}
	if s.active != 128 {
		t.Fatal("rejected handshake changed admission")
	}
}
