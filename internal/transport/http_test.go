// SPDX-License-Identifier: BSD-3-Clause
package transport_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/fixture"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/wire"
)

type lab struct {
	store  *store.Store
	server *transport.Server
	root   string
	paths  map[string]string
	clock  func() time.Time
	wall   atomic.Int64
}

func setup(t *testing.T) *lab {
	t.Helper()
	l := &lab{root: filepath.Join(t.TempDir(), "authority")}
	l.wall.Store(time.Now().Unix())
	l.clock = func() time.Time { return time.Unix(l.wall.Load(), 0) }
	s, e := store.Init(l.root)
	if e != nil {
		t.Fatal(e)
	}
	l.store = s
	l.paths, e = s.Protect(l.clock())
	if e != nil {
		t.Fatal(e)
	}
	l.server, e = transport.Listen(s, "127.0.0.1:0", l.clock)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = l.server.Close(ctx)
		_ = l.store.Close()
	})
	return l
}
func (l *lab) client(t *testing.T, label string) *transport.Client {
	t.Helper()
	credential, e := security.LoadCredential(l.paths[label])
	if e != nil {
		t.Fatal(e)
	}
	client, e := transport.NewClient(l.server.Endpoint, credential, l.clock)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	return client
}
func (l *lab) command(t *testing.T, action string, payload any) wire.Command {
	t.Helper()
	id, e := source.NewID()
	if e != nil {
		t.Fatal(e)
	}
	b, e := source.Canonical(payload)
	if e != nil {
		t.Fatal(e)
	}
	objective := l.store.Objective()
	return wire.Command{Action: action, Payload: b, ObjectiveID: &objective, RequestID: id, Schema: "codevium.commands/v1", ExpiresUnix: l.clock().Unix() + 60}
}
func failCategory(t *testing.T, e error, want string) {
	t.Helper()
	var f *wire.Fault
	if !errors.As(e, &f) || f.Category != want {
		t.Fatalf("want %s, got %v", want, e)
	}
}
func (l *lab) create(t *testing.T, client *transport.Client) wire.Response {
	t.Helper()
	r, e := client.Do(context.Background(), l.command(t, "inspect", struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{nil, "objective", 0}))
	if e != nil {
		t.Fatal(e)
	}
	var view struct {
		Objective store.Objective `json:"objective"`
	}
	if e = json.Unmarshal(r.Data, &view); e != nil {
		t.Fatal(e)
	}
	c := l.command(t, "create-objective", struct {
		Budget   int `json:"budget"`
		Deadline int `json:"deadline"`
	}{32, 120})
	c.Incarnation = &r.Incarnation
	c.BaseRevision = view.Objective.AcceptedRevision
	c.ExpectedVersion = r.Versions.Objective
	r, e = client.Do(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func (l *lab) view(t *testing.T, client *transport.Client) (wire.Response, store.Objective, []store.Task) {
	t.Helper()
	r, e := client.Do(context.Background(), l.command(t, "inspect", struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{nil, "objective", 0}))
	if e != nil {
		t.Fatal(e)
	}
	var view struct {
		Objective store.Objective `json:"objective"`
		Tasks     []store.Task    `json:"tasks"`
	}
	if e = json.Unmarshal(r.Data, &view); e != nil {
		t.Fatal(e)
	}
	return r, view.Objective, view.Tasks
}
func TestThreeAgentsUseOneNativeProtocolWithoutPromotion(t *testing.T) {
	l := setup(t)
	controller := l.client(t, "controller")
	l.create(t, controller)
	r, o, tasks := l.view(t, controller)
	if len(tasks) != 3 {
		t.Fatal("three durable roles missing")
	}
	head := *o.AcceptedRevision
	step := l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0})
	step.Incarnation = &r.Incarnation
	step.ExpectedVersion = o.Version
	step.BaseRevision = o.AcceptedRevision
	if _, e := controller.Do(context.Background(), step); e != nil {
		t.Fatal(e)
	}
	members := []string{}
	for i, label := range []string{"agent-a", "agent-b", "agent-c"} {
		task, e := fixture.RunWithClock(context.Background(), l.client(t, label), l.store.Objective(), tasks[i].ID, l.clock)
		if e != nil {
			t.Fatal(label, e)
		}
		if task.State != "complete" || task.Checkpoint.Candidate == nil {
			t.Fatal("candidate checkpoint lost")
		}
		members = append(members, *task.Checkpoint.Candidate)
	}
	r, o, _ = l.view(t, controller)
	compose := l.command(t, "compose", struct {
		Base    string   `json:"base"`
		Members []string `json:"members"`
	}{head, members})
	compose.ExpectedVersion = o.Version
	compose.BaseRevision = o.AcceptedRevision
	compose.Incarnation = &r.Incarnation
	if _, e := controller.Do(context.Background(), compose); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		r, o, _ = l.view(t, controller)
		step = l.command(t, "step", struct {
			Advance int `json:"advance"`
		}{0})
		step.Incarnation = &r.Incarnation
		step.ExpectedVersion = o.Version
		step.BaseRevision = o.AcceptedRevision
		if _, e := controller.Do(context.Background(), step); e != nil {
			t.Fatal(e)
		}
	}
	_, o, _ = l.view(t, controller)
	if o.State != "blocked" || o.BlockReason == nil || *o.BlockReason != "independent-validation-unavailable" || *o.AcceptedRevision != head {
		t.Fatal("source proposal self-promoted", o)
	}
}
func TestRevocationAndExpiryOnReusedHTTPConnection(t *testing.T) {
	for _, mode := range []string{"revoke", "expire"} {
		t.Run(mode, func(t *testing.T) {
			l := setup(t)
			client := l.client(t, "agent-a")
			var reused atomic.Bool
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }}
			ctx := httptrace.WithClientTrace(context.Background(), trace)
			if _, e := client.Do(ctx, l.command(t, "discover", struct{}{})); e != nil {
				t.Fatal(e)
			}
			credential, e := security.LoadCredential(l.paths["agent-a"])
			if e != nil {
				t.Fatal(e)
			}
			if mode == "revoke" {
				if _, e = l.store.ChangeCredential(credential.PrincipalID, true, l.clock()); e != nil {
					t.Fatal(e)
				}
			} else {
				l.wall.Add(3601)
			}
			_, e = client.Do(ctx, l.command(t, "discover", struct{}{}))
			want := "revoked"
			if mode == "expire" {
				want = "identity-rejected"
			}
			failCategory(t, e, want)
			if !reused.Load() {
				t.Fatal("test did not reuse authenticated connection")
			}
		})
	}
}
func TestTLSIdentityAndListenerBoundaries(t *testing.T) {
	l := setup(t)
	base, e := security.LoadCredential(l.paths["agent-a"])
	if e != nil {
		t.Fatal(e)
	}
	for _, address := range []string{"0.0.0.0:0", "localhost:0", "192.0.2.1:0"} {
		if s, e := transport.Listen(l.store, address, l.clock); e == nil {
			_ = s.Close(context.Background())
			t.Fatal("unsafe listener", address)
		}
	}
	caBytes, e := security.ReadPrivate(filepath.Join(l.root, "security", "ca.crt"), 16384)
	if e != nil {
		t.Fatal(e)
	}
	block, _ := pem.Decode(caBytes)
	ca, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	keyBytes, e := security.ReadPrivate(filepath.Join(l.root, "security", "ca.key"), 16384)
	if e != nil {
		t.Fatal(e)
	}
	block, _ = pem.Decode(keyBytes)
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	key := parsed.(ed25519.PrivateKey)
	for _, mode := range []string{"missing", "tls12", "unregistered", "alias", "expired", "wrong-ca", "server-pin"} {
		t.Run(mode, func(t *testing.T) {
			credential := base
			if mode == "unregistered" {
				id, _ := source.NewID()
				credential.Certificate, credential.Key, e = security.Issue(ca, key, id, false, l.clock())
				if e != nil {
					t.Fatal(e)
				}
			}
			if mode == "expired" {
				credential.Certificate, credential.Key, e = security.Issue(ca, key, base.PrincipalID, false, l.clock().Add(-2*time.Hour))
				if e != nil {
					t.Fatal(e)
				}
			}
			if mode == "alias" {
				public, private, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				u, _ := url.Parse("urn:codevium:principal:" + base.PrincipalID)
				leaf := &x509.Certificate{SerialNumber: big.NewInt(123), Subject: pkix.Name{CommonName: "alias"}, NotBefore: l.clock().Add(-time.Minute), NotAfter: l.clock().Add(time.Hour), URIs: []*url.URL{u, u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
				der, e := x509.CreateCertificate(rand.Reader, leaf, ca, public, key)
				if e != nil {
					t.Fatal(e)
				}
				pk, e := x509.MarshalPKCS8PrivateKey(private)
				if e != nil {
					t.Fatal(e)
				}
				credential.Certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
				credential.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
			}
			if mode == "wrong-ca" {
				other := setup(t)
				foreign, loadErr := security.LoadCredential(other.paths["agent-a"])
				if loadErr != nil {
					t.Fatal(loadErr)
				}
				// Keep the client's server CA/pin valid: only the client issuer is foreign.
				credential.Certificate, credential.Key = foreign.Certificate, foreign.Key
			}
			if mode == "server-pin" {
				credential.ServerSHA256 = strings.Repeat("0", 64)
			}
			client, e := transport.NewClient(l.server.Endpoint, credential, l.clock)
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			if mode == "missing" {
				client.HTTP.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
			}
			if mode == "tls12" {
				client.HTTP.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
				client.HTTP.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
			}
			_, e = client.Do(context.Background(), l.command(t, "discover", struct{}{}))
			if e == nil {
				t.Fatal("invalid identity/transport admitted")
			}
		})
	}
}
func TestEnvelopeLimitsAndForgedIdentityCannotAllocate(t *testing.T) {
	l := setup(t)
	client := l.client(t, "agent-a")
	command := l.command(t, "discover", struct{}{})
	body, _ := source.Canonical(command)
	for _, mode := range []string{"forged", "duplicate", "unknown", "case", "trailing", "oversize", "headers", "expiry", "unsupported", "schema", "method", "content-type"} {
		t.Run(mode, func(t *testing.T) {
			raw := append([]byte{}, body...)
			method := "POST"
			contentType := "application/json"
			switch mode {
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"payload":{}`), []byte(`"payload":{"x":1,"x":2}`), 1)
			case "unknown":
				raw = append([]byte(`{"principal":"controller",`), raw[1:]...)
			case "case":
				raw = bytes.Replace(raw, []byte(`"action"`), []byte(`"Action"`), 1)
			case "trailing":
				raw = append(raw, []byte(` {}`)...)
			case "oversize":
				raw = bytes.Repeat([]byte(" "), wire.MaxCommand+1)
			case "expiry":
				c := command
				c.ExpiresUnix = l.clock().Unix()
				raw, _ = source.Canonical(c)
			case "unsupported":
				c := command
				c.Action = "execute"
				raw, _ = source.Canonical(c)
			case "schema":
				c := command
				c.Schema = "future/v9"
				raw, _ = source.Canonical(c)
			case "method":
				method = "GET"
			case "content-type":
				contentType = "text/plain"
			case "forged":
				c := command
				c.Action = "create-objective"
				c.Payload = []byte(`{"budget":32,"deadline":120}`)
				a, _ := l.store.Current()
				c.Incarnation = &a.Incarnation
				c.ExpectedVersion = 1
				head, _ := l.store.Head()
				c.BaseRevision = &head
				raw, _ = source.Canonical(c)
			}
			request, e := http.NewRequest(method, l.server.Endpoint+"/v1/commands", bytes.NewReader(raw))
			if e != nil {
				t.Fatal(e)
			}
			request.Header.Set("Content-Type", contentType)
			request.Header.Set("X-Codevium-Principal", "controller")
			if mode == "headers" {
				request.Header.Set("X-Large", strings.Repeat("x", 17000))
			}
			response, e := client.HTTP.Do(request)
			if e != nil {
				t.Fatal(e)
			}
			b, e := io.ReadAll(response.Body)
			response.Body.Close()
			if e != nil {
				t.Fatal(e)
			}
			if response.StatusCode < 400 || len(b) > wire.MaxResponse {
				t.Fatal("invalid request admitted", mode, response.StatusCode)
			}
		})
	}
	controller := l.client(t, "controller")
	_, o, tasks := l.view(t, controller)
	if o.State != "proposed" || len(tasks) != 0 {
		t.Fatal("invalid requests allocated work")
	}
	if _, e := os.Stat(filepath.Join(l.root, "security", "current.json")); e != nil {
		t.Fatal(e)
	}
}
