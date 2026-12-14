// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func identity(t *testing.T) ([]byte, []byte, []byte, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic client root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("urn:codevium:principal:" + strings.Repeat("1", 32))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	pair, err := tls.X509KeyPair(cert, secret)
	if err != nil {
		t.Fatal(err)
	}
	return ca, cert, secret, pair
}

func TestClientPrivateConfigurationAndTLSOrigin(t *testing.T) {
	ca, cert, key, pair := identity(t)
	for _, endpoint := range []string{"http://example.test", "https://user:secret@example.test", "https://example.test/other", "https://example.test?token=x", "https://example.test?", "https://example.test/#fragment", "https://example.test/%2f"} {
		if c, err := New(endpoint, ca, pair); err == nil {
			c.Close()
			t.Fatal("unsafe origin accepted", endpoint)
		}
	}
	c, err := New("https://example.test:443", ca, pair)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if tr, ok := c.http.Transport.(boundedTransport); !ok || tr.base != c.transport || tr.dispatch != &localDispatch {
		t.Fatal("client bypassed shared dispatch or lost its identity transport")
	}
	if c.transport.Proxy != nil || c.transport.TLSClientConfig.InsecureSkipVerify || c.transport.TLSClientConfig.MinVersion != tls.VersionTLS13 || c.transport.TLSClientConfig.MaxVersion != tls.VersionTLS13 || !c.transport.DisableCompression {
		t.Fatal("transport lost explicit TLS/no-proxy bounds")
	}
	if c.http.CheckRedirect(&http.Request{}, nil) != http.ErrUseLastResponse {
		t.Fatal("redirect can move credentials")
	}
	bad := pair
	bad.PrivateKey = nil
	if _, err := New("https://example.test", ca, bad); err == nil {
		t.Fatal("missing private key")
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	for path, body := range map[string][]byte{certPath: cert, keyPath: key} {
		if err = os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Configuration{certPath, keyPath, "https://example.test", ca, "codevium.client-config/v1"}
	body, _ := source.Canonical(cfg)
	path := filepath.Join(dir, "client.json")
	if err = os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded.Close()
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if c, err := Open(path); err == nil {
		c.Close()
		t.Fatal("shared profile accepted")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fake(body []byte, contentType string, check func(*http.Request), alter func(*http.Response)) *Client {
	return &Client{endpoint: "https://owned.example", http: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if check != nil {
			check(r)
		}
		h := http.Header{}
		h.Set("Content-Type", contentType)
		h.Set("Codevium-Incarnation", strings.Repeat("9", 64))
		response := &http.Response{StatusCode: 200, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}
		if alter != nil {
			alter(response)
		}
		return response, nil
	})}}
}

func TestClientProjectsPreserveAuthorizedCursorAndRejectMalformedPages(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	page := ProjectPage{"codevium.projects/v1", []Project{{b, "project", source.ServerSourceProfile}}, &b}
	body, _ := source.Canonical(page)
	c := fake(body, "application/json", func(r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/projects" || r.URL.Query().Get("after") != a || r.URL.Query().Get("limit") != "1" {
			t.Fatal("wrong scoped read", r.URL)
		}
	}, nil)
	got, inc, err := c.Projects(context.Background(), 1, a)
	if err != nil || got.NextCursor == nil || *got.NextCursor != b || inc != strings.Repeat("9", 64) {
		t.Fatal(got, inc, err)
	}
	for _, name := range []string{"cursor", "scope", "null", "schema", "unknown-field", "duplicate"} {
		t.Run(name, func(t *testing.T) {
			bad := page
			bad.Projects = append([]Project{}, page.Projects...)
			switch name {
			case "cursor":
				bad.NextCursor = &a
			case "scope":
				bad.Projects[0].ID = a
			case "null":
				bad.Projects = nil
			case "schema":
				bad.Schema = "other"
			}
			raw, _ := source.Canonical(bad)
			if name == "unknown-field" {
				raw = bytes.Replace(raw, []byte(`"schema":`), []byte(`"unknown":true,"schema":`), 1)
			}
			if name == "duplicate" {
				raw = bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"other","schema":`), 1)
			}
			if _, _, err := fake(raw, "application/json", nil, nil).Projects(context.Background(), 1, a); err == nil {
				t.Fatal("bad page accepted")
			}
		})
	}
}

func TestClientReceiptDistinguishesUnknownAndHistoricalCommit(t *testing.T) {
	project, key := strings.Repeat("a", 32), strings.Repeat("b", 32)
	unknown := Receipt{"codevium.receipt-query/v1", key, "unknown", nil, nil}
	body, _ := source.Canonical(unknown)
	got, _, err := fake(body, "application/json", nil, nil).Receipt(context.Background(), project, key)
	if err != nil || got.State != "unknown" || got.Response != nil {
		t.Fatal("unknown became a completed/failed mutation", got, err)
	}
	status := 200
	response := &wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: key, Incarnation: strings.Repeat("8", 64), Data: json.RawMessage(`{"id":"saved"}`)}
	committed := Receipt{"codevium.receipt-query/v1", key, "committed", response, &status}
	body, _ = source.Canonical(committed)
	got, inc, err := fake(body, "application/json", func(r *http.Request) {
		if r.URL.Path != "/v1/projects/"+project+"/receipts/"+key {
			t.Fatal("wrong receipt scope")
		}
	}, nil).Receipt(context.Background(), project, key)
	if err != nil || inc == got.Response.Incarnation || got.Response.Incarnation != response.Incarnation {
		t.Fatal("historical response activation rewritten", got, err)
	}
	for _, bad := range []Receipt{{"codevium.receipt-query/v1", key, "unknown", response, &status}, {"codevium.receipt-query/v1", project, "committed", response, &status}, {"codevium.receipt-query/v1", key, "committed", nil, &status}, {"codevium.receipt-query/v1", key, "missing", nil, nil}} {
		raw, _ := source.Canonical(bad)
		if _, _, err := fake(raw, "application/json", nil, nil).Receipt(context.Background(), project, key); err == nil {
			t.Fatal("malformed receipt accepted")
		}
	}
}

func TestClientBlobVerifiesBytesAndFramingBeforeExposure(t *testing.T) {
	project := strings.Repeat("a", 32)
	body := []byte{0, 255, 1, 42}
	id := source.ID("blob", body)
	valid := func(r *http.Response) { r.Header.Set("ETag", `"`+id+`"`) }
	got, _, err := fake(body, "application/octet-stream", nil, valid).Blob(context.Background(), project, id)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal(got, err)
	}
	for _, name := range []string{"hash", "etag", "length", "chunked", "encoding", "incarnation", "redirect", "oversize"} {
		t.Run(name, func(t *testing.T) {
			c := fake(body, "application/octet-stream", nil, func(r *http.Response) {
				valid(r)
				switch name {
				case "hash":
					r.Body = io.NopCloser(strings.NewReader("xxxx"))
				case "etag":
					r.Header.Set("ETag", `"wrong"`)
				case "length":
					r.ContentLength++
				case "chunked":
					r.TransferEncoding = []string{"chunked"}
				case "encoding":
					r.Header.Set("Content-Encoding", "gzip")
				case "incarnation":
					r.Header.Add("Codevium-Incarnation", strings.Repeat("8", 64))
				case "redirect":
					r.StatusCode = 302
				case "oversize":
					r.ContentLength = (32 << 20) + 1
				}
			})
			if b, _, err := c.Blob(context.Background(), project, id); err == nil || b != nil {
				t.Fatal("unverified bytes exposed")
			}
		})
	}
	called := false
	c := fake(body, "application/octet-stream", func(*http.Request) { called = true }, valid)
	if _, _, err := c.Blob(context.Background(), "../foreign", id); err == nil || called {
		t.Fatal("invalid project reached transport")
	}
}

func uploadResponse(body []byte, request, inc string) []byte {
	data, _ := source.Canonical(struct {
		ID     string `json:"id"`
		Length int64  `json:"byte_length"`
	}{source.ID("blob", body), int64(len(body))})
	raw, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: request, Incarnation: inc, Data: data})
	return raw
}

func TestClientUploadBindsBytesAndOriginalIdentity(t *testing.T) {
	project, request, inc := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("9", 64)
	for _, body := range [][]byte{{}, {0, 255, 42}} {
		calls := 0
		c := fake(uploadResponse(body, request, inc), "application/json", func(r *http.Request) {
			calls++
			actual, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(actual, body) || r.Method != "PUT" || r.URL.Path != "/v1/projects/"+project+"/content/"+source.ID("blob", body) || r.ContentLength != int64(len(body)) || r.GetBody != nil || r.Header.Get("Codevium-Request-ID") != request || r.Header.Get("Codevium-Incarnation") != inc || r.Header.Get("Codevium-Expires-Unix") != "123" || r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Fatal("upload did not bind actual bytes and exact explicit request")
			}
		}, func(r *http.Response) { r.Header.Set("Codevium-Replayed", "false") })
		got, err := c.PutBlob(context.Background(), project, request, inc, 123, body)
		if err != nil || got.CurrentIncarnation != inc || got.Replayed || calls != 1 {
			t.Fatal(got, calls, err)
		}
	}
	old := strings.Repeat("8", 64)
	c := fake(uploadResponse(nil, request, old), "application/json", nil, func(r *http.Response) { r.Header.Set("Codevium-Replayed", "true") })
	got, err := c.PutBlob(context.Background(), project, request, old, 1, nil)
	if err != nil || !got.Replayed || got.Response.Incarnation != old || got.CurrentIncarnation != inc {
		t.Fatal("historical replay or original expiry rewritten", got, err)
	}
}

func TestClientUploadUnverifiedOutcomeNeverResubmits(t *testing.T) {
	project, request, inc := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("9", 64)
	body := []byte("content")
	for _, name := range []string{"transport", "status", "redirect", "truncated", "wrong-request", "wrong-content", "wrong-incarnation", "new-current-incarnation", "duplicate-replay", "missing-replay", "replay-spelling", "versions", "unknown-field"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			raw := uploadResponse(body, request, inc)
			if name == "wrong-request" {
				raw = uploadResponse(body, project, inc)
			}
			if name == "wrong-content" {
				raw = uploadResponse([]byte("other"), request, inc)
			}
			if name == "wrong-incarnation" {
				raw = uploadResponse(body, request, strings.Repeat("8", 64))
			}
			if name == "versions" {
				raw = bytes.Replace(raw, []byte(`"objective":0`), []byte(`"objective":1`), 1)
			}
			if name == "unknown-field" {
				raw = bytes.Replace(raw, []byte(`"category":`), []byte(`"extra":1,"category":`), 1)
			}
			c := fake(raw, "application/json", func(*http.Request) { calls++ }, func(r *http.Response) {
				r.Header.Set("Codevium-Replayed", "false")
				switch name {
				case "status":
					r.StatusCode = 503
				case "redirect":
					r.StatusCode = 302
				case "truncated":
					r.ContentLength++
				case "new-current-incarnation":
					r.Header.Set("Codevium-Incarnation", strings.Repeat("8", 64))
				case "duplicate-replay":
					r.Header.Add("Codevium-Replayed", "false")
				case "missing-replay":
					r.Header.Del("Codevium-Replayed")
				case "replay-spelling":
					r.Header.Set("Codevium-Replayed", "False")
				}
			})
			if name == "transport" {
				c.http.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
					calls++
					return nil, errors.New("private transport diagnostic")
				})
			}
			got, err := c.PutBlob(context.Background(), project, request, inc, 123, body)
			var unresolved *UploadUnresolved
			if !errors.As(err, &unresolved) || unresolved.RequestID != request || calls != 1 || got.Response.Schema != "" || strings.Contains(err.Error(), "private transport diagnostic") {
				t.Fatal("uncertainty retried, leaked, or became success", got, calls, err)
			}
		})
	}
}

func TestClientUploadRejectsInvalidInputsBeforeDispatch(t *testing.T) {
	project, request, inc := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("9", 64)
	c := fake(nil, "application/json", func(*http.Request) { t.Fatal("invalid upload dispatched") }, nil)
	for _, v := range []struct {
		project, request, inc string
		expires               int64
		body                  []byte
	}{
		{"../foreign", request, inc, 123, nil}, {project, "", inc, 123, nil}, {project, request, "", 123, nil}, {project, request, inc, 0, nil}, {project, request, inc, 123, make([]byte, (32<<20)+1)},
	} {
		_, err := c.PutBlob(context.Background(), v.project, v.request, v.inc, v.expires, v.body)
		var unresolved *UploadUnresolved
		if err == nil || errors.As(err, &unresolved) {
			t.Fatal("local rejection claimed dispatch", err)
		}
	}
}
