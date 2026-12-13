// SPDX-License-Identifier: BSD-3-Clause
package localrelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckExpectedBundle(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, expected, actual string
		accept                 bool
	}{
		{"same", id, id, true}, {"omitted", "", id, true}, {"different", id, strings.Repeat("b", 64), false},
		{"invalid target", "", strings.Repeat("g", 64), false}, {"missing target", "", "", false},
		{"short", id[:32], id, false}, {"uppercase", strings.ToUpper(id), id, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckExpectedBundle(tc.expected, tc.actual); (err == nil) != tc.accept {
				t.Fatalf("acceptance=%t got %v", tc.accept, err)
			}
		})
	}
}

func TestInspectFailureDoesNotCreateRuntime(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	body := []byte("{\"project\":\"" + strings.Repeat("a", 32) + "\",\"incarnation\":\"" + strings.Repeat("b", 64) + "\"}")
	if err := os.WriteFile(filepath.Join(state, "installation.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	for _, revision := range []string{"", strings.Repeat("g", 64), strings.Repeat("c", 64)} {
		if _, err := Inspect(state, filepath.Join(state, "missing"), revision, time.Now()); err == nil {
			t.Fatal("missing trust/bundle admitted")
		}
		if _, err := os.Lstat(filepath.Join(state, "runtime")); !os.IsNotExist(err) {
			t.Fatalf("inspection created runtime: %v", err)
		}
	}
}

func TestInspectVerifiesScopeSignatureAndBinariesWithoutRuntime(t *testing.T) {
	now := time.Unix(1800000000, 0)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := strings.Repeat("a", 32)
	uri, _ := url.Parse("urn:codevium:principal:" + issuer)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	project, incarnation, revision := strings.Repeat("b", 32), strings.Repeat("c", 64), strings.Repeat("d", 64)
	for _, tc := range []struct{ name, want string }{
		{"scope", "release does not match target deployment or revision"},
		{"signature", "release signature rejected"},
		{"bytes", "release executable digest mismatch"},
		{"mode", "release executable digest mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			if err := os.Chmod(state, 0700); err != nil {
				t.Fatal(err)
			}
			body := []byte("{\"project\":\"" + project + "\",\"incarnation\":\"" + incarnation + "\"}")
			if err := os.WriteFile(filepath.Join(state, "installation.json"), body, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "verifier.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			m := Manifest{Schema: Schema, Target: Target, Project: project, Incarnation: incarnation, Receipt: project, Objective: project, Issuer: issuer, Revision: revision, Tree: revision, Evidence: revision, Tool: revision, IssuedUnix: now.Unix()}
			bytes := []byte("invalid executable for verification failure")
			for _, name := range Names() {
				m.Files = append(m.Files, File{Name: name, Size: len(bytes), SHA256: security.Fingerprint(bytes)})
			}
			if tc.name == "scope" {
				m.Project = strings.Repeat("e", 32)
			}
			env := Envelope{Manifest: m, Signature: ed25519.Sign(key, []byte(Schema+"\x00"+m.ID()))}
			if tc.name == "signature" {
				env.Signature[0] ^= 1
			}
			bundle := filepath.Join(state, "bundle")
			if err := os.Mkdir(bundle, 0700); err != nil {
				t.Fatal(err)
			}
			raw, err := source.Canonical(env)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bundle, envelopeName), raw, 0600); err != nil {
				t.Fatal(err)
			}
			for _, name := range Names() {
				data := bytes
				mode := os.FileMode(0700)
				if tc.name == "bytes" {
					data = []byte("changed executable")
				}
				if tc.name == "mode" {
					mode = 0600
				}
				if err := os.WriteFile(filepath.Join(bundle, name), data, mode); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Inspect(state, bundle, revision, now); err == nil || err.Error() != tc.want {
				t.Fatalf("unexpected inspection result: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(state, "runtime")); !os.IsNotExist(err) {
				t.Fatalf("inspection wrote runtime: %v", err)
			}
			actual, err := os.ReadFile(filepath.Join(bundle, envelopeName))
			if err != nil || string(actual) != string(raw) {
				t.Fatal("inspection changed manifest")
			}
		})
	}
}
