// SPDX-License-Identifier: BSD-3-Clause

package localrelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

func TestParseActiveTarget(t *testing.T) {
	id := strings.Repeat("a", 64)
	if got, err := ParseActiveTarget("releases/" + id); err != nil || got != id {
		t.Fatalf("canonical retained release rejected: %q %v", got, err)
	}
	for _, target := range []string{
		"", id, "/releases/" + id, "./releases/" + id,
		"releases//" + id, "releases/../" + id, "releases/" + id + "/",
		"releases/" + strings.ToUpper(id), "releases/" + id[:63],
		"releases/" + strings.Repeat("g", 64), "releases/" + id + "/extra",
	} {
		if _, err := ParseActiveTarget(target); err == nil {
			t.Fatalf("invalid active target accepted: %q", target)
		}
	}
}

func TestStatusRejectsMissingAndInvalidPointersWithoutWrites(t *testing.T) {
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	body := []byte("{\"project\":\"" + strings.Repeat("a", 32) + "\",\"incarnation\":\"" + strings.Repeat("b", 64) + "\"}")
	if err := os.WriteFile(filepath.Join(state, "installation.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Status(state, time.Now()); err == nil {
		t.Fatal("status accepted missing runtime")
	}
	if _, err := os.Lstat(filepath.Join(state, "runtime")); !os.IsNotExist(err) {
		t.Fatalf("status created runtime: %v", err)
	}
	runtime := filepath.Join(state, "runtime")
	versions := filepath.Join(runtime, "releases")
	for _, dir := range []string{runtime, versions} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Status(state, time.Now()); err == nil {
		t.Fatal("status accepted missing current pointer")
	}
	current := filepath.Join(runtime, "current")
	if err := os.Symlink("releases/"+strings.Repeat("c", 64), current); err != nil {
		t.Fatal(err)
	}
	if _, err := Status(state, time.Now()); err == nil || err.Error() != "active local release bundle unavailable" {
		t.Fatalf("dangling release did not reject: %v", err)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	target := "releases/../" + strings.Repeat("c", 64)
	if err := os.Symlink(target, filepath.Join(runtime, "current")); err != nil {
		t.Fatal(err)
	}
	if _, err := Status(state, time.Now()); err == nil || err.Error() != "invalid active local release pointer" {
		t.Fatalf("invalid pointer did not reject before bundle access: %v", err)
	}
	if got, err := os.Readlink(filepath.Join(runtime, "current")); err != nil || got != target {
		t.Fatalf("status changed current: %q %v", got, err)
	}
	names, err := os.ReadDir(runtime)
	if err != nil || len(names) != 2 {
		t.Fatalf("status changed runtime inventory: %v %v", names, err)
	}
	if _, err := os.Lstat(filepath.Join(runtime, "install.lock")); !os.IsNotExist(err) {
		t.Fatalf("status created install lock: %v", err)
	}
}

func TestStatusRejectsForeignScopeAndTamperedBundle(t *testing.T) {
	now := time.Unix(1800000000, 0)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := strings.Repeat("a", 32)
	uri, _ := url.Parse("urn:codevium:principal:" + issuer)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	project, incarnation := strings.Repeat("b", 32), strings.Repeat("c", 64)
	for _, test := range []struct{ name, bundleProject, want string }{
		{"foreign project", strings.Repeat("d", 32), "release does not match target deployment or revision"},
		{"tampered executable", project, "release executable digest mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(state, 0700); err != nil {
				t.Fatal(err)
			}
			body := []byte("{\"project\":\"" + project + "\",\"incarnation\":\"" + incarnation + "\"}")
			if err := os.WriteFile(filepath.Join(state, "installation.json"), body, 0600); err != nil {
				t.Fatal(err)
			}
			certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			if err := os.WriteFile(filepath.Join(state, "verifier.crt"), certificate, 0600); err != nil {
				t.Fatal(err)
			}
			runtime := filepath.Join(state, "runtime")
			versions := filepath.Join(runtime, "releases")
			for _, dir := range []string{runtime, versions} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			id := strings.Repeat("e", 64)
			m := Manifest{Schema: Schema, Target: Target, Project: test.bundleProject, Incarnation: incarnation,
				Receipt: project, Objective: project, Issuer: issuer, Revision: id, Tree: id, Evidence: id, Tool: id, IssuedUnix: now.Unix()}
			for _, name := range Names() {
				m.Files = append(m.Files, File{Name: name, Size: 16, SHA256: id})
			}
			env := Envelope{m, ed25519.Sign(key, []byte(Schema+"\x00"+m.ID()))}
			destination := filepath.Join(versions, m.ID())
			if err := os.Mkdir(destination, 0700); err != nil {
				t.Fatal(err)
			}
			manifest, err := source.Canonical(env)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(destination, envelopeName), manifest, 0600); err != nil {
				t.Fatal(err)
			}
			for _, name := range Names() {
				if err := os.WriteFile(filepath.Join(destination, name), []byte("tampered bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			target := "releases/" + m.ID()
			current := filepath.Join(runtime, "current")
			if err := os.Symlink(target, current); err != nil {
				t.Fatal(err)
			}
			if _, err := Status(state, now); err == nil || err.Error() != test.want {
				t.Fatalf("unsafe installed bundle accepted or wrong failure: %v", err)
			}
			if got, err := os.Readlink(current); err != nil || got != target {
				t.Fatalf("status changed pointer: %q %v", got, err)
			}
			if _, err := os.Lstat(filepath.Join(runtime, "install.lock")); !os.IsNotExist(err) {
				t.Fatalf("status created lock: %v", err)
			}
		})
	}
}
