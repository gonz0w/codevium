// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func profileReferences(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	cert := filepath.Join(dir, "certificate-placeholder")
	key := filepath.Join(dir, "key-placeholder")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("inert reference placeholder; not a credential"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key, filepath.Join("testdata", "profile-ca.pem.txt")
}

func TestPrepareProfileCanonicalFormatWithoutReadingPrivateReferences(t *testing.T) {
	cert, key, caPath := profileReferences(t)
	// stat can validate references that cannot be read. No real credential exists.
	for _, path := range []string{cert, key} {
		if err := os.Chmod(path, 0000); err != nil {
			t.Fatal(err)
		}
	}
	defer os.Chmod(cert, 0600)
	defer os.Chmod(key, 0600)
	ca, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PrepareProfile(cert, key, caPath, "https://example.test:443/")
	if err != nil {
		t.Fatal(err)
	}
	var cfg Configuration
	if err := source.DecodeCanonical(got, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ClientCertificate != cert || cfg.ClientKey != key || cfg.Endpoint != "https://example.test:443/" || !bytes.Equal(cfg.RootCA, ca) || cfg.Schema != "codevium.client-config/v1" {
		t.Fatal("caller profile reference/CA changed", cfg)
	}
	want, err := source.Canonical(Configuration{cert, key, "https://example.test:443/", ca, "codevium.client-config/v1"})
	if err != nil || !bytes.Equal(got, want) || bytes.Contains(got, []byte("placeholder;")) || bytes.HasSuffix(got, []byte("\n")) {
		t.Fatal("wrong typed profile", string(got), err)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(got, &fields) != nil || len(fields) != 5 {
		t.Fatal("not the existing five-field configuration")
	}
}

func TestPrepareProfileDoesNotValidateOrIssueCredentials(t *testing.T) {
	cert, key, caPath := profileReferences(t)
	got, err := PrepareProfile(cert, key, caPath, "https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, got, 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := Open(path); err == nil {
		c.Close()
		t.Fatal("placeholder profile became a usable identity")
	}
	for _, ref := range []string{cert, key} {
		b, err := os.ReadFile(ref)
		if err != nil || string(b) != "inert reference placeholder; not a credential" {
			t.Fatal("credential reference changed", err)
		}
	}
}

func TestPrepareProfileRejectsInvalidOriginsAndReferences(t *testing.T) {
	cert, key, ca := profileReferences(t)
	for _, endpoint := range []string{"", "http://example.test", "https://user:secret@example.test", "https://example.test/path", "https://example.test?x=1", "https://example.test?", "https://example.test/#fragment", "https://example.test/%2f", "https:opaque", "https://", "https://example.test:bad"} {
		if got, err := PrepareProfile(cert, key, ca, endpoint); err == nil || len(got) != 0 {
			t.Fatal("unsafe origin prepared", endpoint, err)
		}
	}
	for _, kind := range []string{"missing-cert", "missing-key", "public-cert", "public-key", "symlink-cert", "symlink-key", "directory-cert", "directory-key", "oversize-cert", "oversize-key"} {
		t.Run(kind, func(t *testing.T) {
			cert, key, ca := profileReferences(t)
			c, k := cert, key
			switch kind {
			case "missing-cert":
				c = ""
			case "missing-key":
				k = ""
			case "public-cert":
				if err := os.Chmod(c, 0644); err != nil {
					t.Fatal(err)
				}
			case "public-key":
				if err := os.Chmod(k, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink-cert":
				c += ".link"
				if err := os.Symlink(cert, c); err != nil {
					t.Fatal(err)
				}
			case "symlink-key":
				k += ".link"
				if err := os.Symlink(key, k); err != nil {
					t.Fatal(err)
				}
			case "directory-cert":
				c = t.TempDir()
			case "directory-key":
				k = t.TempDir()
			case "oversize-cert":
				if err := os.WriteFile(c, []byte(strings.Repeat("x", 65537)), 0600); err != nil {
					t.Fatal(err)
				}
			case "oversize-key":
				if err := os.WriteFile(k, []byte(strings.Repeat("x", 65537)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := PrepareProfile(c, k, ca, "https://example.test"); err == nil || len(got) != 0 {
				t.Fatal("invalid reference exposed profile", err)
			}
		})
	}
}

func TestPrepareProfileRejectsInvalidPublicCA(t *testing.T) {
	cert, key, _ := profileReferences(t)
	dir := t.TempDir()
	for _, kind := range []string{"missing", "empty", "malformed", "oversize", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(dir, kind)
			switch kind {
			case "empty":
				if err := os.WriteFile(path, nil, 0644); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.WriteFile(path, []byte("not a certificate"), 0644); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.WriteFile(path, bytes.Repeat([]byte("x"), (1<<20)+1), 0644); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target, err := filepath.Abs("testdata/profile-ca.pem.txt")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := PrepareProfile(cert, key, path, "https://example.test"); err == nil || len(got) != 0 {
				t.Fatal("invalid CA exposed profile", err)
			}
		})
	}
}

func TestPrepareProfileRejectsPublicCAAliasesOfPrivateReferences(t *testing.T) {
	for _, kind := range []string{"certificate-path", "certificate-hardlink", "key-path", "key-hardlink"} {
		t.Run(kind, func(t *testing.T) {
			cert, key, ca := profileReferences(t)
			public, err := os.ReadFile(ca)
			if err != nil {
				t.Fatal(err)
			}
			target := cert
			if strings.HasPrefix(kind, "key") {
				target = key
			}
			// Public certificate bytes are inert reference placeholders here. They would
			// pass PEM parsing if alias rejection happened only after the contents read.
			if err := os.WriteFile(target, public, 0600); err != nil {
				t.Fatal(err)
			}
			root := target
			if strings.HasSuffix(kind, "hardlink") {
				root = target + ".public-alias"
				if err := os.Link(target, root); err != nil {
					t.Fatal(err)
				}
			}
			got, err := PrepareProfile(cert, key, root, "https://example.test")
			if err == nil || len(got) != 0 || !strings.Contains(err.Error(), "separate") {
				t.Fatal("private reference read/adopted as public root CA", len(got), err)
			}
		})
	}
}
