// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

// These calls stop before credential reads, DB connection or listener binding.
func TestAdminCLIExplicitModesAndRetainedOutput(t *testing.T) {
	for _, args := range [][]string{nil, {"--mode", "serve"}, {"--mode", "publish"}, {"--mode", "submit", "--config", "absent"}, {"--mode", "serve", "--config", "absent", "--out", "bad"}} {
		if err := run(context.Background(), args, io.Discard); err == nil || !strings.Contains(err.Error(), "use codevium-admin") {
			t.Fatal("invalid selection reached side effects", args, err)
		}
	}
	// macOS may return /var/... through a /private/var alias. The output
	// primitive deliberately requires its caller to select the canonical parent.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "result")
	if err := preflightAdminOutput(path); err != nil {
		t.Fatal(err)
	}
	if err := writePreparedClientFile(path, []byte("public retained result")); err != nil {
		t.Fatal(err)
	}
	if err := preflightAdminOutput(path); err == nil {
		t.Fatal("existing output adopted")
	}
	if err := writePreparedClientFile(path, []byte("different")); err == nil {
		t.Fatal("output overwritten")
	}
	body, _ := os.ReadFile(path)
	if string(body) != "public retained result" {
		t.Fatal("retained result changed")
	}
}

func TestAdminPublicationCodecRequiresExactPublicFields(t *testing.T) {
	c := publicationConfig{IssuerPublicKey: make([]byte, 32), MinimumEpoch: 1, Previous: []byte("public previous"), Schema: "codevium.admin-publication/v1", Witness: []byte("public next"), WitnessDirectory: "/inert"}
	raw, _ := source.Canonical(c)
	if _, err := decodePublication(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append(raw, '\n'), []byte(`{}`), []byte(strings.Replace(string(raw), `"witness_directory":"/inert"`, `"private_signing_key":"forbidden"`, 1))} {
		if _, err := decodePublication(bad); err == nil {
			t.Fatal("alternate publication config accepted")
		}
	}
}
