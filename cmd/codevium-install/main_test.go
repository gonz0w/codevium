// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/server"
	"github.com/gonz0w/codevium/internal/source"
)

func TestInstallerConfigurationKeepsPrivateBoundAndExactFields(t *testing.T) {
	db, _ := source.Canonical(server.DatabaseConfig{User: "codevium_installer", RootCA: []byte{}})
	c := configuration{Database: db, Install: server.FreshInstall{Witness: make([]byte, 1<<20)}, Schema: "codevium.fresh-install/v1", WitnessDirectory: "/private/synthetic-witness"}
	body, _ := source.Canonical(c)
	if len(body) <= 1<<20 {
		t.Fatal("bound test too small")
	}
	if _, _, err := decodeConfiguration(body); err != nil {
		t.Fatal("private input inherited public 1 MiB cap", err)
	}
	for _, bad := range [][]byte{append(bytes.Clone(body), '\n'), bytes.Replace(body, []byte(`"schema":"codevium.fresh-install/v1"`), []byte(`"schema":"codevium.fresh-install/v1","schema":"codevium.fresh-install/v1"`), 1), []byte(`{"schema":"codevium.fresh-install/v1"}`), make([]byte, (24<<20)+1)} {
		if _, _, err := decodeConfiguration(bad); err == nil {
			t.Fatal("ambiguous private input accepted")
		}
	}
	var invalid map[string]any
	if json.Unmarshal(db, &invalid) != nil {
		t.Fatal("invalid test DB")
	}
	invalid["unexpected"] = true
	c.Database, _ = source.Canonical(invalid)
	body, _ = source.Canonical(c)
	if _, _, err := decodeConfiguration(body); err == nil {
		t.Fatal("unknown database setting accepted")
	}
}

func TestInstallerRetainsPreparedInputWithoutOverwrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "prepared.json")
	body := []byte("retained identity")
	if err := retainPrepared(path, body); err != nil {
		t.Fatal(err)
	}
	if err := retainPrepared(path, []byte("replacement")); err == nil {
		t.Fatal("prepared state overwritten")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal("original state lost")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("prepared input not private")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := retainPrepared(link, body); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := run(context.Background(), []string{"--mode", "activate", "--config", path}, &bytes.Buffer{}); err == nil {
		t.Fatal("activation mode admitted")
	}
}

func TestLocalReleaseInspectionAndPinFlagsRejectBeforeOutput(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"local-release-inspect"},
		{"local-release-inspect", "--state", "/missing", "--bundle", "/missing", "--revision", id, "extra"},
		{"local-release-inspect", "--state", "/missing", "--bundle", "/missing", "--revision", ""},
		{"local-release", "--state", "/missing", "--bundle", "/missing", "--revision", id, "--expect-release", ""},
		{"local-release", "--state", "/missing", "--bundle", "/missing", "--revision", id, "--expect-release", strings.ToUpper(id)},
	} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("invalid flags emitted success %q %v", out.String(), err)
		}
	}
}
