// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gonz0w/codevium/internal/serverclient"
)

func TestClientCLIOnlyAllowsExplicitContentCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"init"}, {"command"}, {"put"}, {"projects"}, {"receipt", "--config", "/missing", "--unknown", "value"}, {"blob", "--config", "/missing", "extra"}} {
		var output, diagnostic bytes.Buffer
		if err := run(context.Background(), args, &output, &diagnostic); err == nil || output.Len() != 0 {
			t.Fatal("invalid CLI exposed output", args, err)
		}
	}
}

func TestClientCLIPreparesDocumentsWithoutProfileOrNetwork(t *testing.T) {
	base := t.TempDir()
	input := filepath.Join(base, "source")
	if err := os.Mkdir(input, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "brief.md"), []byte("# Go service objective\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	args := []string{"prepare-revision", "--change", strings.Repeat("a", 32), "--intent", "Scope a service", "--source", input, "--output", filepath.Join(base, "prepared")}
	if err := run(context.Background(), args, &out, &diagnostic); err != nil {
		t.Fatal(err)
	}
	var got serverclient.PreparationResult
	if json.Unmarshal(out.Bytes(), &got) != nil || len(got.RevisionID) != 64 || got.Payload.ParentID != nil {
		t.Fatal("missing native preparation identity", out.String())
	}
	if _, err := os.Stat(filepath.Join(got.OutputDirectory, "revision.json")); err != nil {
		t.Fatal(err)
	}
}

func TestClientCLIUploadUsesBoundedRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source")
	body := []byte{0, 255, 42}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readUploadFile(path)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal(got, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "oversize")
	f, err := os.Create(large)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((32 << 20) + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", dir, link, fifo, large} {
		if _, err := readUploadFile(path); err == nil {
			t.Fatal("unsafe upload input accepted", path)
		}
	}
}
