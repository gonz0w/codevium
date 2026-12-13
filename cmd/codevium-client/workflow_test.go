// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gonz0w/codevium/internal/wire"
)

func TestClientCLIWorkflowReadsOnlyExplicitPrivateBoundedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "saved-command.json")
	body := []byte(`{"saved":"envelope bytes are validated by the SDK"}`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readWorkflowFile(path)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal("saved bytes changed", got, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(dir, "public")
	if err := os.WriteFile(public, body, 0644); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(large, bytes.Repeat([]byte(" "), wire.MaxCommand+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", dir, link, fifo, public, large} {
		if b, err := readWorkflowFile(name); err == nil || len(b) != 0 {
			t.Fatal("unsafe file exposed command bytes", name, err)
		}
	}
}

func TestClientCLIWorkflowRequiresExplicitFileBeforeClientSetup(t *testing.T) {
	for _, args := range [][]string{
		{"workflow"},
		{"workflow", "--config", "/missing", "--project", strings.Repeat("a", 32)},
		{"workflow", "--config", "/missing", "--command-file", "/missing"},
		{"workflow", "--config", "/missing", "extra"},
	} {
		var out, diagnostic bytes.Buffer
		if err := run(context.Background(), args, &out, &diagnostic); err == nil || out.Len() != 0 {
			t.Fatal("invalid invocation exposed acknowledgment", args, err)
		}
	}
	var out, diagnostic bytes.Buffer
	if err := run(context.Background(), []string{"workflow", "--help"}, &out, &diagnostic); err == nil || !strings.Contains(diagnostic.String(), "-command-file ") || !strings.Contains(diagnostic.String(), "-project ") {
		t.Fatal("workflow did not use explicit command/project parser")
	}
}
