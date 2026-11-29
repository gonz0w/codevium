// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gonz0w/codevium/internal/security"
)

const cliWorkflowDraft = ` {"worker_epoch":2,"task_id":"cccccccccccccccccccccccccccccccc","schema":"codevium.commands/v1","request_id":"dddddddddddddddddddddddddddddddd","payload": { "z":2,"a":"<saved>" },"objective_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","incarnation":"9999999999999999999999999999999999999999999999999999999999999999","expected_version":3,"expires_unix":123,"base_revision":null,"action":"checkpoint"} `
const cliWorkflowCanonical = `{"action":"checkpoint","base_revision":null,"expires_unix":123,"expected_version":3,"incarnation":"9999999999999999999999999999999999999999999999999999999999999999","objective_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","payload":{"a":"<saved>","z":2},"request_id":"dddddddddddddddddddddddddddddddd","schema":"codevium.commands/v1","task_id":"cccccccccccccccccccccccccccccccc","worker_epoch":2}`

func privateWorkflowDraft(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "draft.json")
	if err := os.WriteFile(path, []byte(cliWorkflowDraft), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClientCLIPrepareWorkflowWithoutProfilePreservesExactBytes(t *testing.T) {
	dir := t.TempDir()
	input := privateWorkflowDraft(t, dir)
	output := filepath.Join(dir, "canonical.json")
	var out, diagnostic bytes.Buffer
	if err := run(context.Background(), []string{"prepare-workflow", "--input", input, "--out", output}, &out, &diagnostic); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(output)
	if err != nil || string(got) != cliWorkflowCanonical {
		t.Fatal("wrong canonical command", string(got), err)
	}
	if err := security.Private(output, false); err != nil {
		t.Fatal("output not caller-owned private regular file", err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("output mode", info, err)
	}
	saved, err := os.ReadFile(input)
	if err != nil || string(saved) != cliWorkflowDraft {
		t.Fatal("input changed", err)
	}
}

func TestClientCLIPrepareWorkflowRefusesUnsafeOutputWithoutChanges(t *testing.T) {
	for _, kind := range []string{"same", "existing", "symlink", "relative", "public-parent", "symlink-parent", "missing-parent", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			input := privateWorkflowDraft(t, dir)
			output := filepath.Join(dir, "out.json")
			sentinel := filepath.Join(dir, "sentinel")
			if err := os.WriteFile(sentinel, []byte("retain"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "same":
				output = input
			case "existing":
				output = sentinel
			case "symlink":
				if err := os.Symlink(sentinel, output); err != nil {
					t.Fatal(err)
				}
			case "relative":
				output = "relative-not-created.json"
			case "public-parent":
				parent := filepath.Join(dir, "public")
				if err := os.Mkdir(parent, 0755); err != nil {
					t.Fatal(err)
				}
				output = filepath.Join(parent, "out.json")
			case "symlink-parent":
				parent := filepath.Join(dir, "alias")
				if err := os.Symlink(dir, parent); err != nil {
					t.Fatal(err)
				}
				output = filepath.Join(parent, "out.json")
			case "missing-parent":
				output = filepath.Join(dir, "missing", "out.json")
			case "directory":
				output = dir
			}
			var out, diagnostic bytes.Buffer
			if err := run(context.Background(), []string{"prepare-workflow", "--input", input, "--out", output}, &out, &diagnostic); err == nil || out.Len() != 0 {
				t.Fatal("unsafe output accepted", err)
			}
			for path, want := range map[string]string{input: cliWorkflowDraft, sentinel: "retain"} {
				got, err := os.ReadFile(path)
				if err != nil || string(got) != want {
					t.Fatal("existing input/output changed", path, err)
				}
			}
			if kind == "public-parent" || kind == "symlink-parent" || kind == "missing-parent" {
				if _, err := os.Lstat(output); !os.IsNotExist(err) {
					t.Fatal("refused path created", err)
				}
			}
		})
	}
}

func TestClientCLIPrepareWorkflowRefusesInvalidBeforeOutput(t *testing.T) {
	for _, kind := range []string{"bad-envelope", "unknown", "duplicate", "public-input", "symlink-input", "no-input", "no-out", "config", "extra"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			input := privateWorkflowDraft(t, dir)
			output := filepath.Join(dir, "out.json")
			args := []string{"prepare-workflow", "--input", input, "--out", output}
			switch kind {
			case "bad-envelope":
				if err := os.WriteFile(input, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown", "duplicate":
				extra := `"unknown":0,`
				if kind == "duplicate" {
					extra = `"worker_epoch":2,`
				}
				if err := os.WriteFile(input, []byte(strings.Replace(cliWorkflowDraft, "{", "{"+extra, 1)), 0600); err != nil {
					t.Fatal(err)
				}
			case "public-input":
				if err := os.Chmod(input, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink-input":
				link := filepath.Join(dir, "link")
				if err := os.Symlink(input, link); err != nil {
					t.Fatal(err)
				}
				args[2] = link
			case "no-input":
				args = []string{"prepare-workflow", "--out", output}
			case "no-out":
				args = []string{"prepare-workflow", "--input", input}
			case "config":
				args = append(args, "--config", "/missing")
			case "extra":
				args = append(args, "extra")
			}
			var out, diagnostic bytes.Buffer
			if err := run(context.Background(), args, &out, &diagnostic); err == nil || out.Len() != 0 {
				t.Fatal("invalid input accepted", err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("invalid input created output", err)
			}
		})
	}
}

type workflowFailingWriter struct{}

func (workflowFailingWriter) Write([]byte) (int, error) { return 0, errors.New("output unavailable") }

func TestClientCLIPrepareWorkflowRetainsFileAfterAcknowledgmentFailure(t *testing.T) {
	dir := t.TempDir()
	input := privateWorkflowDraft(t, dir)
	output := filepath.Join(dir, "out.json")
	if err := run(context.Background(), []string{"prepare-workflow", "--input", input, "--out", output}, workflowFailingWriter{}, io.Discard); err == nil {
		t.Fatal("output failure ignored")
	}
	got, err := os.ReadFile(output)
	if err != nil || string(got) != cliWorkflowCanonical {
		t.Fatal("uncertain output removed/changed", err)
	}
	if err := run(context.Background(), []string{"prepare-workflow", "--input", input, "--out", output}, io.Discard, io.Discard); err == nil {
		t.Fatal("retained output automatically adopted")
	}
}

func TestClientCLIPrepareWorkflowEnsuresModeUnderRestrictiveUmask(t *testing.T) {
	dir := t.TempDir()
	input := privateWorkflowDraft(t, dir)
	output := filepath.Join(dir, "out.json")
	previous := syscall.Umask(0777)
	defer syscall.Umask(previous)
	if err := run(context.Background(), []string{"prepare-workflow", "--input", input, "--out", output}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("umask changed required output mode", info, err)
	}
}
