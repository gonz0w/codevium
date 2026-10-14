// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCLISourceLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "project")
	input := t.TempDir()
	if e := os.WriteFile(filepath.Join(input, "file"), []byte("source only"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Join(input, "file"), 0644); e != nil {
		t.Fatal(e)
	}
	call := func(args ...string) map[string]any {
		t.Helper()
		var out, diagnostic bytes.Buffer
		if e := run(append(args, "--root", root), &out, &diagnostic); e != nil {
			t.Fatal(e, diagnostic.String())
		}
		var result map[string]any
		if e := json.Unmarshal(out.Bytes(), &result); e != nil {
			t.Fatal(e, out.String())
		}
		return result
	}
	call("init")
	p := call("snapshot", "--input", input, "--intent", "first source")
	rev := p["revision_id"].(string)
	call("inspect", "--revision", rev)
	view := call("materialize", "--revision", rev)
	b, e := os.ReadFile(filepath.Join(view["scratch_path"].(string), "file"))
	if e != nil || string(b) != "source only" {
		t.Fatal(e, string(b))
	}
	call("verify")
	backup := call("backup")
	restored := filepath.Join(t.TempDir(), "restored")
	var out bytes.Buffer
	if e = run([]string{"restore", "--root", restored, "--backup", backup["backup_path"].(string)}, &out, &out); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"exec", "--root", root}, {"snapshot", "--root", root, "--input", input, "--intent", "x", "--unexpected", "x"}, {"history", "--root", root, "extra"}} {
		out.Reset()
		if run(args, &out, &out) == nil {
			t.Fatal("invalid CLI accepted", args)
		}
	}
}

func TestProtectedCLIRejectsLocalAgentBypass(t *testing.T) {
	root := filepath.Join(t.TempDir(), "authority")
	var output bytes.Buffer
	if e := run([]string{"init-authority", "--root", root}, &output, &output); e != nil {
		t.Fatal(e)
	}
	for _, command := range []string{"history", "snapshot", "inspect", "compose", "materialize", "backup"} {
		output.Reset()
		if run([]string{command, "--root", root}, &output, &output) == nil {
			t.Fatal("local protected operation bypassed API", command)
		}
	}
	output.Reset()
	if e := run([]string{"verify", "--root", root}, &output, &output); e != nil {
		t.Fatal("offline authority integrity failed", e)
	}
}
