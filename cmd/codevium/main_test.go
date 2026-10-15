// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/validation"
)

func TestStartupOwnershipPrecedesEndpointAndRecoversUnstartedIntent(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"security", "scratch"} {
		if e := os.Mkdir(filepath.Join(root, dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := security.Atomic(filepath.Join(root, "security", "validation.configured"), []byte("fixture")); e != nil {
		t.Fatal(e)
	}
	if e := prepareVerifier(root); e != nil {
		t.Fatal(e)
	}
	barrier := filepath.Join(root, "security", "validation.replacing")
	if _, e := os.Lstat(barrier); e != nil {
		t.Fatal("startup was not fenced", e)
	}
	session, e := validation.NewSession(root)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(session.Cache) })
	recoverVerifier(root) // Group zero was never authorized to start a child.
	for _, path := range []string{barrier, validation.SessionPath(root), session.Cache, session.Scratch(root)} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatal("unstarted ownership not retired", path, e)
		}
	}
}

func TestVerifierUsesCurrentFingerprintAndNeverFallsBackAfterRotation(t *testing.T) {
	for _, mode := range []string{"missing", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "authority")
			s, e := store.Init(root)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			if _, e = s.Protect(time.Now()); e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(root, "security")
			original, e := verifierCredential(dir)
			if e != nil {
				t.Fatal(e)
			}
			rotated, e := s.ChangeCredential(original.PrincipalID, false, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			current, e := verifierCredential(dir)
			if e != nil || string(current.Certificate) == string(original.Certificate) || current.PrincipalID != original.PrincipalID {
				t.Fatal("did not select registered rotation", e)
			}
			registered, e := security.LoadCredential(rotated)
			if e != nil || string(registered.Certificate) != string(current.Certificate) {
				t.Fatal("selected an unregistered credential", e)
			}
			if mode == "missing" {
				e = os.Remove(rotated)
			} else {
				_, e = s.ChangeCredential(original.PrincipalID, true, time.Now())
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = verifierCredential(dir); e == nil {
				t.Fatal("missing/revoked current key fell back to bootstrap")
			}
		})
	}
}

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
