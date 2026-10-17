// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

func TestCredentialDerivationsRequireFreshPrivateBytes(t *testing.T) {
	for _, mode := range []string{"missing", "permissions", "symlink", "noncanonical", "same-size-mtime-key", "valid-other-identity"} {
		t.Run(mode, func(t *testing.T) {
			l := authorityLab(t)
			discover := l.command(t, "discover", struct{}{}, nil)
			l.must(t, "controller", discover)
			path := l.paths["agent-a"]
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "missing":
				err = os.Remove(path)
			case "permissions":
				err = os.Chmod(path, 0644)
			case "symlink":
				target := filepath.Join(t.TempDir(), "private-credential")
				if err = os.WriteFile(target, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(path); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(target, path)
			case "noncanonical":
				err = os.WriteFile(path, append(raw, '\n'), 0600)
			case "same-size-mtime-key":
				a, e := security.LoadCredential(path)
				if e != nil {
					t.Fatal(e)
				}
				b, e := security.LoadCredential(l.paths["agent-b"])
				if e != nil {
					t.Fatal(e)
				}
				a.Key = b.Key
				body, e := source.Canonical(a)
				if e != nil {
					t.Fatal(e)
				}
				if len(body) != len(raw) {
					t.Fatal("tamper must preserve exact length")
				}
				if err = os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
				err = os.Chtimes(path, info.ModTime(), info.ModTime())
			case "valid-other-identity":
				other, e := os.ReadFile(l.paths["agent-b"])
				if e != nil {
					t.Fatal(e)
				}
				err = os.WriteFile(path, other, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = l.do("controller", discover)
			expectFault(t, err, "recovering")
			if err = os.Remove(path); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			l.must(t, "controller", discover)
		})
	}
}
func TestCredentialTamperAtCommitRollsBackCheckpoint(t *testing.T) {
	l := authorityLab(t)
	task := l.claim(t, "agent-a", l.create(t)[0])
	c := l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{"saved":"must-rollback"}`)}, &task)
	path := l.paths["agent-a"]
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	a, e := security.LoadCredential(path)
	if e != nil {
		t.Fatal(e)
	}
	b, e := security.LoadCredential(l.paths["agent-b"])
	if e != nil {
		t.Fatal(e)
	}
	a.Key = b.Key
	corrupt, e := source.Canonical(a)
	if e != nil {
		t.Fatal(e)
	}
	receipts := scalar(t, l.s, "SELECT count(*) FROM requests")
	l.s.beforeCommit = func(*sql.Tx) error { return os.WriteFile(path, corrupt, 0600) }
	_, e = l.do("agent-a", c)
	expectFault(t, e, "recovering")
	l.s.beforeCommit = nil
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	after, e := l.s.task(l.s.db, task.ID)
	if e != nil {
		t.Fatal(e)
	}
	beforeBody, _ := source.Canonical(task.Checkpoint)
	afterBody, _ := source.Canonical(after.Checkpoint)
	if task.Version != after.Version || !bytes.Equal(beforeBody, afterBody) || scalar(t, l.s, "SELECT count(*) FROM requests") != receipts {
		t.Fatal("tampered commit leaked checkpoint/version/receipt")
	}
	l.must(t, "agent-a", c)
}
func TestCredentialDerivationBoundAndConcurrentReads(t *testing.T) {
	l := authorityLab(t)
	c, e := security.LoadCredential(l.paths["agent-a"])
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "credential.json")
	want := security.Fingerprint(l.certs["agent-a"].Raw)
	for i := 0; i < 96; i++ {
		c.ServerSHA256 = fmt.Sprintf("%064x", i)
		raw, e := source.Canonical(c)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		got, e := l.s.credentialFingerprint(path)
		if e != nil || got != want {
			t.Fatal("pure derivation changed", e)
		}
		if len(l.s.credentialProofs) > 32 {
			t.Fatal("credential derivation retention exceeds admitted bound")
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				got, e := l.s.credentialFingerprint(path)
				if e != nil || got != want {
					t.Error("concurrent derivation", e)
				}
			}
		}()
	}
	wg.Wait()
}
