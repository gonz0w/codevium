// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
)

func sessionLab(t *testing.T) (string, Session) {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"security", "scratch"} {
		if e := os.Mkdir(filepath.Join(root, dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	s, e := NewSession(root)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(s.Cache) })
	return root, s
}

func TestOwnedSessionRetirementAndInterruptedCleanup(t *testing.T) {
	for _, partial := range []bool{false, true} {
		root, s := sessionLab(t)
		if _, e := NewSession(root); e == nil {
			t.Fatal("allocated over owned session")
		}
		if e := CheckSessionOwnership(root, s); e != nil {
			t.Fatal(e)
		}
		if partial {
			if e := os.RemoveAll(s.Cache); e != nil {
				t.Fatal(e)
			}
		}
		if e := RetireSession(context.Background(), root, s); e != nil {
			t.Fatal(e)
		}
		for _, path := range []string{s.Cache, s.Scratch(root), SessionPath(root)} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatal("owned state remains", path, e)
			}
		}
	}
}

func TestSessionCannotRetireForeignStateOrLiveRecordedGroup(t *testing.T) {
	for _, mode := range []string{"cache-owner", "scratch-owner", "foreign-path", "symlink", "changed-record", "live-group"} {
		t.Run(mode, func(t *testing.T) {
			root, s := sessionLab(t)
			foreign := t.TempDir()
			sentinel := filepath.Join(foreign, "sentinel")
			if e := os.WriteFile(sentinel, []byte("keep"), 0600); e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "cache-owner":
				_ = security.Atomic(filepath.Join(s.Cache, "owner"), []byte("foreign"))
			case "scratch-owner":
				_ = security.Atomic(filepath.Join(s.Scratch(root), "owner"), []byte("foreign"))
			case "foreign-path":
				s.Cache = foreign
			case "symlink":
				if e := os.RemoveAll(s.Cache); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(foreign, s.Cache); e != nil {
					t.Fatal(e)
				}
			case "changed-record":
				other := s
				other.Group = 1
				if e := SaveSession(root, other); e != nil {
					t.Fatal(e)
				}
			case "live-group":
				s.Group = syscall.Getpgrp()
				if e := SaveSession(root, s); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
			defer cancel()
			if e := RetireSession(ctx, root, s); e == nil {
				t.Fatal("unproved cleanup accepted")
			}
			if b, e := os.ReadFile(sentinel); e != nil || string(b) != "keep" {
				t.Fatal("foreign state changed", e)
			}
			if _, e := os.Lstat(SessionPath(root)); e != nil {
				t.Fatal("cleanup debt discarded", e)
			}
			if _, e := os.Lstat(s.Scratch(root)); e != nil {
				t.Fatal("scratch discarded without proof", e)
			}
		})
	}
}

func TestRetirementSurvivesDeletedMarkersButRejectsDirectoryReplacement(t *testing.T) {
	for _, replace := range []bool{false, true} {
		root, s := sessionLab(t)
		if e := prepareRetirement(root, s); e != nil {
			t.Fatal(e)
		}
		// Simulate controller loss during recursive deletion, after publication of
		// retirement authority but before the owned directory has disappeared.
		if e := os.Remove(filepath.Join(s.Cache, "owner")); e != nil {
			t.Fatal(e)
		}
		if e := os.Remove(filepath.Join(s.Scratch(root), "owner")); e != nil {
			t.Fatal(e)
		}
		if replace {
			old := s.Cache + "-old"
			if e := os.Rename(s.Cache, old); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { _ = os.RemoveAll(old) })
			if e := os.Mkdir(s.Cache, 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(s.Cache, "sentinel"), []byte("keep"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		e := RetireSession(context.Background(), root, s)
		if replace {
			if e == nil {
				t.Fatal("replaced directory retired")
			}
			if b, err := os.ReadFile(filepath.Join(s.Cache, "sentinel")); err != nil || string(b) != "keep" {
				t.Fatal("foreign state changed", err)
			}
		} else if e != nil {
			t.Fatal("partial retirement could not resume", e)
		}
	}
}

func TestVerifierSessionBudgetPersistsAndMatchesAdmission(t *testing.T) {
	root, _ := sessionLab(t)
	if e := security.Atomic(filepath.Join(root, "security", "validation.starts"), []byte("0")); e != nil {
		t.Fatal(e)
	}
	for range MaxReplacements + 1 {
		if e := ChargeSession(root); e != nil {
			t.Fatal(e)
		}
	}
	if e := ChargeSession(root); e == nil {
		t.Fatal("replacement budget reset")
	}
	path := filepath.Join(root, "security", "validation.starts")
	if b, e := os.ReadFile(path); e != nil || string(b) != "4" {
		t.Fatal("attempts not persistent", e)
	}
	if e := security.Atomic(path, []byte("04")); e != nil {
		t.Fatal(e)
	}
	if e := ChargeSession(root); e == nil {
		t.Fatal("ambiguous counter accepted")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := ChargeSession(root); e == nil {
		t.Fatal("missing counter reset attempts")
	}
	body, e := os.ReadFile("../../docs/milestones/M2-local-kernel/budgets.json")
	if e != nil {
		t.Fatal(e)
	}
	// The full policy also contains non-integer values; decode only this gate.
	var policy struct {
		Replacements int `json:"verifier_replacements"`
	}
	if e = json.Unmarshal(body, &policy); e != nil || policy.Replacements != MaxReplacements {
		t.Fatal("runtime/admitted replacement bounds differ", e)
	}
}
