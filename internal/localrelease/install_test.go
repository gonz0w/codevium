// SPDX-License-Identifier: BSD-3-Clause

package localrelease

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckExpectedCurrent(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, expected, target string
		accept                 bool
	}{
		{"match", id, "releases/" + id, true},
		{"stale", id, "releases/" + strings.Repeat("b", 64), false},
		{"missing", id, "", false},
		{"aliased", id, "releases/../" + id, false},
		{"absolute", id, "/releases/" + id, false},
		{"uppercase", id, "releases/" + strings.ToUpper(id), false},
		{"invalid expectation", strings.Repeat("z", 64), "releases/" + id, false},
		{"unconditional initial", "", "", true},
		{"unconditional existing", "", "releases/" + id, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckExpectedCurrent(tc.expected, tc.target); (err == nil) != tc.accept {
				t.Fatalf("selection acceptance=%t, got %v", tc.accept, err)
			}
		})
	}
}

func TestCurrentReleasePreconditionPreservesSelection(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, target, expected string
		accept                 bool
	}{
		{"initial without expectation", "", "", true},
		{"matching", "releases/" + id, id, true},
		{"stale", "releases/" + strings.Repeat("b", 64), id, false},
		{"missing expected release", "", id, false},
		{"invalid target", "releases/../" + id, id, false},
		{"unconditional invalid target", "releases/../" + id, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := t.TempDir()
			current := filepath.Join(prefix, "current")
			if tc.target != "" {
				if err := os.Symlink(tc.target, current); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadDir(prefix)
			if err != nil {
				t.Fatal(err)
			}
			previous, err := currentRelease(prefix, tc.expected)
			if (err == nil) != tc.accept || tc.accept && previous != tc.target {
				t.Fatalf("selection changed or wrong result: previous=%q err=%v", previous, err)
			}
			after, err := os.ReadDir(prefix)
			if err != nil || len(after) != len(before) {
				t.Fatalf("selection check changed runtime inventory: %v", err)
			}
			if tc.target == "" {
				if _, err := os.Lstat(current); !os.IsNotExist(err) {
					t.Fatalf("selection check created current: %v", err)
				}
			} else if actual, err := os.Readlink(current); err != nil || actual != tc.target {
				t.Fatalf("selection check changed current: %q %v", actual, err)
			}
			if _, err := os.Lstat(filepath.Join(prefix, "releases")); !os.IsNotExist(err) {
				t.Fatalf("selection check staged a version directory: %v", err)
			}
		})
	}
}
