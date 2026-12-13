// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
)

func TestArtifactExportPublishesVerifiedPrivateFileWithoutOverwrite(t *testing.T) {
	parent, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	data := []byte("verified executable")
	proof := validation.Predicate{ArtifactBlob: source.ID("blob", data), ArtifactSHA256: validation.Raw(data)}
	target := filepath.Join(parent, "artifact")
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() { results <- exportVerifiedArtifact(target, "", proof, data) })
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("exclusive export failed", successes)
	}
	got, e := os.ReadFile(target)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal("artifact bytes differ", e)
	}
	info, e := os.Lstat(target)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe artifact mode", e)
	}
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 1 {
		t.Fatal("temporary files remain", entries, e)
	}
}

func TestArtifactExportRejectsUnsafeDestinationsAndInvalidBindings(t *testing.T) {
	for _, mode := range []string{"invalid", "existing", "symlink", "directory", "relative", "unclean", "public", "parent alias", "inside source", "nested source", "case alias", "source alias", "sibling"} {
		t.Run(mode, func(t *testing.T) {
			parent, e := filepath.EvalSymlinks(t.TempDir())
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Chmod(parent, 0700); e != nil {
				t.Fatal(e)
			}
			data := []byte("verified")
			proof := validation.Predicate{ArtifactBlob: source.ID("blob", data), ArtifactSHA256: validation.Raw(data)}
			target := filepath.Join(parent, "artifact")
			sourceDir := ""
			switch mode {
			case "invalid":
				proof.ArtifactSHA256 = strings.Repeat("a", 64)
			case "existing":
				e = os.WriteFile(target, []byte("keep"), 0600)
			case "symlink":
				e = os.Symlink("keep", target)
			case "directory":
				e = os.Mkdir(target, 0700)
			case "relative":
				target = "relative"
			case "unclean":
				target = parent + "/./artifact"
			case "public":
				e = os.Chmod(parent, 0755)
			case "parent alias":
				alias := parent + "-alias"
				e = os.Symlink(parent, alias)
				t.Cleanup(func() { os.Remove(alias) })
				target = filepath.Join(alias, "artifact")
			case "inside source":
				sourceDir = parent
			case "nested source":
				sourceDir = parent
				child := filepath.Join(parent, "nested")
				e = os.Mkdir(child, 0700)
				target = filepath.Join(child, "artifact")
			case "case alias":
				sourceDir = parent
				upper := strings.ToUpper(parent)
				if _, err := os.Stat(upper); err != nil {
					t.Skip("case-sensitive filesystem")
				}
				target = filepath.Join(upper, "artifact")
			case "source alias":
				sourceDir = parent + "-alias"
				e = os.Symlink(parent, sourceDir)
				t.Cleanup(func() { os.Remove(sourceDir) })
			case "sibling":
				sourceDir = filepath.Join(parent, "checkout")
				e = os.Mkdir(sourceDir, 0700)
			}
			if e != nil {
				t.Fatal(e)
			}
			e = exportVerifiedArtifact(target, sourceDir, proof, data)
			if mode == "sibling" {
				if e != nil {
					t.Fatal(e)
				}
				return
			}
			if e == nil {
				t.Fatal("unsafe export accepted")
			}
			if mode == "existing" {
				got, err := os.ReadFile(target)
				if err != nil || string(got) != "keep" {
					t.Fatal("existing output changed")
				}
			}
			if mode == "symlink" {
				info, err := os.Lstat(target)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("symlink changed")
				}
			}
			if mode == "invalid" {
				if _, err := os.Lstat(target); !os.IsNotExist(err) {
					t.Fatal("invalid proof wrote output")
				}
			}
			entries, err := os.ReadDir(parent)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".artifact-") {
					t.Fatal("temporary output leaked")
				}
			}
		})
	}
}
