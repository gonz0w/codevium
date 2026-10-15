// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

func TestUsageNativeHelper(t *testing.T) {
	mode := os.Getenv("CODEVIUM_TEST_USAGE_HELPER")
	if mode == "" {
		return
	}
	if mode == "parent" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestUsageNativeHelper$")
		cmd.Env = []string{"CODEVIUM_TEST_USAGE_HELPER=child"}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}
	end := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(end) {
		_ = source.ID("blob", []byte("native child CPU accounting"))
	}
}

func TestCompilerWaitIncludesReapedDescendantAndPrivateReceipt(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestUsageNativeHelper$")
	cmd.Env = []string{"CODEVIUM_TEST_USAGE_HELPER=parent"}
	started := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	u := measuredWait(cmd, started)
	if !u.Waited || u.UserUS+u.SystemUS < 30000 || u.MaxRSSBytes < 4096 {
		t.Fatal("wait omitted descendant CPU/RSS", u)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	composition := strings.Repeat("a", 64)
	if err := RecordBuildUsage(dir, composition, u); err != nil {
		t.Fatal(err)
	}
	b, err := security.ReadPrivate(filepath.Join(dir, "validation.usage"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var all []BuildUsage
	if source.DecodeCanonical(b, &all) != nil || len(all) != 1 || all[0].Composition != composition || !source.ValidID(all[0].ID, 32) {
		t.Fatal("invalid private wait receipt")
	}
	full := make([]BuildUsage, MaxBuildUsageRecords)
	for i := range full {
		full[i] = all[0]
	}
	fullBytes, err := source.Canonical(full)
	if err != nil {
		t.Fatal(err)
	}
	if err = security.Atomic(filepath.Join(dir, "validation.usage"), fullBytes); err != nil {
		t.Fatal(err)
	}
	if err = RecordBuildUsage(dir, composition, u); err == nil {
		t.Fatal("build accounting limit reset or exceeded")
	}
	if err := os.Chmod(filepath.Join(dir, "validation.usage"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := RecordBuildUsage(dir, composition, u); err == nil {
		t.Fatal("permissive accounting accepted")
	}
}
