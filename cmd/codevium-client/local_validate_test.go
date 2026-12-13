// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestChangedReadRepairOptionAndLegacySelection(t *testing.T) {
	selection := composeSelection{Manifest: strings.Repeat("a", 64), Members: []string{strings.Repeat("b", 64), strings.Repeat("c", 64)}, RepairConflict: true}
	body, _ := source.Canonical(selection)
	if strings.Contains(string(body), "repair_changed_reads") {
		t.Fatal("default composition bytes changed")
	}
	selection.RepairChangedReads = true
	body, _ = source.Canonical(selection)
	if !strings.Contains(string(body), `"repair_changed_reads":true`) {
		t.Fatal("read repair opt-in missing")
	}

	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "work.json")
	w := localWork{Baseline: strings.Repeat("a", 64), Objective: strings.Repeat("b", 32), Project: strings.Repeat("c", 32), Schema: "codevium.local-work/v1", TaskA: strings.Repeat("d", 32), TaskB: strings.Repeat("e", 32), Tree: strings.Repeat("f", 64)}
	raw, _ := source.Canonical(w)
	if err := os.WriteFile(work, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--members", strings.Repeat("a", 64), "--repair-changed-reads"},
		{"--composition", strings.Repeat("a", 64), "--repair-changed-reads"},
	} {
		f := flag.NewFlagSet("validate", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		action := localValidationCommand(f, &work)
		if err := f.Parse(args); err != nil {
			t.Fatal(err)
		}
		_, err := action(context.Background(), localSession{project: w.Project})
		if err == nil || !strings.Contains(err.Error(), "requires two proposal revisions") {
			t.Fatalf("invalid read repair reached VM inputs: %v", err)
		}
	}
}
