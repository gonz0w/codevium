// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkloadProfileSelectionRequiresOwnerInitializationAndTool(t *testing.T) {
	for _, command := range []string{"serve", "command", "agent-fixture", "init-authority"} {
		t.Run(command, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "not-created")
			var output bytes.Buffer
			err := authorityRun([]string{command, "--root", root, "--fixture-profile", "eight-builders/v1"}, &output, &output)
			if err == nil || !strings.Contains(err.Error(), "requires init-authority and --fixture-go") {
				t.Fatal("profile bypassed initialization/tool boundary", err)
			}
			if _, err := os.Lstat(root); !os.IsNotExist(err) {
				t.Fatal("invalid profile flag created authority state", err)
			}
		})
	}
}
