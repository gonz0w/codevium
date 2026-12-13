// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The valid fresh-output branch reaches only an absent profile in this private
// test directory; no credentials are created or opened and no connection occurs.
func TestProjectAdminCLISchemaDispatchBeforeClient(t *testing.T) {
	raw := []byte(`{"charter":{"actions":["project:discover"],"budget":0,"deadline":1,"paths":[]},"expected_security_epoch":1,"expires_unix":1,"memberships":[{"actions":["project:discover"],"expected_credential_epoch":1,"principal_id":"cccccccccccccccccccccccccccccccc"}],"name":"new project","project_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","quota_bytes":1,"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":"codevium.admin.project-create/v1","source_profile":"codevium.server-source/v1"}`)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(dir, "request")
	result := filepath.Join(dir, "retained")
	profile := filepath.Join(dir, "absent-profile")
	if err := os.WriteFile(saved, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(result, []byte("retained public result"), 0600); err != nil {
		t.Fatal(err)
	}
	err = run(context.Background(), []string{"--mode", "submit", "--config", profile, "--request", saved, "--out", result}, io.Discard)
	if err == nil || err.Error() != "existing output is retained; select a fresh private path" {
		t.Fatal("valid project schema did not reach output preflight", err)
	}
	kept, _ := os.ReadFile(result)
	if string(kept) != "retained public result" {
		t.Fatal("output overwritten")
	}
	t.Run("aliased-parent", func(t *testing.T) {
		actual := filepath.Join(dir, "output-parent")
		if err := os.Mkdir(actual, 0700); err != nil {
			t.Fatal(err)
		}
		alias := filepath.Join(dir, "parent-alias")
		if err := os.Symlink(dir, alias); err != nil {
			t.Fatal(err)
		}
		aliasedOutput := filepath.Join(alias, "output-parent", "fresh")
		const want = "existing caller-owned private nonaliased output parent required"
		if err := preflightAdminOutput(aliasedOutput); err == nil || err.Error() != want {
			t.Fatal("alias parent not rejected before dispatch", err)
		}
		err := run(context.Background(), []string{"--mode", "submit", "--config", profile, "--request", saved, "--out", aliasedOutput}, io.Discard)
		if err == nil || err.Error() != want {
			t.Fatal("aliased output reached client profile", err)
		}
		if _, err := os.Lstat(filepath.Join(actual, "fresh")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("alias rejection created output", err)
		}
	})
	fresh := filepath.Join(dir, "fresh")
	if err := preflightAdminOutput(fresh); err != nil {
		t.Fatal("fresh canonical output rejected", err)
	}
	err = run(context.Background(), []string{"--mode", "submit", "--config", profile, "--request", saved, "--out", fresh}, io.Discard)
	if err == nil || err.Error() != "private client configuration unavailable" {
		t.Fatal("valid saved project did not reach absent profile", err)
	}
	for _, path := range []string{profile, fresh} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("absent profile/output unexpectedly created", path, err)
		}
	}
	if err := os.WriteFile(saved, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	err = run(context.Background(), []string{"--mode", "submit", "--config", profile, "--request", saved, "--out", filepath.Join(dir, "fresh")}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "saved project Admin request") {
		t.Fatal("unknown schema passed client selection", err)
	}
}
