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

// Only inert saved public bodies and an absent profile are used. No credential
// file is created, and every invocation stops before a connection can exist.
func TestProjectAuthorityCLIExplicitTargetAndRetainedOutput(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"charter":null,"expected_project_version":1,"expected_security_epoch":1,"expires_unix":1,"memberships":[],"quota_bytes":1024,"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":"codevium.admin.project-authority/v1"}`)
	saved := filepath.Join(dir, "request")
	profile := filepath.Join(dir, "absent-profile")
	fresh := filepath.Join(dir, "fresh")
	target := strings.Repeat("b", 32)
	if err := os.WriteFile(saved, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--mode", "submit", "--project", target, "--config", profile, "--request", saved, "--out", fresh}
	if err := run(context.Background(), args, io.Discard); err == nil || err.Error() != "private client configuration unavailable" {
		t.Fatal("authority selection did not reach absent profile", err)
	}
	for _, path := range []string{profile, fresh} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("profile/output created", path, err)
		}
	}
	if err := os.WriteFile(fresh, []byte("retained public receipt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), args, io.Discard); err == nil || err.Error() != "existing output is retained; select a fresh private path" {
		t.Fatal("retained output adopted", err)
	}
	kept, _ := os.ReadFile(fresh)
	if string(kept) != "retained public receipt" {
		t.Fatal("retained receipt overwritten")
	}
	for _, mode := range []string{"serve", "publish"} {
		if err := run(context.Background(), []string{"--mode", mode, "--project", target, "--config", profile}, io.Discard); err == nil || !strings.Contains(err.Error(), "use codevium-admin") {
			t.Fatal("project flag accepted outside submit", err)
		}
	}
	for _, mode := range []string{"serve", "publish"} {
		if err := run(context.Background(), []string{"--mode", mode, "--project", "", "--config", profile}, io.Discard); err == nil || !strings.Contains(err.Error(), "use codevium-admin") {
			t.Fatal("empty explicit project flag accepted outside submit", err)
		}
	}
	for _, which := range []string{"missing-target", "bad-target", "principal-body", "create-body"} {
		t.Run(which, func(t *testing.T) {
			selection := target
			body := raw
			switch which {
			case "missing-target":
				selection = ""
			case "bad-target":
				selection = "../bad"
			case "principal-body":
				body = []byte(`{"schema":"codevium.admin.principal/v1"}`)
			case "create-body":
				body = []byte(`{"schema":"codevium.admin.project-create/v1"}`)
			}
			if err := os.WriteFile(saved, body, 0600); err != nil {
				t.Fatal(err)
			}
			err := run(context.Background(), []string{"--mode", "submit", "--project", selection, "--config", profile, "--request", saved, "--out", filepath.Join(dir, "new-result")}, io.Discard)
			if err == nil || err.Error() == "private client configuration unavailable" {
				t.Fatal("invalid target/schema reached client profile", which, err)
			}
		})
	}
}
