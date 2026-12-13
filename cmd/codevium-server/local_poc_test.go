// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/server"
)

// Empty configuration arguments stop before any file/credential or DB access.
func TestLocalPOCFlagRequiresExplicitConfig(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--local-poc"},
		{"--local-state", "/unused", "--config", "/unused/server.json"},
		{"--local-state", "/unused", "--local-poc"},
	} {
		if err := run(context.Background(), args); err == nil || err.Error() != "use codevium-server --config PRIVATE_FILE or --local-state DIRECTORY" {
			t.Fatal("explicit local mode/config selection unavailable", err)
		}
	}
}

func TestLocalPOCGuardBounds(t *testing.T) {
	database := server.DatabaseConfig{Host: "127.0.0.1", Database: "codevium_poc", User: "codevium_api"}
	for _, tc := range []struct {
		name, goos, arch, listen, host, db, user string
		allowed                                  bool
	}{
		{"local", "darwin", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc", "codevium_api", true},
		{"ephemeral-port", "darwin", "arm64", "127.0.0.1:0", "127.0.0.1", "codevium_poc", "codevium_api", true},
		{"freebsd", "freebsd", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"linux", "linux", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"wrong-arch", "darwin", "amd64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"wildcard", "darwin", "arm64", "0.0.0.0:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"localhost", "darwin", "arm64", "localhost:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"ipv6", "darwin", "arm64", "[::1]:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"other-loopback", "darwin", "arm64", "127.0.0.2:8443", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"missing-port", "darwin", "arm64", "127.0.0.1", "127.0.0.1", "codevium_poc", "codevium_api", false},
		{"db-localhost", "darwin", "arm64", "127.0.0.1:8443", "localhost", "codevium_poc", "codevium_api", false},
		{"db-ipv6", "darwin", "arm64", "127.0.0.1:8443", "::1", "codevium_poc", "codevium_api", false},
		{"db-socket", "darwin", "arm64", "127.0.0.1:8443", "/tmp", "codevium_poc", "codevium_api", false},
		{"db-foreign", "darwin", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium", "codevium_api", false},
		{"db-suffix", "darwin", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc_other", "codevium_api", false},
		{"db-owner", "darwin", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc", "postgres", false},
		{"db-worker", "darwin", "arm64", "127.0.0.1:8443", "127.0.0.1", "codevium_poc", "codevium_worker_login", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database.Host, database.Database, database.User = tc.host, tc.db, tc.user
			if err := localPOCGuard(tc.goos, tc.arch, tc.listen, database); (err == nil) != tc.allowed {
				t.Fatal("local POC guard lost explicit scope", err)
			}
		})
	}
}
func TestLocalPOCLifetimeContext(t *testing.T) {
	before := time.Now()
	ctx, cancel := localPOCContext(context.Background())
	defer cancel()
	after := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok || deadline.Before(before.Add(300*time.Second)) || deadline.After(after.Add(300*time.Second)) {
		t.Fatal("local POC is not bounded to 300 seconds")
	}
	parentDeadline := time.Now().Add(time.Minute)
	parent, stop := context.WithDeadline(context.Background(), parentDeadline)
	defer stop()
	short, finish := localPOCContext(parent)
	defer finish()
	if got, _ := short.Deadline(); !got.Equal(parentDeadline) {
		t.Fatal("local POC widened parent lifetime")
	}
	canceled, stopParent := context.WithCancel(context.Background())
	child, stopChild := localPOCContext(canceled)
	defer stopChild()
	stopParent()
	if child.Err() != context.Canceled {
		t.Fatal("shutdown cancellation not propagated")
	}
}

// This file contains no password/key/certificate bytes. Missing TLS paths ensure
// any accidental credential-file lookup returns a different error than the guard.
func TestLocalPOCRejectsScopeBeforeCredentialFiles(t *testing.T) {
	for _, which := range []string{"listener", "db-host", "db-name", "db-user"} {
		t.Run(which, func(t *testing.T) {
			db := server.DatabaseConfig{Host: "127.0.0.1", Database: "codevium_poc", User: "codevium_api", RootCA: []byte{}}
			config := configuration{Schema: "codevium.server-config/v1", ActivationNonce: "0123456789abcdef0123456789abcdef", Listen: "127.0.0.1:8443"}
			switch which {
			case "listener":
				config.Listen = "0.0.0.0:8443"
			case "db-host":
				db.Host = "localhost"
			case "db-name":
				db.Database = "foreign"
			case "db-user":
				db.User = "postgres"
			}
			config.Database, _ = json.Marshal(db)
			body, _ := json.Marshal(config)
			path := filepath.Join(t.TempDir(), "inert-config.json")
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			if err := run(context.Background(), []string{"--local-poc", "--config", path}); err == nil || err.Error() != "local POC requires literal loopback listener/database codevium_poc/codevium_api" {
				t.Fatal("scope guard did not precede TLS files/DB/listener", err)
			}
		})
	}
}
