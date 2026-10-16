// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/fixture"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/wire"
)

func authorityRun(args []string, out, diagnostic io.Writer) error {
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(diagnostic)
	objective := f.String("objective", "", "objective ID")
	task := f.String("task", "", "task ID")
	root := f.String("root", "", "private authority root")
	listen := f.String("listen", "127.0.0.1:0", "literal loopback listener")
	endpoint := f.String("endpoint", "", "literal loopback HTTPS endpoint")
	credential := f.String("credential", "", "owner-only client credential JSON")
	request := f.String("request", "", "command JSON file, or - for stdin")
	principal := f.String("principal", "", "principal ID for owner administration")
	backup := f.String("backup", "", "authority backup directory")
	fixtureGo := f.String("fixture-go", "", "absolute pinned Go executable; enables governed validation at initialization")
	profile := f.String("fixture-profile", "", "fixed owner-local validation profile (initialization only)")
	adapters := f.String("synthetic-adapters", "", "two comma-separated fixture adapter IDs (initialization only)")
	providerState := f.String("provider-state", "", "independently retained provider directory (serve only)")
	current := f.String("current-security", "", "independent current security directory")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if *profile != "" && (args[0] != "init-authority" || *fixtureGo == "") {
		return errors.New("--fixture-profile requires init-authority and --fixture-go")
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	encode := func(v any) error { return json.NewEncoder(out).Encode(v) }
	if args[0] == "command" || args[0] == "agent-fixture" {
		c, e := security.LoadCredential(*credential)
		if e != nil {
			return e
		}
		client, e := transport.NewClient(*endpoint, c, time.Now)
		if e != nil {
			return e
		}
		defer client.Close()
		if args[0] == "agent-fixture" {
			result, e := fixture.Run(context.Background(), client, *objective, *task)
			if e != nil {
				return e
			}
			return encode(result)
		}
		var reader io.Reader = os.Stdin
		if *request != "-" {
			file, e := os.Open(*request)
			if e != nil {
				return e
			}
			defer file.Close()
			reader = file
		}
		body, e := io.ReadAll(io.LimitReader(reader, wire.MaxCommand+1))
		if e != nil {
			return e
		}
		command, e := wire.Parse(body)
		if e != nil {
			return e
		}
		result, e := client.Do(context.Background(), command)
		if e != nil {
			if result.Schema != "" {
				_ = encode(result)
			}
			return e
		}
		return encode(result)
	}
	if *root == "" {
		return errors.New("--root required")
	}
	if args[0] == "init-authority" {
		s, e := store.Init(*root)
		if e != nil {
			return e
		}
		defer s.Close()
		paths, e := s.Protect(time.Now())
		if e != nil {
			return e
		}
		if *adapters != "" {
			if e = s.ConfigureSynthetic(strings.Split(*adapters, ",")); e != nil {
				return e
			}
		}
		if *fixtureGo != "" {
			if e = s.ConfigureValidationProfile(*fixtureGo, *profile); e != nil {
				return e
			}
		}
		return encode(struct {
			Credentials map[string]string `json:"credentials"`
			ObjectiveID string            `json:"objective_id"`
		}{paths, s.Objective()})
	}
	if args[0] == "restore-authority" {
		s, e := store.RestoreAuthority(*root, *backup, *current)
		if e != nil {
			return e
		}
		defer s.Close()
		return encode(struct {
			ObjectiveID string `json:"objective_id"`
			Mode        string `json:"mode"`
		}{s.Objective(), "recovering"})
	}
	s, e := store.Open(*root)
	if e != nil {
		return e
	}
	defer s.Close()
	switch args[0] {
	case "serve":
		// Retained ownership must be inspected before exposing a fresh endpoint.
		// Unproved cleanup remains a durable API-visible block, never a replacement.
		if e = prepareVerifier(*root); e != nil {
			return e
		}
		if _, err := os.Lstat(filepath.Join(*root, "security", "infrastructure.manifest")); err == nil {
			exe, e := os.Executable()
			if e != nil {
				return e
			}
			dir := *providerState
			if dir == "" {
				dir = filepath.Join(*root, "providers")
			}
			if e = s.ConnectSynthetic(exe, dir); e != nil {
				return e
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		server, e := transport.Listen(s, *listen, time.Now)
		if e != nil {
			return e
		}
		a, e := s.Current()
		if e != nil {
			return e
		}
		stopVerifier, e := startVerifier(*root, server.Endpoint, s.Objective())
		if e != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = server.Close(ctx)
			return e
		}
		defer stopVerifier()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if e = encode(struct {
			Authority store.Authority `json:"authority"`
			Endpoint  string          `json:"endpoint"`
		}{a, server.Endpoint}); e != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = server.Close(ctx)
			return e
		}
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(stopVerifier(), server.Close(shutdown))
	case "revoke", "rotate":
		path, e := s.ChangeCredential(*principal, args[0] == "revoke", time.Now())
		if e != nil {
			return e
		}
		return encode(struct {
			CredentialPath string `json:"credential_path"`
		}{path})
	case "backup-authority":
		path, e := s.BackupAuthority()
		if e != nil {
			return e
		}
		return encode(struct {
			BackupPath string `json:"backup_path"`
		}{path})
	}
	return errors.New("unsupported command")
}
func protected(root string) bool {
	_, e := os.Lstat(filepath.Join(root, "security", "current.json"))
	return !os.IsNotExist(e)
}
