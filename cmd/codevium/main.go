// SPDX-License-Identifier: BSD-3-Clause
// Codevium's source-only bootstrap CLI. It cannot execute stored source.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/synthetic"
)

func run(args []string, out, diagnostic io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: codevium init|snapshot|inspect|history|materialize|compose|verify|backup|restore --root PATH")
	}
	if args[0] == "synthetic-provider" {
		f := flag.NewFlagSet("synthetic-provider", flag.ContinueOnError)
		f.SetOutput(diagnostic)
		state := f.String("state", "", "private persistent provider directory")
		adapter := f.String("adapter", "", "fixture adapter ID")
		owner := f.String("owner", "", "authority ID")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if f.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		return synthetic.Serve(*state, *adapter, *owner, os.Stdin, out)
	}
	switch args[0] {
	case "verifier-fixture":
		return verifierRun(args[1:], diagnostic)
	case "verifier-supervisor":
		return supervisorRun(args[1:], diagnostic)
	case "init-authority", "serve", "command", "revoke", "rotate", "backup-authority", "restore-authority", "agent-fixture":
		return authorityRun(args, out, diagnostic)
	}
	switch args[0] {
	case "init", "snapshot", "inspect", "history", "materialize", "compose", "verify", "backup", "restore":
	default:
		return errors.New("unsupported command")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	root := flags.String("root", "", "private project directory")
	input := flags.String("input", "", "source directory (snapshot)")
	change := flags.String("change", "", "stable change ID (snapshot)")
	intent := flags.String("intent", "", "new change intent (snapshot)")
	parent := flags.String("parent", "", "immutable parent revision (snapshot)")
	revision := flags.String("revision", "", "immutable revision (inspect/materialize)")
	after := flags.String("after", "", "exclusive revision cursor (history)")
	limit := flags.Int("limit", 100, "page size, 1–100 (history)")
	reads := flags.String("reads", "", "comma-separated relevant read paths (snapshot)")
	deps := flags.String("dependencies", "", "comma-separated causal revision IDs (snapshot)")
	base := flags.String("base", "", "immutable composition base")
	members := flags.String("members", "", "comma-separated composition members")
	backup := flags.String("backup", "", "source-only backup directory (restore)")
	if e := flags.Parse(args[1:]); e != nil {
		return e
	}
	if flags.NArg() != 0 || *root == "" {
		return errors.New("--root required; positional arguments unsupported")
	}
	if args[0] != "init" && args[0] != "restore" && args[0] != "verify" && protected(*root) {
		return errors.New("protected authority: use the authenticated command client")
	}
	var s *store.Store
	var e error
	switch args[0] {
	case "init":
		s, e = store.Init(*root)
	case "restore":
		s, e = store.RestoreSource(*root, *backup)
	default:
		s, e = store.Open(*root)
	}
	if e != nil {
		return e
	}
	defer s.Close()
	var result any
	switch args[0] {
	case "init", "restore":
		result = struct {
			ObjectiveID string `json:"objective_id"`
			State       string `json:"state"`
		}{s.Objective(), "source-only; recovering"}
	case "snapshot":
		var p *string
		if *parent != "" {
			p = parent
		}
		result, e = s.Snapshot(*input, *change, *intent, p, list(*reads), list(*deps))
	case "inspect":
		var tree any
		result, tree, e = s.Revision(*revision)
		if e == nil {
			result = struct {
				Revision any `json:"revision"`
				Tree     any `json:"tree"`
			}{result, tree}
		}
	case "history":
		result, e = s.History(*after, *limit)
	case "materialize":
		var dir string
		dir, e = s.Materialize(*revision)
		result = struct {
			ScratchPath string `json:"scratch_path"`
		}{dir}
	case "compose":
		var id string
		id, e = s.Compose(*base, list(*members))
		result = struct {
			CompositionID string `json:"composition_id"`
		}{id}
	case "verify":
		if protected(*root) {
			e = s.VerifyAuthority()
		} else {
			e = s.Verify()
		}
		result = struct {
			Valid bool `json:"valid"`
		}{e == nil}
	case "backup":
		var dir string
		dir, e = s.Backup()
		result = struct {
			BackupPath string `json:"backup_path"`
		}{dir}
	default:
		return errors.New("unsupported command")
	}
	if e != nil {
		return e
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(result)
}
func list(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}
func main() {
	if e := run(os.Args[1:], os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, "codevium:", e)
		os.Exit(1)
	}
}
