// SPDX-License-Identifier: BSD-3-Clause
// Offline workstation tool. No listener, database connection or remote signing.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("use create, grant, revoke or sign")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	seedPath := f.String("seed", "", "private owner seed")
	previous := f.String("previous", "", "retained signed epoch file")
	target := f.String("project", "", "project for grant or revoke")
	output := f.String("out", "", "fresh private file")
	var name, role, request, pending string
	switch args[0] {
	case "create":
		f.StringVar(&name, "name", "", "new project name")
	case "grant", "revoke":
		f.StringVar(&role, "role", "", "agent-a, agent-b or verifier")
	case "sign":
		f.StringVar(&request, "request", "", "original saved request")
		f.StringVar(&pending, "pending", "", "retained Admin response")
	default:
		return errors.New("unsupported owner operation")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	parent := filepath.Dir(*output)
	real, err := filepath.EvalSymlinks(parent)
	if err != nil || real != parent || f.NArg() != 0 || !filepath.IsAbs(*output) || filepath.Clean(*output) != *output || security.Private(parent, true) != nil {
		return errors.New("expected fresh absolute output under private directory")
	}
	seed, err := security.ReadPrivate(*seedPath, ed25519.SeedSize)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("private issuer seed required")
	}
	defer clear(seed)
	prev, err := security.ReadPrivate(*previous, 16<<20)
	if err != nil {
		return err
	}
	var body []byte
	if args[0] == "sign" {
		raw, err := security.ReadPrivate(request, 65536)
		if err != nil {
			return err
		}
		result, err := security.ReadPrivate(pending, 24<<20)
		if err != nil {
			return err
		}
		body, err = server.SignProjectPlan(prev, seed, *target, raw, result, time.Now())
		if err != nil {
			return err
		}
	} else {
		key := ed25519.NewKeyFromSeed(seed)
		defer clear(key)
		body, err = server.ProjectRequest(prev, key.Public().(ed25519.PublicKey), args[0], *target, name, role, time.Now())
		if err != nil {
			return err
		}
	}
	file, err := os.OpenFile(*output, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"action": args[0], "file": *output})
}
