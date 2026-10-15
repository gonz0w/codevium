// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/fixture"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/validation"
)

// Rotation is owner administration recorded in the current journal. The original
// bootstrap bundle remains historical; it cannot silently select an old issuer.
func verifierCredential(dir string) (security.Credential, error) {
	bootstrap, e := security.LoadCredential(filepath.Join(dir, "verifier.json"))
	if e != nil {
		return security.Credential{}, e
	}
	j, e := security.Load(dir)
	if e != nil {
		return security.Credential{}, e
	}
	p, ok := j.Principal(bootstrap.PrincipalID)
	if !ok || p.Class != "verifier" || p.Revoked {
		return security.Credential{}, errors.New("current verifier unavailable")
	}
	for _, name := range []string{"verifier.json", "rotated-" + p.ID + ".json"} {
		credential, err := security.LoadCredential(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		pair, err := tls.X509KeyPair(credential.Certificate, credential.Key)
		if err == nil && credential.PrincipalID == p.ID && security.Fingerprint(pair.Certificate[0]) == p.CertSHA256 {
			return credential, nil
		}
	}
	return security.Credential{}, errors.New("current verifier credential missing")
}

// The inherited pipe is a separate watchdog. Controller SIGKILL closes it;
// validation then cancels/kills/waits its owned compiler/service groups.
func verifierRun(args []string, diagnostic io.Writer) error {
	f := flag.NewFlagSet("verifier-fixture", flag.ContinueOnError)
	f.SetOutput(diagnostic)
	root := f.String("root", "", "private authority root")
	endpoint := f.String("endpoint", "", "authority endpoint")
	objective := f.String("objective", "", "objective ID")
	worker := f.String("worker", "", "supervisor-owned session")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || *root == "" || *objective == "" || *worker == "" {
		return errors.New("invalid verifier invocation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
	session, e := validation.LoadSession(*root)
	if e != nil || session.ID != *worker || session.Group != os.Getppid() || session.Group != syscall.Getpgrp() {
		return errors.New("verifier ownership unavailable")
	}
	if e = validation.CheckSessionOwnership(*root, session); e != nil {
		return e
	}
	ctx, e = validation.WithSupervisor(ctx, session.Group)
	if e != nil {
		return e
	}
	dir := filepath.Join(*root, "security")
	credential, e := verifierCredential(dir)
	if e != nil {
		return e
	}
	client, e := transport.NewClient(*endpoint, credential, time.Now)
	if e != nil {
		return e
	}
	defer client.Close()
	e = fixture.VerifyLoop(ctx, client, *objective, dir, session.Scratch(*root), session.Cache)
	if e != nil { // Durable, bounded diagnostic; never retain raw compiler/service output.
		_ = security.Atomic(filepath.Join(dir, "validation.failure"), []byte("trusted fixture execution unavailable; inspect worker and cleanup before retry"))
	}
	return e
}
