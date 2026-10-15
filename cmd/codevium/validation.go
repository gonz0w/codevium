// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/gonz0w/codevium/internal/fixture"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/transport"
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
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || *root == "" || *objective == "" {
		return errors.New("invalid verifier invocation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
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
	e = fixture.VerifyLoop(ctx, client, *objective, dir, filepath.Join(*root, "scratch"))
	if e != nil { // Durable, bounded diagnostic; never retain raw compiler/service output.
		_ = security.Atomic(filepath.Join(dir, "validation.failure"), []byte("trusted fixture execution unavailable; inspect worker and cleanup before retry"))
	}
	return e
}
func startVerifier(root, endpoint, objective string) (func() error, error) {
	if _, e := os.Lstat(filepath.Join(root, "security", "validation.configured")); os.IsNotExist(e) {
		return func() error { return nil }, nil
	} else if e != nil {
		return nil, e
	}
	if _, e := os.Lstat(filepath.Join(root, "security", "validation.failure")); !os.IsNotExist(e) {
		return func() error { return nil }, nil
	}
	executable, e := os.Executable()
	if e != nil {
		return nil, e
	}
	cmd := exec.Command(executable, "verifier-fixture", "--root", root, "--endpoint", endpoint, "--objective", objective)
	pipe, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	// No private worker output shares the machine response channel.
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		pipe.Close()
		return nil, e
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		if err != nil {
			_ = security.Atomic(filepath.Join(root, "security", "validation.failure"), []byte("verifier exited; owned cleanup must be inspected"))
		}
		done <- err
	}()
	var once sync.Once
	var result error
	return func() error {
		once.Do(func() {
			_ = pipe.Close()
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				result = errors.New("verifier cleanup debt")
				_ = security.Atomic(filepath.Join(root, "security", "validation.failure"), []byte("verifier cleanup debt"))
			}
		})
		return result
	}, nil
}
