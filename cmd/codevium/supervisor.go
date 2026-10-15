// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/fixture"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/validation"
)

func supervisorRun(args []string, diagnostic io.Writer) error {
	f := flag.NewFlagSet("verifier-supervisor", flag.ContinueOnError)
	f.SetOutput(diagnostic)
	root := f.String("root", "", "authority root")
	endpoint := f.String("endpoint", "", "authority endpoint")
	objective := f.String("objective", "", "objective ID")
	worker := f.String("worker", "", "owned session")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 || syscall.Getpgrp() != os.Getpid() || *worker == "" {
		return errors.New("invalid supervisor invocation")
	}
	// No compiler may start before the controller persists group ownership.
	var authorization [1]byte
	if _, e := io.ReadFull(os.Stdin, authorization[:]); e != nil || authorization[0] != 'S' {
		return nil
	}
	session, e := validation.LoadSession(*root)
	if e != nil || session.ID != *worker || session.Group != os.Getpid() {
		return errors.New("supervisor ownership unavailable")
	}
	if e = validation.CheckSessionOwnership(*root, session); e != nil {
		return e
	}
	kill := func() error { return syscall.Kill(-os.Getpid(), syscall.SIGKILL) }
	eof := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(eof) }()
	executable, e := os.Executable()
	if e != nil {
		return e
	}
	cmd := exec.Command(executable, "verifier-fixture", "--root", *root, "--endpoint", *endpoint, "--objective", *objective, "--worker", *worker)
	cmd.Dir = session.Scratch(*root)
	pipe, e := cmd.StdinPipe()
	if e != nil {
		return e
	}
	defer pipe.Close()
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if e = cmd.Start(); e != nil {
		return e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-eof:
	case err := <-done:
		if err == nil {
			if e = security.Atomic(filepath.Join(session.Scratch(*root), "finished"), []byte("normal")); e != nil {
				return kill()
			}
		}
	}
	// The leader is alive while signaling; persisted/reused PIDs are never signaled.
	return kill()
}

func retireVerifier(root string) error {
	s, e := validation.LoadSession(root)
	if os.IsNotExist(e) {
		if _, err := os.Lstat(filepath.Join(root, "security", "validation.retiring")); os.IsNotExist(err) {
			return nil
		}
		e = validation.ErrCleanupDebt
	}
	if e == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		e = validation.RetireSession(ctx, root, s)
	}
	if e != nil {
		_ = security.Atomic(filepath.Join(root, "security", "validation.failure"), []byte("owned verifier cleanup debt"))
		return e
	}
	if e = validation.RemovePrivate(filepath.Join(root, "security", "validation.failure")); e != nil {
		return e
	}
	return nil
}

func recoverVerifier(root string) {
	_, oldRecord := os.Lstat(validation.SessionPath(root))
	_, replacing := os.Lstat(filepath.Join(root, "security", "validation.replacing"))
	if e := retireVerifier(root); e != nil {
		return
	}
	if !os.IsNotExist(oldRecord) || !os.IsNotExist(replacing) {
		_ = validation.RemovePrivate(filepath.Join(root, "security", "validation.unavailable"))
		_ = validation.RemovePrivate(filepath.Join(root, "security", "validation.replacing"))
	}
}

func prepareVerifier(root string) error {
	recoverVerifier(root)
	if _, e := os.Lstat(filepath.Join(root, "security", "validation.configured")); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	for _, name := range []string{"validation.failure", "validation.unavailable"} {
		if _, e := os.Lstat(filepath.Join(root, "security", name)); !os.IsNotExist(e) {
			return nil
		}
	}
	// Publish startup ownership before opening an endpoint, including for callers
	// which already hold credentials. No terminal cancellation may race launch.
	return security.Atomic(filepath.Join(root, "security", "validation.replacing"), []byte("startup ownership barrier"))
}

func verifierNeeded(ctx context.Context, root, endpoint, objective string) (bool, error) {
	credential, e := verifierCredential(filepath.Join(root, "security"))
	if e != nil {
		return false, e
	}
	client, e := transport.NewClient(endpoint, credential, time.Now)
	if e != nil {
		return false, e
	}
	defer client.Close()
	return fixture.VerifierNeeded(ctx, client, objective)
}

type verifierProcess struct {
	cmd     *exec.Cmd
	pipe    io.WriteCloser
	session validation.Session
}

func launchVerifier(root, endpoint, objective string) (p verifierProcess, err error) {
	if err = validation.ChargeSession(root); err != nil {
		return p, err
	}
	p.session, err = validation.NewSession(root)
	if err != nil {
		return p, err
	}
	executable, err := os.Executable()
	if err != nil {
		return p, err
	}
	p.cmd = exec.Command(executable, "verifier-supervisor", "--root", root, "--endpoint", endpoint, "--objective", objective, "--worker", p.session.ID)
	// A separate session makes lifetime depend on our pipe, including stopped
	// workers, rather than terminal job-control HUP/CONT on parent replacement.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	p.cmd.Stdout, p.cmd.Stderr = io.Discard, io.Discard
	p.pipe, err = p.cmd.StdinPipe()
	if err != nil {
		return p, err
	}
	if err = p.cmd.Start(); err != nil {
		_ = p.pipe.Close()
		return p, err
	}
	p.session.Group = p.cmd.Process.Pid
	if err = validation.SaveSession(root, p.session); err == nil {
		_, err = p.pipe.Write([]byte{'S'})
	}
	if err != nil {
		_ = p.pipe.Close()
		_ = p.cmd.Wait()
		_ = retireVerifier(root)
	}
	return p, err
}

func startVerifier(root, endpoint, objective string) (func() error, error) {
	var absErr error
	root, absErr = filepath.Abs(root)
	if absErr != nil {
		return nil, absErr
	}
	nop := func() error { return nil }
	if _, e := os.Lstat(filepath.Join(root, "security", "validation.configured")); os.IsNotExist(e) {
		return nop, nil
	} else if e != nil {
		return nil, e
	}
	if _, e := os.Lstat(filepath.Join(root, "security", "validation.failure")); !os.IsNotExist(e) {
		return nop, nil
	}
	if _, e := os.Lstat(filepath.Join(root, "security", "validation.unavailable")); !os.IsNotExist(e) {
		return nop, nil
	}
	credential, e := verifierCredential(filepath.Join(root, "security"))
	if e != nil {
		_ = security.Atomic(filepath.Join(root, "security", "validation.unavailable"), []byte("current verifier unavailable"))
		_ = validation.RemovePrivate(filepath.Join(root, "security", "validation.replacing"))
		return nop, nil
	}
	client, e := transport.NewClient(endpoint, credential, time.Now)
	if e != nil {
		return nil, e
	}
	ctxCheck, cancelCheck := context.WithTimeout(context.Background(), 5*time.Second)
	needed, checkErr := fixture.VerifierNeeded(ctxCheck, client, objective)
	cancelCheck()
	client.Close()
	if checkErr != nil {
		return nil, checkErr
	}
	if !needed {
		if e := validation.RemovePrivate(filepath.Join(root, "security", "validation.replacing")); e != nil {
			return nil, e
		}
		return nop, nil
	}
	p, e := launchVerifier(root, endpoint, objective)
	if e != nil {
		_ = retireVerifier(root)
		_ = security.Atomic(filepath.Join(root, "security", "validation.unavailable"), []byte("verifier session unavailable or exhausted"))
		_ = validation.RemovePrivate(filepath.Join(root, "security", "validation.replacing"))
		return nop, nil
	}
	// The declared session now carries ownership. Remove the startup barrier before
	// the watcher can publish a different replacement barrier.
	if e := validation.RemovePrivate(filepath.Join(root, "security", "validation.replacing")); e != nil {
		_ = p.pipe.Close()
		_ = p.cmd.Wait()
		_ = retireVerifier(root)
		return nil, e
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		unavailable := filepath.Join(root, "security", "validation.unavailable")
		replacing := filepath.Join(root, "security", "validation.replacing")
		for {
			waited := make(chan error, 1)
			go func() { waited <- p.cmd.Wait() }()
			select {
			case <-waited:
			case <-ctx.Done():
				_ = p.pipe.Close()
				select {
				case <-waited:
				case <-time.After(time.Second):
					// Killing only the live child cannot prove descendants absent.
					_ = p.cmd.Process.Kill()
					<-waited
				}
			}
			_ = p.pipe.Close()
			finished, _ := security.ReadPrivate(filepath.Join(p.session.Scratch(root), "finished"), 16)
			normal := string(finished) == "normal"
			if !normal && ctx.Err() == nil {
				if e := security.Atomic(replacing, []byte("replacement ownership barrier")); e != nil {
					done <- e
					return
				}
				if e := security.Atomic(unavailable, []byte("verifier replacement in progress")); e != nil {
					done <- e
					return
				}
			}
			if e := retireVerifier(root); e != nil {
				done <- e
				return
			}
			if ctx.Err() != nil || normal {
				_ = validation.RemovePrivate(unavailable)
				_ = validation.RemovePrivate(replacing)
				done <- nil
				return
			}
			needed, err := verifierNeeded(ctx, root, endpoint, objective)
			if err != nil || !needed {
				if err == nil {
					_ = validation.RemovePrivate(unavailable)
				}
				_ = validation.RemovePrivate(replacing)
				done <- nil
				return
			}
			p, err = launchVerifier(root, endpoint, objective)
			if err != nil {
				_ = retireVerifier(root)
				_ = security.Atomic(unavailable, []byte("verifier replacement unavailable or exhausted"))
				_ = validation.RemovePrivate(replacing)
				done <- nil
				return
			}
			_ = validation.RemovePrivate(unavailable)
			_ = validation.RemovePrivate(replacing)
		}
	}()
	var once sync.Once
	var result error
	return func() error { once.Do(func() { cancel(); result = <-done }); return result }, nil
}
