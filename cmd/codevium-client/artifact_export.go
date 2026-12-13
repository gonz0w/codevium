// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/validation"
)

// exportVerifiedArtifact publishes a complete verified private file exclusively.
// A failure after publication reports that the output may already be present.
func exportVerifiedArtifact(path, sourceDirectory string, proof validation.Predicate, data []byte) (err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("clean absolute artifact output required")
	}
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent || security.Private(parent, true) != nil {
		return errors.New("existing caller-owned private nonaliased artifact parent required")
	}
	if sourceDirectory != "" {
		if err := artifactOutsideSource(parent, sourceDirectory); err != nil {
			return err
		}
	}
	before, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(before, opened) || !opened.IsDir() || opened.Mode().Perm()&0077 != 0 {
		return errors.New("artifact output parent replaced")
	}
	owner, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("caller-owned artifact output parent required")
	}
	temporary := ".artifact-" + rand.Text()
	file, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if temporary != "" {
			err = errors.Join(err, root.Remove(temporary))
		}
	}()
	writeErr := file.Chmod(0600)
	if writeErr == nil {
		writeErr = proof.WriteVerifiedArtifact(file, data)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	current, err := os.Lstat(parent)
	resolved, resolveErr := filepath.EvalSymlinks(parent)
	if err != nil || !os.SameFile(before, current) || resolveErr != nil || resolved != parent || security.Private(parent, true) != nil {
		return errors.New("artifact output parent changed before publication")
	}
	if sourceDirectory != "" {
		if err := artifactOutsideSource(parent, sourceDirectory); err != nil {
			return err
		}
	}
	if err := root.Link(temporary, filepath.Base(path)); err != nil {
		return errors.New("fresh artifact output file required")
	}
	if err := root.Remove(temporary); err != nil {
		return errors.New("artifact published; temporary cleanup failed")
	}
	temporary = ""
	dir, err := root.Open(".")
	if err != nil {
		return errors.New("artifact published; output parent sync unavailable")
	}
	syncErr := dir.Sync()
	closeErr = dir.Close()
	current, err = os.Lstat(parent)
	resolved, resolveErr = filepath.EvalSymlinks(parent)
	if err != nil || !os.SameFile(before, current) || resolveErr != nil || resolved != parent || security.Private(parent, true) != nil || syncErr != nil || closeErr != nil {
		return errors.New("artifact published; output parent changed or sync failed")
	}
	return nil
}

// Compare actual directories so case aliases and symlinked source roots cannot
// allow an export to add a file to the tree just verified.
func artifactOutsideSource(parent, sourceDirectory string) error {
	sourceRoot, err := os.Stat(sourceDirectory)
	if err != nil || !sourceRoot.IsDir() {
		return errors.New("verified source directory unavailable")
	}
	for {
		current, err := os.Stat(parent)
		if err != nil {
			return err
		}
		if os.SameFile(sourceRoot, current) {
			return errors.New("artifact output must be outside the verified source tree")
		}
		next := filepath.Dir(parent)
		if next == parent {
			return nil
		}
		parent = next
	}
}
