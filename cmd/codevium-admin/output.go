// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"github.com/gonz0w/codevium/internal/security"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func preflightAdminOutput(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || security.Private(filepath.Dir(path), true) != nil {
		return errors.New("fresh absolute private output path required")
	}
	// Reject a parent that the exclusive writer already knows it cannot use,
	// before a saved Admin operation is dispatched to the server.
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return errors.New("existing caller-owned private nonaliased output parent required")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("existing output is retained; select a fresh private path")
	}
	return nil
}

// Exclusive creation retains all partial output on error. The caller must inspect
// an uncertain file; this path never removes, adopts, overwrites or retries it.
func writePreparedClientFile(path string, body []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("clean absolute output file required")
	}
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent || security.Private(parent, true) != nil {
		return errors.New("existing caller-owned private nonaliased output parent required")
	}
	before, err := os.Lstat(parent)
	if err != nil {
		return errors.New("private output parent unavailable")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return errors.New("private output parent unavailable")
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(before, opened) || !opened.IsDir() || opened.Mode().Perm()&0077 != 0 {
		return errors.New("private output parent replaced or unsafe")
	}
	owner, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("caller-owned private output parent required")
	}
	currentParent, err := os.Lstat(parent)
	currentResolved, resolveErr := filepath.EvalSymlinks(parent)
	if err != nil || !os.SameFile(opened, currentParent) || resolveErr != nil || currentResolved != parent {
		return errors.New("private output parent path replaced")
	}
	// O_EXCL refuses existing files, hard links, directories and symlinks without
	// changing them. The root keeps creation bound to the inspected parent.
	file, err := root.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("fresh private output file required")
	}
	writeErr := file.Chmod(0600)
	n := 0
	if writeErr == nil {
		n, writeErr = file.Write(body)
	}
	if writeErr == nil && n != len(body) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("client file output write/sync failed; retain partial output")
	}
	dir, err := root.Open(".")
	if err != nil {
		return errors.New("output parent sync unavailable; retain output")
	}
	syncErr := dir.Sync()
	closeErr = dir.Close()
	current, statErr := os.Lstat(parent)
	if syncErr != nil || closeErr != nil || statErr != nil || !os.SameFile(before, current) {
		return errors.New("output parent changed or sync failed; retain output")
	}
	return nil
}
