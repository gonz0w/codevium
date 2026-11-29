// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/wire"
)

func readWorkflowFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("private saved command file unavailable or exceeds 64 KiB")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > wire.MaxCommand {
		return nil, errors.New("private bounded regular command file required")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("caller-owned command file required")
	}
	body, err := io.ReadAll(io.LimitReader(f, wire.MaxCommand+1))
	if err != nil || len(body) > wire.MaxCommand {
		return nil, errors.New("saved command unavailable or exceeds 64 KiB")
	}
	return body, nil
}

func prepareWorkflow(args []string, out, diagnostic io.Writer) error {
	flags := flag.NewFlagSet("prepare-workflow", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	input := flags.String("input", "", "private bounded fully specified workflow draft")
	output := flags.String("out", "", "fresh absolute private command file; never overwritten")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *input == "" || *output == "" || flags.NArg() != 0 {
		return errors.New("explicit --input and --out required; positional arguments unsupported")
	}
	inputPath, err := filepath.Abs(*input)
	if err != nil || !filepath.IsAbs(*output) || filepath.Clean(*output) != *output || inputPath == *output {
		return errors.New("distinct absolute output file required")
	}
	body, err := readWorkflowFile(*input)
	if err != nil {
		return err
	}
	prepared, err := serverclient.PrepareWorkflowCommand(body)
	if err != nil {
		return err
	}
	if err = writePreparedClientFile(*output, prepared); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		CommandFile string `json:"command_file"`
	}{*output})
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
