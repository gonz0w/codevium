// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
)

func TestGoSuiteOutput(t *testing.T) {
	start := "{\"Action\":\"start\",\"Package\":\"a\"}\n"
	run := "{\"Action\":\"run\",\"Package\":\"a\",\"Test\":\"TestCodeviumContract\"}\n"
	pass := strings.Replace(run, "run", "pass", 1)
	end := strings.Replace(start, "start", "pass", 1)
	valid := start + run + pass + end
	if !suitePassed([]byte(valid), "a") {
		t.Fatal("rejected pass")
	}
	for _, data := range []string{start + end, start + pass + end, valid + valid, start + run + run + pass + end, start + run + pass, strings.ReplaceAll(valid, "\"a\"", "\"b\""), valid[:len(valid)-1], strings.Replace(valid, "pass", "skip", 1), strings.Replace(valid, "pass", "fail", 1), strings.Replace(valid, "run", "(cached)", 1), valid + "bad\n"} {
		if suitePassed([]byte(data), "a") {
			t.Fatal("accepted", data)
		}
	}
	if !suiteFinished([]byte(strings.ReplaceAll(valid, "pass", "fail")), "a", "fail") {
		t.Fatal("regression failure not recognized")
	}
	for _, tc := range []struct {
		left                     []byte
		check, deadline, command error
	}{
		{left: []byte("owned")}, {check: context.Canceled}, {deadline: context.DeadlineExceeded}, {command: context.Canceled},
	} {
		if suiteVerdict("name", "a", []byte(valid), tc.left, tc.check, tc.deadline, tc.command) == nil {
			t.Fatal("unconfirmed suite passed")
		}
	}
	var output suiteOutput
	if _, err := output.Write(bytes.Repeat([]byte{'x'}, 4<<20+1)); err == nil {
		t.Fatal("unbounded output")
	}
}

func TestGoSuiteMaterialization(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "pkg"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	check := []byte("package pkg")
	pin := strings.Repeat("a", 64)
	prepare := func(test []byte) (string, error) {
		tree, blobs, err := source.ServerBounds(true).Snapshot(root)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := source.ObjectID("tree", tree)
		m, err := validation.NewGoSuite(validation.GoSuite{Docker: pin, Image: pin, Tree: id, Package: "pkg", Test: validation.Raw(check)}, pin[:32], pin[:32], make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Join(suiteArgs(m, "/scratch", "test"), " ")
		for _, want := range []string{"--network=none", "--pull=never", "src=/scratch,dst=/workspace,readonly", "--cpus=2", "--memory=2048m", "GOPROXY=off", "-count=1", "./..."} {
			if !strings.Contains(args, want) {
				t.Fatal(want)
			}
		}
		return suiteSource(m, tree, blobs, test, t.TempDir())
	}
	if pkg, err := prepare(check); err != nil || pkg != "example/pkg" {
		t.Fatal(pkg, err)
	}
	if _, err := prepare(nil); err == nil {
		t.Fatal("changed test")
	}
	if err := os.WriteFile(filepath.Join(root, "pkg", validation.ContractFile), check, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(check); err == nil {
		t.Fatal("overwrote reserved file")
	}
}
