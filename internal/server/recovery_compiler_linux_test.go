// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Subreaping lets the lab account for the orphaned go driver and compiler
// after killing only their controller. Never target a shared process group.
func prepareCompilerLoss(t *testing.T) {
	const prSetChildSubreaper = 36
	if _, _, e := syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0); e != 0 {
		t.Fatal(e)
	}
}

func groupCompiler(group int, tool os.FileInfo) int {
	// Inspect just the children of this test's controller and go driver.
	for _, goPID := range fixtureChildren(group) {
		for _, pid := range fixtureChildren(goPID) {
			binary, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
			actual, e := syscall.Getpgid(pid)
			if err == nil && e == nil && actual == group && os.SameFile(binary, tool) {
				return pid
			}
		}
	}
	return 0
}

func fixtureChildren(pid int) []int {
	paths, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", pid))
	var children []int
	for _, path := range paths {
		raw, e := os.ReadFile(path)
		if e != nil {
			continue
		}
		for _, s := range strings.Fields(string(raw)) {
			if child, e := strconv.Atoi(s); e == nil && child > 1 {
				children = append(children, child)
			}
		}
	}
	return children
}

func interruptCompiler(t *testing.T, w *batchWorker) (time.Time, int64) {
	t.Helper()
	group, e := syscall.Getpgid(w.pid)
	if e != nil || group <= 1 || group != w.pid || group == syscall.Getpgrp() {
		t.Fatal("missing dedicated controller group", e)
	}
	tool, e := os.Stat(filepath.Join(filepath.Dir(os.Getenv("CODEVIUM_TEST_GO_BINARY")), "../pkg/tool/linux_arm64/compile"))
	if e != nil {
		t.Fatal(e)
	}
	var compiler int
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); {
		compiler = groupCompiler(group, tool)
		if compiler != 0 {
			break
		}
		time.Sleep(250 * time.Microsecond)
	}
	if compiler == 0 || syscall.Kill(-group, syscall.SIGSTOP) != nil {
		t.Fatal("no live Go compiler")
	}
	// The controller is still our unreaped child. Recheck the compiler image
	// and stopped state after freezing the group, before injecting the loss.
	if groupCompiler(group, tool) != compiler {
		t.Fatal("compiler exited before loss")
	}
	for until := time.Now().Add(time.Second); ; {
		state, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", compiler))
		if err == nil && strings.Contains(string(state), "State:\tT") {
			break
		}
		if err != nil || time.Now().After(until) {
			t.Fatal("compiler not stopped during loss")
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	rss := w.retire(t, true)
	// Stopped children are now adopted. The compiler still pins this group.
	if parent, err := syscall.Getpgid(compiler); err != nil || parent != group {
		t.Fatal("compiler custody lost")
	}
	if err := syscall.Kill(-group, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	reaped, found := 0, false
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		var status syscall.WaitStatus
		pid, e := syscall.Wait4(-group, &status, syscall.WNOHANG, nil)
		if errors.Is(e, syscall.ECHILD) {
			break
		}
		if e != nil {
			t.Fatal("reaping compiler group", e)
		}
		if pid == 0 {
			time.Sleep(time.Millisecond)
			continue
		}
		reaped++
		if pid == compiler && status.Signaled() && status.Signal() == syscall.SIGKILL {
			found = true
		}
	}
	if !found || reaped < 2 || !errors.Is(syscall.Kill(-group, 0), syscall.ESRCH) {
		t.Fatal("compiler or driver not retired", compiler, reaped)
	}
	t.Logf("compiler loss controller %d compiler %d reaped %d descendants group absent", w.pid, compiler, reaped)
	return start, rss
}
