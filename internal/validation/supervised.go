// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type supervisorKey struct{}

// WithSupervisor is private fixture wiring. The live group leader owns lifetime
// and can kill its complete group without ever signaling a stale recorded PID.
func WithSupervisor(ctx context.Context, group int) (context.Context, error) {
	if group < 1 || group == os.Getpid() || group != syscall.Getpgrp() {
		return nil, errors.New("invalid live verifier supervisor")
	}
	return context.WithValue(ctx, supervisorKey{}, group), nil
}

func supervisedGroup(ctx context.Context) int {
	group, _ := ctx.Value(supervisorKey{}).(int)
	return group
}

func killCommand(ctx context.Context, cmd *exec.Cmd) error {
	if supervisedGroup(ctx) != 0 {
		return cmd.Process.Kill()
	}
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

// The signer and live supervisor are the only allowed survivors. /bin/ps runs in
// a separate group, with bounded output/time and no inherited environment.
func onlySupervisorAndSigner(ctx context.Context, group int) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,pgid=")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return e
	}
	body, readErr := io.ReadAll(io.LimitReader(pipe, MaxOutput+1))
	if len(body) > MaxOutput || readErr != nil {
		_ = cmd.Process.Kill()
	}
	if e = cmd.Wait(); e != nil || readErr != nil || len(body) > MaxOutput {
		return ErrCleanupDebt
	}
	leader, signer := false, false
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return ErrCleanupDebt
		}
		pid, e := strconv.Atoi(fields[0])
		gid, err := strconv.Atoi(fields[1])
		if e != nil || err != nil {
			return ErrCleanupDebt
		}
		if gid != group {
			continue
		}
		switch pid {
		case group:
			leader = true
		case os.Getpid():
			signer = true
		default:
			return ErrCleanupDebt
		}
	}
	if !leader || !signer {
		return ErrCleanupDebt
	}
	return nil
}

func commandAbsent(ctx context.Context, cmd *exec.Cmd) error {
	if group := supervisedGroup(ctx); group != 0 {
		if e := onlySupervisorAndSigner(context.Background(), group); e != nil {
			// No proof can be issued with unaccounted descendants. The controller
			// must observe whole-group absence before retiring/replacing the session.
			_ = syscall.Kill(-group, syscall.SIGKILL)
			return ErrCleanupDebt
		}
		return nil
	}
	return absent(cmd)
}
