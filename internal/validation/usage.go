// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

// BuildUsage is local diagnostic accounting, never governing evidence. Wait's
// CPU accounting includes compiler children reaped by the Go tool, unlike RSS
// samples which may miss a short-lived compiler. Darwin reports max RSS in bytes.
type BuildUsage struct {
	Composition string `json:"composition"`
	ElapsedNS   int64  `json:"elapsed_ns"`
	ExitCode    int    `json:"exit_code"`
	ID          string `json:"id"`
	MaxRSSBytes int64  `json:"max_rss_bytes"`
	PID         int    `json:"pid"`
	Schema      string `json:"schema"`
	SystemUS    int64  `json:"system_us"`
	UserUS      int64  `json:"user_us"`
	Waited      bool   `json:"waited"`
}

const MaxBuildUsageRecords = 64

func measuredWait(cmd *exec.Cmd, started time.Time) BuildUsage {
	u := BuildUsage{ElapsedNS: time.Since(started).Nanoseconds(), Schema: "codevium.build-usage/v1"}
	if cmd.ProcessState == nil {
		return u
	}
	ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok {
		return u
	}
	u.PID = cmd.ProcessState.Pid()
	u.ExitCode = cmd.ProcessState.ExitCode()
	u.UserUS = cmd.ProcessState.UserTime().Microseconds()
	u.SystemUS = cmd.ProcessState.SystemTime().Microseconds()
	u.MaxRSSBytes = ru.Maxrss
	if runtime.GOOS != "darwin" {
		u.MaxRSSBytes *= 1024
	}
	u.Waited = true
	return u
}

// RecordBuildUsage retains bounded wait receipts across scratch/cache retirement.
// Only the trusted fixture calls this owner-local diagnostic writer. Records are
// excluded from signed predicates and cannot authorize source acceptance.
func RecordBuildUsage(securityDir, composition string, u BuildUsage) error {
	if !u.Waited {
		return nil
	}
	if !source.ValidID(composition, 64) || u.PID < 1 || u.ElapsedNS < 1 || u.UserUS < 0 || u.SystemUS < 0 || u.MaxRSSBytes < 0 {
		return errors.New("invalid build accounting")
	}
	path := filepath.Join(securityDir, "validation.usage")
	all := []BuildUsage{}
	b, err := security.ReadPrivate(path, 1<<20)
	if err == nil {
		if err = source.DecodeCanonical(b, &all); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if len(all) >= MaxBuildUsageRecords {
		return errors.New("build accounting capacity")
	}
	u.ID, err = source.NewID()
	if err != nil {
		return err
	}
	u.Composition = composition
	all = append(all, u)
	b, err = source.Canonical(all)
	if err != nil {
		return err
	}
	return security.Atomic(path, b)
}
