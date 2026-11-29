// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd

package worker

import "syscall"

func guestRlimit(value uint64) *syscall.Rlimit {
	return &syscall.Rlimit{Cur: value, Max: value}
}
