// SPDX-License-Identifier: BSD-3-Clause
package worker

import "syscall"

// All callers use checked small finite limits; FreeBSD uses signed rlim_t.
func guestRlimit(value uint64) *syscall.Rlimit {
	return &syscall.Rlimit{Cur: int64(value), Max: int64(value)}
}
