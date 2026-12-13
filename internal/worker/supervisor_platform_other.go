// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package worker

import (
	"context"
	"net"
	"time"
)

var supervisorTestOrigin = time.Now()

// Used only by in-process intercepted tests; no non-FreeBSD native constructor.
func supervisorMono() (int64, error) { return int64(time.Since(supervisorTestOrigin)) + 1, nil }
func OpenFreeBSDSupervisor(context.Context, Job, Profile, string) (*SupervisorClient, error) {
	return nil, ErrUnavailable
}
func ServeFreeBSDSupervisor(context.Context, *net.UnixConn) error { return ErrUnavailable }
func ExecSupervisorMonitor() error                                { return ErrUnavailable }

func RunFreeBSDSupervisor(context.Context) error { return ErrUnavailable }

func InspectFreeBSDSupervisorJournal(context.Context) (SupervisorObservation, error) {
	return SupervisorObservation{Uncertain: true}, ErrUnavailable
}
