// SPDX-License-Identifier: BSD-3-Clause
// This staged source entry installs no service. Explicit future qualified
// activation binds one fixed local socket for the first prepared job only.
package main

import (
	"context"
	"fmt"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/worker"
	"os"
	"time"
)

func run(args []string) error {
	if len(args) == 1 && args[0] == "--monitor-child" {
		return worker.ExecSupervisorMonitor()
	}
	if len(args) == 1 && args[0] == "--inspect-original" {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		observation, e := worker.InspectFreeBSDSupervisorJournal(ctx)
		if e != nil {
			return e
		}
		b, e := source.Canonical(observation)
		if e != nil || len(b) > 16384 {
			return worker.ErrUnknown
		}
		_, e = fmt.Fprintf(os.Stdout, "%s\n", b)
		return e
	}
	if len(args) != 0 || os.Getuid() != 0 || os.Geteuid() != 0 {
		return worker.ErrUnavailable
	}
	ctx, stop := context.WithTimeout(context.Background(), 2400*time.Second)
	defer stop()
	return worker.RunFreeBSDSupervisor(ctx)
}
func main() {
	if run(os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "qualified VM supervisor unavailable; retain original allocation")
		os.Exit(1)
	}
}
