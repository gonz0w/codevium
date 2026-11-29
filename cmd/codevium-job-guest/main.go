// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/gonz0w/codevium/internal/worker"
)

func run(args []string, in io.Reader, out io.Writer) error {
	f := flag.NewFlagSet("codevium-job-guest", flag.ContinueOnError)
	profile := f.String("profile", "", "private installed exact worker profile")
	child := f.String("child", "", "internal guest re-exec phase")
	workspace := f.String("workspace", "", "internal guest workspace")
	expected := f.String("expected-profile", "", "internal exact profile identity")
	if e := f.Parse(args); e != nil {
		return e
	}
	if *profile == "" || f.NArg() != 0 {
		return worker.ErrUnavailable
	}
	if *child != "" {
		return worker.ExecGuestChild(*child, *profile, *workspace, *expected)
	}
	p, e := worker.LoadProfile(*profile)
	if e != nil {
		return e
	}
	guest, e := worker.NewNativeGuest(*profile, "/var/tmp/codevium-jobs", p)
	if e != nil {
		return e
	}
	defer guest.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(p.Limits.BuildSeconds+p.Limits.TestSeconds+p.Limits.BootSeconds)*time.Second)
	defer cancel()
	if e = worker.ServeGuest(ctx, p, in, out, guest); e != nil {
		return e
	}
	// Keep the service's trusted parent alive until the host closes the original
	// channel, or the local bound expires. Whole-VM retirement remains host proof.
	done := make(chan struct{})
	go func() { var b [1]byte; _, _ = in.Read(b[:]); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}
func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, "guest job unavailable or incomplete")
		os.Exit(1)
	}
}
