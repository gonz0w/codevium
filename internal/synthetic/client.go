// SPDX-License-Identifier: BSD-3-Clause
package synthetic

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type Client struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	in      io.WriteCloser
	scanner *bufio.Scanner
	closed  bool
}

// Start runs only the fixed provider entrypoint of the controller executable.
// Callers are owner administration, never an agent-selected command or endpoint.
func Start(executable, dir, adapter, owner string) (*Client, error) {
	cmd := exec.Command(executable, "synthetic-provider", "--state", dir, "--adapter", adapter, "--owner", owner)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 4096), MaxBytes)
	c := &Client{cmd: cmd, in: in, scanner: scanner}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = c.Call(ctx, Request{Action: "inventory"}); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
func (c *Client) stop() error {
	if c.closed {
		return nil
	}
	c.closed = true
	_ = c.in.Close()
	_ = c.cmd.Process.Kill()
	return c.cmd.Wait()
}
func (c *Client) Close() error { c.mu.Lock(); defer c.mu.Unlock(); return c.stop() }
func (c *Client) Call(ctx context.Context, req Request) (Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var r Response
	if c.closed {
		return r, errors.New("provider closed")
	}
	b, err := source.Canonical(req)
	if err != nil || len(b) >= MaxBytes {
		return r, errors.New("provider request limit")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		if _, e := c.in.Write(append(b, '\n')); e != nil {
			done <- e
			return
		}
		if !c.scanner.Scan() {
			e := c.scanner.Err()
			if e == nil {
				e = io.EOF
			}
			done <- e
			return
		}
		normalized, err := wire.Normalize(c.scanner.Bytes())
		if err != nil {
			done <- err
			return
		}
		done <- source.DecodeCanonical(normalized, &r)
	}()
	select {
	case err = <-done:
		if err != nil {
			_ = c.stop()
		}
		return r, err
	case <-ctx.Done():
		_ = c.stop()
		<-done
		return Response{}, ctx.Err()
	}
}
