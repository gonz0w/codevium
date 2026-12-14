// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
)

type dispatchUpload struct {
	io.Reader
	closed bool
}

func (b *dispatchUpload) Close() error {
	b.closed = true
	return nil
}

func TestDispatchHoldsThroughCloseAndCancelsBeforeSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &dispatcher{origins: make(map[string]*originWindow)}
		var calls int
		base := roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 429, Body: http.NoBody}, nil
		})
		first, second := boundedTransport{base, d}, boundedTransport{base, d}
		req, _ := http.NewRequest("GET", "https://API.example/", nil)
		var held []io.ReadCloser
		for range 8 {
			resp, err := first.RoundTrip(req)
			if err != nil || resp.StatusCode != 429 {
				t.Fatal("overload must be returned verbatim", err)
			}
			held = append(held, resp.Body)
		}
		ctx, cancel := context.WithCancel(t.Context())
		body := &dispatchUpload{Reader: strings.NewReader("pending")}
		pending, _ := http.NewRequestWithContext(ctx, "PUT", "https://api.example:443/", body)
		done := make(chan error, 1)
		go func() {
			_, err := second.RoundTrip(pending)
			done <- err
		}()
		synctest.Wait()
		if calls != 8 || len(done) != 0 {
			t.Fatal("a second client bypassed the origin limit")
		}
		other, _ := http.NewRequest("GET", "https://api.example:8443/", nil)
		resp, err := second.RoundTrip(other)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		cancel()
		if !errors.Is(<-done, context.Canceled) || !body.closed || calls != 9 {
			t.Fatal("queued cancellation reached the network or leaked the upload")
		}
		go func() {
			r, err := second.RoundTrip(req)
			if err == nil {
				r.Body.Close()
			}
			done <- err
		}()
		synctest.Wait()
		if calls != 9 {
			t.Fatal("canceled waiter released someone else's slot")
		}
		held[0].Close()
		held[0].Close()
		if err := <-done; err != nil || calls != 10 {
			t.Fatal("queued dispatch failed", err)
		}
		for _, b := range held[1:] {
			b.Close()
		}
		if len(d.origins) != 0 {
			t.Fatal("idle origin retained")
		}
	})
}

func TestDispatchBoundsQueueAndReleasesOnError(t *testing.T) {
	d := &dispatcher{origins: make(map[string]*originWindow)}
	network := errors.New("network")
	tr := boundedTransport{roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, network
	}), d}
	const host = "api.example:443"
	var w *originWindow
	for range 2000 {
		w = d.join(host)
		if w == nil {
			t.Fatal("reserving the planned population")
		}
	}
	body := &dispatchUpload{Reader: strings.NewReader("pending")}
	req, _ := http.NewRequest("PUT", "https://api.example/", body)
	if _, err := tr.RoundTrip(req); err == nil || !body.closed || err == network {
		t.Fatal("expected a bounded local rejection before transport")
	}
	for range 2000 {
		d.leave(host, w)
	}
	req, _ = http.NewRequest("GET", "https://api.example/", nil)
	if _, err := tr.RoundTrip(req); err != network || len(d.origins) != 0 {
		t.Fatal("transport failure leaked admission or changed error", err)
	}
}
