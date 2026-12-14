// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// Leave half of one 16-connection pool free for other clients during catch-up.
// This is local flow control. Other processes share no slots with this one.
// Count both waiters and active requests against the planned agent population.
const (
	dispatchWidth  = 8
	maxOutstanding = 2000
)

type originWindow struct {
	slots chan struct{}
	users int
}

type dispatcher struct {
	mu      sync.Mutex
	origins map[string]*originWindow
}

var localDispatch = dispatcher{origins: make(map[string]*originWindow)}

func (d *dispatcher) join(origin string) *originWindow {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.origins[origin]
	if w == nil {
		w = &originWindow{slots: make(chan struct{}, dispatchWidth)}
		d.origins[origin] = w
	}
	if w.users == maxOutstanding {
		return nil
	}
	w.users++
	return w
}

func (d *dispatcher) leave(origin string, w *originWindow) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w.users--
	if w.users == 0 {
		delete(d.origins, origin)
	}
}

// BoundDispatch coordinates HTTPS clients in this process by destination.
// Each keeps its own transport, credentials, deadlines and response. Waiting
// consumes the original request deadline. There is no retry or server bypass.
func BoundDispatch(base http.RoundTripper) http.RoundTripper {
	return boundedTransport{base, &localDispatch}
}

type boundedTransport struct {
	base     http.RoundTripper
	dispatch *dispatcher
}

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	port := r.URL.Port()
	if port == "" {
		port = "443"
	}
	origin := net.JoinHostPort(strings.ToLower(r.URL.Hostname()), port)
	w := t.dispatch.join(origin)
	if w == nil {
		return unsent(r, errors.New("client dispatch queue full"))
	}
	select {
	case w.slots <- struct{}{}:
	case <-r.Context().Done():
		t.dispatch.leave(origin, w)
		return unsent(r, r.Context().Err())
	}
	release := func() {
		<-w.slots
		t.dispatch.leave(origin, w)
	}
	if err := r.Context().Err(); err != nil {
		release()
		return unsent(r, err)
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		release()
		return nil, err
	}
	// The caller must close the response even on a non-2xx status.
	resp.Body = &dispatchBody{resp.Body, sync.OnceFunc(release)}
	return resp, nil
}

func unsent(r *http.Request, err error) (*http.Response, error) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
	return nil, err
}

type dispatchBody struct {
	io.ReadCloser
	release func()
}

func (b *dispatchBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}
