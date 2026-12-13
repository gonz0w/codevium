// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// HTTPOracle is outside candidate execution. Its address comes only from the
// exact admitted Profile, never a guest's stdout or redirect. It holds no key.
type HTTPOracle struct{ client *http.Client }

func NewHTTPOracle() *HTTPOracle {
	return &HTTPOracle{&http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (o *HTTPOracle) Close() { o.client.CloseIdleConnections() }
func (o *HTTPOracle) Check(ctx context.Context, j Job, p Profile, artifact string) (Observation, error) {
	result := Observation{ArtifactBlob: artifact, JobDigest: j.Digest(), OracleID: j.OracleID, ProfileID: p.ID(), Passed: true}
	if j.Check(p) != nil {
		return result, errors.New("oracle job/profile mismatch")
	}
	ctx, stop := context.WithTimeout(ctx, time.Duration(p.Limits.TestSeconds)*time.Second)
	defer stop()
	for index, test := range []struct {
		method, path string
		status       int
		body         string
	}{{"GET", "/healthz", 200, "healthy\n"}, {"GET", "/missing", 404, ""}, {"POST", "/healthz", 405, ""}} {
		if e := ctx.Err(); e != nil {
			return result, e
		}
		request, e := http.NewRequestWithContext(ctx, test.method, "http://"+p.OracleAddress+test.path, nil)
		if e != nil {
			return result, e
		}
		var reply *http.Response
		// Starting a process does not establish listener readiness. Only the
		// read-only first probe may retry transport unavailability, at most ten
		// attempts inside the original test deadline. HTTP failures never retry;
		// neither the POST case nor a job/guest/effect is resubmitted.
		attempts := 1
		if index == 0 {
			attempts = 10
		}
		for attempt := 0; attempt < attempts; attempt++ {
			reply, e = o.client.Do(request)
			if e == nil || ctx.Err() != nil || attempt+1 == attempts {
				break
			}
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return result, ctx.Err()
			case <-timer.C:
			}
		}
		if e != nil {
			return result, errors.New("independent oracle observation unavailable")
		}
		body, readErr := io.ReadAll(io.LimitReader(reply.Body, 4097))
		closeErr := reply.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 4096 {
			return result, errors.New("oracle response incomplete or oversized")
		}
		if reply.StatusCode != test.status || test.body != "" && string(body) != test.body {
			result.Passed = false
		}
	}
	return result, nil
}
