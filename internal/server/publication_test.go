// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUploadEnvelopeRejectsAmbiguousControlsBeforeAllocation(t *testing.T) {
	valid := func() *http.Request {
		r := httptest.NewRequest(http.MethodPut, "https://localhost/v1/projects/"+strings.Repeat("a", 32)+"/content/"+strings.Repeat("b", 64), bytes.NewReader([]byte("data")))
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Codevium-Request-ID", strings.Repeat("1", 32))
		r.Header.Set("Codevium-Incarnation", strings.Repeat("2", 64))
		r.Header.Set("Codevium-Expires-Unix", "1900000000")
		return r
	}
	for name, change := range map[string]func(*http.Request){
		"missing-key":           func(r *http.Request) { r.Header.Del("Codevium-Request-ID") },
		"duplicate-key":         func(r *http.Request) { r.Header.Add("Codevium-Request-ID", r.Header.Get("Codevium-Request-ID")) },
		"duplicate-incarnation": func(r *http.Request) { r.Header.Add("Codevium-Incarnation", r.Header.Get("Codevium-Incarnation")) },
		"duplicate-expiry":      func(r *http.Request) { r.Header.Add("Codevium-Expires-Unix", "1900000000") },
		"duplicate-type":        func(r *http.Request) { r.Header.Add("Content-Type", "application/octet-stream") },
		"wrong-type":            func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"parameters":            func(r *http.Request) { r.Header.Set("Content-Type", "application/octet-stream; charset=utf-8") },
		"uppercase-key":         func(r *http.Request) { r.Header.Set("Codevium-Request-ID", strings.Repeat("A", 32)) },
		"short-incarnation":     func(r *http.Request) { r.Header.Set("Codevium-Incarnation", strings.Repeat("2", 32)) },
		"overflow-expiry":       func(r *http.Request) { r.Header.Set("Codevium-Expires-Unix", "9223372036854775808") },
		"alias-expiry":          func(r *http.Request) { r.Header.Set("Codevium-Expires-Unix", "01900000000") },
		"unknown-length":        func(r *http.Request) { r.ContentLength = -1 },
		"chunked":               func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"oversized":             func(r *http.Request) { r.ContentLength = (32 << 20) + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid()
			change(r)
			if _, e := uploadEnvelope(r); e == nil {
				t.Fatal("ambiguous upload accepted")
			}
		})
	}
	for _, length := range []int64{0, 32 << 20} {
		r := valid()
		r.ContentLength = length
		if _, e := uploadEnvelope(r); e != nil {
			t.Fatal("valid boundary rejected")
		}
	}
}
