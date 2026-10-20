// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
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

func TestUploadReceiptValidShapePreservesHistoricalIncarnationAndBounds(t *testing.T) {
	key, id, historical := strings.Repeat("1", 32), strings.Repeat("2", 64), strings.Repeat("0", 64)
	for _, length := range []int64{0, 1, 32 << 20} {
		data := json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":%d}`, id, length))
		body, err := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: key, Incarnation: historical, Data: data})
		if err != nil || !validUploadReceipt(body, 200, key) {
			t.Fatal("valid stored receipt rejected", length, err)
		}
	}
}

func TestUploadReceiptRejectsCorruptedCommittedResult(t *testing.T) {
	key, id := strings.Repeat("1", 32), strings.Repeat("2", 64)
	for name, change := range map[string]func(*wire.Response, *int){
		"status":            func(_ *wire.Response, status *int) { *status = 201 },
		"incarnation":       func(r *wire.Response, _ *int) { r.Incarnation = "invalid" },
		"empty-incarnation": func(r *wire.Response, _ *int) { r.Incarnation = "" },
		"missing-data":      func(r *wire.Response, _ *int) { r.Data = nil },
		"null-data":         func(r *wire.Response, _ *int) { r.Data = json.RawMessage(`null`) },
		"empty-id":          func(r *wire.Response, _ *int) { r.Data = json.RawMessage(`{"id":"","byte_length":1}`) },
		"short-id":          func(r *wire.Response, _ *int) { r.Data = json.RawMessage(`{"id":"0123","byte_length":1}`) },
		"uppercase-id": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":1}`, strings.Repeat("A", 64)))
		},
		"negative-length": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":-1}`, id))
		},
		"oversized-length": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":33554433}`, id))
		},
		"null-length": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":null}`, id))
		},
		"float-length": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":1.0}`, id))
		},
		"string-length": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":"1"}`, id))
		},
		"missing-length": func(r *wire.Response, _ *int) { r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q}`, id)) },
		"unknown-field": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":1,"extra":0}`, id))
		},
		"duplicate-id": func(r *wire.Response, _ *int) {
			r.Data = json.RawMessage(fmt.Sprintf(`{"id":%q,"id":%q,"byte_length":1}`, id, id))
		},
		"wrong-key": func(r *wire.Response, _ *int) { r.RequestID = strings.Repeat("3", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			response := wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: key,
				Incarnation: strings.Repeat("0", 64), Data: json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":1}`, id))}
			status := 200
			change(&response, &status)
			body, err := source.Canonical(response)
			if err != nil {
				t.Fatal(err)
			}
			if validUploadReceipt(body, status, key) {
				t.Fatal("corrupt stored receipt was accepted")
			}
		})
	}
}
