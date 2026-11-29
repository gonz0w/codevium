// SPDX-License-Identifier: BSD-3-Clause
package localvm

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestResponsePreservesBytes(t *testing.T) {
	var wire bytes.Buffer
	want := Response{Status: 200, Body: []byte{0xff, 0x00, 0x0a}}
	if err := WriteJSON(&wire, want, CheckLimit); err != nil {
		t.Fatal(err)
	}
	var got Response
	if err := ReadJSON(&wire, CheckLimit, &got); err != nil || got.Status != want.Status || !bytes.Equal(got.Body, want.Body) {
		t.Fatalf("response changed: %v, %v", got, err)
	}
}

func TestReadFrameRejectsUnboundedGuestResponse(t *testing.T) {
	wire := bytes.NewBuffer([]byte{0xff, 0xff, 0xff, 0xff, 42})
	if got, err := ReadFrame(wire, CheckLimit); err == nil || got != nil || wire.Len() != 1 {
		t.Fatal("oversized frame must be rejected before consuming its payload")
	}
}

func TestReadJSONRejectsUnknownAndTrailingValues(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"unknown field", `{"Method":"GET","Path":"/health","Unrecognized":true}`},
		{"trailing object", `{"Method":"GET","Path":"/health"}{}`},
		{"trailing null", `{"Method":"GET","Path":"/health"} null`},
		{"trailing garbage", `{"Method":"GET","Path":"/health"} invalid`},
		{"malformed", `{"Method":"GET","Path":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream bytes.Buffer
			if err := WriteFrame(&stream, []byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			var probe Probe
			if err := ReadJSON(&stream, CheckLimit, &probe); err == nil {
				t.Fatalf("invalid typed message accepted: %s", tc.body)
			}
		})
	}
}

func TestReadJSONPreservesValidMessagesAndFrameBoundaries(t *testing.T) {
	var stream bytes.Buffer
	if err := WriteFrame(&stream, []byte(" \n\t{\"Method\":\"GET\",\"Path\":\"/health\"} \r\n")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&stream, []byte(`{"extension":"allowed","another":"value"}`)); err != nil {
		t.Fatal(err)
	}
	var probe Probe
	if err := ReadJSON(&stream, CheckLimit, &probe); err != nil || probe != (Probe{Method: "GET", Path: "/health"}) {
		t.Fatalf("valid typed message changed: %#v, %v", probe, err)
	}
	var values map[string]string
	if err := ReadJSON(&stream, CheckLimit, &values); err != nil || !reflect.DeepEqual(values, map[string]string{"extension": "allowed", "another": "value"}) {
		t.Fatalf("valid map message or next frame changed: %#v, %v", values, err)
	}
	if stream.Len() != 0 {
		t.Fatal("complete frames were not consumed")
	}
}

func TestReadJSONKeepsFrameAndIOErrors(t *testing.T) {
	var probe Probe
	oversized := bytes.NewBuffer([]byte{0xff, 0xff, 0xff, 0xff, 42})
	if err := ReadJSON(oversized, CheckLimit, &probe); err == nil || oversized.Len() != 1 {
		t.Fatal("oversized message consumed its payload")
	}
	truncated := bytes.NewReader([]byte{0, 0, 0, 4, '{'})
	if err := ReadJSON(truncated, CheckLimit, &probe); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("frame read failure changed: %v", err)
	}
}

func TestOfflineBuildPackageScope(t *testing.T) {
	if err := CheckPackages([]string{"./cmd/codevium-client", "./cmd/codevium-server"}); err != nil {
		t.Fatal(err)
	}
	for _, packages := range [][]string{{"..."}, {"./../outside"}, {"./cmd/..."}, {"-toolexec"}, {"./x", "./x"}, {"./z", "./a"}} {
		if CheckPackages(packages) == nil {
			t.Fatalf("unsupported build package scope accepted: %v", packages)
		}
	}
}

type frameWriteResult struct {
	count int
	err   error
}

type frameWriter struct {
	results []frameWriteResult
	writes  [][]byte
}

func (w *frameWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(p))
	index := len(w.writes) - 1
	if index < len(w.results) {
		return w.results[index].count, w.results[index].err
	}
	return len(p), nil
}

func TestWriteFrameRejectsShortHeaderBeforePayload(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3} {
		writer := &frameWriter{results: []frameWriteResult{{count: count}}}
		if err := WriteFrame(writer, []byte("payload")); !errors.Is(err, io.ErrShortWrite) || len(writer.writes) != 1 {
			t.Fatalf("short header of %d bytes should stop before payload: error=%v writes=%d", count, err, len(writer.writes))
		}
	}
}

func TestWriteFramePreservesCompleteEncodingAndErrors(t *testing.T) {
	payload := []byte{0xff, 0x00, 0x0a}
	var buffer bytes.Buffer
	if err := WriteFrame(&buffer, payload); err != nil || !bytes.Equal(buffer.Bytes(), []byte{0, 0, 0, 3, 0xff, 0, 0x0a}) {
		t.Fatalf("complete frame encoding changed: bytes=%v error=%v", buffer.Bytes(), err)
	}
	buffer.Reset()
	if err := WriteFrame(&buffer, nil); err != nil || !bytes.Equal(buffer.Bytes(), []byte{0, 0, 0, 0}) {
		t.Fatalf("empty frame encoding changed: bytes=%v error=%v", buffer.Bytes(), err)
	}
	failure := errors.New("writer failure")
	for _, tc := range []struct {
		name    string
		results []frameWriteResult
		want    error
		writes  int
	}{
		{"header error", []frameWriteResult{{count: 2, err: failure}}, failure, 1},
		{"short payload", []frameWriteResult{{count: 4}, {count: 2}}, io.ErrShortWrite, 2},
		{"payload error", []frameWriteResult{{count: 4}, {count: 1, err: failure}}, failure, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &frameWriter{results: tc.results}
			if err := WriteFrame(writer, payload); !errors.Is(err, tc.want) || len(writer.writes) != tc.writes {
				t.Fatalf("writer result changed: error=%v writes=%d", err, len(writer.writes))
			}
		})
	}
}
