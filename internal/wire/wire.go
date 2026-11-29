// SPDX-License-Identifier: BSD-3-Clause
// Package wire owns the bounded experimental command contract.
package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
)

const MaxCommand = 65536
const MaxResponse = 1 << 20

var Actions = []string{"cancel", "checkpoint", "claim", "compose", "create-objective", "delegate", "discover", "history", "inspect", "materialize", "publish-candidate", "publish-evidence", "publish-revision", "put-blob", "step"}

type Command struct {
	Action          string          `json:"action"`
	BaseRevision    *string         `json:"base_revision"`
	ExpiresUnix     int64           `json:"expires_unix"`
	ExpectedVersion int64           `json:"expected_version"`
	Incarnation     *string         `json:"incarnation"`
	ObjectiveID     *string         `json:"objective_id"`
	Payload         json.RawMessage `json:"payload"`
	RequestID       string          `json:"request_id"`
	Schema          string          `json:"schema"`
	TaskID          *string         `json:"task_id"`
	WorkerEpoch     int64           `json:"worker_epoch"`
}
type Versions struct {
	Objective int64 `json:"objective"`
	Task      int64 `json:"task"`
}
type Response struct {
	Category    string          `json:"category"`
	Data        json.RawMessage `json:"data"`
	Incarnation string          `json:"incarnation"`
	NextAction  *string         `json:"next_action"`
	Reason      *string         `json:"reason"`
	RequestID   string          `json:"request_id"`
	Schema      string          `json:"schema"`
	Versions    Versions        `json:"versions"`
}
type Fault struct {
	Status   int
	Category string
}

func (f *Fault) Error() string               { return f.Category }
func Fail(status int, category string) error { return &Fault{status, category} }
func token(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("JSON depth limit")
	}
	t, e := d.Token()
	if e != nil {
		return nil, e
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				key, ok := k.(string)
				if !ok {
					return nil, errors.New("invalid key")
				}
				if _, ok = m[key]; ok {
					return nil, errors.New("duplicate key")
				}
				value, e := token(d, depth+1)
				if e != nil {
					return nil, e
				}
				m[key] = value
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, errors.New("invalid object")
			}
			return m, nil
		case '[':
			a := []any{}
			for d.More() {
				v, e := token(d, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, errors.New("invalid array")
			}
			return a, nil
		}
		return nil, errors.New("invalid delimiter")
	case json.Number:
		if strings.ContainsAny(string(v), ".eE") {
			return nil, errors.New("integer required")
		}
		if _, e = strconv.ParseInt(string(v), 10, 64); e != nil {
			return nil, e
		}
		return v, nil
	default:
		return t, nil
	}
}
func Normalize(b []byte) ([]byte, error) {
	if len(b) > MaxResponse || !utf8.Valid(b) {
		return nil, errors.New("invalid JSON size/UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, e := token(d, 0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return nil, errors.New("trailing JSON")
	}
	return source.Canonical(v)
}

// Decode requires every exact tagged field, including explicit null references.
// Payload field validation is performed with the action's own fixed struct.
func Decode(b []byte, dst any) error {
	normalized, e := Normalize(b)
	if e != nil {
		return e
	}
	var keys map[string]json.RawMessage
	if e = json.Unmarshal(normalized, &keys); e != nil || keys == nil {
		return errors.New("object required")
	}
	typ := reflect.TypeOf(dst)
	if typ.Kind() != reflect.Pointer || typ.Elem().Kind() != reflect.Struct {
		return errors.New("struct destination required")
	}
	typ = typ.Elem()
	if len(keys) != typ.NumField() {
		return errors.New("missing or unknown fields")
	}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		name := field.Tag.Get("json")
		value, ok := keys[name]
		if !ok {
			return errors.New("missing or case-aliased field")
		}
		if bytes.Equal(value, []byte("null")) && field.Type.Kind() != reflect.Pointer {
			return errors.New("explicit value required")
		}
	}
	d := json.NewDecoder(bytes.NewReader(normalized))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}
func Parse(b []byte) (Command, error) {
	var c Command
	if len(b) > MaxCommand {
		return c, Fail(413, "limit-exceeded")
	}
	if Decode(b, &c) != nil {
		return c, Fail(400, "invalid-envelope")
	}
	if c.Schema != "codevium.commands/v1" {
		return c, Fail(400, "unsupported-schema")
	}
	if !source.ValidID(c.RequestID, 32) || c.ExpectedVersion < 0 || c.WorkerEpoch < 0 {
		return c, Fail(400, "invalid-envelope")
	}
	for _, p := range []struct {
		value  *string
		length int
	}{{c.BaseRevision, 64}, {c.Incarnation, 64}, {c.ObjectiveID, 32}, {c.TaskID, 32}} {
		if p.value != nil && !source.ValidID(*p.value, p.length) {
			return c, Fail(400, "invalid-envelope")
		}
	}
	normalized, e := Normalize(c.Payload)
	if e != nil {
		return c, Fail(400, "invalid-envelope")
	}
	c.Payload = normalized
	return c, nil
}
func Payload[T any](c Command) (T, error) {
	var p T
	if Decode(c.Payload, &p) != nil {
		return p, Fail(400, "invalid-envelope")
	}
	return p, nil
}
func Reply(c Command, incarnation string, versions Versions, data any) (Response, error) {
	if !source.ValidID(c.RequestID, 32) || !source.ValidID(incarnation, 64) || versions.Objective < 0 || versions.Task < 0 {
		return Response{}, Fail(400, "invalid-envelope")
	}
	b, e := source.Canonical(data)
	if e != nil {
		return Response{}, e
	}
	r := Response{Category: "ok", Data: b, Incarnation: incarnation, RequestID: c.RequestID, Schema: "codevium.responses/v1", Versions: versions}
	encoded, e := source.Canonical(r)
	if e != nil {
		return r, e
	}
	if len(encoded) > MaxResponse {
		return r, Fail(413, "limit-exceeded")
	}
	return r, nil
}
