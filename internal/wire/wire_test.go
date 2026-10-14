// SPDX-License-Identifier: BSD-3-Clause
package wire

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func envelope() []byte {
	c := Command{Action: "discover", ExpiresUnix: 123, Payload: json.RawMessage(`{}`), RequestID: strings.Repeat("a", 32), Schema: "codevium.commands/v1"}
	b, _ := source.Canonical(c)
	return b
}
func TestStrictEnvelopeAndPayload(t *testing.T) {
	valid := envelope()
	c, e := Parse(valid)
	if e != nil {
		t.Fatal(e)
	}
	var value map[string]any
	if e = json.Unmarshal(valid, &value); e != nil {
		t.Fatal(e)
	}
	pretty, _ := json.MarshalIndent(value, "", " ")
	parsed, e := Parse(pretty)
	if e != nil {
		t.Fatal(e)
	}
	a, _ := source.Canonical(c)
	b, _ := source.Canonical(parsed)
	if !bytes.Equal(a, b) {
		t.Fatal("harmless whitespace/order changed command digest")
	}
	for _, bad := range [][]byte{
		bytes.Replace(valid, []byte(`"action":"discover"`), []byte(`"action":"discover","action":"inspect"`), 1),
		bytes.Replace(valid, []byte(`"action"`), []byte(`"Action"`), 1),
		bytes.Replace(valid, []byte(`"payload":{}`), []byte(`"payload":{"nested":{"x":1,"x":2}}`), 1),
		bytes.Replace(valid, []byte(`"expires_unix":123`), []byte(`"expires_unix":1.23e2`), 1),
		bytes.Replace(valid, []byte(`"worker_epoch":0`), []byte(`"worker_epoch":null`), 1),
		bytes.Replace(valid, []byte(`"task_id":null,`), []byte{}, 1), append(append([]byte{}, valid...), []byte(` {}`)...), {0xff},
	} {
		if _, e = Parse(bad); e == nil {
			t.Fatalf("invalid envelope accepted: %q", bad)
		}
	}
	c.Payload = []byte(`{"Unknown":1}`)
	if _, e = Payload[struct{}](c); e == nil {
		t.Fatal("unknown payload field")
	}
	c.Payload = []byte(`{"budget":1,"Deadline":2}`)
	if _, e = Payload[struct {
		Budget   int `json:"budget"`
		Deadline int `json:"deadline"`
	}](c); e == nil {
		t.Fatal("case alias")
	}
}
func FuzzCommandEnvelope(f *testing.F) {
	f.Add(envelope())
	f.Add([]byte(`{"schema":"codevium.commands/v1","payload":{"x":1,"x":2}}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		command, e := Parse(b)
		if e != nil {
			return
		}
		canonical, e := source.Canonical(command)
		if e != nil {
			t.Fatal(e)
		}
		again, e := Parse(canonical)
		if e != nil {
			t.Fatal(e)
		}
		next, _ := source.Canonical(again)
		if !bytes.Equal(canonical, next) {
			t.Fatal("ambiguous command representation")
		}
	})
}
