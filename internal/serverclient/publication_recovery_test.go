// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestRecoverPublicationIDBindsOriginalObjects(t *testing.T) {
	base := strings.Repeat("a", 64)
	dependencies := source.Dependencies{Reads: []source.Read{}, Revisions: []string{}, Writes: []string{"main.go"}}
	raw, _ := source.Canonical(dependencies)
	payload := PublicationPayload{ChangeID: strings.Repeat("b", 32), DependenciesBlob: source.ID("blob", raw), ManifestBlob: strings.Repeat("c", 64), ParentID: &base, TreeID: strings.Repeat("d", 64), Intent: "Set service value"}
	revision, _ := source.ObjectID("revision", source.Revision{ChangeID: payload.ChangeID, Dependencies: dependencies, ParentID: &base, TreeID: payload.TreeID})
	data := map[string]string{"change_id": payload.ChangeID, "revision_id": revision, "tree_id": payload.TreeID}
	body, _ := json.Marshal(data)
	response := wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: strings.Repeat("e", 32), Incarnation: strings.Repeat("f", 64), Versions: wire.Versions{Objective: 1, Task: 2}, Data: body}
	got, err := RecoverPublicationID(payload, raw, response)
	if err != nil || got != revision {
		t.Fatal(got, err)
	}
	for _, test := range []string{"revision", "tree", "change", "deps", "null", "parent", "category", "reason", "request", "incarnation", "version", "intent", "extra"} {
		t.Run(test, func(t *testing.T) {
			p, r, d := payload, response, append([]byte{}, raw...)
			fields := map[string]string{"change_id": payload.ChangeID, "revision_id": revision, "tree_id": payload.TreeID}
			switch test {
			case "revision":
				fields["revision_id"] = strings.Repeat("0", 64)
			case "tree":
				fields["tree_id"] = strings.Repeat("0", 64)
			case "change":
				fields["change_id"] = strings.Repeat("0", 32)
			case "deps":
				d = []byte("{}")
			case "null":
				d = []byte("{\"reads\":null,\"revisions\":[],\"writes\":[\"main.go\"]}")
				p.DependenciesBlob = source.ID("blob", d)
			case "parent":
				p.ParentID = nil
			case "category":
				r.Category = "rejected"
			case "reason":
				v := "failure"
				r.Reason = &v
			case "request":
				r.RequestID = "bad"
			case "incarnation":
				r.Incarnation = "bad"
			case "version":
				r.Versions.Task = 0
			case "intent":
				p.Intent = ""
			case "extra":
				fields["other"] = "unexpected"
			}
			r.Data, _ = json.Marshal(fields)
			if got, err := RecoverPublicationID(p, d, r); err == nil || got != "" {
				t.Fatal("unverified recovery", got, err)
			}
		})
	}
}
