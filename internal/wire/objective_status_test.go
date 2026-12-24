// SPDX-License-Identifier: BSD-3-Clause
package wire

import (
	"strings"
	"testing"
)

func TestObjectiveStatusBindsStateScopeAndVersion(t *testing.T) {
	id, rev := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, state := range []string{"ready", "running", "validating", "complete"} {
		s := ObjectiveStatus{Objective: id, State: state, Version: 3}
		if state == "complete" {
			s.AcceptedRevision = &rev
		}
		if s.Check(id, 3) != nil {
			t.Fatal(state)
		}
		if s.Check(strings.Repeat("c", 32), 3) == nil || s.Check(id, 4) == nil {
			t.Fatal("scope or version mismatch")
		}
	}
	for _, s := range []ObjectiveStatus{{Objective: id, State: "validating", Version: 2, AcceptedRevision: &rev}, {Objective: id, State: "complete", Version: 3}, {Objective: id, State: "invented", Version: 3}, {Objective: id, State: "ready", Version: 0}, {Objective: id, State: "running", Version: 3, AcceptedRevision: new(string)}} {
		if s.Check(id, s.Version) == nil {
			t.Fatal("invalid status accepted", s)
		}
	}
}
