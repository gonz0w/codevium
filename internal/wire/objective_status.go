// SPDX-License-Identifier: BSD-3-Clause
package wire

import (
	"errors"
	"github.com/gonz0w/codevium/internal/source"
)

// ObjectiveStatus is a current authorized summary of one objective.
type ObjectiveStatus struct {
	Objective        string  `json:"objective"`
	State            string  `json:"state"`
	Version          int64   `json:"version"`
	AcceptedRevision *string `json:"accepted_revision"`
}

// Check binds the summary to its selected objective and response version.
func (s ObjectiveStatus) Check(objective string, version int64) error {
	if !source.ValidID(objective, 32) || s.Objective != objective || s.Version < 1 || s.Version != version {
		return errors.New("objective status scope or version differs")
	}
	if s.State != "ready" && s.State != "running" && s.State != "validating" && s.State != "complete" {
		return errors.New("unsupported objective status")
	}
	if s.AcceptedRevision != nil && !source.ValidID(*s.AcceptedRevision, 64) ||
		s.State == "validating" && s.AcceptedRevision != nil ||
		s.State == "complete" && s.AcceptedRevision == nil {
		return errors.New("objective status has an invalid accepted revision")
	}
	return nil
}
