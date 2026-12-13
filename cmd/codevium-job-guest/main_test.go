// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"testing"
)

func TestWorkerGuestEntryRequiresExplicitInstalledProfile(t *testing.T) {
	for _, args := range [][]string{nil, {"--unknown"}, {"extra"}} {
		var out bytes.Buffer
		if e := run(args, bytes.NewReader(nil), &out); e == nil || out.Len() != 0 {
			t.Fatal("unconfigured guest entry active", args, e)
		}
	}
}
