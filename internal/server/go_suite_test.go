// SPDX-License-Identifier: BSD-3-Clause
package server

import "testing"

func TestGoSuiteSelection(t *testing.T) {
	p := governingSelection{Members: []string{"a"}}
	if !p.matchesRoots(true, 1) || p.matchesRoots(false, 1) || p.matchesRoots(true, 2) || p.matchesRoots(true, 0) {
		t.Fatal("incorrect root count")
	}
	p.RepairConflict = true
	if p.matchesRoots(true, 1) {
		t.Fatal("repair admitted")
	}
	p.RepairConflict = false
	p.Members = append(p.Members, "b")
	if p.matchesRoots(true, 1) || !p.matchesRoots(false, 2) {
		t.Fatal("incorrect member count")
	}
}
