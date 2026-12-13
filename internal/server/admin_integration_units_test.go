// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"encoding/binary"
	"errors"
	"os/exec"
	"sync/atomic"
	"testing"
)

func TestPrincipalRotationCommitTarget(t *testing.T) {
	marker := "UPDATE codevium.security_operations SET state='complete'"
	var armed atomic.Bool
	armed.Store(true)
	target := contractCommitTarget{}
	if contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) || !armed.Load() {
		t.Fatal("TLS authentication consumed activation fault")
	}
	contractCommitFault(adminProtocolParse("activation", marker), marker, &target, &armed)
	if contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) || !armed.Load() {
		t.Fatal("Parse alone consumed fault")
	}
	contractCommitFault(adminProtocolBind("", "activation"), marker, &target, &armed)
	contractCommitFault(adminProtocolExecute(""), marker, &target, &armed)
	if !contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) || armed.Load() || target.seen {
		t.Fatal("exact activation COMMIT not selected once")
	}
	if contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) {
		t.Fatal("fault repeated")
	}
	armed.Store(true)
	contractCommitFault(adminProtocolBind("", "activation"), marker, &target, &armed)
	contractCommitFault(adminProtocolExecute(""), marker, &target, &armed)
	contractCommitFault(adminProtocolQuery("rollback"), marker, &target, &armed)
	if contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) || !armed.Load() {
		t.Fatal("rolled-back marker leaked into another transaction")
	}
	if !contractCommitFault(adminProtocolQuery("commit"), "", &target, &armed) {
		t.Fatal("original unfiltered bridge behavior changed")
	}
}

func TestPrincipalRotationReapsExactlyOnceBeforeReplacement(t *testing.T) {
	for _, which := range []string{"exited", "killed", "unconfirmed", "wait-error"} {
		t.Run(which, func(t *testing.T) {
			calls := 0
			waitErr := error(nil)
			if which == "killed" {
				waitErr = &exec.ExitError{}
			}
			if which == "wait-error" {
				waitErr = errors.New("inert wait failure")
			}
			r := &principalAdminReaper{wait: func() error { calls++; return waitErr }, exited: func() bool { return which != "unconfirmed" }}
			first := r.reap()
			second := r.reap()
			if calls != 1 || first != second {
				t.Fatal("early retirement and final cleanup did not share one reaping result", calls)
			}
			if which == "exited" || which == "killed" {
				if first != nil {
					t.Fatal("confirmed exit rejected")
				}
			} else if first == nil {
				t.Fatal("unconfirmed or failed wait accepted")
			}
		})
	}
}

// Valid frontend frame bodies follow PostgreSQL18 Parse/Bind/Execute formats.
// These helpers produce public inert bytes only, never a network connection.
func adminProtocolFrame(kind byte, body []byte) []byte {
	frame := make([]byte, 5, len(body)+5)
	frame[0] = kind
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(body)+4))
	return append(frame, body...)
}
func adminProtocolParse(name, sql string) []byte {
	return adminProtocolFrame('P', append([]byte(name+"\x00"+sql+"\x00"), 0, 0))
}
func adminProtocolBind(portal, statement string) []byte {
	return adminProtocolFrame('B', append([]byte(portal+"\x00"+statement+"\x00"), 0, 0, 0, 0, 0, 0))
}
func adminProtocolExecute(portal string) []byte {
	return adminProtocolFrame('E', append([]byte(portal+"\x00"), 0, 0, 0, 0))
}
func adminProtocolQuery(sql string) []byte { return adminProtocolFrame('Q', []byte(sql+"\x00")) }
func TestPrincipalRotationCommitTargetCachedBind(t *testing.T) {
	marker := "UPDATE codevium.security_operations SET state='complete'"
	var armed atomic.Bool
	target := contractCommitTarget{}
	// First activation completes unarmed and prepares the named statement.
	for _, frame := range [][]byte{adminProtocolQuery("begin"), adminProtocolParse("stmtcache_activation", marker), adminProtocolBind("", "stmtcache_activation"), adminProtocolExecute(""), adminProtocolQuery("commit")} {
		if contractCommitFault(frame, marker, &target, &armed) {
			t.Fatal("unarmed first operation selected fault")
		}
	}
	armed.Store(true)
	if contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) || !armed.Load() {
		t.Fatal("unrelated authentication COMMIT consumed fault")
	}
	// pgx cache_statement sends no Parse for the same SQL on this connection.
	for _, frame := range [][]byte{adminProtocolQuery("begin"), adminProtocolBind("", "stmtcache_activation"), adminProtocolExecute("")} {
		if contractCommitFault(frame, marker, &target, &armed) {
			t.Fatal("statement consumed fault before COMMIT")
		}
	}
	if !contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) {
		t.Fatal("cached Bind activation COMMIT was not selected")
	}
	if armed.Load() || target.seen {
		t.Fatal("cached activation did not consume/reset once")
	}
}

func adminProtocolClose(kind byte, name string) []byte {
	return adminProtocolFrame('C', append([]byte{kind}, []byte(name+"\x00")...))
}
func TestPrincipalRotationCommitTargetStatementLifetimes(t *testing.T) {
	marker := "UPDATE codevium.security_operations SET state='complete'"
	p := func(name, sql string) []byte { return adminProtocolParse(name, sql) }
	b := func(portal, statement string) []byte { return adminProtocolBind(portal, statement) }
	e := func(portal string) []byte { return adminProtocolExecute(portal) }
	for _, tc := range []struct {
		name   string
		frames [][]byte
	}{
		{"parse-only", [][]byte{p("target", marker)}},
		{"bind-only", [][]byte{p("target", marker), b("portal", "target")}},
		{"unknown-bind", [][]byte{b("portal", "unknown"), e("portal")}},
		{"close-statement", [][]byte{p("target", marker), b("portal", "target"), adminProtocolClose('S', "target"), e("portal"), b("", "target"), e("")}},
		{"close-portal", [][]byte{p("target", marker), b("portal", "target"), adminProtocolClose('P', "portal"), e("portal")}},
		{"named-reparse", [][]byte{p("target", marker), adminProtocolClose('S', "target"), p("target", "SELECT 1"), b("", "target"), e("")}},
		{"unnamed-reparse", [][]byte{p("", marker), p("", "SELECT 1"), b("", ""), e("")}},
		{"simple-query-clears-unnamed", [][]byte{p("", marker), b("", ""), adminProtocolQuery("SELECT 1"), e(""), b("", ""), e("")}},
		{"unnamed-portal-rebind", [][]byte{p("target", marker), p("other", "SELECT 1"), b("", "target"), b("", "other"), e("")}},
		{"rollback-clears-portals", [][]byte{p("target", marker), b("portal", "target"), e("portal"), adminProtocolQuery("rollback"), e("portal")}},
		{"marker-in-name-not-query", [][]byte{p(marker, "SELECT 1"), b("", marker), e("")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := contractCommitTarget{}
			var armed atomic.Bool
			armed.Store(true)
			for _, frame := range tc.frames {
				if contractCommitFault(frame, marker, &target, &armed) {
					t.Fatal("non-COMMIT consumed fault")
				}
			}
			if contractCommitFault(adminProtocolQuery("commit"), marker, &target, &armed) || !armed.Load() {
				t.Fatal("stale/unexecuted marker selected unrelated COMMIT")
			}
		})
	}
	// Named cache survives a rollback but remains local to the connection.
	first, second := contractCommitTarget{}, contractCommitTarget{}
	var armed atomic.Bool
	contractCommitFault(p("target", marker), marker, &first, &armed)
	contractCommitFault(adminProtocolQuery("rollback"), marker, &first, &armed)
	armed.Store(true)
	for _, frame := range [][]byte{b("", "target"), e("")} {
		contractCommitFault(frame, marker, &second, &armed)
	}
	if contractCommitFault(adminProtocolQuery("commit"), marker, &second, &armed) {
		t.Fatal("prepared identity crossed connections")
	}
	for _, frame := range [][]byte{b("", "target"), e("")} {
		contractCommitFault(frame, marker, &first, &armed)
	}
	if !contractCommitFault(adminProtocolQuery("commit"), marker, &first, &armed) {
		t.Fatal("rollback erased named cache identity")
	}
}
