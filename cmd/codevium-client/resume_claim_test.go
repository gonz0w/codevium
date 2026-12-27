// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestSavedLocalClaimBindsTheOriginalTaskAndDeployment(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(state, "requests"), 0700); err != nil {
		t.Fatal(err)
	}
	w := localWork{Objective: strings.Repeat("a", 32), Baseline: strings.Repeat("b", 64), TaskA: strings.Repeat("c", 32), TaskB: strings.Repeat("d", 32)}
	s := localSession{state: state, incarnation: strings.Repeat("e", 64)}
	request := strings.Repeat("f", 32)
	original := wire.Command{Schema: "codevium.commands/v1", RequestID: request, Action: "claim", ObjectiveID: &w.Objective, TaskID: &w.TaskA, BaseRevision: &w.Baseline, Incarnation: &s.incarnation, ExpiresUnix: 123, ExpectedVersion: 1, Payload: json.RawMessage("{}")}
	path := filepath.Join(state, "requests", request+".json")
	write := func(c wire.Command) {
		t.Helper()
		raw, e := source.Canonical(c)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(original)
	got, e := savedLocalClaim(s, w, w.TaskA, request)
	if e != nil || got.RequestID != request || got.ExpiresUnix != 123 {
		t.Fatal(got, e)
	}
	for name, mutate := range map[string]func(*wire.Command){
		"other action":       func(c *wire.Command) { c.Action = "publish-revision" },
		"other request":      func(c *wire.Command) { c.RequestID = strings.Repeat("0", 32) },
		"other task":         func(c *wire.Command) { c.TaskID = &w.TaskB },
		"missing objective":  func(c *wire.Command) { c.ObjectiveID = nil },
		"other base":         func(c *wire.Command) { v := strings.Repeat("0", 64); c.BaseRevision = &v },
		"other deployment":   func(c *wire.Command) { v := strings.Repeat("0", 64); c.Incarnation = &v },
		"unexpected payload": func(c *wire.Command) { c.Payload = json.RawMessage(`{"extra":true}`) },
		"no version":         func(c *wire.Command) { c.ExpectedVersion = 0 },
		"negative epoch":     func(c *wire.Command) { c.WorkerEpoch = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			c := original
			mutate(&c)
			write(c)
			if _, err := savedLocalClaim(s, w, w.TaskA, request); err == nil {
				t.Fatal("unrelated saved command accepted")
			}
		})
	}
	write(original)
	body, _ := os.ReadFile(path)
	if e = os.WriteFile(path, append(body, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = savedLocalClaim(s, w, w.TaskA, request); e == nil {
		t.Fatal("noncanonical command accepted")
	}
	write(original)
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = savedLocalClaim(s, w, w.TaskA, request); e == nil {
		t.Fatal("public saved command accepted")
	}
	if _, e = savedLocalClaim(s, w, w.TaskA, "../claim"); e == nil {
		t.Fatal("invalid request path accepted")
	}
}
func TestResumeClaimFlagRejectsAmbiguousSelection(t *testing.T) {
	for _, args := range [][]string{
		{"local", "propose", "--agent", "agent-a", "--resume-claim", "../request"},
		{"local", "propose", "--agent", "agent-a", "--resume-claim="},
	} {
		if err := run(context.Background(), args, &bytes.Buffer{}, io.Discard); err == nil || !strings.Contains(err.Error(), "--resume-claim") {
			t.Fatal("invalid recovery options accepted", err)
		}
	}
}

func TestResumeCheckpointBindsProgressAndFence(t *testing.T) {
	c := wire.Command{Action: "checkpoint", ExpectedVersion: 2, WorkerEpoch: 1, Payload: json.RawMessage(`{"context":{"progress":"ready"}}`)}
	r := wire.Response{Data: json.RawMessage(`{"checkpoint":{"context":{"progress":"ready"},"role":"agent-a"}}`)}
	if !validOwnershipCommand(c) || !checkpointMatches(c, r) {
		t.Fatal("valid checkpoint rejected")
	}
	for _, body := range []string{`{}`, `{"context":{"progress":" "}}`, `{"context":{"progress":"ready","extra":true}}`, `{"context":{"progress":"` + strings.Repeat("x", 513) + `"}}`} {
		bad := c
		bad.Payload = json.RawMessage(body)
		if validOwnershipCommand(bad) {
			t.Error("accepted invalid saved progress")
		}
	}
	c.WorkerEpoch = 0
	if validOwnershipCommand(c) {
		t.Error("allowed checkpoint without ownership")
	}
	r.Data = json.RawMessage(`{"checkpoint":{"context":{"progress":"different"}}}`)
	if checkpointMatches(c, r) {
		t.Fatal("accepted unrelated checkpoint receipt")
	}
}
