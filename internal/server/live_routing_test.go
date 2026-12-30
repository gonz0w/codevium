// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"syscall"
	"testing"
	"time"
)

// Only connection loss can trigger a fixture handoff. HTTP status errors,
// authentication failures and timeouts keep their original failure.
func connectionLost(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

type laneHandoff struct {
	failedAt time.Duration
	arrival  int
	resumed  int
}

// Swap the first two operations per thousand in this fixture only. Both
// arrivals target project A. Keep the same keys, arrival times and mix,
// but give the second API a fresh PUT on the odd lane every thousand.
func liveOperation(i int) int {
	if i%1000 < 2 {
		return i ^ 1
	}
	return i
}

func TestLiveWriteSchedule(t *testing.T) {
	var writes [2]int
	for i := range arrivalCount {
		op := liveOperation(i)
		if liveOperation(op) != i || op/4 != i/4 {
			t.Fatal("changed operation inventory or project", i, op)
		}
		if op%500 == 0 {
			if (i/2)%2 != 0 || i%1000 != 1 && i%1000 != 500 {
				t.Fatal("unexpected write arrival", i)
			}
			writes[i%2]++
		}
	}
	if writes != [2]int{60, 60} {
		t.Fatal("unbalanced write lanes", writes)
	}
}

// A lane gets one handoff. Never resend a fresh write. A failed second
// call stays failed.
func (h *laneHandoff) send(start time.Time, i int, first, second, replacement string, call func(string) string) string {
	if i%2 == 0 {
		return call(first)
	}
	if h.failedAt != 0 {
		if replacement != "" {
			if h.resumed == 0 {
				h.resumed = i
			}
			return call(replacement)
		}
		return call(first)
	}
	outcome := call(second)
	if outcome != "connection-loss" || liveOperation(i)%500 == 0 {
		return outcome
	}
	h.failedAt = time.Since(start)
	h.arrival = i
	return call(first)
}

func TestLiveRouting(t *testing.T) {
	for _, err := range []error{context.DeadlineExceeded, context.Canceled, errors.New("certificate rejected"), errors.New("EOF")} {
		if connectionLost(err) {
			t.Fatal("non-connection failure accepted", err)
		}
	}
	for _, err := range []error{syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE, io.EOF, io.ErrUnexpectedEOF} {
		if !connectionLost(&url.Error{Op: "Get", Err: err}) {
			t.Fatal("wrapped transport failure missed", err)
		}
	}
	start := time.Now().Add(-time.Second)
	for _, failure := range []string{"read/403", "read/503", "replay/409", "invalid-receipt", "transport", "connection-loss"} {
		var h laneHandoff
		calls := 0
		i := 3
		if failure == "connection-loss" {
			i = 1
		}
		got := h.send(start, i, "A", "B", "", func(string) string { calls++; return failure })
		if calls != 1 || got != failure || h.failedAt != 0 {
			t.Fatal("unexpected retry", failure)
		}
	}
	var h laneHandoff
	var path string
	call := func(address string) string { path += address; return "connection-loss" }
	if h.send(start, 3, "A", "B", "", call) != "connection-loss" || path != "BA" || h.arrival != 3 {
		t.Fatal("survivor failure masked", path)
	}
	h.send(start, 35, "A", "B", "", call)
	h.send(start, 67, "A", "B", "C", call)
	if path != "BAAC" || h.resumed != 67 {
		t.Fatal("repeated retry or premature replacement", path)
	}
}

func verifyHandoffs(t *testing.T, lanes []laneHandoff, attempts []int, killed, recovered time.Duration) {
	t.Helper()
	var trace string
	total := 0
	for lane, h := range lanes {
		expected := (arrivalCount-1-lane)/len(lanes) + 1 + lane%2
		if attempts[lane] != expected {
			t.Fatal("unexpected scheduled call count", lane, attempts[lane], expected)
		}
		total += attempts[lane]
		if lane%2 == 0 {
			if h != (laneHandoff{}) {
				t.Fatal("survivor lane changed route", lane)
			}
			continue
		}
		if h.failedAt < killed || h.failedAt > recovered || h.arrival < 45000 || h.arrival%32 != lane || h.resumed%32 != lane || h.resumed <= h.arrival || h.resumed >= arrivalCount {
			t.Fatal("invalid lane handoff", lane, h, killed, recovered)
		}
		trace += fmt.Sprintf(" %d/%d", h.arrival, h.resumed)
	}
	t.Logf("scheduled calls %d, retry/rejoin arrivals by odd lane:%s", total, trace)
}

// Summarize after drain so logging cannot delay dispatch. Keep admission
// based on the full scheduled latency, including queue time and any retry.
func logSteadyTiming(t *testing.T, results []arrivalResult) {
	t.Helper()
	for _, base := range []int{0, 45000} {
		for first := base; first < base+15000; first += 2500 {
			var late, waiting int
			var maxLag, maxService time.Duration
			for _, row := range results[first : first+2500] {
				maxLag = max(maxLag, row.lag)
				maxService = max(maxService, row.latency-row.lag)
				if row.latency > 250*time.Millisecond {
					late++
				}
				if row.lag > 250*time.Millisecond {
					waiting++
				}
			}
			t.Logf("steady 5s at %s: over 250ms total %d, already late at dispatch %d, max lag %s, max call time %s", scheduledOffset(first), late, waiting, maxLag, maxService)
		}
	}
}
