// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// Reconstruct waits from the original monotonic timestamps, off the hot
// path. A lane can enter the dispatcher only after its previous call ends.
// Ready wait includes scheduler delay. Service includes local validation.
type leasedTiming struct {
	owner, ready, service time.Duration
}

func splitLeasedTiming(at, previous time.Duration, r agentObservation) (leasedTiming, bool) {
	owner := max(0, previous-at)
	return leasedTiming{owner, r.Lag - owner, r.Duration - r.Lag}, owner <= r.Lag && r.Lag <= r.Duration
}

type timingBucket struct {
	n                     int
	owner, ready, service time.Duration
}

func (b *timingBucket) add(x leasedTiming) {
	b.n++
	b.owner += x.owner
	b.ready += x.ready
	b.service += x.service
}

func logLeasedPressure(t *testing.T, results []agentObservation) {
	t.Helper()
	var finish [loadIdentities]time.Duration
	var byProcess [agentProcesses]timingBucket
	var byRoute [len(routeNames)]timingBucket
	var all [len(routeNames)][]time.Duration
	var peak leasedTiming
	start := 0
	leasedSchedule(len(results), func(id int, c scheduledCall) {
		at := leasedOffset(c.index)
		r := results[c.index]
		timing, ok := splitLeasedTiming(at, finish[id], r)
		if !ok {
			t.Fatal("overlapping or inconsistent leased calls", id, c.index)
		}
		finish[id] = at + r.Duration
		peak.owner = max(peak.owner, timing.owner)
		peak.ready = max(peak.ready, timing.ready)
		byProcess[id%agentProcesses].add(timing)
		byRoute[c.kind].add(timing)
		all[c.kind] = append(all[c.kind], timing.service)
		if leasedOffset(c.index+1)-leasedOffset(start) < 30*time.Second {
			return
		}
		var processes [agentProcesses]string
		for i, b := range byProcess {
			processes[i] = fmt.Sprintf("%d/%d/%d/%d", b.n, b.owner.Milliseconds(), b.ready.Milliseconds(), b.service.Milliseconds())
		}
		var routes [len(routeNames)]int64
		for i, b := range byRoute {
			routes[i] = b.service.Milliseconds()
		}
		t.Logf("pressure at %s max owner %s ready %s process calls/owner/ready/active ms %v route active ms %v", leasedOffset(start), peak.owner, peak.ready, processes, routes)
		start = c.index + 1
		peak = leasedTiming{}
		clear(byProcess[:])
		clear(byRoute[:])
	})
	for i, d := range all {
		slices.Sort(d)
		var total time.Duration
		for _, x := range d {
			total += x
		}
		t.Logf("active route %s calls %d total %s p95 %s p99 %s max %s", routeNames[i], len(d), total, d[(len(d)*95-1)/100], d[(len(d)*99-1)/100], d[len(d)-1])
	}
}

func TestLeasedTimingAttribution(t *testing.T) {
	for _, test := range []struct {
		last time.Duration
		want leasedTiming
		ok   bool
	}{
		{5, leasedTiming{0, 7, 4}, true},
		{13, leasedTiming{3, 4, 4}, true},
		{17, leasedTiming{7, 0, 4}, true},
		{18, leasedTiming{8, -1, 4}, false},
	} {
		got, ok := splitLeasedTiming(10, test.last, agentObservation{Lag: 7, Duration: 11})
		if ok != test.ok || got != test.want {
			t.Fatal(got, ok)
		}
	}
}
