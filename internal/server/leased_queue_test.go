// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"container/heap"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Only the head of each idle owner can compete for a slot. On completion
// the next head competes by its original arrival, not by the time its
// predecessor released the owner. A long queue of newer work must not
// repeatedly overtake a late upload pair, proposal or renewal.
type leaseLane struct {
	id      int
	pending []scheduledCall
}

type leaseQueue []leaseLane

func (q leaseQueue) Len() int           { return len(q) }
func (q leaseQueue) Less(i, j int) bool { return q[i].pending[0].index < q[j].pending[0].index }
func (q leaseQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *leaseQueue) Push(lane any)     { *q = append(*q, lane.(leaseLane)) }
func (q *leaseQueue) Pop() any {
	n := len(*q) - 1
	lane := (*q)[n]
	(*q)[n] = leaseLane{}
	*q = (*q)[:n]
	return lane
}

// One coordinator per independent process. A sleeping coordinator must
// wake on completion because it can make an earlier arrival eligible.
func dispatchLeased(start time.Time, plans map[int][]scheduledCall, width int, call func(int, scheduledCall) int) []agentObservation {
	q := make(leaseQueue, 0, len(plans))
	total := 0
	for id, plan := range plans {
		if len(plan) > 0 {
			q = append(q, leaseLane{id, plan})
			total += len(plan)
		}
	}
	heap.Init(&q)
	type completion struct {
		lane        leaseLane
		observation agentObservation
	}
	done := make(chan completion, width)
	jobs := make(chan leaseLane)
	var workers sync.WaitGroup
	for range width {
		workers.Go(func() {
			for lane := range jobs {
				item := lane.pending[0]
				at := start.Add(leasedOffset(item.index))
				lag := time.Since(at)
				code := call(lane.id, item)
				sample := agentObservation{item.index, code, time.Since(at), lag}
				lane.pending = lane.pending[1:]
				done <- completion{lane, sample}
			}
		})
	}
	out := make([]agentObservation, 0, total)
	active := 0
	finish := func(c completion) {
		active--
		out = append(out, c.observation)
		if len(c.lane.pending) > 0 {
			heap.Push(&q, c.lane)
		}
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for len(out) < total {
		if active == width || len(q) == 0 {
			finish(<-done)
			continue
		}
		// Drain completed calls before choosing between ready owners.
		select {
		case c := <-done:
			finish(c)
			continue
		default:
		}
		at := start.Add(leasedOffset(q[0].pending[0].index))
		if wait := time.Until(at); wait > 0 {
			timer.Reset(wait)
			select {
			case c := <-done:
				finish(c)
			case <-timer.C:
			}
			continue
		}
		jobs <- heap.Pop(&q).(leaseLane)
		active++
	}
	close(jobs)
	workers.Wait()
	return out
}

func TestLateOwnerKeepsScheduledOrder(t *testing.T) {
	plans := map[int][]scheduledCall{0: {{index: 0}, {index: 1}, {index: 4}}, 1: {{index: 2}, {index: 3}}}
	out := dispatchLeased(time.Now().Add(-time.Second), plans, 1, func(id int, item scheduledCall) int { return 200 + id })
	if len(out) != 5 {
		t.Fatal("missing calls")
	}
	for i, r := range out {
		if r.Index != i || r.Code != []int{200, 200, 201, 201, 200}[i] || r.Lag < time.Second-leasedOffset(i) || r.Duration < r.Lag {
			t.Fatal("lost arrival or lane order", r)
		}
	}
}

func TestLeasedOwnerExclusion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// With three eligible owners and two slots, two different owners can
		// progress even when one has multiple overdue calls.
		started := make(chan int, 4)
		release := make(chan struct{})
		finished := make(chan []agentObservation, 1)
		go func() {
			finished <- dispatchLeased(time.Now().Add(-time.Second), map[int][]scheduledCall{
				0: {{index: 0}, {index: 1}}, 1: {{index: 2}}, 2: {{index: 3}},
			}, 2, func(id int, _ scheduledCall) int {
				started <- id
				<-release
				return 200
			})
		}()
		a, b := <-started, <-started
		close(release)
		if out := <-finished; len(out) != 4 || a == b || a+b != 1 {
			t.Fatal("dispatch width or owner overlap", a, b, len(out))
		}
	})
}

func TestCompletionWakesSleepingDispatcher(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		out := dispatchLeased(start, map[int][]scheduledCall{
			0: {{index: 0}, {index: 1}}, 1: {{index: 500}},
		}, 2, func(id int, c scheduledCall) int {
			if c.index == 0 {
				time.Sleep(5 * time.Millisecond)
			}
			return 200
		})
		// Index 1 was scheduled for 2 ms and became eligible at 5 ms.
		// It must not wait for the other owner's 1 s deadline.
		if len(out) != 3 || out[1].Index != 1 || out[1].Lag != 3*time.Millisecond || out[2].Lag != 0 || time.Since(start) != time.Second {
			t.Fatal("early arrival or delayed wake", out, time.Since(start))
		}
	})
}
