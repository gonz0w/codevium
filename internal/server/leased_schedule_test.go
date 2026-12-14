// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

const agentProcesses = 8
const (
	opRenew = iota
	opCheckpoint
	opDiscover
	opInspect
	opHistory
	opReplay
	opUpload
	opPublish
	opStatus
)

var routeNames = [...]string{"heartbeat", "checkpoint", "discovery", "inspect", "history", "replay", "upload", "publication", "status"}

type scheduledCall struct{ index, kind, cycle int }

// Preserve exactly one renewal every 5 ms across both rates. Move the
// steady 6 ms arrival to 5 ms in each 10 ms group, leaving every other
// slot and all per-second counts intact.
func leasedOffset(index int) time.Duration {
	at := scheduledOffset(index)
	if at%(10*time.Millisecond) == 6*time.Millisecond && scheduledOffset(index+1)-at == 2*time.Millisecond {
		return at - time.Millisecond
	}
	return at
}

// Each five-millisecond bin gets one heartbeat, even during a burst. The other
// positions form 12-operation groups. Two distinct file PUTs and their
// publication run in order on one lane. Half of each mutation class is hot.
func leasedSchedule(total int, visit func(int, scheduledCall)) {
	rng := rand.New(rand.NewPCG(51, 18))
	agents := rng.Perm(loadIdentities)
	hot, cold := rng.Perm(100), rng.Perm(1900)
	mix := [...]int{opUpload, opInspect, opUpload, opHistory, opCheckpoint, opDiscover, opReplay, opInspect, opPublish, opStatus, opCheckpoint, opReplay}
	regular := 0
	for index := range total {
		at := leasedOffset(index)
		// The first arrival of each 5 ms bin repeats its phase every ten seconds.
		if index == 0 || at/(5*time.Millisecond) != leasedOffset(index-1)/(5*time.Millisecond) {
			id := agents[int(at/(5*time.Millisecond))%loadIdentities]
			visit(id, scheduledCall{index, opRenew, 0})
			continue
		}
		cycle, phase := regular/12, regular%12
		kind := mix[phase]
		id := agents[(cycle*7+phase)%loadIdentities]
		switch kind {
		case opUpload, opPublish:
			if cycle%2 == 0 {
				id = hot[(cycle/2)%100]
			} else {
				id = 100 + cold[(cycle/2)%1900]
			}
		case opCheckpoint:
			if phase == 4 {
				id = hot[(cycle+37)%100]
			} else {
				id = 100 + cold[(cycle+337)%1900]
			}
		}
		visit(id, scheduledCall{index, kind, cycle})
		regular++
	}
}

func TestLeasedSchedule(t *testing.T) {
	var count, hot [len(routeNames)]int
	var beats [loadIdentities]int
	var last [loadIdentities]time.Duration
	var puts [52500]int
	var second [len(routeNames)]int
	leasedSchedule(sustainedArrivals, func(id int, c scheduledCall) {
		at := leasedOffset(c.index)
		if c.kind == opRenew {
			if beats[id] > 0 && at-last[id] != 10*time.Second {
				t.Fatal("heartbeat phase drift")
			}
			last[id] = at
			beats[id]++
		}
		if c.kind == opUpload {
			puts[c.cycle]++
		}
		if c.kind == opPublish && puts[c.cycle] != 2 {
			t.Fatal("missing file uploads")
		}
		count[c.kind]++
		second[c.kind]++
		if id < 100 {
			hot[c.kind]++
		}
		if leasedOffset(c.index+1)%time.Second == 0 {
			if second[opRenew] != 200 {
				t.Fatal("heartbeat rate", at, second)
			}
			if sec := at / time.Second % 300; (sec < 30 || sec >= 60) && second != [9]int{200, 50, 25, 50, 25, 50, 50, 25, 25} {
				t.Fatal("steady mix", at, second)
			}
			second = [9]int{}
		}
	})
	if count != [9]int{360000, 105000, 52500, 105000, 52500, 105000, 105000, 52500, 52500} || slices.Min(beats[:]) != 180 {
		t.Fatal(count)
	}
	for _, k := range []int{opUpload, opCheckpoint, opPublish} {
		if hot[k]*2 != count[k] {
			t.Fatal("hot mix", k)
		}
	}
}

func fixtureID(kind string, body []byte) string {
	h := sha256.New()
	h.Write([]byte("codevium/" + kind + "/v1\x00"))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}
func fixtureJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func fixtureFile(path string, n int) []byte {
	body := "package main\n"
	switch {
	case path == "go.mod":
		body = "module example.org/leased\n\ngo 1.27.5\n"
	case path == "main.go":
		body = `package main
import ("fmt"; "net/http")
func main(){
 values:=[]int{value00(),value01(),value02(),value03(),value04(),value05(),value06(),value07()}
 for i,v:=range values {http.HandleFunc(fmt.Sprintf("/value/%d",i),func(w http.ResponseWriter,r *http.Request){fmt.Fprint(w,v)})}
 http.ListenAndServe(":8080",nil)
}
`
	case strings.HasPrefix(path, "value"):
		body += fmt.Sprintf("func %s() int {return %d}\n", path[:7], n)
	}
	body += "// " + path + " "
	return []byte(body + strings.Repeat("x", 8191-len(body)) + "\n")
}

type leaseHistory struct {
	tree      source.Tree
	tip       string
	entries   []historyEntry
	blobs     map[string][]byte
	trees     map[string][]byte
	revisions [][]byte
}

// The same repository template is independently installed per tenant.
// Ten source states recur across 100 causal, distinct immutable revisions.
func initialHistory() leaseHistory {
	h := leaseHistory{blobs: map[string][]byte{}, trees: map[string][]byte{}}
	paths := []string{"go.mod", "main.go"}
	for i := range 118 {
		paths = append(paths, fmt.Sprintf("pad%03d.go", i))
	}
	for i := range 8 {
		paths = append(paths, fmt.Sprintf("value%02d.go", i))
	}
	entry := func(path string, n int) source.Entry {
		body := fixtureFile(path, n)
		id := fixtureID("blob", body)
		h.blobs[id] = body
		return source.Entry{Path: path, Blob: &id, Kind: "file", Mode: 0644}
	}
	var parent *string
	for i := range 100 {
		before := h.tree
		if i == 0 {
			for k, path := range paths {
				h.tree = append(h.tree, entry(path, k))
			}
		} else {
			h.tree = slices.Clone(before)
			for k := 120; k < 122; k++ {
				h.tree[k] = entry(paths[k], k+i%10)
			}
		}
		raw := fixtureJSON(h.tree)
		tree := fixtureID("tree", raw)
		h.trees[tree] = raw
		deps, err := source.NewDependencies(before, h.tree, nil, nil)
		if err != nil {
			panic(err)
		}
		change := turnID(i + 1)
		body := fixtureJSON(source.Revision{ChangeID: change, Dependencies: deps, ParentID: parent, TreeID: tree})
		id := fixtureID("revision", body)
		h.revisions = append(h.revisions, body)
		h.entries = append(h.entries, historyEntry{change, parent, id, tree})
		parent = &id
		h.tip = id
	}
	slices.Reverse(h.entries)
	return h
}
