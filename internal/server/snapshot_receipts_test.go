// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type snapshotCut struct {
	before, after time.Duration
	total         int
	replies       map[string][]byte
	blobs         map[string]bool
	used          int64
}

// Inspect the inactive restore directly. The live sender lanes still own
// their acknowledgment slots, so collect by independently enumerated key.
func restoredWrites(t *testing.T, ctx context.Context, tx pgx.Tx, actor, project string) map[string][]byte {
	t.Helper()
	keys := make([]string, arrivalCount/500)
	for n := range keys {
		keys[n] = turnID(100000 + 500*n)
	}
	rows, err := tx.Query(ctx, `SELECT request_id, action, status, response
 FROM codevium.requests WHERE principal_id=$1 AND project_id=$2 AND request_id=ANY($3::text[])`, actor, project, keys)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	replies := make(map[string][]byte)
	for rows.Next() {
		var key, action string
		var status int
		var raw []byte
		if err := rows.Scan(&key, &action, &status, &raw); err != nil || action != "content:write" || status != 200 || len(raw) == 0 || replies[key] != nil {
			t.Fatal("invalid restored write receipt", err)
		}
		replies[key] = raw
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return replies
}

// Times share the load generator's monotonic clock. A call spanning either
// edge can commit on either side of the cut, even if its reply arrived late.
func (c snapshotCut) matches(sent, done time.Duration, ack, reply []byte) bool {
	if sent < 0 || done < sent || c.after < c.before || len(ack) == 0 {
		return false
	}
	if reply == nil {
		return done >= c.before
	}
	return sent <= c.after && bytes.Equal(ack, reply)
}

func verifySnapshotCut(t *testing.T, c snapshotCut, results []arrivalResult, acks []writeAck) {
	t.Helper()
	// Two seeds and both client-loss probes precede the snapshot.
	if len(acks) != arrivalCount/500 || c.total != len(c.replies)+4 {
		t.Fatal("unexpected snapshot receipt inventory", c.total, len(c.replies))
	}
	var trace strings.Builder
	var earlier, later int
	for n, ack := range acks {
		i := liveOperation(n * 500) // the adjacent swap is its own inverse
		r := results[i]
		sent, done := scheduledOffset(i)+r.lag, scheduledOffset(i)+r.latency
		reply := c.replies[turnID(100000+500*n)]
		if r.outcome != "write" || !c.matches(sent, done, ack.body, reply) {
			t.Fatalf("restored receipt mismatch at arrival %d", i)
		}
		if done < c.before {
			earlier++
		}
		if sent > c.after {
			later++
		}
		fmt.Fprintf(&trace, " %d/%d/%t", sent, done, reply != nil)
	}
	if earlier == 0 || later == 0 {
		t.Fatal("snapshot did not divide live writes")
	}
	t.Logf("snapshot bracket ns %d/%d, dispatch/completion/restored by key:%s", c.before, c.after, trace.String())
}

func TestSnapshotReceiptBoundary(t *testing.T) {
	c := snapshotCut{before: 10, after: 20}
	ack := []byte("reply")
	for _, tc := range []struct {
		sent, done time.Duration
		reply      []byte
		want       bool
	}{
		{1, 9, ack, true}, {1, 9, nil, false}, {1, 9, []byte("other"), false},
		{1, 10, nil, true}, {1, 25, ack, true}, {1, 25, nil, true},
		{12, 18, []byte("other"), false}, {20, 21, ack, true},
		{21, 22, nil, true}, {21, 22, ack, false}, {22, 21, nil, false},
	} {
		if c.matches(tc.sent, tc.done, ack, tc.reply) != tc.want {
			t.Errorf("unexpected snapshot result for %+v", tc)
		}
	}
}
