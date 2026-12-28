// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

const firstNewWrite = 30

// Repeat the 32-byte request key to make a distinct 8 KiB payload.
func scheduledBody(n int) []byte {
	return bytes.Repeat([]byte(turnID(100000+500*n)), 256)
}

// All restored blobs have already passed the independent ID and length
// checks. Check membership per key before comparing the aggregate charge.
func (c snapshotCut) contentTrace(base int64) (string, bool) {
	var trace strings.Builder
	expected := base
	for n := firstNewWrite; n < arrivalCount/500; n++ {
		body := scheduledBody(n)
		found := c.blobs[oracleBlobID(body)]
		if found != (c.replies[turnID(100000+500*n)] != nil) {
			return "", false
		}
		if found {
			trace.WriteByte('1')
			expected += int64(len(body))
		} else {
			trace.WriteByte('0')
		}
	}
	return trace.String(), c.used == expected
}

func verifySnapshotContent(t *testing.T, c snapshotCut, base, live int64, client *http.Client, first, replacement string, target contentTarget) {
	t.Helper()
	trace, ok := c.contentTrace(base)
	if !ok || !strings.Contains(trace, "1") || !strings.Contains(trace, "0") {
		t.Fatal("restored content, receipt or charge mismatch", c.used-base)
	}
	var expected int64
	for n := firstNewWrite; n < arrivalCount/500; n++ {
		target.body = scheduledBody(n)
		target.id = oracleBlobID(target.body)
		expected += int64(len(target.body))
		for _, endpoint := range []string{first, replacement} {
			// Index 4 selects the content read route.
			if target.request(client, endpoint, 4) != "content" {
				t.Fatalf("live content mismatch for write %d", n)
			}
		}
	}
	if live-base != expected {
		t.Fatal("live project charge mismatch", live-base, expected)
	}
	t.Logf("restored new blobs by key %s, charged bytes %d, both APIs verified %d new blobs, live charged bytes %d", trace, c.used-base, len(trace), live-base)
}

func TestSnapshotContentAccounting(t *testing.T) {
	ids := map[string]bool{}
	for n := firstNewWrite; n < arrivalCount/500; n++ {
		body := scheduledBody(n)
		id := oracleBlobID(body)
		if len(body) != 8192 || ids[id] {
			t.Fatal("wrong size or reused payload", n)
		}
		ids[id] = true
	}
	if len(ids) != 90 {
		t.Fatal("unexpected payload count")
	}
	id := oracleBlobID(scheduledBody(30))
	c := snapshotCut{used: 8199, blobs: map[string]bool{id: true}, replies: map[string][]byte{turnID(115000): []byte("ack")}}
	if trace, ok := c.contentTrace(7); !ok || trace != "1"+strings.Repeat("0", 89) {
		t.Fatal("valid cut rejected")
	}
	c.used++
	if _, ok := c.contentTrace(7); ok {
		t.Fatal("wrong charge accepted")
	}
	c.used--
	delete(c.blobs, id)
	c.blobs[oracleBlobID(scheduledBody(31))] = true
	if _, ok := c.contentTrace(7); ok {
		t.Fatal("substituted blob accepted")
	}
}
