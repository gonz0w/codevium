// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
)

func quotaPilot(t *testing.T) (func(bool, bool, bool, bool) (source.Tree, map[string][]byte), []validation.HTTPCheck) {
	t.Helper()
	repo := filepath.Join(filepath.Dir(filepath.Dir(os.Getenv("CODEVIUM_TEST_SERVER_BINARY"))), "examples", "quota-pilot")
	base, blobs, err := source.Snapshot(repo)
	if err != nil {
		t.Fatal("separate Go repository snapshot unavailable", err)
	}
	return func(policy, cache, _, repair bool) (source.Tree, map[string][]byte) {
		tree, contents := slices.Clone(base), maps.Clone(blobs)
		for i, entry := range tree {
			if entry.Blob == nil {
				continue
			}
			var next string
			switch {
			case entry.Path == "policy.go" && policy:
				original := string(contents[*entry.Blob])
				if strings.Count(original, "const bulkLimit = 10") != 1 {
					t.Fatal("unexpected original quota policy")
				}
				next = strings.Replace(original, "const bulkLimit = 10", "const bulkLimit = 2", 1)
			case entry.Path == "cache.go" && cache:
				key := "account"
				if repair {
					key = "account + \"/\" + tier"
				}
				next = `// SPDX-License-Identifier: BSD-3-Clause
package main

import "sync"

var memo sync.Map

func quota(account, tier string) int {
	key := ` + key + `
	if cached, ok := memo.Load(key); ok {
		return cached.(int)
	}
	actual, _ := memo.LoadOrStore(key, policy(tier))
	return actual.(int)
}
`
			default:
				continue
			}
			b := []byte(next)
			id := source.ID("blob", b)
			contents[id], tree[i].Blob = b, &id
		}
		return tree, contents
	}, []validation.HTTPCheck{
		{ID: "STANDARD", Method: "GET", Path: "/quota?account=alice&tier=standard", Status: 200, Body: "10\n"},
		{ID: "BULK-AFTER-STANDARD", Method: "GET", Path: "/quota?account=alice&tier=bulk", Status: 200, Body: "2\n"},
		{ID: "STANDARD-AFTER-BULK", Method: "GET", Path: "/quota?account=alice&tier=standard", Status: 200, Body: "10\n"},
		{ID: "INVALID-TIER", Method: "GET", Path: "/quota?account=alice&tier=invalid", Status: 400, Body: "invalid account or tier\n"},
	}
}
