// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

// Oracle is compiled with the verifier, outside candidate source and tests. It
// derives expectations from the exact governed variant, never service claims.
func Oracle(ctx context.Context, endpoint string, tree source.Tree) ([]string, error) {
	id, _ := source.ObjectID("tree", tree)
	expiry, ttl, status := 0, 0, false
	found := false
	for mask := 0; mask < 16; mask++ {
		candidate, _ := Variant(mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0)
		cid, _ := source.ObjectID("tree", candidate)
		if cid == id {
			expiry = 10
			if mask&1 != 0 {
				expiry = 5
			}
			if mask&2 != 0 {
				ttl = 8
			}
			status = mask&4 != 0
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("oracle tree not governed")
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	get := func(path string) (int, string, error) {
		request, err := http.NewRequestWithContext(ctx, "GET", endpoint+path, nil)
		if err != nil {
			return 0, "", err
		}
		response, err := client.Do(request)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		b, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if len(b) > 4096 {
			return 0, "", fmt.Errorf("oracle response limit")
		}
		return response.StatusCode, string(b), err
	}
	failures := map[string]bool{}
	for _, now := range []int{0, expiry - 1, expiry, expiry + 1, max(expiry, ttl) + 1} {
		code, body, err := get(fmt.Sprintf("/session?now=%d", now))
		if err != nil {
			return nil, err
		}
		want := 401
		if now < expiry {
			want = 200
		}
		if code != want || code == 200 && body != "valid" {
			failures["SESSION-BOUNDARY"] = true
			if now >= expiry && now < ttl {
				failures["SESSION-EXPIRED-CACHE-HIT"] = true
			}
		}
	}
	code, body, err := get("/status?label=" + url.QueryEscape(`<script>&"'`))
	if err != nil {
		return nil, err
	}
	want := fmt.Sprintf("<p>expires=%d cache=%d status=%t</p><p>&lt;script&gt;&amp;&#34;&#39;</p>", expiry, ttl, status)
	if code != 200 || body != want {
		failures["STATUS-ESCAPED-FACTUAL"] = true
	}
	out := []string{}
	for failure := range failures {
		out = append(out, failure)
	}
	slices.Sort(out)
	return out, nil
}
