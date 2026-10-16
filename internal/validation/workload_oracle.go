// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

func WorkloadOracle(ctx context.Context, endpoint string, tree source.Tree) ([]string, error) {
	id, err := source.ObjectID("tree", tree)
	if err != nil {
		return nil, err
	}
	var input *workloadInput
	for _, candidate := range workloadInputs() {
		if candidate.ID == id {
			input = &candidate
			break
		}
	}
	if input == nil {
		return nil, fmt.Errorf("workload oracle tree not governed")
	}
	legacy, _ := Variant(input.Mask&1 != 0, input.Mask&2 != 0, input.Mask&4 != 0, input.Repair)
	failures, err := Oracle(ctx, endpoint, legacy)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for i := 3; i < 8; i++ {
		req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/feature/%d", endpoint, i), nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(res.Body, 4097))
		closeErr := res.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(data) > 4096 {
			return nil, fmt.Errorf("workload oracle response limit")
		}
		if res.StatusCode != 200 || string(data) != fmt.Sprintf("%t", input.Mask&(1<<i) != 0) {
			failures = append(failures, fmt.Sprintf("WORKLOAD-FEATURE-%d", i))
		}
	}
	slices.Sort(failures)
	return failures, nil
}
