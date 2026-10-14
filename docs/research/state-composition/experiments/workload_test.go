// SPDX-License-Identifier: BSD-3-Clause
package statecontracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"
)

type workloadConfig struct {
	Schema        string  `json:"schema"`
	Seed          int     `json:"seed"`
	Concurrency   []int   `json:"concurrency"`
	FileBytes     []int   `json:"file_bytes"`
	Repetitions   int     `json:"repetitions"`
	P95Max        float64 `json:"p95_ms_max"`
	ThroughputMin float64 `json:"accepted_per_second_min"`
	AllocatedMax  uint64  `json:"allocated_bytes_max"`
	HeapMax       uint64  `json:"sampled_heap_bytes_max"`
	RetainedMax   int     `json:"retained_content_bytes_max"`
}

type workloadSample struct {
	Mode          string  `json:"mode"`
	Agents        int     `json:"agents"`
	FileBytes     int     `json:"file_bytes"`
	Repetition    int     `json:"repetition"`
	Accepted      int     `json:"accepted"`
	Conflicts     int     `json:"conflicts"`
	Repairs       int     `json:"repairs"`
	ElapsedMS     float64 `json:"elapsed_ms"`
	P95MS         float64 `json:"queue_inclusive_p95_ms"`
	RepairMS      float64 `json:"repair_ms"`
	Throughput    float64 `json:"accepted_per_second"`
	Allocated     uint64  `json:"allocated_bytes"`
	SampledHeap   uint64  `json:"sampled_heap_bytes"`
	Retained      int     `json:"retained_content_bytes"`
	GuardrailsMet bool    `json:"guardrails_met"`
}

func TestCompositionWorkloadMeasurements(t *testing.T) {
	data, err := os.ReadFile("workload.json")
	if err != nil {
		t.Fatal(err)
	}
	var config workloadConfig
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if config.Schema != "composition-workload/v1" || config.Seed != 17 || config.Repetitions != 3 ||
		!reflect.DeepEqual(config.Concurrency, []int{1, 2, 8, 32}) || !reflect.DeepEqual(config.FileBytes, []int{1024, 65536, 1048576}) {
		t.Fatal("unexpected workload profile")
	}
	for _, mode := range []string{"independent", "shared"} {
		for _, size := range config.FileBytes {
			for _, agents := range config.Concurrency {
				for repetition := range config.Repetitions {
					t.Run(fmt.Sprintf("%s/%d/%d/%d", mode, size, agents, repetition), func(t *testing.T) {
						sample := runCompositionWorkload(t, config.Seed, mode, size, agents)
						sample.Repetition = repetition
						sample.GuardrailsMet = sample.P95MS <= config.P95Max && sample.Throughput >= config.ThroughputMin && sample.Allocated <= config.AllocatedMax && sample.SampledHeap <= config.HeapMax && sample.Retained <= config.RetainedMax
						encoded, _ := json.Marshal(sample)
						t.Log("WORKLOAD_JSON " + string(encoded))
						// Numerical results are observations, not a reason to omit a difficult case.
						// The evidence runner requires the complete matrix, including failed guardrails.
					})
				}
			}
		}
	}
}

func runCompositionWorkload(t *testing.T, seed int, mode string, size, agents int) workloadSample {
	t.Helper()
	base := map[string]string{}
	names := make([]string, agents)
	for i := range agents {
		name := "shared"
		if mode == "independent" {
			name = fmt.Sprintf("file-%d", i)
		}
		names[i] = name
		base[name] = string(bytes.Repeat([]byte{'0'}, size))
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	proposals := make([]sourceChange, agents)
	var builders sync.WaitGroup
	start := make(chan struct{})
	for i := range agents {
		builders.Add(1)
		go func() {
			defer builders.Done()
			<-start
			name := names[i]
			content := []byte(base[name])
			content[(seed+i)%size] = '1'
			proposals[i] = sourceChange{ID: fmt.Sprintf("agent-%d", i), Reads: map[string]string{name: readVersion(base, name)}, Writes: map[string]string{name: string(content)}}
		}()
	}
	close(start)
	builders.Wait()
	sample := workloadSample{Mode: mode, Agents: agents, FileBytes: size}
	view := base
	retained := map[string]string{}
	remember := func(content string) { retained[artifactDigest([]byte(content))] = content }
	for _, content := range base {
		remember(content)
	}
	latencies := make([]float64, 0, agents)
	for i, proposal := range proposals {
		for _, content := range proposal.Writes {
			remember(content)
		}
		next, _, err := compose(view, []sourceChange{proposal})
		if err != nil {
			sample.Conflicts++
			repairStart := time.Now()
			name := names[i]
			repaired := []byte(view[name])
			repaired[(seed+i)%size] = '1'
			repair := sourceChange{ID: proposal.ID + "-repair", Reads: map[string]string{name: readVersion(view, name)}, Writes: map[string]string{name: string(repaired)}}
			next, _, err = compose(view, []sourceChange{repair})
			sample.RepairMS += float64(time.Since(repairStart)) / float64(time.Millisecond)
			if err != nil {
				t.Fatal("explicit repair failed", err)
			}
			remember(string(repaired))
			sample.Repairs++
		}
		view = next
		sample.Accepted++
		latencies = append(latencies, float64(time.Since(started))/float64(time.Millisecond))
		runtime.ReadMemStats(&after)
		if after.HeapAlloc > sample.SampledHeap {
			sample.SampledHeap = after.HeapAlloc
		}
	}
	elapsed := time.Since(started)
	runtime.ReadMemStats(&after)
	sample.Allocated = after.TotalAlloc - before.TotalAlloc
	sample.ElapsedMS = float64(elapsed) / float64(time.Millisecond)
	sample.Throughput = float64(sample.Accepted) / elapsed.Seconds()
	sort.Float64s(latencies)
	sample.P95MS = latencies[int(math.Ceil(.95*float64(len(latencies))))-1]
	for _, content := range retained {
		sample.Retained += len(content)
	}
	expectedConflicts := 0
	if mode == "shared" {
		expectedConflicts = agents - 1
	}
	if sample.Conflicts != expectedConflicts || sample.Repairs != expectedConflicts {
		t.Fatal("unexpected conflict/repair count", sample)
	}
	for i, name := range names {
		if view[name][(seed+i)%size] != '1' {
			t.Fatal("accepted edit was lost", i)
		}
	}
	if sample.Accepted != agents {
		t.Fatal("lost proposal")
	}
	return sample
}
