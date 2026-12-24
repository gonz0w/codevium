// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestLocalStatusUsesReadOnlyScopedInspection(t *testing.T) {
	for _, scenario := range []string{"ready", "running", "validating", "complete", "foreign", "version", "task-version", "incarnation", "missing", "unknown", "omitted-null", "remote-task", "remote-foreign", "remote-baseline", "remote-version"} {
		t.Run(scenario, func(t *testing.T) {
			state, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.Chmod(state, 0700))
			canonical := func(v any) []byte { t.Helper(); b, e := source.Canonical(v); must(e); return b }
			save := func(name string, body []byte) { t.Helper(); must(os.WriteFile(filepath.Join(state, name), body, 0600)) }
			public, key, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			actor := strings.Repeat("a", 32)
			principal, _ := url.Parse("urn:codevium:principal:" + actor)
			now := time.Now()
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), URIs: []*url.URL{principal}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, key)
			must(err)
			private, err := x509.MarshalPKCS8PrivateKey(key)
			must(err)
			save("agent.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			save("agent.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
			project, incarnation := strings.Repeat("b", 32), strings.Repeat("c", 64)
			work := localWork{Schema: "codevium.local-work/v1", Project: project, Objective: strings.Repeat("d", 32), Baseline: strings.Repeat("e", 64), Tree: strings.Repeat("f", 64), TaskA: strings.Repeat("1", 32), TaskB: strings.Repeat("2", 32)}
			save("work.json", canonical(work))

			remote := strings.HasPrefix(scenario, "remote-")
			kind, id := "objective", work.Objective
			if remote {
				kind, id = "task", work.TaskA
			}
			calls := 0
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "POST" || r.URL.Path != "/v1/projects/"+project+"/commands" {
					t.Error("unexpected request")
					http.NotFound(w, r)
					return
				}
				raw, e := io.ReadAll(r.Body)
				must(e)
				c, e := wire.Parse(raw)
				must(e)
				var p struct {
					ID     string `json:"id"`
					Kind   string `json:"kind"`
					Offset int    `json:"offset"`
				}
				if source.DecodeCanonical(c.Payload, &p) != nil || c.Action != "inspect" || p.ID != id || p.Kind != kind ||
					c.ObjectiveID == nil || *c.ObjectiveID != work.Objective || c.TaskID != nil || c.BaseRevision != nil || c.ExpectedVersion != 0 || c.WorkerEpoch != 0 {
					t.Error("incorrect inspection")
				}
				status := wire.ObjectiveStatus{Objective: work.Objective, State: "ready", Version: 1}
				if scenario == "running" || scenario == "validating" {
					status.State = scenario
					status.Version = 2
				}
				if scenario == "complete" {
					status.State = "complete"
					status.Version = 3
					status.AcceptedRevision = &work.Baseline
				}
				if scenario == "foreign" {
					status.Objective = work.TaskA
				}
				if scenario == "missing" {
					status.State = "complete"
				}
				if scenario == "unknown" {
					status.State = "guess"
				}
				reply := wire.Response{Schema: "codevium.responses/v1", Category: "ok", Incarnation: incarnation, RequestID: c.RequestID, Versions: wire.Versions{Objective: status.Version}, Data: canonical(status)}
				if scenario == "version" {
					reply.Versions.Objective++
				}
				if scenario == "task-version" {
					reply.Versions.Task = 1
				}
				if scenario == "incarnation" {
					reply.Incarnation = strings.Repeat("0", 64)
				}
				if scenario == "omitted-null" {
					reply.Data = []byte(fmt.Sprintf(`{"objective":%q,"state":"ready","version":1}`, work.Objective))
				}
				if remote {
					task, baseline := work.TaskA, work.Baseline
					if scenario == "remote-foreign" {
						task = work.TaskB
					}
					if scenario == "remote-baseline" {
						baseline = strings.Repeat("0", 64)
					}
					reply.Versions.Task = 2
					if scenario == "remote-version" {
						reply.Versions.Task++
					}
					reply.Data = canonical(map[string]any{"task_id": task, "objective_id": work.Objective, "source_revision": baseline, "version": 2, "state": "owned"})
				}
				body := canonical(reply)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Codevium-Incarnation", incarnation)
				w.Header().Set("Codevium-Replayed", "false")
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				w.Write(body)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()
			roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			save("controller.json", canonical(serverclient.Configuration{Schema: "codevium.client-config/v1", Endpoint: server.URL, ClientCertificate: filepath.Join(state, "agent.crt"), ClientKey: filepath.Join(state, "agent.key"), RootCA: roots}))
			save("installation.json", canonical(installation{Project: project, Incarnation: incarnation, Profiles: map[string]string{"controller": filepath.Join(state, "controller.json")}, Server: server.URL}))
			var out bytes.Buffer
			args := []string{"local", "status", "--state", state, "--work", filepath.Join(state, "work.json")}
			if remote {
				args = []string{"local", "task-status", "--config", filepath.Join(state, "controller.json"), "--project", project, "--incarnation", incarnation, "--agent", "agent-a", "--work", filepath.Join(state, "work.json")}
			}
			err = run(context.Background(), args, &out, io.Discard)
			success := scenario == "remote-task" || scenario == "ready" || scenario == "running" || scenario == "validating" || scenario == "complete"
			if (err == nil) != success || !success && out.Len() != 0 {
				t.Fatal("unverified status result", out.String(), err)
			}
			if calls != 1 {
				t.Fatal("unexpected request count", calls)
			}
			if _, e := os.Stat(filepath.Join(state, "requests")); !os.IsNotExist(e) {
				t.Fatal("inspection saved a mutation", e)
			}
		})
	}
}
