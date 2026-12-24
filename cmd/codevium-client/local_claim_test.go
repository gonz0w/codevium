// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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

func TestLocalClaimInspectsBeforeOneDurableClaim(t *testing.T) {
	for _, scenario := range []string{"agent-a", "agent-b", "repair", "repair ordinary", "repair owned", "wrong role", "wrong base", "malformed inspection", "expired claim", "wrong claim role", "wrong claim owner", "uncertain claim"} {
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
			role, task := "agent-a", work.TaskA
			if scenario == "agent-b" {
				role, task = "agent-b", work.TaskB
			}
			repair := ""
			if strings.HasPrefix(scenario, "repair") {
				repair, task = strings.Repeat("3", 32), strings.Repeat("3", 32)
			}
			checkpointRole := role
			if repair != "" {
				checkpointRole = "repair"
			}
			data := map[string]any{"objective_id": work.Objective, "task_id": task, "source_revision": work.Baseline, "state": "ready", "owner": nil, "owner_epoch": 0, "version": 1, "lease_until_unix": 0, "attempts": 0, "cancelled": false, "checkpoint": map[string]string{"role": checkpointRole}}
			if scenario == "repair ordinary" {
				data["checkpoint"] = map[string]string{"role": "agent-a"}
			}
			if scenario == "repair owned" {
				data["state"] = "owned"
				data["owner"] = actor
				data["owner_epoch"] = 1
				data["version"] = 2
				data["attempts"] = 1
				data["lease_until_unix"] = now.Add(time.Minute).Unix()
			}
			if scenario == "wrong role" {
				data["checkpoint"] = map[string]string{"role": "agent-b"}
			}
			if scenario == "wrong base" {
				data["source_revision"] = strings.Repeat("0", 64)
			}
			inspections, claims := 0, 0
			request := ""
			var prior wire.Response
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" && r.URL.Path == "/v1/projects/"+project+"/receipts/"+request {
					status := 200
					body := canonical(serverclient.Receipt{Schema: "codevium.receipt-query/v1", RequestID: request, State: "committed", Status: &status, Response: &prior})
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Codevium-Incarnation", incarnation)
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
					_, _ = w.Write(body)
					return
				}
				if r.Method != "POST" || r.URL.Path != "/v1/projects/"+project+"/commands" {
					t.Error("unexpected operation", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, der) {
					t.Error("wrong client profile")
				}
				body, e := io.ReadAll(r.Body)
				if e != nil {
					t.Error(e)
					return
				}
				command, e := wire.Parse(body)
				if e != nil {
					t.Error(e)
					return
				}
				if command.Incarnation == nil || *command.Incarnation != incarnation || command.ObjectiveID == nil || *command.ObjectiveID != work.Objective {
					t.Error("wrong command scope")
				}
				switch command.Action {
				case "inspect":
					inspections++
					var payload struct {
						ID     string `json:"id"`
						Kind   string `json:"kind"`
						Offset int    `json:"offset"`
					}
					if json.Unmarshal(command.Payload, &payload) != nil || payload.ID != task || payload.Kind != "task" {
						t.Error("wrong inspected task")
					}
				case "claim":
					claims++
					request = command.RequestID
					if inspections != 1 || command.TaskID == nil || *command.TaskID != task || command.BaseRevision == nil || *command.BaseRevision != work.Baseline || command.ExpectedVersion != 1 || command.WorkerEpoch != 0 {
						t.Error("claim did not use inspected initial task")
					}
					saved, e := os.ReadFile(filepath.Join(state, "requests", request+".json"))
					if e != nil || !bytes.Equal(saved, body) {
						t.Error("claim was not retained before dispatch", e)
					}
					if scenario == "uncertain claim" {
						connection, _, e := w.(http.Hijacker).Hijack()
						if e != nil {
							t.Error(e)
							return
						}
						connection.Close()
						return
					}
					data["state"] = "owned"
					data["owner"] = actor
					data["owner_epoch"] = 1
					data["version"] = 2
					data["lease_until_unix"] = now.Add(time.Minute).Unix()
					data["attempts"] = 1
					if scenario == "expired claim" {
						data["lease_until_unix"] = now.Add(-time.Second).Unix()
					}
					if scenario == "wrong claim owner" {
						data["owner"] = strings.Repeat("0", 32)
					}
					if scenario == "wrong claim role" {
						data["checkpoint"] = map[string]string{"role": "agent-b"}
					}
				default:
					t.Error("unexpected mutation", command.Action)
					http.NotFound(w, r)
					return
				}
				reply := wire.Response{Schema: "codevium.responses/v1", Category: "ok", Incarnation: incarnation, RequestID: command.RequestID, Versions: wire.Versions{Objective: 1, Task: 1}, Data: canonical(data)}
				if command.Action == "claim" || data["state"] == "owned" {
					reply.Versions.Task = 2
				}
				if scenario == "malformed inspection" && command.Action == "inspect" {
					reply.Data = []byte("null")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Codevium-Incarnation", incarnation)
				w.Header().Set("Codevium-Replayed", "false")
				if command.Action == "claim" {
					prior = reply
				}
				out := canonical(reply)
				w.Header().Set("Content-Length", fmt.Sprint(len(out)))
				_, _ = w.Write(out)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()
			roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			profile := filepath.Join(state, role+".json")
			save(role+".json", canonical(serverclient.Configuration{Schema: "codevium.client-config/v1", Endpoint: server.URL, ClientCertificate: filepath.Join(state, "agent.crt"), ClientKey: filepath.Join(state, "agent.key"), RootCA: roots}))
			save("installation.json", canonical(installation{Project: project, Incarnation: incarnation, Profiles: map[string]string{role: profile}, Server: server.URL}))
			args := []string{"local", "claim", "--state", state, "--work", filepath.Join(state, "work.json"), "--agent", role}
			if repair != "" {
				args = append(args, "--repair", repair)
			}
			var out bytes.Buffer
			err = run(context.Background(), args, &out, io.Discard)
			success := scenario == "agent-a" || scenario == "agent-b" || scenario == "repair"
			if !success {
				if err == nil || out.Len() != 0 {
					t.Fatal("invalid claim exposed success", out.String(), err)
				}
				if scenario == "wrong role" || scenario == "wrong base" || scenario == "malformed inspection" || scenario == "repair ordinary" || scenario == "repair owned" {
					if claims != 0 {
						t.Fatal("unready inspection mutated state")
					}
					if _, e := os.Stat(filepath.Join(state, "requests")); !os.IsNotExist(e) {
						t.Fatal("unready inspection saved a mutation", e)
					}
				} else if claims != 1 || !strings.Contains(err.Error(), request) {
					t.Fatal("claim failure lost original receipt", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var result localClaim
			must(json.Unmarshal(out.Bytes(), &result))
			if result.Receipt != request || result.Task != task || result.Baseline != work.Baseline || result.OwnerEpoch != 1 || result.Version != 2 || result.LeaseUntilUnix <= time.Now().Unix() || inspections != 1 || claims != 1 {
				t.Fatal("incorrect confirmed claim", result)
			}
			expectedInspections := 2
			if scenario == "repair" {
				expectedInspections = 4
				session, e := openLocal(state, role)
				must(e)
				resumed, e := resumeLocalClaim(context.Background(), session, work, task, "repair", request)
				if e != nil || resumed.RequestID != request || claims != 1 || inspections != 2 {
					t.Fatal("repair claim not resumed once", e, claims, inspections)
				}
				if _, e = resumeLocalClaim(context.Background(), session, work, work.TaskA, "repair", request); e == nil {
					t.Fatal("wrong task resumed")
				}
				if _, e = resumeLocalClaim(context.Background(), session, work, task, "agent-a", request); e == nil {
					t.Fatal("wrong role resumed")
				}
			}
			out.Reset()
			err = run(context.Background(), args, &out, io.Discard)
			if err == nil || out.Len() != 0 || claims != 1 || inspections != expectedInspections {
				t.Fatal("second claim attempted replacement", err, claims, inspections)
			}
			err = run(context.Background(), append(args, "--expired"), &out, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "still live") || out.Len() != 0 || claims != 1 || inspections != expectedInspections+1 {
				t.Fatal("live task allowed explicit replacement", err, claims, inspections)
			}
			entries, e := os.ReadDir(filepath.Join(state, "requests"))
			must(e)
			if len(entries) != 1 || entries[0].Name() != request+".json" {
				t.Fatal("claim saved extra mutations", entries)
			}
		})
	}
}

func TestLocalClaimRequiresAnOrdinaryAgentBeforeSessionAccess(t *testing.T) {
	for _, role := range []string{"", "repair", "controller"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"local", "claim", "--state", "/missing", "--work", "/missing", "--agent", role}, &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--agent") || out.Len() != 0 {
			t.Fatal("invalid role reached session", role, err)
		}
	}
}

func TestRepairSelectionRejectsInvalidIDsBeforeSession(t *testing.T) {
	for _, mode := range []string{"claim", "checkpoint", "task-status", "propose"} {
		for _, value := range []string{"", "../task", "short"} {
			var out bytes.Buffer
			err := run(context.Background(), []string{"local", mode, "--agent", "agent-a", "--repair=" + value}, &out, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "repair task ID") || out.Len() != 0 {
				t.Fatal("invalid repair reached session", mode, value, err)
			}
		}
	}
}
