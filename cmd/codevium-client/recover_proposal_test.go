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

func TestRecoverProposalUsesOnlyHistoricalReads(t *testing.T) {
	for _, scenario := range []string{"agent-a", "agent-b", "repair", "unknown", "wrong owner", "rejected", "receipt incarnation", "blob incarnation", "version", "revision", "change", "tree", "dependencies", "wrong task", "wrong objective", "wrong base", "wrong action", "saved incarnation", "malformed payload", "public saved file", "ordinary repair", "submission failure"} {
		t.Run(scenario, func(t *testing.T) {
			state, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			must(os.Chmod(state, 0700))
			canonical := func(v any) []byte { t.Helper(); b, e := source.Canonical(v); must(e); return b }
			save := func(name string, b []byte) { t.Helper(); must(os.WriteFile(filepath.Join(state, name), b, 0600)) }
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
			role, task := "agent-a", work.TaskA
			if scenario == "agent-b" {
				role, task = "agent-b", work.TaskB
			}
			repair := ""
			if scenario == "ordinary repair" {
				repair = work.TaskA
			}
			if scenario == "repair" {
				repair = strings.Repeat("3", 32)
				task = repair
			}
			save("work.json", canonical(work))
			must(os.Mkdir(filepath.Join(state, "requests"), 0700))
			request := strings.Repeat("4", 32)
			deps := source.Dependencies{Reads: []source.Read{}, Revisions: []string{}, Writes: []string{"main.go"}}
			rawDeps := canonical(deps)
			payload := serverclient.PublicationPayload{ChangeID: strings.Repeat("5", 32), DependenciesBlob: source.ID("blob", rawDeps), ManifestBlob: strings.Repeat("6", 64), ParentID: &work.Baseline, TreeID: strings.Repeat("7", 64), Intent: "Publish service"}
			revision, err := source.ObjectID("revision", source.Revision{ChangeID: payload.ChangeID, ParentID: &work.Baseline, TreeID: payload.TreeID, Dependencies: deps})
			must(err)
			command := wire.Command{Schema: "codevium.commands/v1", Action: "publish-revision", RequestID: request, ObjectiveID: &work.Objective, TaskID: &task, BaseRevision: &work.Baseline, Incarnation: &incarnation, ExpectedVersion: 2, WorkerEpoch: 1, ExpiresUnix: now.Add(-time.Hour).Unix(), Payload: canonical(payload)}
			change, tree, reported := payload.ChangeID, payload.TreeID, revision
			responseInc, blobInc := incarnation, incarnation
			status := 200
			version := int64(2)
			switch scenario {
			case "wrong task":
				value := strings.Repeat("8", 32)
				command.TaskID = &value
			case "wrong objective":
				value := strings.Repeat("8", 32)
				command.ObjectiveID = &value
			case "wrong base":
				value := strings.Repeat("8", 64)
				command.BaseRevision = &value
			case "wrong action":
				command.Action = "claim"
			case "saved incarnation":
				value := strings.Repeat("8", 64)
				command.Incarnation = &value
			case "malformed payload":
				command.Payload = []byte("{}")
			case "receipt incarnation":
				responseInc = strings.Repeat("8", 64)
			case "blob incarnation":
				blobInc = strings.Repeat("8", 64)
			case "rejected":
				status = 409
			case "version":
				version = 3
			case "revision":
				reported = strings.Repeat("8", 64)
			case "change":
				change = strings.Repeat("8", 32)
			case "tree":
				tree = strings.Repeat("8", 64)
			case "dependencies":
				rawDeps = []byte("{}")
			}
			saved := canonical(command)
			save("requests/"+request+".json", saved)
			if scenario == "public saved file" {
				must(os.Chmod(filepath.Join(state, "requests", request+".json"), 0644))
			}
			gets, posts := 0, 0
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, der) {
					t.Error("incorrect client profile")
				}
				if scenario == "submission failure" && r.Method == "POST" {
					posts++
					var c wire.Command
					body, e := io.ReadAll(r.Body)
					must(e)
					must(source.DecodeCanonical(body, &c))
					onDisk, e := os.ReadFile(filepath.Join(state, "requests", c.RequestID+".json"))
					must(e)
					if !bytes.Equal(body, onDisk) {
						t.Error("publication not saved before dispatch")
					}
					connection, _, e := w.(http.Hijacker).Hijack()
					must(e)
					connection.Close()
					return
				}
				if r.Method != "GET" {
					posts++
					t.Error("recovery mutated remote state")
					http.NotFound(w, r)
					return
				}
				gets++
				var body []byte
				switch r.URL.Path {
				case "/v1/projects/" + project + "/receipts/" + request:
					rec := serverclient.Receipt{Schema: "codevium.receipt-query/v1", State: "committed", RequestID: request, Status: &status, Response: &wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: request, Incarnation: responseInc, Versions: wire.Versions{Objective: 1, Task: version}, Data: canonical(map[string]string{"change_id": change, "revision_id": reported, "tree_id": tree})}}
					if scenario == "rejected" {
						rec.Response.Category = "rejected"
					}
					if scenario == "unknown" || scenario == "wrong owner" {
						rec.State = "unknown"
						rec.Status = nil
						rec.Response = nil
					}
					body = canonical(rec)
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Codevium-Incarnation", responseInc)
				case "/v1/projects/" + project + "/content/" + payload.DependenciesBlob:
					body = rawDeps
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("ETag", "\""+payload.DependenciesBlob+"\"")
					w.Header().Set("Codevium-Incarnation", blobInc)
				default:
					t.Error("unexpected read", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				_, _ = w.Write(body)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()
			roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			profile := filepath.Join(state, role+".json")
			save(role+".json", canonical(serverclient.Configuration{Schema: "codevium.client-config/v1", Endpoint: server.URL, ClientCertificate: filepath.Join(state, "agent.crt"), ClientKey: filepath.Join(state, "agent.key"), RootCA: roots}))
			save("installation.json", canonical(installation{Project: project, Incarnation: incarnation, Profiles: map[string]string{role: profile}, Server: server.URL}))
			if scenario == "submission failure" {
				s, e := openLocal(state, role)
				must(e)
				defer s.client.Close()
				_, e = s.send(context.Background(), "publish-revision", work.Objective, &task, &work.Baseline, 2, 1, payload)
				if e == nil || !strings.Contains(e.Error(), "publication receipt ") {
					t.Fatal("missing recovery handle", e)
				}
				entries, e := os.ReadDir(filepath.Join(state, "requests"))
				must(e)
				if len(entries) != 2 || posts != 1 {
					t.Fatal("wrong saved dispatch count", len(entries), posts)
				}
				return
			}
			args := []string{"local", "recover-proposal", "--state", state, "--work", filepath.Join(state, "work.json"), "--agent", role, "--receipt", request}
			if repair != "" {
				args = append(args, "--repair", repair)
			}
			var out bytes.Buffer
			err = run(context.Background(), args, &out, io.Discard)
			success := scenario == "agent-a" || scenario == "agent-b" || scenario == "repair"
			if success {
				var result recoveredProposal
				must(source.DecodeCanonical(bytes.TrimSpace(out.Bytes()), &result))
				if err != nil || result.Receipt != request || result.Task != task || result.Revision != revision || gets != 2 {
					t.Fatal(result, gets, err)
				}
			} else if err == nil || out.Len() != 0 {
				t.Fatal("unverified recovery reported success", out.String(), err)
			}
			if posts != 0 {
				t.Fatal("recovery performed mutation", posts)
			}
			entries, err := os.ReadDir(filepath.Join(state, "requests"))
			must(err)
			final, err := os.ReadFile(filepath.Join(state, "requests", request+".json"))
			must(err)
			if len(entries) != 1 || !bytes.Equal(final, saved) {
				t.Fatal("recovery changed original command")
			}
		})
	}
}

func TestRecoverProposalRejectsInvalidSelectionBeforeSession(t *testing.T) {
	for _, flags := range [][]string{{"--agent", "controller", "--receipt", strings.Repeat("a", 32)}, {"--agent", "agent-a"}, {"--agent", "agent-a", "--receipt", "bad"}, {"--agent", "agent-a", "--receipt", strings.Repeat("a", 32), "--repair", ""}} {
		var out bytes.Buffer
		err := run(context.Background(), append([]string{"local", "recover-proposal", "--state", "/missing", "--work", "/missing"}, flags...), &out, io.Discard)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "state directory") {
			t.Fatal("invalid selection reached session", err)
		}
	}
}
