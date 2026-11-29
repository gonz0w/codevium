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
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestLocalVerifyAcceptanceReadsHistoricalProofAndArtifact(t *testing.T) {
	for _, scenario := range []string{"valid", "revision", "scope", "signature", "raw digest", "artifact", "artifact incarnation", "receipt incarnation", "unknown receipt", "missing submission", "invalid ids", "source valid", "source bytes", "source mode", "source extra", "source missing", "source absent", "source invalid", "source empty", "export", "export source", "export empty", "export existing", "export symlink", "export inside", "members repair", "members pair", "members reversed", "members partial", "members other", "members duplicate", "members empty", "members invalid", "members too many", "members proof unsorted", "members proof duplicate", "members proof invalid", "members signature"} {
		t.Run(scenario, func(t *testing.T) {
			state, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Chmod(state, 0700); err != nil {
				t.Fatal(err)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			save := func(name string, data []byte) { t.Helper(); must(os.WriteFile(filepath.Join(state, name), data, 0600)) }
			canonical := func(v any) []byte { t.Helper(); b, e := source.Canonical(v); must(e); return b }
			public, key, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			issuer := strings.Repeat("a", 32)
			principal, _ := url.Parse("urn:codevium:principal:" + issuer)
			now := time.Now()
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), URIs: []*url.URL{principal}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, key)
			must(err)
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			privateDER, err := x509.MarshalPKCS8PrivateKey(key)
			must(err)
			save("verifier.crt", certPEM)
			save("verifier.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))
			project, incarnation, revision, request := strings.Repeat("b", 32), strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 32)
			work := localWork{Schema: "codevium.local-work/v1", Project: project, Objective: strings.Repeat("f", 32), Baseline: strings.Repeat("1", 64), Tree: strings.Repeat("2", 64), TaskA: strings.Repeat("3", 32), TaskB: strings.Repeat("4", 32)}
			checkout := filepath.Join(state, "checkout")
			must(os.Mkdir(checkout, 0755))
			must(os.WriteFile(filepath.Join(checkout, "guide"), []byte("accepted guide"), 0644))
			sourceTree, _, err := source.ServerBounds(true).Snapshot(checkout)
			must(err)
			signedTree, err := source.ObjectID("tree", sourceTree)
			must(err)
			data := []byte("actual accepted executable")
			proof := validation.Predicate{ArtifactBlob: source.ID("blob", data), ArtifactSHA256: validation.Raw(data), BaseRevision: work.Baseline, Scope: work.Objective, Issuer: issuer, Purpose: "governing-acceptance", CompositionID: strings.Repeat("5", 64), TreeID: signedTree, Passed: true, Failures: []string{}, Members: []string{strings.Repeat("6", 64)}, Required: []string{"ORACLE"}, Issued: 1, Expires: 2}
			if scenario == "members pair" || scenario == "members reversed" || scenario == "members partial" {
				proof.Members = append(proof.Members, strings.Repeat("7", 64))
			}
			switch scenario {
			case "members proof unsorted":
				proof.Members = []string{strings.Repeat("7", 64), strings.Repeat("6", 64)}
			case "members proof duplicate":
				proof.Members = []string{strings.Repeat("6", 64), strings.Repeat("6", 64)}
			case "members proof invalid":
				proof.Members = []string{"invalid"}
			}
			if scenario == "scope" {
				proof.Scope = strings.Repeat("0", 32)
			}
			if scenario == "raw digest" {
				proof.ArtifactSHA256 = strings.Repeat("0", 64)
			}
			env, err := validation.Sign(proof, key)
			must(err)
			if scenario == "signature" || scenario == "members signature" {
				env.Signature[0] ^= 1
			}
			evidence, err := source.ObjectID("evidence", env)
			must(err)
			accepted := releaseAcceptance{Composition: proof.CompositionID, Evidence: evidence, Revision: revision}
			response := wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: request, Incarnation: incarnation, Data: canonical(accepted), Versions: wire.Versions{Objective: 3, Task: 1}}
			status := 200
			receipt := serverclient.Receipt{Schema: "codevium.receipt-query/v1", RequestID: request, State: "committed", Response: &response, Status: &status}
			if scenario == "receipt incarnation" {
				receipt.Response.Incarnation = strings.Repeat("0", 64)
			}
			if scenario == "unknown receipt" {
				receipt.State = "unknown"
				receipt.Response = nil
				receipt.Status = nil
			}
			must(os.Mkdir(filepath.Join(state, "requests"), 0700))
			command := wire.Command{Schema: "codevium.commands/v1", Action: "publish-evidence", RequestID: request, Incarnation: &incarnation, ObjectiveID: &work.Objective, BaseRevision: &work.Baseline, ExpectedVersion: 2, ExpiresUnix: 2, Payload: canonical(env)}
			if scenario != "missing submission" {
				save("requests/"+request+".json", canonical(command))
			}
			save("work.json", canonical(work))
			calls := []string{}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("verification attempted a mutation", r.Method)
					http.Error(w, "bad method", http.StatusMethodNotAllowed)
					return
				}
				if len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, der) {
					t.Error("verifier profile was not used")
				}
				calls = append(calls, r.URL.Path)
				w.Header().Set("Codevium-Incarnation", incarnation)
				var body []byte
				switch r.URL.Path {
				case "/v1/projects/" + project + "/receipts/" + request:
					w.Header().Set("Content-Type", "application/json")
					body = canonical(receipt)
				case "/v1/projects/" + project + "/content/" + proof.ArtifactBlob:
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("ETag", fmt.Sprintf("%q", proof.ArtifactBlob))
					body = bytes.Clone(data)
					if scenario == "artifact" {
						body[0] ^= 1
					}
					if scenario == "artifact incarnation" {
						w.Header().Set("Codevium-Incarnation", strings.Repeat("0", 64))
					}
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
			root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			profile := filepath.Join(state, "verifier.json")
			save("verifier.json", canonical(serverclient.Configuration{Schema: "codevium.client-config/v1", Endpoint: server.URL, ClientCertificate: filepath.Join(state, "verifier.crt"), ClientKey: filepath.Join(state, "verifier.key"), RootCA: root}))
			save("installation.json", canonical(installation{Project: project, Incarnation: incarnation, Profiles: map[string]string{"verifier": profile}, Server: server.URL}))
			selected := revision
			if scenario == "revision" {
				selected = strings.Repeat("0", 64)
			}
			if scenario == "invalid ids" {
				selected = "../revision"
			}
			var out bytes.Buffer
			before, err := os.ReadDir(filepath.Join(state, "requests"))
			must(err)
			args := []string{"local", "verify-acceptance", "--state", state, "--work", filepath.Join(state, "work.json"), "--revision", selected, "--receipt", request}
			if strings.HasPrefix(scenario, "source ") || scenario == "export source" || scenario == "export inside" {
				selectedSource := checkout
				switch scenario {
				case "source bytes":
					must(os.WriteFile(filepath.Join(checkout, "guide"), []byte("edited guide"), 0644))
				case "source mode":
					must(os.Chmod(filepath.Join(checkout, "guide"), 0755))
				case "source extra":
					must(os.WriteFile(filepath.Join(checkout, "extra"), []byte("unaccepted"), 0644))
				case "source missing":
					must(os.Remove(filepath.Join(checkout, "guide")))
				case "source absent":
					selectedSource = filepath.Join(state, "absent")
				case "source invalid":
					must(os.Mkdir(filepath.Join(checkout, "invalid"), 0700))
				case "source empty":
					selectedSource = ""
				}
				args = append(args, "--source", selectedSource)
			}
			memberSuccess := scenario == "members repair" || scenario == "members pair" || scenario == "members reversed"
			if strings.HasPrefix(scenario, "members ") {
				expected := strings.Repeat("6", 64)
				switch scenario {
				case "members pair", "members proof unsorted":
					expected += "," + strings.Repeat("7", 64)
				case "members reversed":
					expected = strings.Repeat("7", 64) + "," + expected
				case "members other":
					expected = strings.Repeat("8", 64)
				case "members duplicate":
					expected += "," + expected
				case "members empty":
					expected = ""
				case "members invalid":
					expected = "invalid"
				case "members too many":
					expected += "," + strings.Repeat("7", 64) + "," + strings.Repeat("8", 64)
				}
				args = append(args, "--expect-members", expected)
			}
			destination := filepath.Join(state, "artifact-out")
			outputRequested := scenario != "valid" && scenario != "source valid"
			if scenario == "export empty" {
				destination = ""
			}
			if scenario == "export existing" {
				must(os.WriteFile(destination, []byte("keep"), 0600))
			}
			if scenario == "export symlink" {
				must(os.Symlink("keep", destination))
			}
			if scenario == "export inside" {
				must(os.Chmod(checkout, 0700))
				destination = filepath.Join(checkout, "artifact-out")
			}
			if outputRequested {
				args = append(args, "--artifact-out", destination)
			}

			err = run(context.Background(), args, &out, io.Discard)
			after, e := os.ReadDir(filepath.Join(state, "requests"))
			must(e)
			if len(before) != len(after) {
				t.Fatal("verification wrote a request")
			}
			if scenario != "valid" && scenario != "source valid" && scenario != "export" && scenario != "export source" && !memberSuccess {
				if err == nil || out.Len() != 0 {
					t.Fatalf("invalid acceptance produced success: %s %v", out.String(), err)
				}
				if destination != "" && scenario != "export existing" && scenario != "export symlink" {
					if _, e := os.Lstat(destination); !os.IsNotExist(e) {
						t.Fatal("failed verification exported output", e)
					}
				}
				if scenario == "export existing" {
					got, e := os.ReadFile(destination)
					if e != nil || string(got) != "keep" {
						t.Fatal("existing output changed")
					}
				}
				if scenario == "export symlink" {
					got, e := os.Lstat(destination)
					if e != nil || got.Mode()&os.ModeSymlink == 0 {
						t.Fatal("symlink changed")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "export" || scenario == "export source" || memberSuccess {
				body, e := os.ReadFile(destination)
				must(e)
				info, e := os.Lstat(destination)
				must(e)
				if !bytes.Equal(body, data) || info.Mode().Perm() != 0600 || !info.Mode().IsRegular() {
					t.Fatal("unsafe or incorrect exported artifact")
				}
			}
			var got verifiedAcceptance
			must(json.Unmarshal(out.Bytes(), &got))
			if (scenario == "valid" || scenario == "source valid") && bytes.Contains(out.Bytes(), []byte("artifact_out")) {
				t.Fatal("unrequested export changed legacy output")
			}
			if got.ArtifactOut != "" && got.ArtifactOut != destination {
				t.Fatal("wrong output path")
			}
			if (scenario == "export" || scenario == "export source" || memberSuccess) && got.ArtifactOut != destination {
				t.Fatal("export result missing path")
			}
			if got.MembersVerified != memberSuccess {
				t.Fatal("member verification status differs", got)
			}
			if !memberSuccess && bytes.Contains(out.Bytes(), []byte("members_verified")) {
				t.Fatal("unrequested member check changed legacy output")
			}
			if scenario == "valid" && bytes.Contains(out.Bytes(), []byte("source_verified")) {
				t.Fatal("unrequested source verification changed legacy output")
			}
			if body, e := os.ReadFile(filepath.Join(checkout, "guide")); e != nil || string(body) != "accepted guide" {
				t.Fatal("source verification changed the checkout", e)
			}
			if got.Revision != revision || got.Receipt != request || got.Artifact != proof.ArtifactBlob || got.ArtifactSHA256 != proof.ArtifactSHA256 || got.Evidence != evidence || got.Composition != accepted.Composition || got.Tree != proof.TreeID || got.SourceVerified != (scenario == "source valid" || scenario == "export source") || len(got.Members) != len(proof.Members) || len(got.Required) != 1 || len(calls) != 2 {
				t.Fatal("verified output differs", got, calls)
			}
		})
	}
}
