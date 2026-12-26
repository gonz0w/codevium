// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type revisionFetchFixture struct {
	t                        *testing.T
	project, incarnation, id string
	command                  wire.Command
	body                     []byte
	revision                 source.Revision
	tree                     source.Tree
	blobs                    map[string][]byte
	response                 []byte
	calls                    []string
	blobReadBytes            int
	alter                    func(*http.Request, *http.Response) error
}
type fetchReadProbe struct {
	io.Reader
	total *int
}

func (p fetchReadProbe) Read(b []byte) (int, error) {
	n, e := p.Reader.Read(b)
	*p.total += n
	return n, e
}
func (p fetchReadProbe) Close() error { return nil }

func revisionFetchInputs(t *testing.T) *revisionFetchFixture {
	t.Helper()
	body := []byte("inert published source bytes\n")
	blob := source.ID("blob", body)
	target := []byte("docs/readme.txt")
	link := source.ID("blob", target)
	f := &revisionFetchFixture{t: t, project: strings.Repeat("a", 32), incarnation: strings.Repeat("9", 64), tree: source.Tree{{Kind: "directory", Mode: 0755, Path: "docs"}, {Blob: &blob, Kind: "file", Mode: 0644, Path: "docs/readme.txt"}, {Blob: &link, Kind: "symlink", Mode: 0777, Path: "link.txt"}, {Blob: &blob, Kind: "file", Mode: 0755, Path: "same.txt"}}, blobs: map[string][]byte{blob: body, link: target}}
	objective := strings.Repeat("b", 32)
	f.command = wire.Command{Action: "inspect", ExpiresUnix: 123, Incarnation: &f.incarnation, ObjectiveID: &objective, RequestID: strings.Repeat("d", 32), Schema: "codevium.commands/v1"}
	f.revision = source.Revision{ChangeID: strings.Repeat("e", 32), Dependencies: source.Dependencies{Reads: []source.Read{}, Revisions: []string{}, Writes: []string{}}}
	f.bind()
	return f
}
func (f *revisionFetchFixture) bind() {
	f.t.Helper()
	var err error
	f.revision.TreeID, err = source.ObjectID("tree", f.tree)
	if err != nil {
		f.t.Fatal(err)
	}
	f.id, err = source.ObjectID("revision", f.revision)
	if err != nil {
		f.t.Fatal(err)
	}
	f.command.Payload, _ = source.Canonical(struct {
		ID     string `json:"id"`
		Kind   string `json:"kind"`
		Offset int    `json:"offset"`
	}{f.id, "revision", 0})
	f.body, _ = source.Canonical(f.command)
	data := struct {
		Revision source.Revision `json:"revision"`
		Tree     source.Tree     `json:"tree"`
	}{f.revision, f.tree}
	reply, err := wire.Reply(f.command, f.incarnation, wire.Versions{}, data)
	if err != nil {
		f.t.Fatal(err)
	}
	f.response, _ = source.Canonical(reply)
}
func (f *revisionFetchFixture) client() *Client {
	return &Client{endpoint: "https://owned.example", http: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		h := http.Header{"Codevium-Incarnation": {f.incarnation}}
		var data []byte
		if r.Method == http.MethodPost {
			actual, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(actual, f.body) || r.GetBody != nil || r.URL.Path != "/v1/projects/"+f.project+"/commands" {
				f.t.Fatal("saved inspection changed", err)
			}
			h.Set("Content-Type", "application/json")
			h.Set("Codevium-Replayed", "false")
			data = f.response
		} else {
			prefix := "/v1/projects/" + f.project + "/content/"
			if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, prefix) {
				f.t.Fatal("unexpected read", r.Method, r.URL.Path)
			}
			id := strings.TrimPrefix(r.URL.Path, prefix)
			var ok bool
			data, ok = f.blobs[id]
			if !ok {
				f.t.Fatal("unknown blob requested", id)
			}
			h.Set("Content-Type", "application/octet-stream")
			h.Set("ETag", `"`+id+`"`)
		}
		if _, ok := r.Context().Deadline(); !ok {
			f.t.Fatal("missing finite request context")
		}
		response := &http.Response{StatusCode: 200, Header: h, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data))}
		if r.Method == http.MethodGet {
			response.Body = fetchReadProbe{bytes.NewReader(data), &f.blobReadBytes}
		}
		if f.alter != nil {
			if err := f.alter(r, response); err != nil {
				return nil, err
			}
		}
		return response, nil
	})}}
}
func privateFetchOutput(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(parent, "retrieved")
}
func requireNoFetchOutput(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("failed retrieval allocated output", err)
	}
}

func TestClientFetchRevisionVerifiesAndMaterializesOnce(t *testing.T) {
	f := revisionFetchInputs(t)
	out := privateFetchOutput(t)
	got, err := f.client().FetchRevision(context.Background(), f.project, f.body, out)
	if err != nil || got.OutputDirectory != out || got.RevisionID != f.id || got.TreeID != f.revision.TreeID || got.CurrentIncarnation != f.incarnation || len(f.calls) != 3 {
		t.Fatal("missing exact verified retrieval", got, f.calls, err)
	}
	tree, blobs, err := source.SnapshotServer(out)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := source.ObjectID("tree", tree)
	if id != f.revision.TreeID || tree.ValidateServer(blobs) != nil {
		t.Fatal("materialized source differs")
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("output root not private700", info, err)
	}
	if target, err := os.Readlink(filepath.Join(out, "link.txt")); err != nil || target != "docs/readme.txt" {
		t.Fatal("safe source symlink changed", target, err)
	}
}

func TestClientFetchRevisionRejectsUnsupportedInspectionBeforeDispatch(t *testing.T) {
	for _, kind := range []string{"project", "action", "kind", "offset", "id", "objective", "task", "base", "version", "epoch", "noncanonical", "unknown-payload", "duplicate-payload", "expired-context"} {
		t.Run(kind, func(t *testing.T) {
			f := revisionFetchInputs(t)
			out := privateFetchOutput(t)
			project := f.project
			var ctx context.Context = context.Background()
			switch kind {
			case "project":
				project = "bad"
			case "action":
				f.command.Action = "claim"
			case "kind":
				f.command.Payload = bytes.Replace(f.command.Payload, []byte(`"revision"`), []byte(`"task"`), 1)
			case "offset":
				f.command.Payload = bytes.Replace(f.command.Payload, []byte(`"offset":0`), []byte(`"offset":1`), 1)
			case "id":
				f.command.Payload = bytes.Replace(f.command.Payload, []byte(f.id), []byte("bad"), 1)
			case "objective":
				f.command.ObjectiveID = nil
			case "task":
				id := strings.Repeat("c", 32)
				f.command.TaskID = &id
			case "base":
				id := strings.Repeat("f", 64)
				f.command.BaseRevision = &id
			case "version":
				f.command.ExpectedVersion = 1
			case "epoch":
				f.command.WorkerEpoch = 1
			case "unknown-payload":
				f.command.Payload = append([]byte(`{"other":0,`), f.command.Payload[1:]...)
			case "duplicate-payload":
				f.command.Payload = append([]byte(`{"offset":0,`), f.command.Payload[1:]...)
			case "expired-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			f.body, _ = source.Canonical(f.command)
			if kind == "noncanonical" {
				f.body = append(f.body, '\n')
			}
			got, err := f.client().FetchRevision(ctx, project, f.body, out)
			if err == nil || got.OutputDirectory != "" || len(f.calls) != 0 {
				t.Fatal("invalid inspection dispatched", got, f.calls, err)
			}
			requireNoFetchOutput(t, out)
		})
	}
}

func TestClientFetchRevisionRejectsUnverifiedResponseWithoutOutputOrRetry(t *testing.T) {
	for _, kind := range []string{"unknown", "denied", "transport", "bad-revision", "bad-tree", "extra-data", "nil-dependencies", "blob-hash", "blob-etag", "blob-incarnation", "inspect-incarnation", "blob-transport"} {
		t.Run(kind, func(t *testing.T) {
			f := revisionFetchInputs(t)
			out := privateFetchOutput(t)
			if kind == "bad-revision" || kind == "bad-tree" || kind == "extra-data" || kind == "nil-dependencies" {
				var reply wire.Response
				if err := json.Unmarshal(f.response, &reply); err != nil {
					t.Fatal(err)
				}
				data := struct {
					Revision source.Revision `json:"revision"`
					Tree     source.Tree     `json:"tree"`
				}{f.revision, f.tree}
				switch kind {
				case "bad-revision":
					data.Revision.ChangeID = strings.Repeat("f", 32)
				case "bad-tree":
					data.Tree = append(source.Tree(nil), data.Tree...)
					data.Tree[0].Path = "other"
				case "nil-dependencies":
					data.Revision.Dependencies.Reads = nil
				}
				reply.Data, _ = source.Canonical(data)
				if kind == "extra-data" {
					reply.Data = append([]byte(`{"other":0,`), reply.Data[1:]...)
				}
				f.response, _ = source.Canonical(reply)
			}
			f.alter = func(r *http.Request, response *http.Response) error {
				if r.Method == http.MethodPost {
					switch kind {
					case "unknown":
						response.StatusCode = 404
					case "denied":
						response.StatusCode = 403
					case "transport":
						return errors.New("private transport detail")
					case "inspect-incarnation":
						response.Header.Set("Codevium-Incarnation", strings.Repeat("8", 64))
					}
				}
				if r.Method == http.MethodGet {
					switch kind {
					case "blob-hash":
						response.Body = io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), int(response.ContentLength))))
					case "blob-etag":
						response.Header.Set("ETag", `"wrong"`)
					case "blob-incarnation":
						response.Header.Set("Codevium-Incarnation", strings.Repeat("8", 64))
					case "blob-transport":
						return errors.New("private transport detail")
					}
				}
				return nil
			}
			got, err := f.client().FetchRevision(context.Background(), f.project, f.body, out)
			if err == nil || got.OutputDirectory != "" || len(f.calls) > 2 || strings.Contains(err.Error(), "private transport detail") {
				t.Fatal("unverified source exposed output or retried", got, f.calls, err)
			}
			requireNoFetchOutput(t, out)
		})
	}
}

func TestClientFetchRevisionBoundsAndTreeGuardsBeforeOutput(t *testing.T) {
	for _, kind := range []string{"entries", "files", "nil-tree", "bad-id", "nil-id", "path", "mode", "link", "per-file", "logical-total"} {
		t.Run(kind, func(t *testing.T) {
			f := revisionFetchInputs(t)
			out := privateFetchOutput(t)
			switch kind {
			case "entries":
				f.tree = source.Tree{}
				for i := range source.ServerMaxEntries + 1 {
					f.tree = append(f.tree, source.Entry{Kind: "directory", Mode: 0755, Path: fmt.Sprintf("d%04d", i)})
				}
			case "files":
				blob := *f.tree[1].Blob
				f.tree = source.Tree{}
				for i := range source.ServerMaxFiles + 1 {
					f.tree = append(f.tree, source.Entry{Blob: &blob, Kind: "file", Mode: 0644, Path: fmt.Sprintf("f%04d", i)})
				}
			case "nil-tree":
				f.tree = nil
			case "bad-id":
				bad := "invalid"
				f.tree[1].Blob = &bad
			case "nil-id":
				f.tree[1].Blob = nil
			case "path":
				f.tree[1].Path = "../escape"
			case "mode":
				f.tree[1].Mode = 04755
			case "link":
				body := []byte("../../escape")
				id := source.ID("blob", body)
				f.tree[2].Blob = &id
				f.blobs[id] = body
			case "per-file", "logical-total":
				body := bytes.Repeat([]byte("x"), source.ServerMaxFileBytes)
				if kind == "per-file" {
					body = append(body, 'x')
				}
				id := source.ID("blob", body)
				f.blobs = map[string][]byte{id: body}
				f.tree = source.Tree{}
				count := 1
				if kind == "logical-total" {
					count = 33
				}
				for i := range count {
					f.tree = append(f.tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: fmt.Sprintf("f%04d", i)})
				}
			}
			f.bind()
			got, err := f.client().FetchRevision(context.Background(), f.project, f.body, out)
			if err == nil || got.OutputDirectory != "" {
				t.Fatal("unsafe tree materialized", kind, err)
			}
			requireNoFetchOutput(t, out)
			if kind == "entries" || kind == "files" || kind == "nil-tree" || kind == "bad-id" || kind == "nil-id" {
				if len(f.calls) != 1 {
					t.Fatal("unbounded/invalid references fetched", f.calls)
				}
			}
			if kind == "per-file" || kind == "logical-total" {
				if f.blobReadBytes != 0 {
					t.Fatal("oversized Content-Length read before refusal", f.blobReadBytes)
				}
			}
		})
	}
}

func TestClientFetchRevisionCountsRepeatedMaterializedBytesAtLimit(t *testing.T) {
	f := revisionFetchInputs(t)
	out := privateFetchOutput(t)
	body := bytes.Repeat([]byte("x"), source.ServerMaxFileBytes)
	id := source.ID("blob", body)
	f.blobs = map[string][]byte{id: body}
	f.tree = source.Tree{}
	for i := range 32 {
		f.tree = append(f.tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: fmt.Sprintf("f%04d", i)})
	}
	f.bind()
	if _, err := f.client().FetchRevision(context.Background(), f.project, f.body, out); err != nil || len(f.calls) != 2 {
		t.Fatal("32MiB deduplicated tree not retrieved exactly once", f.calls, err)
	}
}

func TestClientFetchRevisionPreservesExistingAndUnsafeDestinations(t *testing.T) {
	for _, kind := range []string{"existing", "relative", "unclean", "public-parent", "symlink-parent"} {
		t.Run(kind, func(t *testing.T) {
			f := revisionFetchInputs(t)
			out := privateFetchOutput(t)
			sentinel := filepath.Join(filepath.Dir(out), "sentinel")
			if err := os.WriteFile(sentinel, []byte("retain"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "existing":
				if err := os.Mkdir(out, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(out, "existing"), []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			case "relative":
				out = "relative-not-created"
			case "unclean":
				out = filepath.Dir(out) + "/unused/../output"
			case "public-parent":
				if err := os.Chmod(filepath.Dir(out), 0755); err != nil {
					t.Fatal(err)
				}
			case "symlink-parent":
				parent := filepath.Dir(out)
				alias := parent + "-alias"
				if err := os.Symlink(parent, alias); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(alias)
				out = filepath.Join(alias, "retrieved")
			}
			if _, err := f.client().FetchRevision(context.Background(), f.project, f.body, out); err == nil || len(f.calls) != 0 {
				t.Fatal("unsafe/existing destination dispatched", f.calls, err)
			}
			if got, err := os.ReadFile(sentinel); err != nil || string(got) != "retain" {
				t.Fatal("existing files changed", err)
			}
			if kind == "existing" {
				if got, err := os.ReadFile(filepath.Join(out, "existing")); err != nil || string(got) != "retain" {
					t.Fatal("existing output changed", err)
				}
			}
		})
	}
}

func TestFetchedRevisionFilesystemFailureRetainsPartialDirectory(t *testing.T) {
	f := revisionFetchInputs(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	calls := 0
	failAfterFile := func(root *os.Root, _ source.Tree, _ map[string][]byte) error {
		calls++
		file, err := root.OpenFile("partial", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("retain")); err != nil {
			t.Fatal(err)
		}
		if err := file.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		return errors.New("simulated subsequent filesystem failure")
	}
	if err := populateFetchedRevisionUsing(root, f.tree, f.blobs, f.revision.TreeID, source.ServerBounds(false), failAfterFile); err == nil || !strings.Contains(err.Error(), "retain") || calls != 1 {
		t.Fatal("partial failure retried/hidden", calls, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "partial")); err != nil || string(got) != "retain" {
		t.Fatal("partial output removed/changed", err)
	}
}

func TestLocalRevisionReadbackUsesLocalBounds(t *testing.T) {
	bounds := source.ServerBounds(true)
	body := bytes.Repeat([]byte("x"), source.ServerMaxFileBytes+1)
	blob := source.ID("blob", body)
	tree := source.Tree{{Blob: &blob, Kind: "file", Mode: 0644, Path: "large.json"}}
	blobs := map[string][]byte{blob: body}
	treeID, err := source.ObjectID("tree", tree)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := populateFetchedRevisionUsing(root, tree, blobs, treeID, bounds, bounds.PopulateRoot); err != nil {
		t.Fatalf("large verified file failed local checkout readback: %v", err)
	}
}

func TestScreenedRevisionRefusesBeforeOutput(t *testing.T) {
	f := revisionFetchInputs(t)
	out := privateFetchOutput(t)
	reject := errors.New("content policy")
	_, err := f.client().FetchScreenedRevision(context.Background(), f.project, f.body, out, func(tree source.Tree, blobs map[string][]byte) error {
		id, err := source.ObjectID("tree", tree)
		if err != nil || id != f.revision.TreeID || tree.ValidateServer(blobs) != nil {
			t.Fatal("screened incomplete or unverified input")
		}
		return reject
	})
	if !errors.Is(err, reject) {
		t.Fatal(err)
	}
	requireNoFetchOutput(t, out)
}
