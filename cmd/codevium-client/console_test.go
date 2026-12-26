// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestConsoleFreshAuthorization(t *testing.T) {
	id, inc, pass := strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("p", 40)
	var denied, offline, stale bool
	var reads, details int
	c := console{host: "127.0.0.1:9090", password: sha256.Sum256([]byte(pass)), incarnation: inc, work: &localWork{Project: id}}
	c.projects = func(context.Context, int, string) (serverclient.ProjectPage, string, error) {
		reads++
		var page serverclient.ProjectPage
		if !denied {
			page.Projects = []serverclient.Project{{ID: id, Name: "<script>private</script>"}}
		}
		if offline {
			return page, "", errors.New("must not disclose credentials")
		}
		if stale {
			return page, strings.Repeat("c", 64), nil
		}
		return page, inc, nil
	}
	d := consoleDetail{Objective: "work-id", State: "running", Tasks: []consoleTask{{ID: "task-a", State: "ready"}}}
	c.detail = func(context.Context, localWork) consoleDetail { details++; return d }
	request := func(method, path, host, secret string, hx bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		if secret != "" {
			r.SetBasicAuth("owner", secret)
		}
		if hx {
			r.Header.Set("HX-Request", "true")
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal(w.Code, w.Header())
		}
		body := w.Body.String()
		if strings.Contains(body, pass) || strings.Contains(body, "credentials") || strings.Contains(body, "<script>") {
			t.Fatal("secret or active markup exposed")
		}
		return body
	}
	link := "/?project=" + id
	request("GET", link, c.host, "", false, 401)
	request("GET", link, c.host, "wrong", false, 401)
	request("POST", link, c.host, pass, false, 403)
	request("GET", link, "other.example", pass, false, 403)
	if reads != 0 {
		t.Fatal("read before authentication")
	}
	body := request("GET", link, c.host, pass, false, 200)
	if !strings.Contains(body, "&lt;script&gt;private") || !strings.Contains(body, "task-a") {
		t.Fatal("missing authorized view")
	}
	request("GET", "/?project="+strings.Repeat("d", 32), c.host, pass, false, 404)
	denied = true
	for _, b := range []string{request("GET", link, c.host, pass, false, 404), request("GET", link, c.host, pass, true, 200), request("GET", "/", c.host, pass, false, 200)} {
		if strings.Contains(b, "work-id") || strings.Contains(b, "private</") || strings.Contains(b, id) {
			t.Fatal("revoked data returned")
		}
	}
	denied = false
	offline = true
	body = request("GET", link, c.host, pass, true, 200)
	if !strings.Contains(body, "API unavailable") || strings.Contains(body, "work-id") {
		t.Fatal("offline state")
	}
	offline = false
	stale = true
	body = request("GET", link, c.host, pass, false, 200)
	if !strings.Contains(body, "Stale deployment") || strings.Contains(body, "work-id") || details != 1 {
		t.Fatal("stale read")
	}
	stale = false
	d.Verdict = "Conflict"
	d.repairAction("repair-id", wire.ObjectiveStatus{State: "running", Version: 2}, 2)
	body = request("GET", link, c.host, pass, false, 200)
	if !strings.Contains(body, "--repair repair-id") || !strings.Contains(body, "href=\"#next\"") {
		t.Fatal("no repair action")
	}
	d = consoleDetail{Objective: "work-id", Verdict: "Validation failed", Failures: []string{"<script>"}}
	d.repairAction("repair-id", wire.ObjectiveStatus{State: "complete", Version: 4}, 2)
	body = request("GET", link, c.host, pass, false, 200)
	if !strings.Contains(body, "Validation failed · repaired") || strings.Contains(body, "--repair") {
		t.Fatal("offered stale repair")
	}
}

func TestConsoleRevisionBinding(t *testing.T) {
	base := strings.Repeat("a", 64)
	tree := source.Tree{{Path: "new.txt", Kind: "file"}}
	treeID, _ := source.ObjectID("tree", tree)
	rev := source.Revision{ParentID: &base, TreeID: treeID, Dependencies: source.Dependencies{Writes: []string{"new.txt", "gone.txt"}}}
	id, _ := source.ObjectID("revision", rev)
	body, _ := source.Canonical(map[string]any{"revision": rev, "tree": tree})
	d := consoleDetail{Baseline: base}
	if !d.readChanges(body, id) || len(d.Changes) != 2 || d.Changes[1].Kind != "Removed" {
		t.Fatal("missing diff")
	}
	if d.readChanges(body, base) {
		t.Fatal("wrong revision accepted")
	}
	d.Baseline = id
	if d.readChanges(body, id) {
		t.Fatal("wrong parent accepted")
	}
}

func TestConsoleDiffRequiresExactImportedTree(t *testing.T) {
	old := strings.Repeat("1", 64)
	tree := source.Tree{{Path: "changed.go", Blob: &old, Kind: "file"}, {Path: "gone.go", Blob: &old, Kind: "file"}}
	treeID, _ := source.ObjectID("tree", tree)
	rev := source.Revision{TreeID: treeID}
	id, _ := source.ObjectID("revision", rev)
	body, _ := source.Canonical(map[string]any{"revision": rev, "tree": tree})
	d := consoleDetail{Baseline: id, Changes: []consoleChange{{Path: "changed.go"}, {Path: "new.go"}, {Path: "gone.go", Kind: "Removed"}}}
	if d.compareBaseline(body, old) || !d.compareBaseline(body, treeID) {
		t.Fatal("baseline binding")
	}
	if d.Changes[0].Kind != "Modified" || d.Changes[0].Before != old || d.Changes[1].Kind != "Added" || d.Changes[2].Kind != "Removed" || d.Changes[2].Before != old {
		t.Fatal(d.Changes)
	}
}
