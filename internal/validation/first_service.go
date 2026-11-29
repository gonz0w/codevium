// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

const FirstServiceProfile = "first-go-service-pilot/v1"

//go:embed fixture/first-service.txt
var firstServiceProjectSource string

//go:embed first_service.go
var firstServiceOracleInputs []byte

var firstServiceRules = []string{"HEALTH-DRAINING", "HEALTH-READY"}

func FirstServiceInputDigest() string { return Raw([]byte(firstServiceProjectSource)) }

// FirstServiceVariant adapts the checked-in Go service to the verifier's
// loopback readiness protocol. Every executable input is selected from a
// finite catalog. Callers cannot supply source, build flags or checks here.
func FirstServiceVariant(draining, cache, repair bool) (source.Tree, map[string][]byte) {
	main := strings.NewReplacer(
		"\"log\"", "\"log\"\n \"fmt\"\n \"net\"",
		"\"os\"\n", "",
		"address := os.Getenv(\"CODEVIUM_LISTEN\")\n\tif address == \"\" {\n\t\tlog.Fatal(\"CODEVIUM_LISTEN is required\")\n\t}", "listener, err := net.Listen(\"tcp\", \"127.0.0.1:0\")\nif err != nil { log.Fatal(err) }; defer listener.Close()",
		"w.Write([]byte(\"healthy\\n\"))", "writeHealth(w, r)",
		"Addr: address, ", "",
		"log.Fatal(server.ListenAndServe())", "fmt.Println(listener.Addr().String()); log.Fatal(server.Serve(listener))",
	).Replace(firstServiceProjectSource)
	state := "package main\nimport \"net/http\"\nfunc healthStatus(r *http.Request) int { return http.StatusOK }\n"
	if draining {
		state = "package main\nimport \"net/http\"\nfunc healthStatus(r *http.Request) int { if r.URL.Query().Get(\"draining\")==\"1\" { return http.StatusServiceUnavailable }; return http.StatusOK }\n"
	}
	writer := "package main\nimport \"net/http\"\nfunc writeHealth(w http.ResponseWriter,r *http.Request) { status:=healthStatus(r); w.WriteHeader(status); if status==200 { w.Write([]byte(\"healthy\\n\")) } else { w.Write([]byte(\"draining\\n\")) } }\n"
	if cache {
		cacheGuard := "warm.Load()"
		if repair {
			cacheGuard += " && r.URL.Query().Get(\"draining\")!=\"1\""
		}
		writer = "package main\nimport ( \"net/http\"; \"sync/atomic\" )\nvar warm atomic.Bool\nfunc writeHealth(w http.ResponseWriter,r *http.Request) { if " + cacheGuard + " { w.Write([]byte(\"healthy\\n\")); return }; status:=healthStatus(r); w.WriteHeader(status); if status==200 { warm.Store(true); w.Write([]byte(\"healthy\\n\")) } else { w.Write([]byte(\"draining\\n\")) } }\n"
	}
	files := map[string]string{
		"go.mod":  "module example.test/codevium-health\n\ngo 1.27.2\n",
		"main.go": main, "health.go": state, "cache.go": writer,
	}
	tree := source.Tree{}
	blobs := map[string][]byte{}
	for path, content := range files {
		b := []byte(content)
		id := source.ID("blob", b)
		blobs[id] = b
		tree = append(tree, source.Entry{Path: path, Blob: &id, Kind: "file", Mode: 0644})
	}
	slices.SortFunc(tree, func(a, b source.Entry) int { return strings.Compare(a.Path, b.Path) })
	return tree, blobs
}

func NewFirstServiceManifest(tool Tool, issuer, scope string, key ed25519.PublicKey, caps []string) Manifest {
	trees, targets := []string{}, []string{}
	for _, v := range [][3]bool{{false, false, false}, {true, false, false}, {false, true, false}, {true, true, false}, {true, true, true}} {
		t, _ := FirstServiceVariant(v[0], v[1], v[2])
		id, _ := source.ObjectID("tree", t)
		trees = append(trees, id)
		if v[0] && v[1] {
			targets = append(targets, id)
		}
	}
	slices.Sort(trees)
	slices.Sort(targets)
	return Manifest{CapabilityIDs: caps, Environment: Environment(), Issuer: issuer, Oracle: source.ID("oracle", firstServiceOracleInputs), Profile: FirstServiceProfile, PublicKey: key, Required: slices.Clone(firstServiceRules), Schema: "codevium.validation-fixture/v1", Scope: scope, TargetTrees: targets, Tool: tool, Trees: trees}
}

func firstServiceOracle(ctx context.Context, endpoint string) ([]string, error) {
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	check := func(method, path string, code int, body string) (bool, error) {
		r, e := http.NewRequestWithContext(ctx, method, endpoint+path, nil)
		if e != nil {
			return false, e
		}
		res, e := client.Do(r)
		if e != nil {
			return false, e
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 257))
		if e != nil || len(b) > 256 {
			return false, errors.New("first service oracle response limit or I/O")
		}
		return res.StatusCode == code && (body == "" || string(b) == body), nil
	}
	fail := []string{}
	for _, scenario := range []struct {
		method, path, body, rule string
		code                     int
	}{
		{"GET", "/healthz", "healthy\n", "HEALTH-READY", 200},
		{"GET", "/healthz?draining=1", "draining\n", "HEALTH-DRAINING", 503},
		{"POST", "/healthz", "", "HEALTH-READY", 405},
		{"GET", "/missing", "", "HEALTH-READY", 404},
	} {
		ok, e := check(scenario.method, scenario.path, scenario.code, scenario.body)
		if e != nil {
			return nil, e
		}
		if !ok {
			fail = append(fail, scenario.rule)
		}
	}
	slices.Sort(fail)
	return slices.Compact(fail), nil
}
