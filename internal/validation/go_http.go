// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

const GoHTTPProfile = "go-http-service/v1"

// GoHTTPBuildMode is shared by the signed manifest and the isolated guest.
func GoHTTPBuildMode(packages []string) (mode, proxy string) {
	if len(packages) != 0 {
		return "-mod=readonly", "file:///module-proxy"
	}
	return "-mod=vendor", "off"
}

// HTTPCheck is a bounded observation supplied by the governing controller.
// Checks run in this order, which permits cache warmup and stateful assertions.
type HTTPCheck struct {
	Body   string `json:"body"`
	ID     string `json:"id"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
}

func NewGoHTTPManifest(tool Tool, issuer, objective string, key ed25519.PublicKey, caps []string, checks []HTTPCheck) (Manifest, error) {
	if len(checks) == 0 || len(checks) > 16 {
		return Manifest{}, errors.New("invalid HTTP check count")
	}
	required := make([]string, 0, len(checks))
	ids := map[string]bool{}
	for _, c := range checks {
		if !source.ValidPath(c.ID) || strings.Contains(c.ID, "/") || len(c.ID) > 64 || ids[c.ID] || len(c.Body) > 4096 || c.Status < 200 || c.Status > 599 ||
			(c.Method != "GET" && c.Method != "HEAD" && c.Method != "POST") || len(c.Path) > 1024 || !strings.HasPrefix(c.Path, "/") || strings.HasPrefix(c.Path, "//") || strings.ContainsAny(c.Path, "\\#") {
			return Manifest{}, errors.New("invalid HTTP check")
		}
		if c.Body != "" && (c.Method == http.MethodHead || c.Status == http.StatusNoContent || c.Status == http.StatusNotModified) {
			return Manifest{}, errors.New("nonempty body expectation for bodyless HTTP response")
		}
		u, e := url.ParseRequestURI(c.Path)
		if e != nil || u.IsAbs() || u.Host != "" {
			return Manifest{}, errors.New("invalid HTTP check target")
		}
		ids[c.ID] = true
		required = append(required, c.ID)
	}
	slices.Sort(required)
	oracle, _ := source.ObjectID("go-http-oracle/v1", checks)
	// The governing identity owns its inputs after construction.
	tool.Argv = slices.Clone(tool.Argv)
	tool.Packages = slices.Clone(tool.Packages)
	tool.Files = maps.Clone(tool.Files)
	environment := Environment()
	if len(tool.Packages) != 0 {
		mode, proxy := GoHTTPBuildMode(tool.Packages)
		for i, value := range tool.Argv {
			if value == "-mod=vendor" {
				tool.Argv[i] = mode
			}
		}
		for i, value := range environment {
			if value == "GOPROXY=off" {
				environment[i] = "GOPROXY=" + proxy
			}
		}
	}
	return Manifest{CapabilityIDs: slices.Clone(caps), Environment: environment, Issuer: issuer, Oracle: oracle, Profile: GoHTTPProfile, PublicKey: slices.Clone(key), Required: required, Schema: "codevium.validation-fixture/v1", Scope: objective, TargetTrees: []string{}, Tool: tool, Trees: []string{}, HTTPChecks: slices.Clone(checks)}, nil
}

// AllowsComposition applies the versioned manifest's selection rule. The
// external-verifier profile chooses the exact tree at composition time. Its
// acceptance still requires the actual artifact and a verified signature.
func (m Manifest) AllowsComposition(treeID string) bool {
	if m.Profile == GoHTTPProfile {
		return len(m.Trees) == 0 && len(m.TargetTrees) == 0 && source.ValidID(treeID, 64)
	}
	return slices.Contains(m.TargetTrees, treeID)
}

// RunReviewedGoHTTP executes one already-reviewed local source tree. The
// caller must independently choose reviewedTreeID and arrange containment
// appropriate to the repository. The server never calls this method. Native
// process groups are cleanup boundaries, not isolation for untrusted Go code.
func RunReviewedGoHTTP(ctx context.Context, m Manifest, reviewedTreeID string, tree source.Tree, blobs map[string][]byte, scratch, cache string) ([]byte, []string, error) {
	id, e := source.ObjectID("tree", tree)
	if e != nil || m.Profile != GoHTTPProfile || !source.ValidID(reviewedTreeID, 64) || id != reviewedTreeID {
		return nil, nil, errors.New("exact reviewed Go/HTTP tree required")
	}
	// The local adapter only supports a standard-library main module, with no
	// replacement paths, toolchain directives, or external module dependencies.
	var module []byte
	for _, e := range tree {
		if e.Kind != "file" && e.Kind != "directory" {
			return nil, nil, errors.New("local reviewed runner rejects links")
		}
		if e.Path == "go.mod" && e.Blob != nil {
			module = blobs[*e.Blob]
		}
		if strings.HasSuffix(e.Path, "/go.mod") || strings.HasSuffix(e.Path, "go.work") {
			return nil, nil, errors.New("nested or workspace modules are unsupported by the local verifier")
		}
	}
	lines := strings.Split(strings.TrimSpace(string(module)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "module ") || !source.ValidPath(strings.TrimPrefix(lines[0], "module ")) || lines[1] != "" || (lines[2] != "go 1.27.2" && lines[2] != "go 1.27.4" && lines[2] != "go 1.27.5") {
		return nil, nil, errors.New("supported standard-library Go module required")
	}
	artifact, failed, _, err := runMeasured(ctx, m, tree, blobs, scratch, cache, true)
	return artifact, failed, err
}

func goHTTPOracle(ctx context.Context, endpoint string, checks []HTTPCheck) ([]string, error) {
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	fail := []string{}
	for _, check := range checks {
		r, e := http.NewRequestWithContext(ctx, check.Method, endpoint+check.Path, nil)
		if e != nil {
			return nil, e
		}
		res, e := client.Do(r)
		if e != nil {
			return nil, e
		}
		out, e := io.ReadAll(io.LimitReader(res.Body, 4097))
		res.Body.Close()
		if e != nil || len(out) > 4096 {
			return nil, errors.New("Go/HTTP oracle I/O or response limit")
		}
		if res.StatusCode != check.Status || string(out) != check.Body {
			fail = append(fail, check.ID)
		}
	}
	slices.Sort(fail)
	return fail, nil
}
