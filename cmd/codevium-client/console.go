// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
)

//go:embed console.html
var consoleHTML string

//go:embed console.css
var consoleCSS []byte
var consoleTemplate = template.Must(template.New("console").Parse(consoleHTML))

type console struct {
	host        string
	password    [32]byte
	script      []byte
	incarnation string
	projects    func(context.Context, int, string) (serverclient.ProjectPage, string, error)
	work        *localWork
	detail      func(context.Context, localWork) consoleDetail
}

func runConsole(ctx context.Context, args []string, out, diagnostic io.Writer) error {
	f := flag.NewFlagSet("console", flag.ContinueOnError)
	f.SetOutput(diagnostic)
	profile := f.String("config", "", "private workstation profile")
	inc := f.String("incarnation", "", "pinned deployment ID")
	password := f.String("password-file", "", "private file containing a separate browser password")
	port := f.Int("port", 0, "IPv4 loopback port (default automatic)")
	work := f.String("work", "", "optional selected private work file")
	project := f.String("project", "", "project for the selected work file")
	receipt := f.String("receipt", "", "original request from this profile's requests directory")
	commit := f.String("import-commit", "", "Git pin for a before/after file comparison")
	revision := f.String("revision", "", "proposal revision to inspect before acceptance")
	htmx := f.String("htmx", "", "optional local HTMX 2.0.8 minified script")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !source.ValidID(*inc, 64) || !filepath.IsAbs(*profile) || *port < 0 || *port > 65535 ||
		(*work == "" && (*project != "" || *commit != "" || *receipt != "" || *revision != "")) || (*receipt != "" && !source.ValidID(*receipt, 32)) || (*revision != "" && !source.ValidID(*revision, 64)) {
		return errors.New("provide an absolute profile and pinned incarnation; select a project and work file for details")
	}
	raw, err := security.ReadPrivate(*password, 128)
	secret := strings.TrimSpace(string(raw))
	if err != nil || len(secret) < 32 || strings.ContainsAny(secret, "\r\n") {
		return errors.New("use a private browser password file with at least 32 characters")
	}
	client, err := serverclient.Open(*profile)
	if err != nil {
		return err
	}
	defer client.Close()
	c := console{password: sha256.Sum256([]byte(secret)), incarnation: *inc, projects: client.Projects}
	if *htmx != "" {
		file, err := os.Open(*htmx)
		if err != nil {
			return err
		}
		defer file.Close()
		c.script, err = io.ReadAll(io.LimitReader(file, 100000))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(c.script)) != "22283ef68cb7545914f0a88a1bdedc7256a703d1d580c1d255217d0a50d31313" {
			return errors.New("expected pinned HTMX 2.0.8")
		}
	}
	if *work != "" {
		if !source.ValidID(*project, 32) {
			return errors.New("explicit project required for work")
		}
		w, err := loadWork(*work, *project)
		if err != nil {
			return err
		}
		var seed string
		if *commit != "" {
			g := gitImport{key: *inc + *project + *commit}
			if !source.ValidID(*commit, 40) || g.id("objective") != w.Objective {
				return errors.New("commit does not select this imported work")
			}
			seed = g.id("seed")
		}
		c.work = &w
		s := localSession{client, filepath.Dir(*profile), *project, *inc}
		c.detail = func(ctx context.Context, w localWork) consoleDetail {
			return observeConsole(ctx, s, w, *receipt, *revision, seed)
		}
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	c.host = ln.Addr().String()
	server := http.Server{Handler: &c, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 22 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	fmt.Fprintf(out, "http://%s/\n", c.host)
	err = server.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type consolePage struct {
	Projects                                []serverclient.Project
	Selected, After, Next, Notice, Observed string
	Enhanced                                bool
	Detail                                  *consoleDetail
}

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Host != c.host || r.Method != http.MethodGet || (r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "none" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
		http.Error(w, "Unavailable", http.StatusForbidden)
		return
	}
	user, pass, ok := r.BasicAuth()
	sum := sha256.Sum256([]byte(pass))
	if !ok || user != "owner" || subtle.ConstantTimeCompare(sum[:], c.password[:]) != 1 {
		h.Set("WWW-Authenticate", `Basic realm="Codevium"`)
		http.Error(w, "Sign in required", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/console.css":
		h.Set("Content-Type", "text/css")
		_, _ = w.Write(consoleCSS)
		return
	case "/htmx.js":
		if len(c.script) == 0 {
			http.NotFound(w, r)
			return
		}
		h.Set("Content-Type", "text/javascript")
		_, _ = w.Write(c.script)
		return
	case "/":
	default:
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	p := consolePage{Selected: q.Get("project"), After: q.Get("after"), Enhanced: len(c.script) > 0, Observed: time.Now().UTC().Format(time.RFC3339)}
	if p.Selected != "" && !source.ValidID(p.Selected, 32) || p.After != "" && !source.ValidID(p.After, 32) {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	page, inc, err := c.projects(ctx, 32, p.After)
	switch {
	case err != nil:
		p.Notice = "API unavailable. Check the SSH tunnel and profile, then refresh."
	case inc != c.incarnation:
		p.Notice = "Stale deployment. Confirm the current incarnation with the CLI."
	default:
		p.Projects = page.Projects
		if page.NextCursor != nil {
			p.Next = *page.NextCursor
		}
		if p.Selected != "" {
			visible := false
			for _, project := range p.Projects {
				if project.ID == p.Selected {
					visible = true
					break
				}
			}
			if !visible {
				if r.Header.Get("HX-Request") == "true" {
					p = consolePage{Notice: "Project unavailable. Access changed or the project moved. Return to Projects.", Observed: p.Observed}
					break
				}
				http.NotFound(w, r)
				return
			}
			if c.work != nil && c.work.Project == p.Selected {
				d := c.detail(ctx, *c.work)
				p.Detail = &d
			}
		}
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	_ = consoleTemplate.Execute(w, p)
}
