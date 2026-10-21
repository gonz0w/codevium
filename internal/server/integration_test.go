// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

func leaf(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, id, hostname string) (tls.Certificate, *x509.Certificate, []byte, []byte) {
	t.Helper()
	private, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "disposable leaf"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
	if id != "" {
		uri, _ := url.Parse("urn:codevium:principal:" + id)
		template.URIs = []*url.URL{uri}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		template.DNSNames = []string{hostname}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if hostname == "localhost" {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
	}
	der, e := x509.CreateCertificate(rand.Reader, template, ca, &private.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		t.Fatal(e)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	pair, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		t.Fatal(e)
	}
	return pair, cert, certPEM, keyPEM
}
func TestPostgresMultiProcessPublicationRecoveryAPI(t *testing.T) {
	runPostgresContract(t, false)
}
func TestPostgresFirstWorkflowRecoveryAPI(t *testing.T) {
	runPostgresContract(t, true)
}
func runPostgresContract(t *testing.T, firstWorkflow bool) {
	if os.Getenv("CODEVIUM_TEST_SERVER_LAB") != "owned-linux-arm64" {
		t.Skip("requires the explicitly owned PostgreSQL/TLS server-contract lab")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		t.Fatal("owned contract requires actual Linux ARM64 execution")
	}
	started := time.Now()
	defer func() {
		var usage syscall.Rusage
		if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
			t.Error("control RSS unavailable")
			return
		}
		rss := usage.Maxrss * 1024
		t.Logf("Linux control kernel high-water RSS bytes: %d", rss)
		if rss > 512<<20 {
			t.Error("control exceeded 512-MiB budget")
		}
	}()
	deadline, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	// The opt-in test refuses an unowned or ambiguous target before SQL mutation.
	raw, e := os.ReadFile("owner.json")
	if e != nil {
		t.Fatal(e)
	}
	var owner struct {
		Name      string `json:"name"`
		Token     string `json:"token"`
		Directory string `json:"directory"`
		Port      uint16 `json:"port"`
	}
	if json.Unmarshal(raw, &owner) != nil || owner.Name != "codevium-b02-"+owner.Token || owner.Directory != "/var/tmp/"+owner.Name {
		t.Fatal("invalid owned lab")
	}
	inspected, e := exec.CommandContext(deadline, "podman", "container", "inspect", owner.Name).Output()
	if e != nil {
		t.Fatal("owned lab unavailable")
	}
	var containers []struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if json.Unmarshal(inspected, &containers) != nil || len(containers) != 1 || containers[0].Config.Labels["io.codevium.b02.owner"] != owner.Token {
		t.Fatal("lab ownership mismatch")
	}
	envBytes, e := os.ReadFile("private.env")
	if e != nil {
		t.Fatal(e)
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(envBytes), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = v
		}
	}
	if values["B01_PG_PORT"] != strconv.Itoa(int(owner.Port)) {
		t.Fatal("lab port mismatch")
	}
	cfg, e := pgx.ParseConfig("host=127.0.0.1 user=codevium_lab dbname=codevium sslmode=disable passfile='' password=unused")
	if e != nil {
		t.Fatal("lab config unavailable")
	}
	cfg.Port = owner.Port
	cfg.Password = values["B01_PG_PASSWORD"]
	cfg.RuntimeParams = map[string]string{"application_name": "owned-b02-test", "statement_timeout": "5000", "lock_timeout": "1000"}
	admin, e := pgx.ConnectConfig(deadline, cfg)
	if e != nil {
		t.Fatal("owned lab DB unavailable")
	}
	defer admin.Close(context.Background())
	sql := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(deadline, q, args...); err != nil {
			t.Fatalf("owned fixture statement failed (%T)", err)
		}
	}
	sql("CREATE ROLE codevium_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS; CREATE ROLE codevium_worker NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE codevium_admin NOLOGIN NOSUPERUSER NOBYPASSRLS")
	var passwordSQL string
	if admin.QueryRow(deadline, "SELECT format('ALTER ROLE codevium_api PASSWORD %L',$1::text)", cfg.Password).Scan(&passwordSQL) != nil {
		t.Fatal("runtime password statement unavailable")
	}
	sql(passwordSQL)
	var dir string
	if firstWorkflow {
		// The owned run retains private configs/TLS/logs on failure for inspection.
		// A later separately authorized disposal can remove this private directory.
		dir = filepath.Join(os.Getenv("TMPDIR"), "first-workflow-private")
		if !filepath.IsAbs(dir) || os.Mkdir(dir, 0700) != nil {
			t.Fatal("fresh private workflow directory unavailable")
		}
	} else {
		dir = t.TempDir()
	}
	ca, caKey, caPEM := testCA(t)
	_, _, pgCert, pgKey := leaf(t, ca, caKey, "", "postgres.codevium.test")
	certPath := filepath.Join(dir, "postgres.crt")
	keyPath := filepath.Join(dir, "postgres.key")
	if os.WriteFile(certPath, pgCert, 0600) != nil || os.WriteFile(keyPath, pgKey, 0600) != nil {
		t.Fatal("private TLS fixture unavailable")
	}
	for _, command := range [][]string{{"cp", certPath, owner.Name + ":/tmp/codevium.crt"}, {"cp", keyPath, owner.Name + ":/tmp/codevium.key"}, {"exec", "--user", "root", owner.Name, "chown", "postgres:postgres", "/tmp/codevium.crt", "/tmp/codevium.key"}} {
		if exec.CommandContext(deadline, "podman", command...).Run() != nil {
			t.Fatal("owned DB TLS setup failed")
		}
	}
	sql("ALTER SYSTEM SET ssl_cert_file='/tmp/codevium.crt'")
	sql("ALTER SYSTEM SET ssl_key_file='/tmp/codevium.key'")
	sql("ALTER SYSTEM SET ssl='on'")
	sql("SELECT pg_reload_conf()")
	database := DatabaseConfig{Host: "127.0.0.1", Port: owner.Port, Database: "codevium", User: "codevium_api", Password: cfg.Password, RootCA: caPEM, ServerName: "postgres.codevium.test"}
	var api *Server
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); {
		api, e = Open(deadline, database, strings.Repeat("9", 32))
		if e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Roles are safe, but schema privilege validation correctly fails before install.
	if e == nil {
		api.Close()
		t.Fatal("uninstalled authority accepted")
	}
	sql(schemaSQL)
	api, e = Open(deadline, database, strings.Repeat("9", 32))
	if e != nil {
		t.Fatal("verified TLS DB connection failed")
	}
	api.Close()
	bad := database
	bad.ServerName = "wrong.codevium.test"
	if invalid, err := Open(deadline, bad, strings.Repeat("9", 32)); err == nil {
		invalid.Close()
		t.Fatal("DB name verification bypassed")
	}
	_, _, unrelated := testCA(t)
	bad = database
	bad.RootCA = unrelated
	if invalid, err := Open(deadline, bad, strings.Repeat("9", 32)); err == nil {
		invalid.Close()
		t.Fatal("DB CA verification bypassed")
	}
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	actor, peer := strings.Repeat("1", 32), strings.Repeat("2", 32)
	clientA, certA, _, _ := leaf(t, ca, caKey, actor, "")
	clientB, certB, _, _ := leaf(t, ca, caKey, peer, "")
	clientNew, newCert, _, _ := leaf(t, ca, caKey, actor, "")
	_, _, serverCert, serverKey := leaf(t, ca, caKey, "", "localhost")
	digest := strings.Repeat("d", 64)
	nonce := strings.Repeat("9", 32)
	incarnation := strings.Repeat("8", 64)
	sql("INSERT INTO codevium.authority_snapshots VALUES(1,$1,$2,$3,$4)", digest, strings.Repeat("7", 32), []byte("SQL authority fixture; not the security-controller codec"), make([]byte, 64))
	sql("INSERT INTO codevium.server_meta VALUES(true,1,$1,$2,1,$3,'active',NULL,false)", nonce, incarnation, digest)
	sql("INSERT INTO codevium_anchor.runtime(singleton,instance_nonce,security_epoch,snapshot_digest,active) VALUES(true,$1,1,$2,true)", nonce, digest)
	sql("INSERT INTO codevium.trust_roots VALUES($1,$2,1,false)", security.Fingerprint(ca.Raw), ca.Raw)
	for id, cert := range map[string]*x509.Certificate{actor: certA, peer: certB} {
		sql("INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after) VALUES($1,'agent',$2,$3,1,false,$4)", id, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter)
	}
	grant := charter{Actions: []string{"content:read", "content:write", "heartbeat", "project:discover"}, Budget: 100, Deadline: time.Now().Add(time.Hour).Unix(), Paths: []string{"."}}
	policyBody, _ := source.Canonical(grant)
	policy := source.ID("policy", policyBody)
	contents := map[string][]byte{a: []byte("native source in project A"), b: []byte("native source in project B"), c: []byte("foreign private source in project C")}
	for project, body := range contents {
		sql("INSERT INTO codevium.projects VALUES($1,$2,$3)", project, "project-"+project[:1], source.ServerSourceProfile)
		sql("INSERT INTO codevium.policies VALUES($1,$2,$3)", project, policy, policyBody)
		sql("INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) VALUES($1,1,1,$2)", project, policy)
		who := actor
		if project == c {
			who = peer
		}
		sql("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)", project, who, grant.Actions)
		sql("INSERT INTO codevium.blobs VALUES($1,$2,$3,$4)", project, oracleBlobID(body), body, len(body))
		sql("INSERT INTO codevium.project_usage(project_id,limit_bytes,used_bytes) VALUES($1,$2,$3)", project, 512<<20, len(body))
	}
	certFile, keyFile := filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	if os.WriteFile(certFile, serverCert, 0600) != nil || os.WriteFile(keyFile, serverKey, 0600) != nil {
		t.Fatal("private API TLS fixture unavailable")
	}
	binary, e := filepath.Abs(os.Getenv("CODEVIUM_TEST_SERVER_BINARY"))
	if e != nil || os.Getenv("CODEVIUM_TEST_SERVER_BINARY") == "" {
		t.Fatal("server binary missing")
	}
	var totalAPIPeaks int64
	var measuredAPIs int
	t.Cleanup(func() {
		t.Logf("conservative sum of all API process high-water RSS bytes (including restart): %d", totalAPIPeaks)
		if measuredAPIs != 3 || totalAPIPeaks <= 0 {
			t.Error("API resource evidence incomplete")
		}
		if totalAPIPeaks > 1<<30 {
			t.Error("API aggregate RSS upper bound exceeded 1 GiB")
		}
	})
	startAPI := func(index int) (string, *exec.Cmd) {
		t.Helper()
		file := filepath.Join(dir, fmt.Sprintf("api-%d.json", index))
		config := struct {
			ActivationNonce   string         `json:"activation_nonce"`
			Database          DatabaseConfig `json:"database"`
			Listen            string         `json:"listen"`
			Schema            string         `json:"schema"`
			ServerCertificate string         `json:"server_certificate"`
			ServerKey         string         `json:"server_key"`
		}{nonce, database, "127.0.0.1:0", "codevium.server-config/v1", certFile, keyFile}
		body, _ := source.Canonical(config)
		if os.WriteFile(file, body, 0600) != nil {
			t.Fatal("private API config unavailable")
		}
		cmd := exec.CommandContext(deadline, binary, "--config", file)
		if firstWorkflow {
			self, err := os.Executable()
			if err != nil {
				t.Fatal("test binary unavailable")
			}
			cmd = exec.CommandContext(deadline, self, "-test.run=^TestPostgresFirstWorkflowAPIChild$", "-test.v=false", "-test.timeout=110s")
			cmd.Env = append(os.Environ(), "CODEVIUM_TEST_FIRST_WORKFLOW_CONFIG="+file)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		log, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("api-%d.log", index)), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = log
		if err = cmd.Start(); err != nil {
			t.Fatal("API process failed to start")
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = log.Close()
			if cmd.ProcessState == nil {
				t.Error("API process usage unavailable")
				return
			}
			usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
			if !ok || usage.Maxrss <= 0 {
				t.Error("API kernel RSS unavailable")
				return
			}
			rss := usage.Maxrss * 1024
			totalAPIPeaks += rss
			measuredAPIs++
			t.Logf("Linux API process %d kernel high-water RSS bytes: %d", index, rss)
			if rss > 512<<20 {
				t.Error("API exceeded 512-MiB budget")
			}
		})
		ready := make(chan string, 1)
		go func() {
			scanner := bufio.NewScanner(stdout)
			if scanner.Scan() {
				ready <- scanner.Text()
			} else {
				ready <- ""
			}
		}()
		select {
		case line := <-ready:
			const prefix = "Codevium API listening on "
			if !strings.HasPrefix(line, prefix) {
				t.Fatal("API failed before readiness")
			}
			return "https://" + strings.TrimPrefix(line, prefix), cmd
		case <-time.After(8 * time.Second):
			t.Fatal("API readiness timeout")
			return "", nil
		}
	}
	bridgePort, loseCommit, commitObserved := commitBridge(t, deadline, database, pgCert, pgKey)
	database.Port = bridgePort
	first, process := startAPI(1)
	second, _ := startAPI(2)
	makeClient := func(cert tls.Certificate) *http.Client {
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}, MaxIdleConnsPerHost: 2}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 6 * time.Second}
	}
	agentA, agentB, agentNew := makeClient(clientA), makeClient(clientB), makeClient(clientNew)
	get := func(client *http.Client, address, path string, status int) []byte {
		t.Helper()
		response, err := client.Get(address + path)
		if err != nil {
			t.Fatal("authenticated API request failed")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, (32<<20)+1))
		if err != nil || response.StatusCode != status {
			t.Fatalf("API status=%d expected=%d", response.StatusCode, status)
		}
		if status == 200 && response.Header.Get("Codevium-Incarnation") != incarnation {
			t.Fatal("authority incarnation changed")
		}
		return body
	}
	if firstWorkflow {
		firstWorkflowContracts(t, deadline, admin, agentA, agentB, first, second, c, actor, peer, incarnation, loseCommit, commitObserved, process, startAPI, makeClient, ca, caKey, database)
		return
	}
	var page projectPage
	if json.Unmarshal(get(agentA, first, "/v1/projects?limit=1", 200), &page) != nil || len(page.Projects) != 1 || page.Projects[0].ID != a || page.NextCursor == nil || *page.NextCursor != a {
		t.Fatal("authorized first page differs")
	}
	if json.Unmarshal(get(agentA, second, "/v1/projects?after="+a, 200), &page) != nil || len(page.Projects) != 1 || page.Projects[0].ID != b || page.NextCursor != nil {
		t.Fatal("authorized next page differs")
	}
	if json.Unmarshal(get(agentB, first, "/v1/projects", 200), &page) != nil || len(page.Projects) != 1 || page.Projects[0].ID != c {
		t.Fatal("foreign catalog exposed")
	}
	path := func(project string) string {
		return "/v1/projects/" + project + "/content/" + oracleBlobID(contents[project])
	}
	for i := range 24 {
		address := first
		if i%2 != 0 {
			address = second
		}
		if !bytes.Equal(get(agentA, address, path(a), 200), contents[a]) {
			t.Fatal("source bytes differ")
		}
		get(agentA, address, path(c), 403)
	}
	get(agentA, first, "/v1/projects?limit=1&limit=2", 400)
	get(agentA, first, "/v1/projects?limit=%zz", 400)
	get(agentA, first, "/v1/projects/"+a+"/content/"+strings.Repeat("0", 64), 404)
	heartbeatContracts(t, deadline, admin, agentA, agentB, first, second, a, b, c, actor, peer, incarnation, loseCommit, commitObserved)
	publicationContracts(t, deadline, admin, agentA, agentB, first, second, a, b, c, actor, peer, incarnation, loseCommit, commitObserved)
	publicationCrashContract(t, deadline, admin, agentA, first, second, a, actor, incarnation, process)
	restarted, _ := startAPI(3)
	first = restarted
	get(agentA, first, path(b), 200)
	// Read the actual maximum incompressible object through the native API.
	large := make([]byte, 32<<20)
	if _, e = rand.Read(large); e != nil {
		t.Fatal(e)
	}
	largeID := oracleBlobID(large)
	uploadRequest(t, agentA, first, b, largeID, strings.Repeat("f", 32), incarnation, time.Now().Add(45*time.Second).Unix(), large, 200)
	largePath := "/v1/projects/" + b + "/content/" + largeID
	if !bytes.Equal(get(agentA, second, largePath, 200), large) {
		t.Fatal("maximum binary transfer differs")
	}
	canceledUploadContract(t, deadline, admin, agentA, first, b, largeID, incarnation)
	// A client that stops reading holds its one maximum-object reservation. A
	// second transfer must fail bounded admission; cancel then prove reclamation.
	stalled, err := agentA.Get(second + largePath)
	if err != nil || stalled.StatusCode != 200 {
		t.Fatal("stalled transfer setup failed")
	}
	get(agentA, second, largePath, 503)
	_ = stalled.Body.Close()
	reclaimed := false
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		response, err := agentA.Get(second + largePath)
		if err != nil {
			t.Fatal("canceled transfer recovery failed")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, (32<<20)+1))
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode == 200 {
			if !bytes.Equal(body, large) {
				t.Fatal("reclaimed transfer bytes differ")
			}
			reclaimed = true
			break
		}
		if response.StatusCode != 503 {
			t.Fatal("unexpected byte admission outcome")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !reclaimed {
		t.Fatal("canceled transfer retained byte reservation")
	}
	// A real held authorization row blocks A while B commits its authorized read.
	hold, e := admin.Begin(deadline)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = hold.Exec(deadline, "SELECT project_id FROM codevium.project_authority WHERE project_id=$1 FOR UPDATE", a); e != nil {
		t.Fatal(e)
	}
	slow := make(chan error, 1)
	go func() {
		response, err := agentA.Get(first + path(a))
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != 200 {
				err = fmt.Errorf("blocked request status %d", response.StatusCode)
			}
		}
		slow <- err
	}()
	blocked := false
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		var n int
		if admin.QueryRow(deadline, "SELECT count(*) FROM pg_stat_activity WHERE application_name='codevium-api' AND wait_event_type='Lock'").Scan(&n) != nil {
			t.Fatal("lock observation failed")
		}
		if n > 0 {
			blocked = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		_ = hold.Rollback(deadline)
		t.Fatal("request did not reach held SQL boundary")
	}
	before := time.Now()
	get(agentA, second, path(b), 200)
	if time.Since(before) > time.Second {
		t.Fatal("independent project blocked")
	}
	if hold.Commit(deadline) != nil {
		t.Fatal("held authority release failed")
	}
	if err := <-slow; err != nil {
		t.Fatal(err)
	}
	// Existing TLS connections must consult current SQL identity/root state.
	sql("UPDATE codevium.principals SET revoked=true,credential_epoch=2 WHERE id=$1", actor)
	get(agentA, first, "/v1/projects", 401)
	get(agentA, second, "/v1/projects", 401)
	get(agentB, second, "/v1/projects", 200)
	sql("UPDATE codevium.principals SET revoked=false,credential_epoch=3,cert_sha256=$1,certificate=$2,not_after=$3 WHERE id=$4", security.Fingerprint(newCert.Raw), newCert.Raw, newCert.NotAfter, actor)
	get(agentA, first, "/v1/projects", 401)
	get(agentNew, first, "/v1/projects", 200)
	get(agentNew, second, "/v1/projects", 200)
	sql("UPDATE codevium.trust_roots SET revoked=true,epoch=2")
	get(agentB, second, "/v1/projects", 401)
	sql("UPDATE codevium.trust_roots SET revoked=false,epoch=3")
	sql("UPDATE codevium_anchor.runtime SET instance_nonce=$1", strings.Repeat("6", 32))
	get(agentNew, first, "/v1/projects", 503)
	get(agentNew, second, "/v1/projects", 503)
	sql("UPDATE codevium_anchor.runtime SET instance_nonce=$1", nonce)
	sql("ALTER TABLE codevium.blobs DISABLE TRIGGER USER")
	sql("UPDATE codevium.blobs SET body=$1 WHERE project_id=$2 AND id=$3", bytes.Repeat([]byte("z"), len(contents[a])), a, oracleBlobID(contents[a]))
	sql("ALTER TABLE codevium.blobs ENABLE TRIGGER USER")
	badResponse := get(agentNew, first, path(a), 503)
	if bytes.Contains(badResponse, []byte("zzzz")) {
		t.Fatal("corrupt source leaked")
	}
	grant.Deadline = time.Now().Add(-time.Second).Unix()
	expired, _ := source.Canonical(grant)
	expiredID := source.ID("policy", expired)
	sql("INSERT INTO codevium.policies VALUES($1,$2,$3)", a, expiredID, expired)
	sql("UPDATE codevium.project_authority SET charter_id=$1,version=2,policy_epoch=2 WHERE project_id=$2", expiredID, a)
	if json.Unmarshal(get(agentNew, second, "/v1/projects?limit=1", 200), &page) != nil || len(page.Projects) != 1 || page.Projects[0].ID != b || page.NextCursor != nil {
		t.Fatal("expired charter broke authorized pagination")
	}
	get(agentNew, first, path(a), 403)
	get(agentNew, first, path(b), 200)
	get(agentNew, first, "/v1/projects/"+a+"/receipts/"+strings.Repeat("3", 32), 403)
	t.Logf("actual PostgreSQL TLS, two independent API processes plus restart, durable publication/receipts and server-confirmed lost COMMIT acknowledgment, project/charter isolation, current cert/root revocation, binary integrity and fresh-anchor denial passed in %.3fs", time.Since(started).Seconds())
}
