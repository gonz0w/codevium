// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

func leaf(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, id, hostname string) (tls.Certificate, *x509.Certificate, []byte, []byte) {
	return labLeaf(t, ca, key, id, hostname, 30*time.Minute)
}

func labLeaf(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, id, hostname string, lifetime time.Duration) (tls.Certificate, *x509.Certificate, []byte, []byte) {
	t.Helper()
	private, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "disposable leaf"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature}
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

type postgresScenario int

const (
	publicationRecovery postgresScenario = iota
	pilotRecovery
	productionRecovery
	projectAdministration
	workerRecovery
	resilienceRecovery
	loadPreflight
	sustainedLoad
	leasedPreflight
	leasedSustained
	governedPreflight
	governedSustained
	workerSaturation
	workerLoadRecovery
)

func TestPostgresMultiProcessPublicationRecoveryAPI(t *testing.T) {
	runPostgresContract(t, publicationRecovery)
}
func TestPostgresFirstWorkflowRecoveryAPI(t *testing.T) {
	runPostgresContract(t, pilotRecovery)
}
func TestPostgresProductionFirstWorkAPI(t *testing.T) {
	runPostgresContract(t, productionRecovery)
}
func TestPostgresProjectAdminAPI(t *testing.T) {
	runPostgresContract(t, projectAdministration)
}
func runPostgresContract(t *testing.T, scenario postgresScenario) {
	saturation := scenario == workerSaturation || scenario == workerLoadRecovery
	combined := saturation || scenario == governedPreflight || scenario == governedSustained
	leased := combined || scenario == leasedPreflight || scenario == leasedSustained
	httpLoad := scenario == loadPreflight || scenario == sustainedLoad || leased
	firstWorkflow := scenario != publicationRecovery && scenario != resilienceRecovery && !httpLoad
	projectAdmin := scenario == projectAdministration
	lab := os.Getenv("CODEVIUM_TEST_SERVER_LAB")
	if lab != "owned-linux-arm64" && lab != "owned-darwin-arm64-component" {
		t.Skip("requires the explicitly owned PostgreSQL/TLS server-contract lab")
	}
	if scenario == productionRecovery && lab != "owned-linux-arm64" {
		t.Fatal("production executable case requires the owned Linux fixture")
	}
	if !contractPlatform(lab, runtime.GOOS, runtime.GOARCH, firstWorkflow) {
		t.Fatal("owned contract platform or component scope mismatch")
	}
	if firstWorkflow && scenario != workerRecovery && os.Getenv("CODEVIUM_TEST_ADMIN_BINARY") == "" {
		t.Fatal("integrated first-workflow requires the exact captured Admin binary")
	}
	started := time.Now()
	var clientPeak int64
	defer func() {
		var usage syscall.Rusage
		if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
			t.Error("control RSS unavailable")
			return
		}
		rss := contractRSSBytes(usage.Maxrss, runtime.GOOS)
		t.Logf("%s control kernel high-water RSS bytes: %d", contractOSLabel(), rss)
		if rss+clientPeak > 512<<20 {
			t.Error("control and upload client exceeded 512-MiB budget")
		}
	}()
	budget := 120 * time.Second
	if os.Getenv("CODEVIUM_TEST_LOCAL_VM") != "" {
		budget = 185 * time.Second
	}
	lifetime := 30 * time.Minute
	if scenario == leasedPreflight {
		budget = 210 * time.Second
	}
	if scenario == sustainedLoad || scenario == leasedSustained {
		budget = 1950 * time.Second
		lifetime = 35 * time.Minute
	}
	if combined {
		budget = 360 * time.Second
		if saturation {
			budget = 600 * time.Second
		}
		lifetime = 40 * time.Minute
		if scenario == governedSustained {
			budget = 2100 * time.Second
		}
	}
	deadline, cancel := context.WithTimeout(context.Background(), budget)
	// Later child cleanup must verify and retire owned APIs before cancellation.
	t.Cleanup(cancel)
	// The opt-in test refuses an unowned or ambiguous target before SQL mutation.
	raw, e := os.ReadFile("owner.json")
	if e != nil {
		t.Fatal(e)
	}
	var owner contractOwner
	if json.Unmarshal(raw, &owner) != nil {
		t.Fatal("invalid owned lab")
	}
	mac := lab == "owned-darwin-arm64-component"
	if mac {
		verifyMacContractOwner(t, deadline, owner)
	} else {
		if owner.Name != "codevium-b02-"+owner.Token || owner.Directory != "/var/tmp/"+owner.Name {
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
	}
	envBytes, e := os.ReadFile("private.env")
	if mac {
		envBytes, e = security.ReadPrivate("private.env", 16384)
	}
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
	databaseName := "codevium"
	localPilot := mac && scenario == pilotRecovery
	if localPilot {
		databaseName = "codevium_poc"
	}
	cfg, e := pgx.ParseConfig("host=127.0.0.1 user=codevium_lab dbname=" + databaseName + " sslmode=disable passfile='' password=unused")
	if e != nil {
		t.Fatal("lab config unavailable")
	}
	cfg.Port = owner.Port
	if mac {
		cfg.Host = filepath.Join(owner.Directory, "socket")
	}
	cfg.Password = values["B01_PG_PASSWORD"]
	cfg.RuntimeParams = map[string]string{"application_name": "owned-b02-test", "statement_timeout": "5000", "lock_timeout": "1000"}
	admin, e := pgx.ConnectConfig(deadline, cfg)
	if e != nil {
		t.Fatal("owned lab DB unavailable")
	}
	defer admin.Close(context.Background())
	if mac {
		verifyMacContractDatabase(t, deadline, owner, admin)
	}
	sql := func(q string, args ...any) {
		t.Helper()
		if mac {
			verifyMacContractOwner(t, deadline, owner)
		}
		if _, err := admin.Exec(deadline, q, args...); err != nil {
			t.Fatalf("owned fixture statement failed (%T)", err)
		}
	}
	var expirySQL string
	if admin.QueryRow(deadline, "SELECT format('ALTER ROLE codevium_lab VALID UNTIL %L',(clock_timestamp()+interval '1 hour')::text)").Scan(&expirySQL) != nil {
		t.Fatal("fixture bootstrap expiry statement unavailable")
	}
	sql(expirySQL)
	sql("CREATE ROLE codevium_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS; CREATE ROLE codevium_worker NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS; CREATE ROLE codevium_admin NOLOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS")
	var passwordSQL string
	if admin.QueryRow(deadline, "SELECT format('ALTER ROLE codevium_api PASSWORD %L VALID UNTIL %L',$1::text,(clock_timestamp()+interval '1 hour')::text)", cfg.Password).Scan(&passwordSQL) != nil {
		t.Fatal("runtime password statement unavailable")
	}
	sql(passwordSQL)
	var fixtureLoginsBounded bool
	if admin.QueryRow(deadline, "SELECT count(*)=2 AND bool_and(rolcanlogin AND rolvaliduntil IS NOT NULL AND rolvaliduntil>clock_timestamp() AND rolvaliduntil<=clock_timestamp()+interval '1 hour') FROM pg_roles WHERE rolname IN ('codevium_lab','codevium_api')").Scan(&fixtureLoginsBounded) != nil || !fixtureLoginsBounded {
		t.Fatal("both fixture login expiries must be positive and within one hour")
	}
	var dir string
	if firstWorkflow || os.Getenv("CODEVIUM_TEST_RETAIN_READ_API") == "1" {
		// The owned run retains private configs/TLS/logs on failure for inspection.
		// A later separately authorized disposal can remove this private directory.
		name := "first-workflow-private"
		if projectAdmin {
			name = "project-admin-private"
		} else if !firstWorkflow {
			name = "read-api-private"
		}
		dir = filepath.Join(os.Getenv("TMPDIR"), name)
		if !filepath.IsAbs(dir) || os.Mkdir(dir, 0700) != nil {
			t.Fatal("fresh private workflow directory unavailable")
		}
	} else {
		dir = t.TempDir()
	}
	ca, caKey, caPEM := testCA(t)
	_, _, pgCert, pgKey := labLeaf(t, ca, caKey, "", "postgres.codevium.test", lifetime)
	certPath := filepath.Join(dir, "postgres.crt")
	keyPath := filepath.Join(dir, "postgres.key")
	if os.WriteFile(certPath, pgCert, 0600) != nil || os.WriteFile(keyPath, pgKey, 0600) != nil {
		t.Fatal("private TLS fixture unavailable")
	}
	if mac {
		// Bootstrap used the private SCRAM Unix socket. TCP is hostssl-only;
		// reload enables verified TLS without restarting PostgreSQL.
		setMacContractTLS(t, deadline, owner, admin, certPath, keyPath)
	} else {
		for _, command := range [][]string{{"cp", certPath, owner.Name + ":/tmp/codevium.crt"}, {"cp", keyPath, owner.Name + ":/tmp/codevium.key"}, {"exec", "--user", "root", owner.Name, "chown", "postgres:postgres", "/tmp/codevium.crt", "/tmp/codevium.key"}} {
			if exec.CommandContext(deadline, "podman", command...).Run() != nil {
				t.Fatal("owned DB TLS setup failed")
			}
		}
		sql("ALTER SYSTEM SET ssl_cert_file='/tmp/codevium.crt'")
		sql("ALTER SYSTEM SET ssl_key_file='/tmp/codevium.key'")
		sql("ALTER SYSTEM SET ssl='on'")
		sql("SELECT pg_reload_conf()")
	}
	database := DatabaseConfig{Host: "127.0.0.1", Port: owner.Port, Database: databaseName, User: "codevium_api", Password: cfg.Password, RootCA: caPEM, ServerName: "postgres.codevium.test"}
	bridgePort, loseCommit, commitObserved := commitBridge(t, deadline, database, pgCert, pgKey)
	var acceptancePort uint16
	var loseAcceptance *atomic.Bool
	var acceptanceObserved <-chan struct{}
	if firstWorkflow && !projectAdmin && scenario != workerRecovery {
		acceptancePort, loseAcceptance, acceptanceObserved = commitBridgeTarget(t, deadline, database, pgCert, pgKey, "INSERT INTO codevium.acceptances(")
	}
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
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	actor, peer := strings.Repeat("1", 32), strings.Repeat("2", 32)
	clientA, certA, clientPEM, clientKeyPEM := leaf(t, ca, caKey, actor, "")
	clientB, certB, _, _ := leaf(t, ca, caKey, peer, "")
	var clientNew tls.Certificate
	var newCert *x509.Certificate
	if !projectAdmin {
		clientNew, newCert, _, _ = leaf(t, ca, caKey, actor, "")
	}
	_, _, serverCert, serverKey := labLeaf(t, ca, caKey, "", "localhost", lifetime)
	var workflowController, governingVerifier tls.Certificate
	var governingSigner ed25519.PrivateKey
	var installation InstallStatus
	var workflowInstall FreshInstall
	var workflowSigner ed25519.PrivateKey // Parent test harness only; never child config.
	var workflowWitnessDirectory string
	adminResources := &principalAdminResources{}
	if firstWorkflow {
		input, pair, initial, signer := workflowInstallFixture(t, ca, caKey, certA, certB)
		for i := range initial.Snapshot.Registry.Principals {
			if initial.Snapshot.Registry.Principals[i].PrincipalID == initial.Snapshot.ControllerID {
				initial.Snapshot.Registry.Principals[i].GlobalActions = []string{"server:principals:manage", "server:recover"}
				if projectAdmin {
					p := &initial.Snapshot.Registry.Principals[i]
					p.GlobalActions = []string{"server:principals:manage", "server:projects:create", "server:recover"}
					standing := *p.ControllerCharter
					standing.MaxTotalProjects = 5
					standing.ProjectActions = append(append([]string(nil), standing.ProjectActions...), "project:authority")
					slices.Sort(standing.ProjectActions)
					p.ControllerCharter = &standing
				}
			}
		}
		if scenario == workerRecovery {
			installWorkerFixture(&initial.Snapshot.Registry, c, peer)
		} else if !projectAdmin {
			governingVerifier, governingSigner = attachGoverningVerifier(t, ca, caKey, &initial.Snapshot.Registry)
		}
		input.Witness = signInstall(t, initial, signer)
		workflowInstall, workflowSigner = input, signer
		workflowController = pair
		sql("CREATE ROLE codevium_installer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS; GRANT CREATE ON DATABASE " + databaseName + " TO codevium_installer; GRANT codevium_admin TO codevium_installer")
		if admin.QueryRow(deadline, "SELECT format('ALTER ROLE codevium_installer PASSWORD %L VALID UNTIL %L',$1::text,(clock_timestamp()+interval '1 hour')::text)", cfg.Password).Scan(&passwordSQL) != nil {
			t.Fatal("installer credential fixture unavailable")
		}
		sql(passwordSQL)
		installDatabase := database
		installDatabase.User = "codevium_installer"
		installer, err := OpenInstaller(deadline, installDatabase)
		if err != nil {
			t.Fatal("verified installer connection failed")
		}
		// NOINHERIT does not prevent SET ROLE: reject maintenance membership.
		sql("GRANT codevium_admin TO codevium_api")
		if _, err = StageFreshInstall(deadline, installer, input); err == nil {
			t.Fatal("runtime maintenance membership admitted")
		}
		sql("REVOKE codevium_admin FROM codevium_api")
		// A user namespace named pgx is not PostgreSQL's reserved pg_ namespace.
		sql("CREATE SCHEMA pgx")
		if _, err = StageFreshInstall(deadline, installer, input); err == nil {
			t.Fatal("nonempty pgx destination admitted")
		}
		sql("DROP SCHEMA pgx")
		installation, err = StageFreshInstall(deadline, installer, input)
		if err != nil || installation.State != "installed-recovering" {
			t.Fatal("fresh installation did not stage recovering", err)
		}
		if observed, err := InspectFreshInstall(deadline, installer, input); err != nil || observed != installation {
			t.Fatal("exact installation observation failed", err)
		}
		if _, err = StageFreshInstall(deadline, installer, input); err == nil {
			t.Fatal("populated destination reinitialized")
		}
		probe, err := Open(deadline, database, input.ActivationNonce)
		if err != nil {
			t.Fatal(err)
		}
		if tx, _, err := probe.authenticate(deadline, []*x509.Certificate{certA}, "", ""); err == nil {
			rollback(tx)
			t.Fatal("recovering installation admitted an API request")
		}
		probe.Close()
		witnessDirectory := filepath.Join(dir, "security-witness")
		workflowWitnessDirectory = witnessDirectory
		if err = os.Mkdir(witnessDirectory, 0700); err != nil {
			t.Fatal("fresh private witness fixture unavailable")
		}
		// An imported public-key row must match the signed registry before any
		// witness is published or activation is attempted.
		sql("UPDATE codevium.project_keys SET revoked=true WHERE principal_id=$1", actor)
		if _, err = FinishFreshInstall(deadline, installer, witnessDirectory, input); err == nil {
			t.Fatal("changed imported keys activated")
		}
		if entries, err := os.ReadDir(witnessDirectory); err != nil || len(entries) != 0 {
			t.Fatal("witness published before imported authority verification")
		}
		sql("UPDATE codevium.project_keys SET revoked=false WHERE principal_id=$1", actor)
		finishDatabase := installDatabase
		finishDatabase.Port = bridgePort
		finisher, err := OpenInstaller(deadline, finishDatabase)
		if err != nil {
			t.Fatal("verified finish bridge unavailable")
		}
		loseCommit.Store(true)
		installation, err = FinishFreshInstall(deadline, finisher, witnessDirectory, input)
		if err == nil || installation.State != "unknown" {
			t.Fatal("lost activation COMMIT acknowledgement was accepted", err)
		}
		select {
		case <-commitObserved:
		case <-time.After(time.Second):
			t.Fatal("backend-confirmed activation COMMIT not observed")
		}
		_ = finisher.Close(deadline)
		installation, err = InspectFreshInstall(deadline, installer, input)
		if err != nil || installation.State != "installed-active" {
			t.Fatal("exact active installation observation failed", err)
		}
		_ = installer.Close(deadline)
		// This private local witness exercises the real finish protocol. It does
		// not qualify independent/off-host storage protection or BSD installation.
	} else {
		sql(schemaSQL)
	}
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
	nonce := strings.Repeat("9", 32)
	incarnation := strings.Repeat("8", 64)
	if !firstWorkflow {
		digest := strings.Repeat("d", 64)
		sql("INSERT INTO codevium.authority_snapshots VALUES(1,$1,$2,$3,$4)", digest, strings.Repeat("7", 32), []byte("SQL authority fixture; not the security-controller codec"), make([]byte, 64))
		sql("INSERT INTO codevium.server_meta VALUES(true,2,$1,$2,1,$3,'active',NULL,false)", nonce, incarnation, digest)
		sql("INSERT INTO codevium_anchor.runtime(singleton,instance_nonce,security_epoch,snapshot_digest,active) VALUES(true,$1,1,$2,true)", nonce, digest)
		sql("INSERT INTO codevium.trust_roots VALUES($1,$2,1,false)", security.Fingerprint(ca.Raw), ca.Raw)
		for id, cert := range map[string]*x509.Certificate{actor: certA, peer: certB} {
			sql("INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after) VALUES($1,'agent',$2,$3,1,false,$4)", id, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter)
		}
	}
	grant := charter{Actions: []string{"content:read", "content:write", "heartbeat", "project:discover"}, Budget: 100, Deadline: time.Now().Add(time.Hour).Unix(), Paths: []string{"."}}
	policyBody, _ := source.Canonical(grant)
	policy := source.ID("policy", policyBody)
	contents := map[string][]byte{a: []byte("native source in project A"), b: []byte("native source in project B"), c: []byte("foreign private source in project C")}
	for project, body := range contents {
		if !firstWorkflow {
			sql("INSERT INTO codevium.projects VALUES($1,$2,$3)", project, "project-"+project[:1], source.ServerSourceProfile)
			sql("INSERT INTO codevium.policies VALUES($1,$2,$3)", project, policy, policyBody)
			sql("INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) VALUES($1,1,1,$2)", project, policy)
			who := actor
			if project == c {
				who = peer
			}
			sql("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)", project, who, grant.Actions)
		}
		sql("INSERT INTO codevium.blobs VALUES($1,$2,$3,$4)", project, oracleBlobID(body), body, len(body))
		if firstWorkflow {
			sql("UPDATE codevium.project_usage SET used_bytes=$2 WHERE project_id=$1", project, len(body))
		} else {
			sql("INSERT INTO codevium.project_usage(project_id,limit_bytes,used_bytes) VALUES($1,$2,$3)", project, 512<<20, len(body))
		}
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
		combinedPeaks := totalAPIPeaks + adminResources.peaks
		t.Logf("conservative sum of all API process high-water RSS bytes (including restart): %d", combinedPeaks)
		if measuredAPIs != 3 || totalAPIPeaks <= 0 {
			t.Error("API resource evidence incomplete")
		}
		if firstWorkflow && scenario != workerRecovery && adminResources.measured != 2 {
			t.Error("Admin replacement resource evidence incomplete")
		}
		if combinedPeaks > 1<<30 {
			t.Error("API aggregate RSS upper bound exceeded 1 GiB")
		}
	})
	projectAPIReapers := map[*exec.Cmd]*principalAdminReaper{}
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
		if index == 3 && acceptancePort != 0 {
			config.Database.Port = acceptancePort
		}
		body, _ := source.Canonical(config)
		if os.WriteFile(file, body, 0600) != nil {
			t.Fatal("private API config unavailable")
		}
		cmd := exec.CommandContext(deadline, binary, "--config", file)
		if localPilot {
			cmd = exec.CommandContext(deadline, binary, "--local-poc", "--config", file)
		} else if scenario == pilotRecovery || combined {
			self, err := os.Executable()
			if err != nil {
				t.Fatal("test binary unavailable")
			}
			cmd = exec.CommandContext(deadline, self, "-test.run=^TestPostgresFirstWorkflowAPIChild$", "-test.v=false", "-test.timeout=110s")
			cmd.Env = append(os.Environ(), "CODEVIUM_TEST_FIRST_WORKFLOW_CONFIG="+file)
			if combined {
				cmd.Args[len(cmd.Args)-1] = "-test.timeout=2150s"
				cmd.Env = append(cmd.Env, "CODEVIUM_GOVERNED_WINDOW=owned")
				if scenario == workerLoadRecovery {
					cmd.Env = append(cmd.Env, "CODEVIUM_TEST_LOSS=owned")
				}
			}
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
		var boundedLog *contractChildLog
		if mac {
			boundedLog = &contractChildLog{destination: log}
			cmd.Stderr = boundedLog
		}
		if err = cmd.Start(); err != nil {
			t.Fatal("API process failed to start")
		}
		var projectReaper *principalAdminReaper
		if projectAdmin {
			projectReaper = &principalAdminReaper{wait: cmd.Wait, exited: func() bool { return cmd.ProcessState != nil }}
			projectAPIReapers[cmd] = projectReaper
		}
		t.Cleanup(func() {
			if err := killContractAPI(cmd); err != nil {
				t.Error(err)
			}
			if projectAdmin {
				if err := projectReaper.reap(); err != nil {
					t.Error(err)
				}
			} else {
				_ = cmd.Wait()
			}
			if boundedLog != nil {
				if err := boundedLog.failure(); err != nil {
					t.Error(err)
				}
				if err := log.Close(); err != nil {
					t.Error("private API child log close failed")
				}
			} else {
				_ = log.Close()
			}
			if cmd.ProcessState == nil {
				t.Error("API process usage unavailable")
				return
			}
			usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
			if !ok || usage.Maxrss <= 0 {
				t.Error("API kernel RSS unavailable")
				return
			}
			rss := contractRSSBytes(usage.Maxrss, runtime.GOOS)
			totalAPIPeaks += rss
			measuredAPIs++
			t.Logf("%s API process %d kernel high-water RSS bytes: %d", contractOSLabel(), index, rss)
			if rss > 512<<20 {
				t.Error("API exceeded 512-MiB budget")
			}
		})
		rememberContractAPI(t, deadline, cmd)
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
	retireProjectAPI := func(cmd *exec.Cmd) error {
		reaper := projectAPIReapers[cmd]
		if !projectAdmin || reaper == nil {
			return fmt.Errorf("project API reaper unavailable")
		}
		if err := killContractAPI(cmd); err != nil {
			return err
		}
		return reaper.reap()
	}
	if scenario != resilienceRecovery && !httpLoad {
		database.Port = bridgePort
	}
	first, process := startAPI(1)
	second, secondProcess := startAPI(2)
	if scenario == workerRecovery {
		direct := database
		direct.Port = owner.Port
		workerRecoveryContract(t, deadline, admin, sql, direct, pgCert, pgKey, nonce, incarnation, workflowController, clientB, certB, clientA, second, process, startAPI)
		return
	}
	makeClient := func(cert tls.Certificate) *http.Client {
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}, MaxIdleConnsPerHost: 2}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 6 * time.Second}
	}
	agentA, agentB := makeClient(clientA), makeClient(clientB)
	var agentNew *http.Client
	if !projectAdmin {
		agentNew = makeClient(clientNew)
	}
	if projectAdmin {
		adminPort, loseAdminCommit, adminCommitObserved := commitBridgeTarget(t, deadline, DatabaseConfig{Host: database.Host, Port: owner.Port, Database: database.Database, User: database.User, Password: database.Password, RootCA: database.RootCA, ServerName: database.ServerName}, pgCert, pgKey, "UPDATE codevium.security_operations SET state='complete'")
		adminDatabase := database
		adminDatabase.User = "codevium_admin_login"
		adminDatabase.Port = adminPort
		projectAdminContracts(t, deadline, admin, adminDatabase, workflowInstall, workflowSigner, workflowWitnessDirectory, workflowController, certFile, keyFile, dir, caPEM, clientA, clientB, agentA, agentB, first, second, actor, peer, incarnation, contents[c], c, loseAdminCommit, adminCommitObserved, adminResources, process, startAPI, makeClient, retireProjectAPI)
		return
	}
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
	if saturation {
		runSaturation(t, deadline, admin, ca, caKey, incarnation, first, second, database, nonce, process, startAPI, scenario == workerLoadRecovery)
		return
	}
	if leased {
		count := arrivalCount
		if scenario == leasedSustained || scenario == governedSustained {
			count = sustainedArrivals
		}
		pair := runLeasedWindow(t, deadline, admin, ca, caKey, incarnation, first, second, count, combined, database, nonce)
		if err := killContractAPI(process); err != nil {
			t.Fatal(err)
		}
		_ = process.Wait()
		replacement, _ := startAPI(3)
		raw := get(makeClient(pair), replacement, "/v1/projects/"+turnID(1)+"/receipts/"+turnID(999999), 200)
		var receipt receiptQuery
		if json.Unmarshal(raw, &receipt) != nil || receipt.RequestID != turnID(999999) || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 {
			t.Fatal("lost leased receipt on restart")
		}
		t.Log("replacement API verified leased checkpoint receipt")
		return
	}
	if httpLoad {
		count := arrivalCount
		if scenario == sustainedLoad {
			count = sustainedArrivals
		}
		check := runContentWindow(t, deadline, admin, ca, caKey, makeClient, first, second, incarnation, count)
		if err := killContractAPI(process); err != nil {
			t.Fatal(err)
		}
		_ = process.Wait()
		replacement, _ := startAPI(3)
		recheckLoadReceipt(t, check, replacement)
		return
	}
	if scenario == resilienceRecovery {
		qualifyWorkerTurns(t, deadline, admin, database, nonce, incarnation, ca, caKey, pgCert, pgKey)
		clientPeak = qualifyLocalRestore(t, deadline, admin, cfg, owner, database, agentA, certA, first, second, a, b, actor, incarnation, clientLossIntent{Root: caPEM, Certificate: clientPEM, Key: clientKeyPEM, Endpoint: first, Project: a, Incarnation: incarnation}, secondProcess, startAPI)
		return
	}
	// Exercise the real production read client before the selected workflow, with
	// the same current mTLS identity and verified server root. This does not
	// widen the public command dispatcher or claim a separate native CLI run.
	remote, err := serverclient.New(first, caPEM, clientA)
	if err != nil {
		t.Fatal("production read client unavailable", err)
	}
	t.Cleanup(remote.Close)
	clientPage, clientInc, err := remote.Projects(deadline, 1, "")
	if err != nil || clientInc != incarnation || len(clientPage.Projects) != 1 || clientPage.Projects[0].ID != a {
		t.Fatal("production client discovery failed", err)
	}
	clientBytes, _, err := remote.Blob(deadline, a, oracleBlobID(contents[a]))
	if err != nil || !bytes.Equal(clientBytes, contents[a]) {
		t.Fatal("production client did not verify actual content", err)
	}
	clientReceipt, _, err := remote.Receipt(deadline, a, strings.Repeat("0", 32))
	if err != nil || clientReceipt.State != "unknown" || clientReceipt.Response != nil {
		t.Fatal("unknown receipt was not preserved", err)
	}
	// Re-publish existing bytes so this client case adds no quota or hidden
	// objective/task state to the independent first-workflow oracle below.
	clientKey := "76543210123456787654321012345678"
	clientUpload, err := remote.PutBlob(deadline, a, clientKey, incarnation, time.Now().Add(45*time.Second).Unix(), contents[a])
	if err != nil || clientUpload.Replayed || clientUpload.Response.RequestID != clientKey {
		t.Fatal("production client publication failed", err)
	}
	clientReceipt, _, err = remote.Receipt(deadline, a, clientKey)
	if err != nil || clientReceipt.State != "committed" || clientReceipt.Response == nil || !bytes.Equal(clientReceipt.Response.Data, clientUpload.Response.Data) {
		t.Fatal("production client did not recover its exact publication receipt", err)
	}
	clientBytes, _, err = remote.Blob(deadline, a, oracleBlobID(contents[a]))
	if err != nil || !bytes.Equal(clientBytes, contents[a]) {
		t.Fatal("production client publication/read-back differs", err)
	}
	if firstWorkflow {
		// The same installed schema/cluster continues into the original complete
		// workflow using the rotated current credential, with no duplicate setup.
		adminPort, loseAdminCommit, adminCommitObserved := commitBridgeTarget(t, deadline, DatabaseConfig{Host: database.Host, Port: owner.Port, Database: database.Database, User: database.User, Password: database.Password, RootCA: database.RootCA, ServerName: database.ServerName}, pgCert, pgKey, "UPDATE codevium.security_operations SET state='complete'")
		adminDatabase := database
		adminDatabase.User = "codevium_admin_login"
		adminDatabase.Port = adminPort
		principalRotationContracts(t, deadline, admin, adminDatabase, workflowInstall, workflowSigner, workflowWitnessDirectory, workflowController, certFile, keyFile, dir, caPEM, agentA, agentNew, clientA, first, second, actor, newCert, incarnation, loseAdminCommit, adminCommitObserved, adminResources)
		agentA = agentNew
		firstWorkflowContracts(t, deadline, admin, agentA, agentB, first, second, c, actor, peer, incarnation, loseCommit, commitObserved, process, startAPI, makeClient, ca, caKey, database, workflowController, makeClient(governingVerifier), governingSigner, loseAcceptance, acceptanceObserved, localPilot, scenario == productionRecovery)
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
	// Exercise the peer's own project before adding the maximum-size blob
	// to the full application snapshots. Restore its credential for root revocation.
	rotatePeer := func(cert *x509.Certificate) {
		sql("UPDATE codevium.principals SET credential_epoch=credential_epoch+1,cert_sha256=$1,certificate=$2,not_after=$3 WHERE id=$4", security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter, peer)
	}
	endpoints := [2]string{first, second}
	eachDeadline := func(check func(*http.Client, string, time.Time)) {
		shortPair, shortCert, _, _ := labLeaf(t, ca, caKey, peer, "", 3*time.Second)
		rotatePeer(shortCert)
		check(makeClient(shortPair), "leaf", shortCert.NotAfter)
		for _, role := range []string{"intermediate", "root"} {
			pair, client, root, expiry := issuerExpiryChain(t, peer, role)
			rootID := security.Fingerprint(root.Raw)
			sql("INSERT INTO codevium.trust_roots VALUES($1,$2,1,false)", rootID, root.Raw)
			rotatePeer(client)
			check(makeClient(pair), role, expiry)
			sql("DELETE FROM codevium.trust_roots WHERE id=$1", rootID)
		}
	}
	// The original request expires during the first two sets of trials.
	history := seedReceiptHistory(t, deadline, admin, agentB, first, c, incarnation)
	for _, quotaWait := range []bool{false, true} {
		eachDeadline(func(client *http.Client, role string, expiry time.Time) {
			clientChainExpiry(t, deadline, admin, client, endpoints, c, peer, incarnation, role, expiry, quotaWait)
		})
	}
	eachDeadline(func(client *http.Client, role string, expiry time.Time) {
		receiptWaitExpiry(t, deadline, admin, client, endpoints, history, role, expiry)
	})
	eachDeadline(func(client *http.Client, role string, expiry time.Time) {
		contentWaitExpiry(t, deadline, admin, client, endpoints, history, role, expiry)
	})
	eachDeadline(func(client *http.Client, role string, expiry time.Time) {
		emptyDiscoveryExpiry(t, deadline, admin, client, endpoints, c, incarnation, role, expiry)
	})
	rotatePeer(certB)
	// Keep the original, long-lived peer chain and expire only project C.
	// Install each short grant before the controls and application snapshot.
	nextCharter := func(project string) time.Time {
		expiry := databaseClock(t, deadline, admin).Truncate(time.Second).Add(3 * time.Second)
		setExpiringCharter(t, deadline, admin, project, grant, expiry.Unix())
		return expiry
	}
	receiptWaitExpiry(t, deadline, admin, agentB, endpoints, history, "charter", nextCharter(c))
	contentWaitExpiry(t, deadline, admin, agentB, endpoints, history, "charter", nextCharter(c))
	restoreCharter := func(project string) {
		sql("UPDATE codevium.project_authority SET charter_id=$1,version=version+1,policy_epoch=policy_epoch+1 WHERE project_id=$2", policy, project)
	}
	restoreCharter(c)
	for _, project := range []string{a, b} {
		paginatedDiscoveryExpiry(t, deadline, admin, agentA, endpoints, a, b, incarnation, project, nextCharter(project))
		restoreCharter(project)
	}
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
	defer rollback(hold)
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
	waitForAPIBlock(t, deadline, hold)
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
	publicationExpiryContracts(t, deadline, admin, agentNew, first, second, a, b, actor, incarnation, grant)
	if json.Unmarshal(get(agentNew, second, "/v1/projects?limit=1", 200), &page) != nil || len(page.Projects) != 1 || page.Projects[0].ID != b || page.NextCursor != nil {
		t.Fatal("expired charter broke authorized pagination")
	}
	get(agentNew, first, path(a), 403)
	get(agentNew, first, path(b), 200)
	get(agentNew, first, "/v1/projects/"+a+"/receipts/"+strings.Repeat("3", 32), 403)
	t.Logf("actual PostgreSQL TLS, two independent API processes plus restart, durable publication/receipts and server-confirmed lost COMMIT acknowledgment, project/charter isolation, current cert/root revocation, binary integrity and fresh-anchor denial passed in %.3fs", time.Since(started).Seconds())
}
