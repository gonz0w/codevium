// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

type principalAdminResources struct {
	peaks    int64
	measured int
}

// This is part of the existing explicitly owned first-workflow fixture, never a
// standalone unguarded test or API signing hook. The test harness holds the
// disposable signer; two actual cmd/codevium-admin processes receive only its
// public pin. Running this helper requires the same finite runtime admission as
// the parent PostgreSQL/TLS fixture; compilation creates none of these effects.
func principalRotationContracts(t *testing.T, ctx context.Context, oracle *pgx.Conn, database DatabaseConfig, initial FreshInstall, signer ed25519.PrivateKey, witnessDirectory string, controller tls.Certificate, certFile, keyFile, directory string, serverCA []byte, oldClient, newClient *http.Client, oldPair tls.Certificate, first, second, actor string, newLeaf *x509.Certificate, incarnation string, lose *atomic.Bool, observed <-chan struct{}, resources *principalAdminResources) {
	t.Helper()
	if len(signer) != ed25519.PrivateKeySize || !bytes.Equal(signer.Public().(ed25519.PublicKey), initial.IssuerPublicKey) {
		t.Fatal("external test issuer does not match installed public pin")
	}
	fixture := prepareAdminContract(t, ctx, oracle, database, initial, witnessDirectory, certFile, keyFile, directory, resources)
	clock, count, startAdmin := fixture.clock, fixture.count, fixture.start
	requestGet := func(client *http.Client, address, path string, status int) {
		t.Helper()
		response, err := client.Get(address + path)
		if err != nil {
			t.Fatal("expected established/current identity HTTP observation unavailable")
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		if err != nil || response.StatusCode != status {
			t.Fatalf("principal identity HTTP status=%d want=%d", response.StatusCode, status)
		}
	}
	// Drain/warm both exact ordinary TLS connections before recovery blocks new
	// handshakes, so transport errors cannot masquerade as an HTTP 503 or 401.
	requestGet(oldClient, first, "/v1/projects", 200)
	requestGet(oldClient, second, "/v1/projects", 200)
	address, firstAdmin := startAdmin(1)
	submitter, err := serverclient.New(address, serverCA, controller)
	if err != nil {
		t.Fatal("current controller client unavailable")
	}
	t.Cleanup(submitter.Close)
	request := adminPrincipalRequest{CertificatePEM: string(pemCertificate(newLeaf.Raw)), Class: "agent", ControllerCharter: nil, EvidencePublicKey: nil, ExpectedCredentialEpoch: 1, ExpectedSecurityEpoch: 1, ExpiresUnix: clock().Unix() + 10, GlobalActions: []string{}, PrincipalID: actor, RequestID: fmt.Sprintf("%032x", 901), Revoked: false, Schema: "codevium.admin.principal/v1"}
	raw, _ := source.Canonical(request)
	if os.WriteFile(filepath.Join(directory, "principal-rotation-request.json"), raw, 0600) != nil {
		t.Fatal("original Admin body not retained")
	}
	var beforeMemberships []byte
	if oracle.QueryRow(ctx, `SELECT convert_to(jsonb_agg(jsonb_build_array(project_id,principal_id,epoch,revoked,actions) ORDER BY project_id,principal_id)::text,'UTF8') FROM codevium.memberships`).Scan(&beforeMemberships) != nil {
		t.Fatal("membership oracle unavailable")
	}
	pending, err := submitter.SubmitPrincipalAdmin(ctx, raw)
	if err != nil || pending.State != "pending-signature" || pending.SecurityEpoch != 2 {
		t.Fatal("real Admin did not stage durable pending debt", err)
	}
	if count(`SELECT count(*) FROM codevium.security_operations o JOIN codevium.server_meta m ON m.pending_security_operation=o.id WHERE o.id=$1 AND o.body=$2 AND o.planned_snapshot=$3 AND o.state='pending' AND o.response IS NULL AND m.mode='recovering' AND m.security_epoch=1`, request.RequestID, raw, pending.Snapshot) != 1 || count(`SELECT credential_epoch FROM codevium.principals WHERE id=$1`, actor) != 1 {
		t.Fatal("pending response preceded actual durable recovering state")
	}
	requestGet(oldClient, first, "/v1/projects", 503)
	requestGet(oldClient, second, "/v1/projects", 503)
	if err = firstAdmin(); err != nil {
		t.Fatal("owned first Admin retirement failed", err)
	}
	submitter.Close()
	var snapshot securitySnapshot
	if decodeSecurityObject(pending.Snapshot, &snapshot) != nil || snapshot.Previous != sha256Hex(initial.Witness) || snapshot.BodyDigest != principalAdminDigest(snapshot.ControllerID, raw) {
		t.Fatal("unsigned plan lost original signed-parent/body identity")
	}
	// Signing occurs only here in the parent fixture, after the first actual API
	// process is stopped. The same existing full witness codec/publisher is used.
	envelope := securityEnvelope{Schema: "codevium.security-witness/v1", Snapshot: snapshot, Signature: ed25519.Sign(signer, pending.Snapshot)}
	witness, _ := source.Canonical(envelope)
	if os.WriteFile(filepath.Join(directory, "principal-rotation-witness.fixture"), witness, 0600) != nil {
		t.Fatal("public signed successor not retained")
	}
	if err = PublishPrincipalWitness(ctx, witnessDirectory, initial.Witness, witness, initial.IssuerPublicKey, 1); err != nil {
		t.Fatal("actual operator publication failed", err)
	}
	if err = PublishPrincipalWitness(ctx, witnessDirectory, initial.Witness, witness, initial.IssuerPublicKey, 1); err != nil {
		t.Fatal("exact operator publication replay failed", err)
	}
	if count(`SELECT count(*) FROM codevium.server_meta WHERE mode='recovering' AND security_epoch=1 AND pending_security_operation=$1`, request.RequestID) != 1 {
		t.Fatal("signature/publication alone activated SQL authority")
	}
	address, _ = startAdmin(2)
	replacement, err := serverclient.New(address, serverCA, controller)
	if err != nil {
		t.Fatal("replacement Admin client unavailable")
	}
	t.Cleanup(replacement.Close)
	for until := time.Now().Add(12 * time.Second); clock().Unix() < request.ExpiresUnix; {
		if time.Now().After(until) {
			t.Fatal("original Admin request did not expire within finite DB-time wait")
		}
		time.Sleep(25 * time.Millisecond)
	}
	lose.Store(true)
	_, err = replacement.SubmitPrincipalAdmin(ctx, raw)
	var unresolved *serverclient.PrincipalAdminUnresolved
	if !errors.As(err, &unresolved) || unresolved.OperationID != request.RequestID {
		t.Fatal("activation COMMIT loss was acknowledged or lost original operation", err)
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("actual security-activation COMMIT was not observed")
	}
	if count(`SELECT count(*) FROM codevium.security_operations WHERE id=$1 AND state='complete' AND status=200`, request.RequestID) != 1 {
		t.Fatal("lost acknowledgment did not commit exact Admin receipt")
	}
	complete, err := replacement.SubmitPrincipalAdmin(ctx, raw)
	if err != nil || complete.State != "complete" || complete.Snapshot != nil || complete.PlannedSnapshotDigest != pending.PlannedSnapshotDigest || complete.SecurityEpoch != 2 {
		t.Fatal("replacement did not recover original expired operation receipt", err)
	}
	if count(`SELECT count(*) FROM codevium.server_meta m JOIN codevium_anchor.runtime a ON a.singleton=m.singleton WHERE m.mode='active' AND m.pending_security_operation IS NULL AND m.activation_nonce=$1 AND a.instance_nonce=$1 AND m.resource_incarnation=$2 AND m.security_epoch=2 AND a.security_epoch=2 AND m.snapshot_digest=$3 AND a.snapshot_digest=$3 AND a.active`, initial.ActivationNonce, incarnation, sha256Hex(witness)) != 1 || count(`SELECT count(*) FROM codevium.principals WHERE id=$1 AND credential_epoch=2 AND cert_sha256=$2 AND certificate=$3 AND NOT revoked`, actor, security.Fingerprint(newLeaf.Raw), newLeaf.Raw) != 1 {
		t.Fatal("activation changed identity or lost credential/security epoch binding")
	}
	if count(`SELECT count(*) FROM codevium.project_keys k JOIN codevium.memberships m USING(project_id,principal_id) WHERE k.principal_id=$1 AND (k.credential_epoch<>2 OR k.certificate<>$2 OR k.revoked<>m.revoked)`, actor, newLeaf.Raw) != 0 || count(`SELECT count(*) FROM codevium.project_keys WHERE principal_id=$1`, actor) != count(`SELECT count(*) FROM codevium.memberships WHERE principal_id=$1`, actor) {
		t.Fatal("rotation failed to replace every existing project-key projection")
	}
	var afterMemberships []byte
	if oracle.QueryRow(ctx, `SELECT convert_to(jsonb_agg(jsonb_build_array(project_id,principal_id,epoch,revoked,actions) ORDER BY project_id,principal_id)::text,'UTF8') FROM codevium.memberships`).Scan(&afterMemberships) != nil || !bytes.Equal(beforeMemberships, afterMemberships) {
		t.Fatal("rotation changed or erased memberships")
	}
	requestGet(oldClient, second, "/v1/projects", 401)
	requestGet(newClient, first, "/v1/projects", 200)
	requestGet(newClient, second, "/v1/projects", 200)
	// A newly established old-certificate connection must also fail while the
	// new current identity succeeds against the same surviving API endpoint.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverCA) {
		t.Fatal("fixture server CA unavailable")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{oldPair}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	freshOld := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	if response, err := freshOld.Get(second + "/v1/projects"); err == nil {
		response.Body.Close()
		t.Fatal("new connection accepted old credential binding")
	}
	requestGet(newClient, second, "/v1/projects", 200)
	if count(`SELECT count(*) FROM codevium.security_operations WHERE id=$1`, request.RequestID) != 1 || count(`SELECT count(*) FROM codevium.authority_snapshots`) != 2 {
		t.Fatal("exact replay created another security operation/epoch")
	}
	t.Log("principal rotation actual source path: durable pending, two ordinary replicas recovering, external harness signature and monotonic operator publication, Admin process replacement, expired original-body reconcile, backend-confirmed activation COMMIT loss, exact receipt replay, unchanged memberships/nonce/incarnation, complete project-key replacement and old-established/new-connection denial; same rotated identity continues into first-workflow source handoff")
}

func pemCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A real child is waited/reaped before replacement/signing, and cleanup cannot
// Wait it a second time. The callbacks are test-harness process operations only;
// no signer, verifier or runtime API boundary is injectable through them.
type principalAdminReaper struct {
	wait   func() error
	exited func() bool
	waited bool
	result error
}

func (r *principalAdminReaper) reap() error {
	if r.waited {
		return r.result
	}
	r.waited = true
	err := r.wait()
	if !r.exited() {
		r.result = errors.New("owned Admin exit unconfirmed after Wait")
		return r.result
	}
	var killed *exec.ExitError
	if err != nil && !errors.As(err, &killed) {
		r.result = err
	}
	return r.result
}

// Shared existing fixture setup: no extra role, process family, key, listener,
// budget or runtime entry point is introduced by selecting the project case.
type adminContractFixture struct {
	clock func() time.Time
	count func(string, ...any) int64
	start func(int) (string, func() error)
}

func prepareAdminContract(t *testing.T, ctx context.Context, oracle *pgx.Conn, database DatabaseConfig, initial FreshInstall, witnessDirectory, certFile, keyFile, directory string, resources *principalAdminResources) adminContractFixture {
	t.Helper()
	binary, err := filepath.Abs(os.Getenv("CODEVIUM_TEST_ADMIN_BINARY"))
	if err != nil || os.Getenv("CODEVIUM_TEST_ADMIN_BINARY") == "" {
		t.Fatal("exact Admin binary missing")
	}
	clock := func() time.Time {
		t.Helper()
		var now time.Time
		if err := oracle.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal("fixture DB clock unavailable")
		}
		return now
	}
	count := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		if err := oracle.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal("rotation SQL oracle unavailable")
		}
		return n
	}
	// This login exists only inside the owned disposable fixture, has only SET
	// membership, and cannot remain password-valid beyond one hour of DB time.
	if _, err = oracle.Exec(ctx, `CREATE ROLE codevium_admin_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION; GRANT codevium_admin TO codevium_admin_login WITH ADMIN FALSE, INHERIT FALSE, SET TRUE`); err != nil {
		t.Fatal("fixture-only separate Admin role unavailable")
	}
	var credentialSQL string
	if oracle.QueryRow(ctx, `SELECT format('ALTER ROLE codevium_admin_login PASSWORD %L VALID UNTIL %L',$1::text,$2::text)`, database.Password, clock().Add(time.Hour).UTC().Format(time.RFC3339Nano)).Scan(&credentialSQL) != nil {
		t.Fatal("fixture Admin expiry statement unavailable")
	}
	if _, err = oracle.Exec(ctx, credentialSQL); err != nil {
		t.Fatal("fixture Admin credential unavailable")
	}
	if count(`SELECT count(*) FROM pg_roles l WHERE l.rolname='codevium_admin_login' AND NOT(l.rolsuper OR l.rolinherit OR l.rolbypassrls OR l.rolcreatedb OR l.rolcreaterole OR l.rolreplication) AND l.rolvaliduntil<=clock_timestamp()+interval '1 hour' AND (SELECT count(*)=1 AND bool_and(r.rolname='codevium_admin' AND NOT m.admin_option AND NOT m.inherit_option AND m.set_option) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid WHERE m.member=l.oid)`) != 1 {
		t.Fatal("fixture Admin separation/lifetime differs")
	}
	if count(`SELECT count(*) FROM pg_roles WHERE rolcanlogin`) != 4 || count(`SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname IN ('codevium_lab','codevium_api','codevium_installer','codevium_admin_login') AND rolvaliduntil>clock_timestamp() AND rolvaliduntil<=clock_timestamp()+interval '1 hour'`) != 4 {
		t.Fatal("all fixture password-auth login expiries must be bounded to one hour")
	}
	if count(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname='codevium' AND r.rolname IN ('codevium_api','codevium_admin','codevium_admin_login')`) != 0 || count(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='codevium' AND c.relkind='r' AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)`) != 0 {
		t.Fatal("current schema non-owner/FORCE RLS boundary differs")
	}
	startAdmin := func(index int) (string, func() error) {
		t.Helper()
		config := struct {
			ActivationNonce   string      `json:"activation_nonce"`
			Admin             AdminConfig `json:"admin"`
			Listen            string      `json:"listen"`
			Schema            string      `json:"schema"`
			ServerCertificate string      `json:"server_certificate"`
			ServerKey         string      `json:"server_key"`
		}{initial.ActivationNonce, AdminConfig{database, initial.IssuerPublicKey, 1, witnessDirectory}, "127.0.0.1:0", "codevium.admin-server/v1", certFile, keyFile}
		body, _ := source.Canonical(config)
		path := filepath.Join(directory, fmt.Sprintf("principal-admin-%d.json", index))
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal("retained Admin config unavailable")
		}
		cmd := exec.CommandContext(ctx, binary, "--mode", "serve", "--config", path)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		log, err := os.OpenFile(filepath.Join(directory, fmt.Sprintf("principal-admin-%d.log", index)), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("retained Admin log unavailable")
		}
		bounded := &contractChildLog{destination: log}
		cmd.Stderr = bounded
		if err = cmd.Start(); err != nil {
			_ = log.Close()
			t.Fatal("Admin process failed before readiness")
		}
		reaper := &principalAdminReaper{wait: cmd.Wait, exited: func() bool { return cmd.ProcessState != nil }}
		retire := func() error {
			if err := killContractAPI(cmd); err != nil {
				return err
			}
			return reaper.reap()
		}
		// Register cleanup before another operation can fail, using the exact same
		// ownership/stamp/retirement checks as the original ordinary API children.
		t.Cleanup(func() {
			if err := retire(); err != nil {
				t.Error(err)
			}
			if err := bounded.failure(); err != nil {
				t.Error(err)
			}
			if err := log.Close(); err != nil {
				t.Error(err)
			}
			if cmd.ProcessState == nil {
				t.Error("Admin process usage unavailable")
				return
			}
			usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
			if !ok || usage.Maxrss <= 0 {
				t.Error("Admin kernel RSS unavailable")
				return
			}
			rss := contractRSSBytes(usage.Maxrss, runtime.GOOS)
			resources.peaks += rss
			resources.measured++
			t.Logf("%s Admin process %d kernel high-water RSS bytes: %d", contractOSLabel(), index, rss)
			if rss <= 0 || rss > 512<<20 {
				t.Error("Admin process exceeded existing 512-MiB budget")
			}
		})
		rememberContractAPI(t, ctx, cmd)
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
			const prefix = "Codevium separate maintenance Admin listening on "
			if !strings.HasPrefix(line, prefix) {
				t.Fatal("Admin failed before readiness")
			}
			return "https://" + strings.TrimPrefix(line, prefix), retire
		case <-time.After(8 * time.Second):
			t.Fatal("Admin readiness exceeded existing bound")
			return "", nil
		}
	}

	return adminContractFixture{clock, count, startAdmin}
}
