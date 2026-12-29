// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
)

// A fresh pool with exactly one permitted TCP dial makes a reconnect (even
// the transport's transparent retry of an idle GET) fail the experiment.
func singleConnection(t *testing.T, base *http.Client) *http.Client {
	t.Helper()
	tr := base.Transport.(*http.Transport).Clone()
	tr.MaxConnsPerHost = 1
	var dials atomic.Int32
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if dials.Add(1) != 1 {
			return nil, errors.New("unexpected reconnect")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		if dials.Load() != 1 {
			t.Error("expected exactly one dial per live endpoint")
		}
	})
	return &http.Client{Transport: tr, Timeout: base.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func scopeDenied(r uploadResult) bool {
	const denied = `{"category":"scope-rejected","data":null,"incarnation":"","next_action":null,"reason":null,"request_id":"","schema":"codevium.responses/v1","versions":{"objective":0,"task":0}}`
	return r.err == nil && r.status == http.StatusForbidden && r.replayed == "" && r.incarnation == "" && bytes.Equal(r.body, []byte(denied))
}

func deniedRead(client *http.Client, url string) bool {
	r, err := client.Get(url)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	return scopeDenied(uploadResult{body, r.StatusCode, r.Header.Get("Codevium-Replayed"), r.Header.Get("Codevium-Incarnation"), err})
}

func verifyLiveRevocation(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, first, replacement, actor string, a, b contentTarget) {
	t.Helper()
	endpoints := [2]string{first, replacement}
	clients := [2]*http.Client{}
	if first == replacement || a.project == b.project || a.key != b.key || bytes.Equal(a.body, b.body) {
		t.Fatal("invalid live revocation controls")
	}
	for i, address := range endpoints {
		clients[i] = singleConnection(t, base)
		if a.request(clients[i], address, 8) != "receipt" {
			t.Fatalf("missing pre-revocation receipt on endpoint %d", i)
		}
	}
	// Commit the fixture change outside the read-only comparison interval.
	tag, err := db.Exec(ctx, "UPDATE codevium.memberships SET revoked=true,epoch=epoch+1 WHERE project_id=$1 AND principal_id=$2 AND NOT revoked", a.project, actor)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one membership revocation", err)
	}
	before := replayState(t, ctx, db)
	for i, address := range endpoints {
		client := clients[i]
		project := address + "/v1/projects/" + a.project
		if !scopeDenied(sendUpload(client, address, a.project, a.id, a.key, a.inc, a.expiry, a.body)) ||
			!deniedRead(client, project+"/receipts/"+a.key) || !deniedRead(client, project+"/content/"+a.id) {
			t.Fatalf("missing project denial on endpoint %d", i)
		}
		// Same principal and request key, different project and payload.
		if b.request(client, address, 1) != "replay" || b.request(client, address, 8) != "receipt" || b.request(client, address, 4) != "content" {
			t.Fatalf("other project continuity lost on endpoint %d", i)
		}
	}
	if !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("application rows changed after revocation")
	}
	t.Logf("live revocation survivor/replacement warm receipts 1/1, denied 3/3, allowed 3/3, unchanged tables %d", len(before))
}

func TestScopeDeniedRejectsHistoricalData(t *testing.T) {
	const body = `{"category":"scope-rejected","data":null,"incarnation":"","next_action":null,"reason":null,"request_id":"","schema":"codevium.responses/v1","versions":{"objective":0,"task":0}}`
	good := uploadResult{status: 403, body: []byte(body)}
	if !scopeDenied(good) {
		t.Fatal("expected scope denial")
	}
	for _, bad := range []uploadResult{
		{status: 403, body: bytes.Replace(good.body, []byte("null"), []byte("42"), 1)},
		{status: 403, body: bytes.Replace(good.body, []byte("scope-rejected"), []byte("identity-rejected"), 1)},
		{status: 403, body: good.body, replayed: "false"},
		{status: 403, body: good.body, incarnation: "old"},
		{status: 403, body: good.body, err: io.ErrUnexpectedEOF},
		{status: 200, body: good.body},
	} {
		if scopeDenied(bad) {
			t.Fatal("accepted invalid denial")
		}
	}
}
