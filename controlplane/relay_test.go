package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestRelayLineScopesVisitorsAndTracksAgentReadiness(t *testing.T) {
	ctx := t.Context()
	s := testStore(t)
	token := testHost(t, s, "exit", "192.0.2", 20440)
	testHost(t, s, "public", "198.51.100", 30000)
	for _, name := range []string{"alice", "bob", "outside"} {
		require(t, s.addUser(ctx, name, testPassword, "shared", 5))
	}
	_, err := s.assign(ctx, "alice", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20440))}, false)
	require(t, err)
	_, err = s.assign(ctx, "bob", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20441))}, false)
	require(t, err)
	_, err = s.assign(ctx, "outside", assignment{IP: ptr("198.51.100.3"), Port: ptr(integer(30000))}, false)
	require(t, err)
	clientToken := map[string]string{}
	for _, name := range []string{"alice", "bob", "outside"} {
		clientToken[name], _, err = s.loginUser(ctx, name, testPassword, name+"-desk", "macos")
		require(t, err)
	}
	h := newAPI(s, testAdminToken, "", []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	ca := testCertPEM(t, true)
	body := `{"name":"Singapore relay","region":"Singapore","server_addr":"localhost","server_port":7003,"tls_server_name":"relay.example.com","ca_pem":` + stringJSON(ca) + `,"auth_token":"relay-token-0123456789abcdef","proxy_name":"ccproxy-exit-relay"}`
	if rec := relayCall(h, http.MethodPut, "/admin/hosts/exit/relay", testAdminToken, body); rec.Code != 200 {
		t.Fatalf("configure relay: HTTP %d %s", rec.Code, rec.Body)
	}
	r, found, err := getRelay(ctx, s.pool, "exit")
	require(t, err)
	if !found || r.LineID == 0 || r.Revision != 1 {
		t.Fatalf("stored relay: %+v", r)
	}
	admin := relayCall(h, http.MethodGet, "/admin/hosts/exit/relay", testAdminToken, "")
	if strings.Contains(admin.Body.String(), r.AuthToken) || strings.Contains(admin.Body.String(), r.MappingSecret) {
		t.Fatalf("admin response disclosed a credential: %s", admin.Body)
	}
	visitor := func(bearer string) (int, deviceRelay, string) {
		rec := relayCall(h, http.MethodGet, "/v1/relay-route", bearer, "")
		var out deviceRelay
		if rec.Code == 200 {
			require(t, json.Unmarshal(rec.Body.Bytes(), &out))
		}
		return rec.Code, out, rec.Body.String()
	}
	if code, _, _ := visitor(clientToken["outside"]); code != 204 {
		t.Fatalf("device on a host without a relay gets HTTP %d", code)
	}
	code, _, _ := visitor(clientToken["alice"])
	if code != 409 {
		t.Fatalf("pending relay visitor: HTTP %d", code)
	}
	desired := relayCall(h, http.MethodGet, "/agent/relay", token, "")
	mappings, err := relayMappings(ctx, s.pool, r)
	require(t, err)
	if desired.Code != 200 || !strings.Contains(desired.Body.String(), mappings[0].ProxyName) || !strings.Contains(desired.Body.String(), mappings[1].ProxyName) {
		t.Fatalf("agent desired: HTTP %d %s", desired.Code, desired.Body)
	}
	if etag := desired.Header().Get("ETag"); etag == "" {
		t.Fatal("relay desired response has no ETag")
	} else if rec := relayCallHeader(h, http.MethodGet, "/agent/relay", token, "", "If-None-Match", etag); rec.Code != http.StatusNotModified {
		t.Fatalf("unchanged desired relay: HTTP %d %s", rec.Code, rec.Body)
	}
	if rec := relayCall(h, http.MethodPost, "/agent/relay/report", token, `{"line_id":`+itoa(r.LineID)+`,"revision":0,"state":"pending"}`); rec.Code != http.StatusConflict {
		t.Fatalf("old relay revision report: HTTP %d %s", rec.Code, rec.Body)
	}
	if rec := relayCall(h, http.MethodPost, "/agent/relay/report", token, `{"line_id":`+itoa(r.LineID)+`,"revision":1,"state":"ready","registered":["`+mappings[0].ProxyName+`","`+mappings[1].ProxyName+`"]}`); rec.Code != 200 {
		t.Fatalf("relay report: HTTP %d %s", rec.Code, rec.Body)
	}
	code, alice, rawAlice := visitor(clientToken["alice"])
	if code != 200 || alice.BindAddr != relayBindAddr || alice.BindPort != 20440 || alice.ExitState != "ready" {
		t.Fatalf("ready visitor: HTTP %d %+v", code, alice)
	}
	strict := relayCall(h, http.MethodGet, "/v1/relay-route?exit_dns=1", clientToken["alice"], "")
	if strict.Code != http.StatusOK {
		t.Fatalf("exit DNS relay: HTTP %d", strict.Code)
	}
	var pinned deviceRelay
	require(t, json.Unmarshal(strict.Body.Bytes(), &pinned))
	if alice.ServerAddr != "localhost" || pinned.ServerAddr != "127.0.0.1" || pinned.TLSServerName != alice.TLSServerName {
		t.Fatal("exit DNS must pin the relay address and retain its TLS identity")
	}
	code, bob, rawBob := visitor(clientToken["bob"])
	if code != 200 || bob.BindPort != 20441 || bob.SecretKey == alice.SecretKey || bob.ProxyName == alice.ProxyName {
		t.Fatalf("ready visitor: HTTP %d %+v", code, bob)
	}
	if strings.Contains(rawAlice, bob.SecretKey) || strings.Contains(rawBob, alice.SecretKey) || strings.Contains(rawBob, r.MappingSecret) {
		t.Fatalf("visitor leaked another mapping: alice=%s bob=%s", rawAlice, rawBob)
	}
	_, err = s.pool.Exec(ctx, "UPDATE host_relay_agent SET reported_at=$2 WHERE host=$1", "exit", s.now()-relayReportFreshFor-1)
	require(t, err)
	if code, _, _ := visitor(clientToken["alice"]); code != http.StatusConflict {
		t.Fatalf("stale relay report: HTTP %d", code)
	}
	const relayPath = "/admin/hosts/exit/relay"
	for _, version := range []struct{ lineID, revision int64 }{
		{r.LineID + 1, r.Revision},
		{r.LineID, r.Revision + 1},
	} {
		path := relayPath + "?current_line_id=" + itoa(version.lineID) + "&current_revision=" + itoa(version.revision)
		rec := relayCall(h, http.MethodDelete, path, testAdminToken, "")
		if rec.Code != http.StatusConflict {
			t.Fatalf("disable stale relay: HTTP %d %s", rec.Code, rec.Body)
		}
	}
	if rec := relayCall(h, http.MethodDelete, relayPath+"?current_line_id="+itoa(r.LineID), testAdminToken, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("disable relay with an incomplete revision: HTTP %d %s", rec.Code, rec.Body)
	}
	versionedPath := relayPath + "?current_line_id=" + itoa(r.LineID) + "&current_revision=" + itoa(r.Revision)
	if rec := relayCall(h, http.MethodDelete, versionedPath, testAdminToken, ""); rec.Code != 200 {
		t.Fatalf("disable relay: HTTP %d %s", rec.Code, rec.Body)
	}
	if code, _, _ := visitor(clientToken["alice"]); code != 204 {
		t.Fatalf("disabled relay: HTTP %d", code)
	}
	if rec := relayCall(h, http.MethodDelete, relayPath, testAdminToken, ""); rec.Code != 200 {
		t.Fatalf("disable relay without a revision: HTTP %d %s", rec.Code, rec.Body)
	}
}

func relayCall(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	return relayCallHeader(h, method, path, token, body)
}

func relayCallHeader(h http.Handler, method, path, token, body string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func stringJSON(value string) string { b, _ := json.Marshal(value); return string(b) }

func itoa(value int64) string { return strconv.FormatInt(value, 10) }

func TestRelaySchemaPreservesTheLegacyLineAndRegistration(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	testHost(t, s, "exit", "192.0.2", 20440)
	require(t, s.putRelay(ctx, "exit", relayRequest{ServerAddr: ptr("relay.example.com"), CAPEM: ptr(testCertPEM(t, true)),
		AuthToken: ptr("legacy-test-token-012345")}))
	line, found, err := getRelay(ctx, s.pool, "exit")
	require(t, err)
	if !found {
		t.Fatal("expected a line before migrating the schema")
	}
	_, err = s.pool.Exec(ctx, `ALTER TABLE host_relay_agent DROP CONSTRAINT host_relay_agent_line_id_fkey;
		ALTER TABLE host_relay_agent DROP CONSTRAINT host_relay_agent_pkey;
		ALTER TABLE host_relay ADD PRIMARY KEY(host);
		ALTER TABLE host_relay_agent ADD PRIMARY KEY(host);
		ALTER TABLE host_relay_agent ADD FOREIGN KEY(host) REFERENCES host_relay(host) ON DELETE CASCADE`)
	require(t, err)
	_, err = s.pool.Exec(ctx, `INSERT INTO host_relay_agent(host,line_id,revision,reported_at,state)
		VALUES($1,$2,$3,$4,'ready')`, line.Host, line.LineID, line.Revision, s.now())
	require(t, err)

	require(t, s.initializeSchema(ctx))
	require(t, s.initializeSchema(ctx))
	migrated, found, err := getRelay(ctx, s.pool, "exit")
	require(t, err)
	_, state, err := relayReadiness(ctx, s.pool, migrated, s.now())
	require(t, err)
	if !found || migrated != line || state != "ready" {
		t.Fatal("migration changed the existing line, credentials or readiness")
	}
}
