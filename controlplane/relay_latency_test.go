package main

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestRelayLatencyObserverIsScopedAndReadByAssignedDevice(t *testing.T) {
	ctx := t.Context()
	s := testStore(t)
	agentToken := testHost(t, s, "exit", "192.0.2", 20440)
	otherAgentToken := testHost(t, s, "other", "198.51.100", 30000)
	for _, user := range []string{"alice", "outside"} {
		require(t, s.addUser(ctx, user, testPassword, "shared", 5))
	}
	_, err := s.assign(ctx, "alice", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20440))}, false)
	require(t, err)
	aliceToken, _, err := s.loginUser(ctx, "alice", testPassword, "alice-device", "macos")
	require(t, err)
	outsideToken, _, err := s.loginUser(ctx, "outside", testPassword, "outside-device", "macos")
	require(t, err)
	h := newAPI(s, testAdminToken, "", []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	ca := testCertPEM(t, true)
	if rec := relayCall(h, http.MethodPut, "/admin/hosts/exit/relay", testAdminToken,
		`{"name":"Singapore relay","server_addr":"relay.example.com","ca_pem":`+stringJSON(ca)+`,"auth_token":"relay-token-0123456789abcdef","proxy_name":"ccproxy-exit-relay"}`); rec.Code != http.StatusOK {
		t.Fatalf("configure relay: HTTP %d %s", rec.Code, rec.Body)
	}
	r, found, err := getRelay(ctx, s.pool, "exit")
	require(t, err)
	if !found {
		t.Fatal("configured relay is missing")
	}
	provision := relayCall(h, http.MethodGet, "/admin/hosts/exit/relay/observer", testAdminToken, "")
	if provision.Code != http.StatusOK {
		t.Fatalf("provision observer: HTTP %d %s", provision.Code, provision.Body)
	}
	var credentials struct {
		LineID        int64  `json:"line_id"`
		ObserverToken string `json:"observer_token"`
	}
	require(t, json.Unmarshal(provision.Body.Bytes(), &credentials))
	if credentials.LineID != r.LineID || credentials.ObserverToken == "" || credentials.ObserverToken == r.MappingSecret {
		t.Fatalf("observer credentials: %+v", credentials)
	}
	path := "/relay-observer/" + itoa(r.LineID)
	if rec := relayCall(h, http.MethodGet, path+"/config", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous observer config: HTTP %d", rec.Code)
	}
	if rec := relayCall(h, http.MethodGet, path+"/config", otherAgentToken, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("host agent cannot read observer config: HTTP %d", rec.Code)
	}
	config := relayCall(h, http.MethodGet, path+"/config", credentials.ObserverToken, "")
	if config.Code != http.StatusOK {
		t.Fatalf("observer config: HTTP %d %s", config.Code, config.Body)
	}
	if string(config.Body.Bytes()) == "" || !jsonContains(config.Body.Bytes(), "probe_secret_key") || !jsonContains(config.Body.Bytes(), r.AuthToken) {
		t.Fatalf("observer config lacks its transport credentials: %s", config.Body)
	}
	if rec := relayCall(h, http.MethodPost, path+"/latency", credentials.ObserverToken,
		`{"revision":`+itoa(r.Revision)+`,"state":"ok","rtt_ms":42.5,"measured_at":`+floatJSON(s.now())+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("record latency: HTTP %d %s", rec.Code, rec.Body)
	}
	read := relayCall(h, http.MethodGet, "/v1/relay-latency", aliceToken, "")
	if read.Code != http.StatusOK || !jsonContains(read.Body.Bytes(), `"state":"ok"`) || !jsonContains(read.Body.Bytes(), `42.5`) {
		t.Fatalf("assigned device read: HTTP %d %s", read.Code, read.Body)
	}
	if rec := relayCall(h, http.MethodGet, "/v1/relay-latency", outsideToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("other device read: HTTP %d %s", rec.Code, rec.Body)
	}
	_, err = s.pool.Exec(ctx, "UPDATE relay_latency SET measured_at=$2 WHERE line_id=$1", r.LineID, s.now()-61)
	require(t, err)
	if rec := relayCall(h, http.MethodGet, "/v1/relay-latency", aliceToken, ""); rec.Code != http.StatusOK || !jsonContains(rec.Body.Bytes(), `"state":"stale"`) || jsonContains(rec.Body.Bytes(), `"rtt_ms":42.5`) {
		t.Fatalf("stale sample: HTTP %d %s", rec.Code, rec.Body)
	}
	if rec := relayCall(h, http.MethodPost, path+"/latency", credentials.ObserverToken,
		`{"revision":`+itoa(r.Revision+1)+`,"state":"ok","rtt_ms":10,"measured_at":`+floatJSON(s.now())+`}`); rec.Code != http.StatusConflict {
		t.Fatalf("superseded revision: HTTP %d %s", rec.Code, rec.Body)
	}
	if rec := relayCall(h, http.MethodPost, path+"/latency", agentToken,
		`{"revision":`+itoa(r.Revision)+`,"state":"ok","rtt_ms":10,"measured_at":`+floatJSON(s.now())+`}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent cannot record observer latency: HTTP %d", rec.Code)
	}
	require(t, s.disableRelay(ctx, "exit", 0, 0, nil))
	if rec := relayCall(h, http.MethodGet, path+"/config", credentials.ObserverToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("disabled observer config: HTTP %d %s", rec.Code, rec.Body)
	}
	if rec := relayCall(h, http.MethodPost, path+"/latency", credentials.ObserverToken,
		`{"revision":`+itoa(r.Revision)+`,"state":"timeout","measured_at":`+floatJSON(s.now())+`}`); rec.Code != http.StatusConflict {
		t.Fatalf("disabled observer report: HTTP %d %s", rec.Code, rec.Body)
	}
}

func jsonContains(body []byte, value string) bool {
	return string(body) != "" && strings.Contains(string(body), value)
}

func floatJSON(value float64) string {
	return strconv.FormatFloat(value, 'f', 6, 64)
}
