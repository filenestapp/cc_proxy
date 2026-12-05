package main

import (
	"encoding/json"
	"testing"
)

func TestTwoHopRelayKeepsSingleHopAndRequiresFreshForwarding(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	exitToken := testHost(t, s, "exit", "192.0.2", 20440)
	require(t, s.addUser(ctx, "alice", testPassword, "shared", 5))
	_, err := s.assign(ctx, "alice", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20440))}, false)
	require(t, err)
	device, _, err := s.loginUser(ctx, "alice", testPassword, "desktop", "macos")
	require(t, err)
	api := newAPI(s, testAdminToken, "", nil)
	ca := testCertPEM(t, true)
	register := func(host string, capable bool) (int64, string) {
		t.Helper()
		ticket := createRelayInstall(t, api, "exit", host)
		key := "rn_" + randomToken(32)
		install := "/relay-installations/" + itoa(ticket.ID)
		installRequest(t, api, "POST", install+"/claim", ticket.Code, object{"node_key": key}, 204)
		installRequest(t, api, "POST", install+"/ready", key, object{"ca_pem": ca, "chain_capable": capable}, 200)
		return ticket.ID, key
	}
	second, secondKey := register("second.example.net", false)
	first, firstKey := register("first.example.net", true)
	tail, found, err := getRelay(ctx, s.pool, "exit")
	require(t, err)
	if !found {
		t.Fatal("second relay did not attach as the exit's terminal relay")
	}
	mappings, err := relayMappings(ctx, s.pool, tail)
	require(t, err)
	installRequest(t, api, "POST", "/agent/relay/report", exitToken, object{
		"line_id": tail.LineID, "revision": tail.Revision, "state": "ready", "registered": []string{mappings[0].ProxyName},
	}, 200)
	installRequest(t, api, "POST", "/relay-observer/"+itoa(tail.LineID)+"/latency", observerToken(tail), object{
		"revision": tail.Revision, "state": "ok", "rtt_ms": 14.5, "measured_at": s.now(),
	}, 204)
	admin := "/admin/hosts/exit/relay-chain"
	path := "/v1/relay-route?route=chain"
	save := object{
		"first_id": first, "second_id": second, "current_line_id": tail.LineID,
		"current_revision": tail.Revision, "current_chain_id": 0,
	}
	out := installRequest(t, api, "PUT", admin, testAdminToken, save, 200)
	var chain struct {
		ID    int64
		State string
	}
	require(t, json.Unmarshal(out.Body.Bytes(), &chain))
	if chain.ID <= tail.LineID || chain.State != "pending" {
		t.Fatalf("expected distinct, pending chain: %+v", chain)
	}
	installRequest(t, api, "GET", path, device, nil, 409)
	installRequest(t, api, "PUT", admin, testAdminToken, save, 409)
	config := installRequest(t, api, "GET", "/relay-installations/"+itoa(first)+"/config", firstKey, nil, 200)
	if !jsonContains(config.Body.Bytes(), "\"address\":\"second.example.net\"") || jsonContains(config.Body.Bytes(), observerToken(tail)) {
		t.Fatal("first relay needs the second endpoint and public TLS pin only")
	}
	sample := object{"chain_id": chain.ID, "revision": tail.Revision, "state": "ok", "rtt_ms": 31.5, "measured_at": s.now()}
	installRequest(t, api, "POST", "/relay-installations/"+itoa(second)+"/chain-latency", secondKey, sample, 409)
	installRequest(t, api, "POST", "/relay-installations/"+itoa(first)+"/chain-latency", firstKey, sample, 204)
	read := func(url string) deviceRelay {
		t.Helper()
		rec := installRequest(t, api, "GET", url, device, nil, 200)
		var route deviceRelay
		require(t, json.Unmarshal(rec.Body.Bytes(), &route))
		return route
	}
	single, chained := read("/v1/relay-route"), read(path)
	if single.ServerAddr != "second.example.net" || len(single.Hops) != 0 ||
		chained.ServerAddr != "first.example.net" || chained.TLSServerName != single.TLSServerName ||
		chained.AuthToken != single.AuthToken || chained.SecretKey != single.SecretKey || len(chained.Hops) != 2 {
		t.Fatal("the chain did not reuse the existing encrypted visitor through the ordered first hop")
	}
	latency := installRequest(t, api, "GET", "/v1/relay-latency?route=chain", device, nil, 200)
	if !jsonContains(latency.Body.Bytes(), "\"rtt_ms\":31.5") || !jsonContains(latency.Body.Bytes(), "\"rtt_ms\":14.5") {
		t.Fatal("chain segments must keep independent readings")
	}
	installRequest(t, api, "DELETE", admin+"/"+itoa(chain.ID), testAdminToken, nil, 204)
	installRequest(t, api, "GET", path, device, nil, 204)
	installRequest(t, api, "GET", "/v1/relay-route", device, nil, 200)
}
