package main

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestMoveRelayCommitsBothRoutesOrNeither(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	hostToken := testHost(t, s, "exit", "192.0.2", 20440)
	api := newAPI(s, testAdminToken, "", nil)
	ca := testCertPEM(t, true)
	register := func(address string, capable bool) relayInstallation {
		t.Helper()
		ticket := createRelayInstall(t, api, "exit", address)
		path := "/relay-installations/" + itoa(ticket.ID)
		key := "rn_" + randomToken(32)
		installRequest(t, api, "POST", path+"/claim", ticket.Code, object{"node_key": key}, 204)
		installRequest(t, api, "POST", path+"/ready", key, object{"ca_pem": ca, "chain_capable": capable, "chain_probe": capable}, 200)
		node, err := findRelayInstallation(ctx, s.pool, ticket.ID)
		require(t, err)
		return node
	}
	lookup := func(id int64) relaySettings {
		t.Helper()
		line, found, err := getRelayLine(ctx, s.pool, "exit", id)
		require(t, err)
		if !found {
			t.Fatal("relay line not found")
		}
		return line
	}
	version := func(line relaySettings, chainID int64) relayChainVersion {
		return relayChainVersion{line.LineID, line.Revision, chainID}
	}
	rename := func(id int64, chain bool, name string) {
		t.Helper()
		path := "/admin/hosts/exit/relay-paths/" + itoa(id)
		if chain {
			path += "?route=chain"
		}
		installRequest(t, api, "PUT", path, testAdminToken, object{"name": name}, 204)
	}
	sourceEnd := register("source-end.example.net", false)
	moved := register("moved.example.net", true)
	targetEnd := register("target-end.example.net", false)
	source := lookup(*sourceEnd.LineID)
	orderPath := "/admin/hosts/exit/relay-chain"
	order := func(against relayChainVersion, ids []int64) relayChainVersion {
		t.Helper()
		rec := installRequest(t, api, "PUT", orderPath, testAdminToken,
			object{"current_line_id": against.LineID, "current_revision": against.Revision, "current_chain_id": against.ChainID, "relay_ids": ids}, 200)
		var result struct {
			Applied relayChainVersion `json:"applied"`
		}
		require(t, json.Unmarshal(rec.Body.Bytes(), &result))
		if result.Applied.LineID == 0 {
			t.Fatal("route edit did not return its applied version")
		}
		return result.Applied
	}
	sourceVersion := order(version(source, 0), []int64{moved.ID, sourceEnd.ID})
	rename(sourceVersion.ChainID, true, "Source route")
	installRequest(t, api, "POST", "/admin/hosts/exit/relay-installations/"+itoa(targetEnd.ID)+"/activate",
		testAdminToken, object{"current_line_id": source.LineID, "current_revision": source.Revision}, 200)
	targetEnd, err := findRelayInstallation(ctx, s.pool, targetEnd.ID)
	require(t, err)
	target := lookup(*targetEnd.LineID)
	rename(target.LineID, false, "Destination route")
	movePath := orderPath + "/move"
	move := object{"relay_id": moved.ID, "source": sourceVersion, "destination": version(target, 0), "position": 1}
	installRequest(t, api, "POST", movePath, hostToken, move, 401)
	// Appending would make the destination's final-hop-only Agent forward traffic. The source edit must roll back.
	installRequest(t, api, "POST", movePath, testAdminToken, move, 409)
	chain, err := getRelayChain(ctx, s.pool, source.LineID)
	require(t, err)
	if chain.ID != sourceVersion.ChainID || chain.RouteName != "Source route" || !slices.Equal(chain.ids(), []int64{moved.ID, sourceEnd.ID}) {
		t.Fatalf("failed move changed the source route: %+v", chain)
	}

	move["position"] = 0
	installRequest(t, api, "POST", movePath, testAdminToken, move, 204)
	installRequest(t, api, "POST", movePath, testAdminToken, move, 409)
	chain, err = getRelayChain(ctx, s.pool, target.LineID)
	require(t, err)
	if chain.RouteName != "Destination route" || !slices.Equal(chain.ids(), []int64{moved.ID, targetEnd.ID}) {
		t.Fatalf("successful move changed the destination name or order: %+v", chain)
	}
	source = lookup(source.LineID)
	if source.RouteName != "Source route" {
		t.Fatalf("collapsed route lost its display name: %q", source.RouteName)
	}
	installRequest(t, api, "POST", movePath, testAdminToken,
		object{"relay_id": moved.ID, "source": version(target, chain.ID)}, 204)
	node, err := findRelayInstallation(ctx, s.pool, moved.ID)
	require(t, err)
	if node.LineID == nil || !lookup(*node.LineID).Enabled {
		t.Fatal("moving to a new route did not activate the relay")
	}
}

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
		installRequest(t, api, "POST", install+"/ready", key, object{"ca_pem": ca, "chain_capable": capable, "chain_probe": capable}, 200)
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
	visitor := installRequest(t, api, "GET", path, device, nil, 200)
	rename := "/admin/hosts/exit/relay-paths/" + itoa(chain.ID) + "?route=chain"
	installRequest(t, api, "PUT", rename, testAdminToken, object{"name": "  Mainland to Singapore  "}, 204)
	namedVisitor := installRequest(t, api, "GET", path, device, nil, 200)
	if visitor.Header().Get("ETag") != namedVisitor.Header().Get("ETag") || visitor.Body.String() != namedVisitor.Body.String() {
		t.Fatal("renaming a chain changed the visitor configuration")
	}
	catalog := installRequest(t, api, "GET", "/v1/relay-paths", device, nil, 200)
	var routes []relayPath
	require(t, json.Unmarshal(catalog.Body.Bytes(), &routes))
	if len(routes) != 2 || routes[0].DisplayName != "" || routes[1].ID != chain.ID ||
		routes[1].DisplayName != "Mainland to Singapore" || routes[1].Hops[0].Name != chained.Hops[0].Name {
		t.Fatalf("expected a separate chain display name: %+v", routes)
	}
	latency := installRequest(t, api, "GET", "/v1/relay-latency?route=chain", device, nil, 200)
	if !jsonContains(latency.Body.Bytes(), "\"rtt_ms\":31.5") || !jsonContains(latency.Body.Bytes(), "\"rtt_ms\":14.5") {
		t.Fatal("chain segments must keep independent readings")
	}
	middle, middleKey := register("middle.example.net", true)
	insert := object{
		"relay_ids": []int64{first, middle, second}, "current_line_id": tail.LineID,
		"current_revision": tail.Revision, "current_chain_id": chain.ID,
	}
	out = installRequest(t, api, "PUT", admin, testAdminToken, insert, 200)
	var extended struct {
		ID          int64
		State       string
		DisplayName string  `json:"display_name"`
		RelayIDs    []int64 `json:"relay_ids"`
	}
	require(t, json.Unmarshal(out.Body.Bytes(), &extended))
	if extended.ID == chain.ID || extended.State != "pending" || len(extended.RelayIDs) != 3 || extended.RelayIDs[1] != middle {
		t.Fatalf("expected a new route with the inserted relay: %+v", extended)
	}
	if extended.DisplayName != "Mainland to Singapore" {
		t.Fatalf("the edited chain lost its display name: %+v", extended)
	}
	firstConfig := installRequest(t, api, "GET", "/relay-installations/"+itoa(first)+"/config", firstKey, nil, 200)
	middleConfig := installRequest(t, api, "GET", "/relay-installations/"+itoa(middle)+"/config", middleKey, nil, 200)
	if !jsonContains(firstConfig.Body.Bytes(), "\"address\":\"middle.example.net\"") ||
		!jsonContains(firstConfig.Body.Bytes(), "\"forward_peer\":true") ||
		!jsonContains(middleConfig.Body.Bytes(), "\"address\":\"second.example.net\"") {
		t.Fatal("forwarding configuration must target each immediate next relay")
	}
	sample["chain_id"] = extended.ID
	installRequest(t, api, "POST", "/relay-installations/"+itoa(first)+"/chain-latency", firstKey, sample, 204)
	installRequest(t, api, "GET", path, device, nil, 409)
	sample["rtt_ms"] = 22.5
	installRequest(t, api, "POST", "/relay-installations/"+itoa(middle)+"/chain-latency", middleKey, sample, 204)
	chained = read(path)
	if len(chained.Hops) != 3 || chained.IngressProbe == nil ||
		chained.IngressProbe.ServerName != "first.example.net" || chained.TLSServerName != "second.example.net" {
		t.Fatalf("unexpected relay order or probe pinning: %+v", chained.Hops)
	}
	latency = installRequest(t, api, "GET", "/v1/relay-latency?route=chain", device, nil, 200)
	var readings struct {
		RelayLinks []struct {
			RTT float64 `json:"rtt_ms"`
		} `json:"relay_links"`
	}
	require(t, json.Unmarshal(latency.Body.Bytes(), &readings))
	if len(readings.RelayLinks) != 2 || readings.RelayLinks[0].RTT != 31.5 || readings.RelayLinks[1].RTT != 22.5 {
		t.Fatalf("adjacent readings are missing or out of order: %+v", readings)
	}
	installRequest(t, api, "DELETE", admin+"/"+itoa(extended.ID), testAdminToken, nil, 204)
	installRequest(t, api, "GET", path, device, nil, 204)
	installRequest(t, api, "GET", "/v1/relay-route", device, nil, 200)
}
