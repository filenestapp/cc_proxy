package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestTopologySeparatesPublicEntriesAndRelayRoutes(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	exitToken := testHost(t, s, "private-exit", "192.0.2", 20440)
	testHost(t, s, "public-exit", "198.51.100", 30000)
	require(t, s.addUser(ctx, "private-user", testPassword, "shared", 5))
	require(t, s.addUser(ctx, "public-user", testPassword, "shared", 5))
	_, err := s.assign(ctx, "private-user", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20440))}, false)
	require(t, err)
	_, err = s.assign(ctx, "public-user", assignment{IP: ptr("198.51.100.3"), Port: ptr(integer(30000))}, false)
	require(t, err)
	_, err = s.pool.Exec(ctx, "UPDATE hosts SET public_host=$2 WHERE name=$1", "private-exit", xtcpVisitorBindAddr)
	require(t, err)

	handler := newAPI(s, testAdminToken, "", nil)
	ca := testCertPEM(t, true)
	const xtcpToken = "xtcp-token-for-topology-test"
	const relayToken = "relay-token-for-topology-test"
	for host, port := range map[string]int{"private-exit": 20440, "public-exit": 30000} {
		installRequest(t, handler, "PUT", "/admin/hosts/"+host+"/xtcp", testAdminToken,
			object{"server_addr": "coordinator.example.com", "local_port": port, "ca_pem": ca, "auth_token": xtcpToken}, 200)
	}

	installRequest(t, handler, "PUT", "/admin/hosts/private-exit/relay", testAdminToken, object{
		"name": "Singapore Relay", "region": "SG", "server_addr": "198.51.100.2", "ca_pem": ca, "auth_token": relayToken,
	}, 200)
	line, found, err := getRelay(ctx, s.pool, "private-exit")
	require(t, err)
	if !found {
		t.Fatal("relay line was not configured")
	}
	mappings, err := relayMappings(ctx, s.pool, line)
	require(t, err)
	installRequest(t, handler, "POST", "/agent/relay/report", exitToken, object{
		"line_id": line.LineID, "revision": line.Revision, "state": "ready", "registered": []string{mappings[0].ProxyName},
	}, 200)
	issued := createRelayInstall(t, handler, "private-exit", "staging.example.com")
	expired := createRelayInstall(t, handler, "private-exit", "expired.example.com")
	_, err = s.pool.Exec(ctx, "UPDATE relay_installations SET expires_at=$2 WHERE id=$1", expired.ID, s.now()-1)
	require(t, err)
	installRequest(t, handler, "POST", "/relay-observer/"+itoa(line.LineID)+"/latency", observerToken(line), object{
		"revision": line.Revision, "state": "ok", "measured_at": s.now(), "rtt_ms": 14.5,
	}, 204)

	type snapshot struct {
		topologyView
		Routes map[string]*topologyRoutes
	}
	read := func() snapshot {
		t.Helper()
		rec := installRequest(t, handler, "GET", "/admin/topology", testAdminToken, nil, 200)
		for _, secret := range []string{xtcpToken, relayToken, line.MappingSecret, observerToken(line), issued.Code} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatal("topology disclosed a transport credential")
			}
		}
		var data snapshot
		require(t, json.Unmarshal(rec.Body.Bytes(), &data))
		return data
	}
	data := read()
	if len(data.Entries) != 1 || data.Entries[0].Name != "public-exit" || data.Entries[0].Host != "198.51.100.2" {
		t.Fatalf("public probe entries: %+v", data.Entries)
	}
	if len(data.Hosts) != 2 || data.Routes["public-exit"] != nil {
		t.Fatal("the shared relay address changed the role of the public exit")
	}
	routes := data.Routes["private-exit"]
	if routes == nil || routes.P2P == nil || routes.P2P.ServerAddr != "coordinator.example.com" || routes.P2P.ServerPort != 7003 {
		t.Fatalf("private exit direct route: %+v", routes)
	}
	if routes.P2P.RouteName != "" {
		t.Fatalf("an unnamed direct route has a label: %+v", routes.P2P)
	}

	// The direct route's name is a console label: it survives a settings save and leaves frpc alone.
	generation := func() (g int64) {
		t.Helper()
		require(t, s.pool.QueryRow(ctx, "SELECT desired_generation FROM host_xtcp WHERE host=$1", "private-exit").Scan(&g))
		return g
	}
	before := generation()
	installRequest(t, handler, "PUT", "/admin/hosts/private-exit/xtcp/name", testAdminToken, object{"name": "  Home broadband  "}, 204)
	if after := generation(); after != before {
		t.Fatalf("renaming the direct route changed the frpc generation from %d to %d", before, after)
	}
	installRequest(t, handler, "PUT", "/admin/hosts/private-exit/xtcp", testAdminToken,
		object{"server_addr": "coordinator.example.com", "local_port": 20440, "ca_pem": ca, "auth_token": xtcpToken}, 200)
	if p2p := read().Routes["private-exit"].P2P; p2p.RouteName != "Home broadband" {
		t.Fatalf("direct route name after a settings save: %+v", p2p)
	}
	installRequest(t, handler, "PUT", "/admin/hosts/private-exit/xtcp/name", testAdminToken, object{"name": strings.Repeat("x", 65)}, 400)
	installRequest(t, handler, "PUT", "/admin/hosts/private-exit/xtcp/name", testAdminToken, object{"name": "a\nb"}, 400)
	installRequest(t, handler, "PUT", "/admin/hosts/missing-exit/xtcp/name", testAdminToken, object{"name": "x"}, 404)
	installRequest(t, handler, "PUT", "/admin/hosts/private-exit/xtcp/name", testAdminToken, object{"name": ""}, 204)
	if p2p := read().Routes["private-exit"].P2P; p2p.RouteName != "" {
		t.Fatalf("an empty name did not clear the label: %+v", p2p)
	}

	if r := routes.Relay; r == nil || r.LineID != line.LineID || r.State != "ready" ||
		r.Latency == nil || r.Latency.RTT == nil || *r.Latency.RTT != 14.5 {
		t.Fatalf("private exit relay: %+v", r)
	}
	if !slices.Equal(routes.Prepared, []topologyRelayNode{
		{InstallationID: issued.ID, Name: "Hong Kong Relay", Region: "HK", Address: "staging.example.com", Port: 7003, State: "waiting"},
	}) {
		t.Fatalf("prepared relays: %+v", routes.Prepared)
	}

	_, err = s.pool.Exec(ctx, "UPDATE relay_latency SET measured_at=$2 WHERE line_id=$1", line.LineID, s.now()-61)
	require(t, err)
	if r := read().Routes["private-exit"].Relay; r.Latency == nil || r.Latency.State != "stale" || r.Latency.RTT != nil {
		t.Fatalf("expired relay reading: %+v", r.Latency)
	}
	_, err = s.pool.Exec(ctx, "UPDATE host_relay_agent SET reported_at=$2 WHERE host=$1", line.Host, s.now()-91)
	require(t, err)
	if r := read().Routes["private-exit"].Relay; r.State != "pending" || r.Latency != nil {
		t.Fatalf("unconfirmed relay: %+v", r)
	}
	require(t, s.disableRelay(ctx, line.Host, 0, 0, nil))
	if r := read().Routes["private-exit"].Relay; r.Enabled || r.Latency != nil {
		t.Fatalf("disabled relay: %+v", r)
	}
}
