package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func installRequest(t *testing.T, h http.Handler, method, path, token string, payload object, want int) *httptest.ResponseRecorder {
	t.Helper()
	body := ""
	if payload != nil {
		data, err := json.Marshal(payload)
		require(t, err)
		body = string(data)
	}
	rec := relayCall(h, method, path, token, body)
	if rec.Code != want {
		t.Fatalf("%s %s: got HTTP %d, want %d (%s)", method, path, rec.Code, want, rec.Body)
	}
	return rec
}

type installTicket struct {
	ID   int64  `json:"id"`
	Code string `json:"install_code"`
	Cmd  string `json:"install"`
}

func createRelayInstall(t *testing.T, h http.Handler, host, address string) installTicket {
	t.Helper()
	rec := installRequest(t, h, "POST", "/admin/hosts/"+host+"/relay-installations", testAdminToken,
		object{"name": "Hong Kong Relay", "region": "HK", "address": address, "port": 7003}, 201)
	var ticket installTicket
	require(t, json.Unmarshal(rec.Body.Bytes(), &ticket))
	if ticket.ID < 1 || strings.Contains(ticket.Cmd, ticket.Code) || !strings.Contains(ticket.Cmd, "/install/relay.sh") {
		t.Fatal("installation command must be copyable without credentials")
	}
	return ticket
}

func TestRelayInstallationEditAndReissuePreserveClaimedEndpoint(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	testHost(t, s, "exit", "192.0.2", 20440)
	testHost(t, s, "other-exit", "198.51.100", 20440)
	h := newAPI(s, testAdminToken, "", nil)
	dist, _ := fakeDist(t)
	t.Setenv("CP_AGENT_DIST", dist)

	first := createRelayInstall(t, h, "exit", "pending.example.net")
	createRelayInstall(t, h, "exit", "other.example.net")
	entry := "/admin/hosts/exit/relay-installations/" + itoa(first.ID)
	change := object{"name": "Mac relay", "region": "SG", "address": "other.example.net", "port": 7003}
	installRequest(t, h, "PUT", entry, testAdminToken, change, 409)
	change["address"], change["port"] = "MAC-RELAY.example.net", 7010
	installRequest(t, h, "PUT", "/admin/hosts/other-exit/relay-installations/"+itoa(first.ID), testAdminToken, change, 404)
	installRequest(t, h, "PUT", entry, testAdminToken, change, 200)
	_, err := s.pool.Exec(ctx, "UPDATE relay_installations SET expires_at=$2 WHERE id=$1", first.ID, s.now()-1)
	require(t, err)
	rec := installRequest(t, h, "POST", entry+"/installation-code", testAdminToken, nil, 200)
	var renewed installTicket
	require(t, json.Unmarshal(rec.Body.Bytes(), &renewed))
	if renewed.ID != first.ID || renewed.Code == first.Code || !relayTicketPattern.MatchString(renewed.Code) ||
		strings.Contains(renewed.Cmd, renewed.Code) {
		t.Fatal("renewal must issue a fresh, separately displayed installation code for the same node")
	}

	binary := "/install/relay-agent/" + itoa(first.ID) + "/"
	for _, platform := range []string{"darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64"} {
		installRequest(t, h, "GET", binary+platform, first.Code, nil, 401)
		installRequest(t, h, "GET", binary+platform, renewed.Code, nil, 200)
	}
	installRequest(t, h, "GET", binary+"windows-arm64", renewed.Code, nil, 404)
	key := "rn_" + randomToken(32)
	node := "/relay-installations/" + itoa(first.ID)
	installRequest(t, h, "POST", node+"/claim", renewed.Code, object{"node_key": key}, 204)
	installRequest(t, h, "POST", node+"/ready", key, object{"ca_pem": testCertPEM(t, true)}, 200)
	installRequest(t, h, "POST", entry+"/installation-code", testAdminToken, nil, 409)
	change["port"] = 7011
	installRequest(t, h, "PUT", entry, testAdminToken, change, 409)
	change["name"], change["port"] = "Mac relay online", 7010
	installRequest(t, h, "PUT", entry, testAdminToken, change, 200)

	relay, found, err := getRelay(ctx, s.pool, "exit")
	require(t, err)
	if !found || relay.Name != "Mac relay online" || relay.ServerAddr != "mac-relay.example.net" ||
		relay.ServerPort != 7010 || relay.Revision != 1 {
		t.Fatalf("metadata edit must not replace an enrolled relay or its configuration revision: %+v", relay)
	}
}

func TestManagedRelayRequiresAClaimedIngressAndVerifiedBackhaul(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	hostToken := testHost(t, s, "hk-test", "192.0.2", 20440)
	require(t, s.addUser(ctx, "alice", testPassword, "shared", 5))
	_, err := s.assign(ctx, "alice", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20440))}, false)
	require(t, err)
	deviceToken, _, err := s.loginUser(ctx, "alice", testPassword, "desktop", "linux")
	require(t, err)
	h := newAPI(s, testAdminToken, "", nil)
	dist, _ := fakeDist(t)
	t.Setenv("CP_AGENT_DIST", dist)

	host := "/admin/hosts/hk-test"
	issued := createRelayInstall(t, h, "hk-test", "relay.example.net")
	expired := createRelayInstall(t, h, "hk-test", "expired.example.net")
	_, err = s.pool.Exec(ctx, "UPDATE relay_installations SET expires_at=$2 WHERE id=$1", expired.ID, s.now()-1)
	require(t, err)
	key := "rn_" + randomToken(32)
	install := "/relay-installations/" + itoa(issued.ID)
	binary := "/install/relay-agent/" + itoa(issued.ID) + "/linux-amd64"
	installRequest(t, h, "GET", "/install/relay.sh", "", nil, 200)
	installRequest(t, h, "GET", binary, deviceToken, nil, 401)
	installRequest(t, h, "GET", binary, issued.Code, nil, 200)
	installRequest(t, h, "POST", "/relay-installations/"+itoa(expired.ID)+"/claim", expired.Code, object{"node_key": key}, 401)
	installRequest(t, h, "POST", install+"/claim", issued.Code, object{"node_key": key}, 204)
	installRequest(t, h, "POST", install+"/claim", issued.Code, object{"node_key": "rn_" + randomToken(32)}, 401)
	installRequest(t, h, "GET", binary, issued.Code, nil, 401)
	installRequest(t, h, "GET", binary, key, nil, 200)
	installRequest(t, h, "GET", install+"/config", hostToken, nil, 401)
	installRequest(t, h, "GET", "/relay-installations/"+itoa(expired.ID)+"/config", key, nil, 401)
	installRequest(t, h, "GET", "/v1/config", key, nil, 401)
	installRequest(t, h, "GET", "/agent/relay", key, nil, 401)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 204)

	cert := testCertPEM(t, true)
	online := installRequest(t, h, "POST", install+"/ready", key, object{"ca_pem": cert}, 200)
	var node struct {
		AuthToken string `json:"auth_token"`
		Observer  struct {
			ID    int64  `json:"line_id"`
			Token string `json:"observer_token"`
		} `json:"observer"`
	}
	require(t, json.Unmarshal(online.Body.Bytes(), &node))
	if node.Observer.ID < 1 || node.Observer.Token == "" || node.AuthToken == "" {
		t.Fatal("idle exit did not auto-attach its relay")
	}
	view := installRequest(t, h, "GET", host+"/relay-installations", testAdminToken, nil, 200)
	for _, credential := range []string{issued.Code, key, node.Observer.Token, node.AuthToken} {
		if strings.Contains(view.Body.String(), credential) {
			t.Fatal("installation list must stay free of credentials")
		}
	}
	installRequest(t, h, "POST", install+"/ready", key, object{"ca_pem": testCertPEM(t, true)}, 409)
	desired := installRequest(t, h, "GET", "/agent/relay", hostToken, nil, 200)
	var output relayDesired
	require(t, json.Unmarshal(desired.Body.Bytes(), &output))
	if output.LineID != node.Observer.ID || output.AuthToken != node.AuthToken || output.CAPEM != cert {
		t.Fatal("exit received the wrong TLS relay mapping")
	}
	var mapped []string
	for _, m := range output.Mappings {
		mapped = append(mapped, m.ProxyName)
	}
	installRequest(t, h, "POST", "/agent/relay/report", hostToken,
		object{"line_id": output.LineID, "revision": output.Revision, "state": "ready", "registered": mapped}, 200)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 409)
	probe := "/relay-observer/" + itoa(output.LineID) + "/latency"
	installRequest(t, h, "POST", probe, node.Observer.Token,
		object{"revision": output.Revision, "state": "timeout", "measured_at": s.now()}, 204)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 409)
	installRequest(t, h, "POST", probe, node.Observer.Token,
		object{"revision": output.Revision, "state": "ok", "rtt_ms": 11.1, "measured_at": s.now()}, 204)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 200)
	// An observer timeout after proof leaves the ready business path available.
	installRequest(t, h, "POST", probe, node.Observer.Token,
		object{"revision": output.Revision, "state": "timeout", "measured_at": s.now()}, 204)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 200)
	_, err = s.pool.Exec(ctx, "UPDATE relay_installations SET last_seen=$2 WHERE id=$1", issued.ID, s.now()-relayReportFreshFor-1)
	require(t, err)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 409)
	installRequest(t, h, "POST", install+"/ready", key, object{"ca_pem": cert}, 200)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 200)

	installRequest(t, h, "DELETE", host+"/relay-installations/"+itoa(issued.ID), testAdminToken, nil, 200)
	installRequest(t, h, "GET", install+"/config", key, nil, 401)
	installRequest(t, h, "GET", "/v1/relay-route", deviceToken, nil, 204)
	installRequest(t, h, "PUT", host+"/relay", testAdminToken, object{"enabled": true}, 409)
}

func TestManagedRelayActivationKeepsIndependentRoutesOnTheSameExit(t *testing.T) {
	s := testStore(t)
	exitToken := testHost(t, s, "exit", "192.0.2", 20440)
	testHost(t, s, "other", "198.51.100", 20444)
	for _, user := range []string{"alice", "outside"} {
		require(t, s.addUser(t.Context(), user, testPassword, "shared", 5))
	}
	_, err := s.assign(t.Context(), "alice", assignment{IP: ptr("192.0.2.3"), Port: ptr(integer(20440))}, false)
	require(t, err)
	_, err = s.assign(t.Context(), "outside", assignment{IP: ptr("198.51.100.3"), Port: ptr(integer(20444))}, false)
	require(t, err)
	device, _, err := s.loginUser(t.Context(), "alice", testPassword, "alice-desktop", "macos")
	require(t, err)
	outside, _, err := s.loginUser(t.Context(), "outside", testPassword, "outside-desktop", "macos")
	require(t, err)
	h := newAPI(s, testAdminToken, "", nil)
	host := "/admin/hosts/exit"
	ca := testCertPEM(t, true)
	installRequest(t, h, "PUT", host+"/relay", testAdminToken, object{"name": "Singapore Relay", "region": "SG",
		"server_addr": "sg.example.net", "ca_pem": ca, "auth_token": "singapore-token-0123456789", "proxy_name": "singapore"}, 200)
	old, _, err := getRelay(t.Context(), s.pool, "exit")
	require(t, err)
	issued := createRelayInstall(t, h, "exit", "hk.example.net")
	activation := host + "/relay-installations/" + itoa(issued.ID) + "/activate"
	expect := object{"current_line_id": old.LineID, "current_revision": old.Revision}
	installRequest(t, h, "POST", activation, testAdminToken, expect, 409)
	install := "/relay-installations/" + itoa(issued.ID)
	key := "rn_" + randomToken(32)
	installRequest(t, h, "POST", install+"/claim", issued.Code, object{"node_key": key}, 204)
	online := installRequest(t, h, "POST", install+"/ready", key, object{"ca_pem": ca}, 200)
	if strings.Contains(online.Body.String(), "observer_token") {
		t.Fatal("prepared relay received the existing relay's observer credentials")
	}
	still, _, err := getRelay(t.Context(), s.pool, "exit")
	require(t, err)
	if still.LineID != old.LineID || still.Name != old.Name || still.AuthToken != old.AuthToken {
		t.Fatal("preparing an installation changed the current relay")
	}
	installRequest(t, h, "POST", "/admin/hosts/other/relay-installations/"+itoa(issued.ID)+"/activate", testAdminToken, expect, 404)
	installRequest(t, h, "POST", activation, testAdminToken,
		object{"current_line_id": old.LineID, "current_revision": old.Revision + 1}, 409)
	installRequest(t, h, "POST", activation, testAdminToken, expect, 200)
	installation, err := findRelayInstallation(t.Context(), s.pool, issued.ID)
	require(t, err)
	if installation.LineID == nil {
		t.Fatal("the second relay did not get a line")
	}
	active, found, err := getRelayLine(t.Context(), s.pool, "exit", *installation.LineID)
	require(t, err)
	if !found || active.LineID == old.LineID || active.Region != "HK" || active.AuthToken == old.AuthToken || active.MappingSecret == old.MappingSecret {
		t.Fatal("the additional line must have its own relay and credential identity")
	}
	primary, _, err := getRelay(t.Context(), s.pool, "exit")
	require(t, err)
	if primary != old {
		t.Fatal("activation changed the existing line")
	}

	installRequest(t, h, "GET", "/relay-observer/"+itoa(old.LineID)+"/config", observerToken(old), nil, 200)
	installRequest(t, h, "GET", "/relay-observer/"+itoa(active.LineID)+"/config", observerToken(old), nil, 401)
	installRequest(t, h, "GET", "/relay-observer/"+itoa(active.LineID)+"/config", observerToken(active), nil, 200)
	config := installRequest(t, h, "GET", install+"/config", key, nil, 200)
	if !strings.Contains(config.Body.String(), observerToken(active)) || strings.Contains(config.Body.String(), observerToken(old)) {
		t.Fatal("the additional Agent received the wrong observer credentials")
	}
	installRequest(t, h, "PUT", host+"/relay?line_id="+itoa(active.LineID), testAdminToken, object{"server_addr": "other.example.net"}, 409)

	extra := installRequest(t, h, "GET", "/agent/relay-extra", exitToken, nil, 200)
	var desired []relayDesired
	require(t, json.Unmarshal(extra.Body.Bytes(), &desired))
	if len(desired) != 1 || desired[0].LineID != active.LineID || len(desired[0].Mappings) != 1 {
		t.Fatal("the exit did not receive the separate line")
	}
	rename := "/relay-paths/" + itoa(active.LineID)
	installRequest(t, h, "PUT", "/admin/hosts/other"+rename, testAdminToken, object{"name": "Other exit"}, 404)
	installRequest(t, h, "PUT", host+rename, testAdminToken, object{"name": strings.Repeat("A", 65)}, 400)
	legacyConfig := installRequest(t, h, "GET", "/agent/relay", exitToken, nil, 200)
	installRequest(t, h, "PUT", host+"/relay-paths/"+itoa(old.LineID), testAdminToken, object{"name": "Singapore route"}, 204)
	installRequest(t, h, "PUT", host+rename, testAdminToken, object{"name": "Hong Kong route"}, 204)
	nextConfig := installRequest(t, h, "GET", "/agent/relay", exitToken, nil, 200)
	nextExtra := installRequest(t, h, "GET", "/agent/relay-extra", exitToken, nil, 200)
	if nextConfig.Header().Get("ETag") != legacyConfig.Header().Get("ETag") || nextExtra.Body.String() != extra.Body.String() {
		t.Fatal("renaming a relay route changed the exit Agent configuration")
	}
	for _, line := range []relaySettings{old, active} {
		mappings, err := relayMappings(t.Context(), s.pool, line)
		require(t, err)
		installRequest(t, h, "POST", "/agent/relay/report", exitToken, object{
			"line_id": line.LineID, "revision": line.Revision, "state": "ready", "registered": []string{mappings[0].ProxyName},
		}, 200)
		installRequest(t, h, "POST", "/relay-observer/"+itoa(line.LineID)+"/latency", observerToken(line), object{
			"revision": line.Revision, "state": "ok", "rtt_ms": 10 + line.LineID, "measured_at": s.now(),
		}, 204)
	}
	catalog := installRequest(t, h, "GET", "/v1/relay-paths", device, nil, 200)
	var paths []relayPath
	require(t, json.Unmarshal(catalog.Body.Bytes(), &paths))
	if len(paths) != 2 || paths[0].ID != old.LineID || paths[1].ID != active.LineID ||
		paths[0].ExitState != "ready" || paths[1].ExitState != "ready" || !paths[0].LegacyDefault {
		t.Fatalf("expected two independently ready routes: %+v", paths)
	}
	if paths[0].DisplayName != "Singapore route" || paths[1].DisplayName != "Hong Kong route" || paths[1].Name != active.Name {
		t.Fatalf("expected independent display names without changing the relay identity: %+v", paths)
	}
	for _, secret := range []string{old.AuthToken, old.MappingSecret, active.AuthToken, active.MappingSecret, "proxy_name", "ca_pem"} {
		if strings.Contains(catalog.Body.String(), secret) {
			t.Fatal("route catalog exposed credentials")
		}
	}
	explicitPath := "/v1/relay-route?route_id=" + itoa(active.LineID)
	read := func(path string) deviceRelay {
		t.Helper()
		rec := installRequest(t, h, "GET", path, device, nil, 200)
		var route deviceRelay
		require(t, json.Unmarshal(rec.Body.Bytes(), &route))
		return route
	}
	defaultRoute, extraRoute := read("/v1/relay-route"), read(explicitPath)
	if defaultRoute.LineID != old.LineID || extraRoute.LineID != active.LineID || defaultRoute.BindPort != extraRoute.BindPort ||
		defaultRoute.SecretKey == extraRoute.SecretKey || defaultRoute.ServerAddr == extraRoute.ServerAddr {
		t.Fatal("the visitors did not resolve to different relays on the same exit port")
	}
	installRequest(t, h, "GET", explicitPath, outside, nil, 204)
	latency := installRequest(t, h, "GET", "/v1/relay-latency?route_id="+itoa(active.LineID), device, nil, 200)
	if !jsonContains(latency.Body.Bytes(), "\"rtt_ms\":"+itoa(10+active.LineID)) {
		t.Fatal("the extra route did not receive its own latency")
	}
	topology, err := topologyTransportRoutes(t.Context(), s.pool, s.now())
	require(t, err)
	if len(topology["exit"].Lines) != 2 || topology["exit"].Lines[1].Relay.InstallationID != issued.ID {
		t.Fatal("the topology did not associate the additional node with its own line")
	}
	installRequest(t, h, "PUT", host+rename, testAdminToken, object{"name": ""}, 204)
	fallback := installRequest(t, h, "GET", explicitPath+"&view=summary", device, nil, 200)
	if jsonContains(fallback.Body.Bytes(), `"display_name"`) {
		t.Fatal("clearing the name did not restore the relay name as the display fallback")
	}
	installRequest(t, h, "POST", "/agent/relay/report", exitToken, object{
		"line_id": active.LineID, "revision": active.Revision, "state": "failed",
	}, 200)
	installRequest(t, h, "GET", explicitPath, device, nil, 409)
	installRequest(t, h, "GET", "/v1/relay-route", device, nil, 200)
	installRequest(t, h, "DELETE", host+"/relay?current_line_id="+itoa(active.LineID)+"&current_revision="+itoa(active.Revision), testAdminToken, nil, 200)
	installRequest(t, h, "GET", explicitPath, device, nil, 204)
	installRequest(t, h, "GET", "/v1/relay-route", device, nil, 200)
	installRequest(t, h, "GET", "/v1/relay-latency?route_id="+itoa(old.LineID), device, nil, 200)
}
