package main

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"testing"
)

func TestNativePeerValidationAndExitExclusion(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `{"addresses":null,"prefer_uu":true}`, `{"addresses":[],"prefer_uu":"false"}`,
		`{"addresses":[],"prefer_uu":true,"extra":true}`,
		`{"addresses":["1.1.1.1","1.1.1.2","1.1.1.3","1.1.1.4","1.1.1.5","1.1.1.6","1.1.1.7","1.1.1.8","1.1.1.9"],"prefer_uu":false}`,
	} {
		_, err := normalizeNativePeers(json.RawMessage(raw))
		wantStatus(t, err, http.StatusBadRequest)
	}
	for _, ip := range []string{"0.0.0.0/0", "0.0.0.0", "1.2.3.4:443", "1.2.3.4/32", "::1", "::ffff:8.8.8.8", "198.18.0.1", "198.19.255.255", "10.1.2.3", "172.19.0.1", "127.0.0.1", "100.64.0.2", "192.0.2.5", "224.0.0.1", "example.org"} {
		_, err := normalizeNativePeers(json.RawMessage(`{"addresses":["` + ip + `"],"prefer_uu":false}`))
		wantStatus(t, err, http.StatusBadRequest)
	}
	peers, err := normalizeNativePeers(json.RawMessage(`{"addresses":[" 1.1.1.1 ","8.8.8.8","1.1.1.1","9.9.9.9"],"prefer_uu":true}`))
	require(t, err)
	effective := peers.forDevice("8.8.8.8", "9.9.9.9")
	if !slices.Equal(effective.Addresses, []string{"1.1.1.1"}) || !effective.PreferUU || len(peers.Addresses) != 3 {
		t.Fatalf("unexpected native peer filtering: %+v / %+v", peers, effective)
	}
}

func TestNativePeerPolicyNegotiationAndRemoval(t *testing.T) {
	put, config := routingSettingsRequests(t)
	const legacy = "mode=app&stun=1&exact_domains=1"
	const managed = legacy + "&native_peers=1"
	const flat = `{"client_policy":{"domain_suffix":["proxied.test"],"block_quic":true}}`
	put(flat, 200)
	before := config(legacy, "", 200)
	previous := before.Header().Get("ETag")
	config(managed, previous, 304)
	domain := config("mode=domain", "", 200).Header().Get("ETag")
	proxy := config("mode=proxy", "", 200).Header().Get("ETag")
	put(`{"client_policy":{"native_peers":{"addresses":["1.1.1.1","1.1.1.1"],"prefer_uu":true}}}`, 200)
	config(legacy, previous, 304)
	config("mode=domain&native_peers=1", domain, 304)
	config("mode=proxy&native_peers=1", proxy, 304)
	got := config(managed, previous, 200)
	var wire struct {
		Native nativePeerPolicy `json:"aifree_native_peers"`
	}
	require(t, json.Unmarshal(got.Body.Bytes(), &wire))
	if !wire.Native.PreferUU || !slices.Equal(wire.Native.Addresses, []string{"1.1.1.1"}) {
		t.Fatalf("missing negotiated policy: %+v", wire.Native)
	}
	// Pass the actual response for an isolated fixture account to the Rust
	// supervisor test in the same CI job. No production data is involved.
	if path := os.Getenv("AIFREE_TEST_MANAGED_APP"); path != "" {
		require(t, os.WriteFile(path, got.Body.Bytes(), 0600))
	}
	tag := got.Header().Get("ETag")
	config(managed, tag, 304)
	put(flat, 200)
	config(managed, tag, 304)
	put(`{"client_policy":{"native_peers":{"addresses":["198.18.0.1"],"prefer_uu":false}}}`, 400)
	config(managed, tag, 304)
	put(`{"client_policy":{"native_peers":{"addresses":["1.1.1.1"],"prefer_uu":false}}}`, 200)
	changed := config(managed, tag, 200)
	put(`{"client_policy":{"stun":"reject"}}`, 200)
	if !json.Valid(config(managed+"&exit_dns=1", "", 200).Body.Bytes()) {
		t.Fatal("invalid exit DNS config")
	}
	put(`{"client_policy":{"stun":"proxy"}}`, 200)
	config(managed, changed.Header().Get("ETag"), 304)
	put(`{"client_policy":{"native_peers":{"addresses":[],"prefer_uu":false}}}`, 200)
	removed := config(managed, changed.Header().Get("ETag"), 200)
	if removed.Header().Get("ETag") != previous || removed.Body.String() != before.Body.String() {
		t.Fatal("removing managed routes did not restore the original config")
	}
}
