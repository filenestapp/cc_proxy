package main

import (
	"encoding/json"
	"testing"
)

func TestExitDNSIsRequestedPerDevice(t *testing.T) {
	put, config := routingSettingsRequests(t)
	put(`{"client_policy":{"domain_suffix":["proxied.test"],"direct_dns":"dhcp"}}`, 200)
	legacy := config("mode=app&stun=1", "", 200)
	strict := config("mode=app&stun=1&exit_dns=1", legacy.Header().Get("ETag"), 200)
	config("mode=app&stun=1&exit_dns=1", strict.Header().Get("ETag"), 304)
	config("mode=app&stun=1", strict.Header().Get("ETag"), 200)
	var cfg struct {
		DNS struct {
			Final   string
			Servers []map[string]any
		}
		Route struct{ Final string }
	}
	require(t, json.Unmarshal(strict.Body.Bytes(), &cfg))
	if cfg.Route.Final != "direct" || cfg.DNS.Final != "exit-dns" || len(cfg.DNS.Servers) != 2 ||
		cfg.DNS.Servers[0]["type"] != "fakeip" || cfg.DNS.Servers[1]["server"] != exitDNSAddress ||
		cfg.DNS.Servers[1]["detour"] != "egress" {
		t.Fatal("expected split traffic routing with only FakeIP and authenticated exit DNS")
	}
}
