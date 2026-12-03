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
	// DNS alone is meaningful on a device without any application traffic rules.
	put(`{"client_policy":{"domain_suffix":[]}}`, 200)
	config("mode=app&exit_dns=1", "", 200)
	config("mode=app", "", 409)
}

func TestExitDNSUsesTheExistingResolverBehindTheUserInbound(t *testing.T) {
	cfg, err := renderConfig(buildServerConfig(host{}, []boundUser{{Name: "alice", IP: "203.0.113.2", Port: 20000}}, nil))
	require(t, err)
	var result struct {
		DNS struct {
			Strategy string
			Servers  []struct{ Type string }
		}
		Inbounds []struct{ Type string }
		Route    struct {
			Final string
			Rules []struct {
				Action, Network string
				Port            int
				Inbound         []string
				CIDR            []string `json:"ip_cidr"`
			}
		}
	}
	require(t, json.Unmarshal(cfg.Body, &result))
	if len(result.Inbounds) != 1 || result.Inbounds[0].Type != "vless" || result.Route.Final != "deny" ||
		len(result.DNS.Servers) != 1 || result.DNS.Servers[0].Type != "local" || result.DNS.Strategy != "" {
		t.Fatal("DNS must use the exit resolver, support AAAA queries and require the existing VLESS listener")
	}
	rule := result.Route.Rules[0]
	if rule.Action != "hijack-dns" || rule.Network != "tcp" || rule.Port != 53 || len(rule.Inbound) != 1 ||
		rule.Inbound[0] != "user-alice" || len(rule.CIDR) != 1 || rule.CIDR[0] != "192.0.2.53/32" {
		t.Fatalf("unexpected exit DNS rule: %+v", rule)
	}
}
