package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestServicePingReturnsFreshSamplesOnlyForTheAssignedExit(t *testing.T) {
	ctx := t.Context()
	s := testStore(t)
	now := time.Unix(1_000_000, 0)
	s.clock = func() time.Time { return now }
	first := testHost(t, s, "first", "203.0.113", 20000)
	second := testHost(t, s, "second", "198.51.100", 21000)
	require(t, s.addUser(ctx, "alice", testPassword, "exclusive", 5))
	_, err := s.assign(ctx, "alice", assignment{Host: "first"}, false)
	require(t, err)
	device, alice, err := s.loginUser(ctx, "alice", testPassword, "desktop", "test")
	require(t, err)
	api := newAPI(s, testAdminToken, "", nil)
	installRequest(t, api, "POST", "/v1/route-latency/enable", device, object{}, 204)
	targets := installRequest(t, api, "GET", "/agent/probe-targets", first, nil, 200)
	if !jsonContains(targets.Body.Bytes(), `"service_ping_ips":["`+*alice.EgressIP+`"]`) {
		t.Fatalf("agent did not receive its assigned source IP: %s", targets.Body)
	}

	sample := servicePingReport{Subject: *alice.EgressIP, Target: "claude.ai", LatencyMS: ptr(12.5), MeasuredAt: s.now()}
	report := func(token string, report servicePingReport) {
		t.Helper()
		installRequest(t, api, "POST", "/agent/report", token,
			object{"service_pings": []servicePingReport{report}}, 200)
	}
	read := func() []servicePingSample {
		t.Helper()
		rec := installRequest(t, api, "GET", "/v1/service-pings", device, nil, 200)
		var result struct {
			Readings []servicePingSample `json:"readings"`
		}
		require(t, json.Unmarshal(rec.Body.Bytes(), &result))
		return result.Readings
	}

	report(second, sample)
	if got := read(); len(got) != 0 {
		t.Fatalf("accepted a different exit's report: %+v", got)
	}
	report(first, sample)
	older := sample
	older.MeasuredAt--
	older.LatencyMS = ptr(500.0)
	report(first, older)
	got := read()
	if len(got) != 1 || got[0].Target != "claude.ai" || got[0].LatencyMS == nil ||
		*got[0].LatencyMS != 12.5 || got[0].ValidForMS != 120_000 {
		t.Fatalf("unexpected sample: %+v", got)
	}

	now = now.Add(120 * time.Second)
	if got := read(); len(got) != 0 {
		t.Fatalf("expired data was returned: %+v", got)
	}
}
