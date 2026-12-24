package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const slotConfigPath = "/agent/server-config?credential_slots=1"

func (e *usageEnv) serverConfig(path string) string {
	e.t.Helper()
	return e.fetch(path, e.hk)
}

func (e *usageEnv) fetch(path, token string) string {
	e.t.Helper()
	code, out := e.do("GET", path, token, "")
	if code != 200 {
		e.t.Fatalf("GET %s: HTTP %d %v", path, code, out)
	}
	body, err := json.Marshal(out)
	require(e.t, err)
	return string(body)
}

func (e *usageEnv) activeSlots(token string) []string {
	e.t.Helper()
	code, out := e.do("GET", "/agent/credential-access", token, "")
	if code != 200 {
		e.t.Fatalf("credential access: HTTP %d", code)
	}
	active := []string{}
	for _, name := range out["active"].([]any) {
		active = append(active, name.(string))
	}
	return active
}

// slotOf is the VLESS user name an exit with slots knows a device by.
func (e *usageEnv) slotOf(user, device string) string {
	e.t.Helper()
	var name string
	require(e.t, e.s.pool.QueryRow(e.t.Context(), `SELECT `+slotNameSQL+` FROM credential_slots c JOIN devices d ON d.uuid = c.uuid
		WHERE d.user_name = $1 AND d.name = $2`, user, device).Scan(&name))
	return name
}

func (e *usageEnv) spares(user string) int {
	e.t.Helper()
	var n int
	require(e.t, e.s.pool.QueryRow(e.t.Context(), "SELECT count(*) FROM credential_slots WHERE user_name = $1 AND NOT claimed", user).Scan(&n))
	return n
}

func (e *usageEnv) signIn(user, device string) string {
	e.t.Helper()
	token, _, err := e.s.loginUser(e.t.Context(), user, testPassword, device, "test")
	require(e.t, err)
	return token
}

func (e *usageEnv) signOut(token string) {
	e.t.Helper()
	d, err := e.s.identifyDevice(e.t.Context(), token)
	require(e.t, err)
	require(e.t, e.s.logoutDevice(e.t.Context(), d))
}

func TestSignInAndOutKeepTheServerConfig(t *testing.T) {
	e := newUsageEnv(t)
	e.serverConfig(slotConfigPath)
	require(t, refillCredentials(t.Context(), e.s.pool, "hk"))
	before := e.serverConfig(slotConfigPath)
	if strings.Contains(before, "alice/mac") || !strings.Contains(before, e.slotOf("alice", "mac")) {
		t.Fatal("an exit with slots must know devices by their slots")
	}

	token := e.signIn("alice", "laptop")
	slot := e.slotOf("alice", "laptop")
	if !slices.Contains(e.activeSlots(e.hk), slot) || slices.Contains(e.activeSlots(e.jp), slot) {
		t.Fatal("the new device's slot must be active on its own exit only")
	}
	if !strings.Contains(before, slot) {
		t.Fatal("the device did not take a credential the exit already has")
	}
	var uuid string
	require(t, e.s.pool.QueryRow(t.Context(), "SELECT uuid::text FROM devices WHERE user_name='alice' AND name='laptop'").Scan(&uuid))
	client := e.fetch("/v1/config?mode=proxy", token)
	if !strings.Contains(client, uuid) || !strings.Contains(before, uuid) {
		t.Fatal("the client and the exit disagree on the credential")
	}
	e.signOut(token)
	if slices.Contains(e.activeSlots(e.hk), slot) {
		t.Fatal("a signed-out device kept its slot")
	}
	if e.serverConfig(slotConfigPath) != before {
		t.Fatal("signing in and out changed the server config")
	}

	// The same device name gets another credential: the old one is known to whoever held it.
	e.signIn("alice", "laptop")
	if again := e.slotOf("alice", "laptop"); again == slot || slices.Contains(e.activeSlots(e.hk), slot) {
		t.Fatalf("slot %s was handed out twice", slot)
	}
	if e.serverConfig(slotConfigPath) != before {
		t.Fatal("signing in again changed the server config")
	}
}

func TestAgentsWithoutSlotsKeepTheirConfig(t *testing.T) {
	e := newUsageEnv(t)
	legacy := e.serverConfig("/agent/server-config")
	if !strings.Contains(legacy, "alice/mac") || strings.Contains(legacy, "/slot ") {
		t.Fatalf("unexpected config for an agent without slots: %s", legacy)
	}
	token := e.signIn("alice", "laptop")
	if with := e.serverConfig("/agent/server-config"); !strings.Contains(with, "alice/laptop") {
		t.Fatal("an agent without slots must get the new device")
	}
	e.signOut(token)
	if e.serverConfig("/agent/server-config") != legacy {
		t.Fatal("an agent without slots must lose the revoked device")
	}
}

func TestSyncStateFollowsTheConfigTheAgentAskedFor(t *testing.T) {
	e := newUsageEnv(t)
	for _, path := range []string{"/agent/server-config", slotConfigPath} {
		e.serverConfig(path)
		h, err := getHost(t.Context(), e.s.pool, "hk")
		require(t, err)
		cfg, err := serverConfig(t.Context(), e.s.pool, h)
		require(t, err)
		require(t, e.s.reportAgent(t.Context(), "hk", e.hk, netip.Addr{}, heartbeat{ConfigETag: cfg.ETag, SingboxRunning: ptr(true)}, nil))
		current, err := singboxCurrent(t.Context(), e.s.pool, "hk")
		require(t, err)
		if !current || h.CredentialSlots != (path == slotConfigPath) {
			t.Fatalf("%s: current=%v slots=%v", path, current, h.CredentialSlots)
		}
	}
}

func TestSpareCredentialsRefill(t *testing.T) {
	e := newUsageEnv(t)
	ctx := t.Context()
	e.serverConfig(slotConfigPath)
	require(t, refillCredentials(ctx, e.s.pool, "hk"))
	refill := func(want ...string) {
		t.Helper()
		hosts, err := e.s.refillLowHosts(ctx)
		require(t, err)
		if !slices.Equal(hosts, want) {
			t.Fatalf("refilled %v, want %v", hosts, want)
		}
	}
	churn := func(n int) {
		t.Helper()
		for range n {
			e.signOut(e.signIn("bob", "tablet"))
		}
	}
	churn(credentialSpares - credentialSparesLow - 1)
	refill() // still enough: no reload at night
	churn(1)
	before := e.serverConfig(slotConfigPath)
	refill("hk")
	after := e.serverConfig(slotConfigPath)
	if e.spares("bob") != credentialSpares || after == before {
		t.Fatalf("bob has %d spares", e.spares("bob"))
	}
	var retired int
	require(t, e.s.pool.QueryRow(ctx, "SELECT count(*) FROM credential_slots c WHERE claimed AND NOT "+activeSlotSQL).Scan(&retired))
	if retired != 0 || !strings.Contains(after, e.slotOf("alice", "mac")) {
		t.Fatalf("%d retired slots left, or a device lost its slot", retired)
	}

	// Running out still signs the device in, at the price of a new configuration.
	churn(credentialSpares)
	if e.spares("bob") != 0 {
		t.Fatalf("bob has %d spares", e.spares("bob"))
	}
	e.signIn("bob", "tablet")
	if slot := e.slotOf("bob", "tablet"); !strings.Contains(e.serverConfig(slotConfigPath), slot) || e.spares("bob") != credentialSpares-1 {
		t.Fatal("signing in without a spare did not refill")
	}
}

func TestStartupAdoptsDevicesOfAPreviousBinary(t *testing.T) {
	e := newUsageEnv(t)
	ctx := t.Context()
	_, err := e.s.pool.Exec(ctx, "DELETE FROM credential_slots")
	require(t, err)
	require(t, e.s.initializeSchema(ctx))
	if !slices.Contains(e.activeSlots(e.hk), e.slotOf("alice", "mac")) || e.spares("alice") != credentialSpares {
		t.Fatal("existing devices were not given slots")
	}
	before := e.serverConfig(slotConfigPath)
	e.signOut(e.signIn("alice", "laptop"))
	require(t, e.s.initializeSchema(ctx))
	if e.serverConfig(slotConfigPath) != before {
		t.Fatal("restarting the control plane changed the server config")
	}
}

func TestUsageOfSlots(t *testing.T) {
	e := newUsageEnv(t)
	e.serverConfig(slotConfigPath)
	first := e.signIn("alice", "laptop")
	old, oldCredential := e.slotOf("alice", "laptop"), e.credential("alice", "laptop")
	e.activeSlots(e.hk) // the agent learns about the device here, not from a new config
	e.signOut(first)
	e.signIn("alice", "laptop")
	current := e.slotOf("alice", "laptop")
	e.activeSlots(e.hk)
	mac := e.slotOf("alice", "mac")
	var spare string
	require(t, e.s.pool.QueryRow(t.Context(), "SELECT "+slotNameSQL+" FROM credential_slots c WHERE user_name='alice' AND NOT claimed LIMIT 1").Scan(&spare))

	code, out := e.report(e.hk, usageBody("c1", 1, usageBase, "",
		dev{name: old, cred: oldCredential, up: 1, down: 10},
		dev{name: current, up: 2, down: 20}, // a name-only entry is enough
		dev{name: mac, cred: e.credential("alice", "mac"), up: 4, down: 40},
		dev{name: mac, cred: oldCredential, up: 100}, // the credential of another slot
		dev{name: spare, up: 1000}))
	if code != 200 {
		t.Fatalf("report: HTTP %d %v", code, out)
	}
	if got := fmt.Sprint(out["rejected"]); !strings.Contains(got, mac) || !strings.Contains(got, spare) || strings.Contains(got, current) {
		t.Fatalf("rejected %s", got)
	}
	report := e.usage("period=day&date=2026-11-23")
	for device, want := range map[string][2]float64{"laptop": {3, 30}, "mac": {4, 40}} {
		row := rowFor(t, report, "alice", device)
		if row["upload"] != want[0] || row["download"] != want[1] {
			t.Fatalf("%s: %v", device, row)
		}
	}
	// Another exit cannot report for it.
	if _, out := e.report(e.jp, usageBody("c2", 1, usageBase, "", dev{name: current, up: 5})); !strings.Contains(fmt.Sprint(out["rejected"]), current) {
		t.Fatalf("jp reported for a device of hk: %v", out)
	}
}

func TestCredentialAccessWakesOnSignIn(t *testing.T) {
	e := newUsageEnv(t)
	changed := e.s.accessChanges.wait()
	e.signIn("alice", "laptop")
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("a waiting agent was not woken")
	}
}
