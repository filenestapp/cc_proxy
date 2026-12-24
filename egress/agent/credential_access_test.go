package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	flowAlice1 = "00000000-0000-4000-8000-000000000001"
	flowAlice2 = "00000000-0000-4000-8000-000000000002"
	flowBob    = "00000000-0000-4000-8000-000000000003"
)

// slotLab is an agent with a credential gate, a control plane and a sing-box connections API.
type slotLab struct {
	*Agent
	mu      sync.Mutex
	status  int
	active  []string
	configs []string // server config requests
	closed  []string
}

func newSlotLab(t *testing.T) *slotLab {
	t.Helper()
	lab := &slotLab{status: 200}
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lab.mu.Lock()
		defer lab.mu.Unlock()
		if r.URL.Path == "/agent/server-config" {
			lab.configs = append(lab.configs, r.URL.RequestURI())
			w.WriteHeader(304)
			return
		}
		if lab.status != 200 {
			w.WriteHeader(lab.status)
			return
		}
		etag := fmt.Sprintf("%q", strings.Join(lab.active, ","))
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(304)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"active": append([]string{}, lab.active...)})
	}))
	t.Cleanup(cp.Close)
	box := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer box-secret" {
			w.WriteHeader(401)
			return
		}
		if r.Method == http.MethodDelete {
			lab.mu.Lock()
			lab.closed = append(lab.closed, strings.TrimPrefix(r.URL.Path, "/connections/"))
			lab.mu.Unlock()
			w.WriteHeader(204)
			return
		}
		flow := func(id, user string) map[string]any {
			return map[string]any{"id": id, "metadata": map[string]any{"type": "vless/user-" + user}}
		}
		json.NewEncoder(w).Encode(map[string]any{"connections": []any{
			flow(flowAlice1, "alice"), flow(flowAlice2, "alice"), flow(flowBob, "bob")}})
	}))
	t.Cleanup(box.Close)
	dir := t.TempDir()
	a, err := NewAgent(Options{CP: cp.URL, Config: filepath.Join(dir, "config.json"), StateDir: dir, SingBox: "unused",
		Name: "test", ConfirmAPI: strings.TrimPrefix(box.URL, "http://")}, testToken, t.Logf, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := json.Marshal(confirmedState{Secret: "box-secret"})
	if err := os.WriteFile(a.confirmedStatePath(), state, 0o600); err != nil {
		t.Fatal(err)
	}
	lab.Agent = a
	a.prepareCredentialGate()
	return lab
}

// answer makes the control plane answer once with these active slots, or with an HTTP status.
func (l *slotLab) answer(status int, active ...string) {
	l.mu.Lock()
	l.status, l.active = status, active
	l.mu.Unlock()
	l.credentialGate.poll("/agent/credential-access", "")
}

func (l *slotLab) flows() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	slices.Sort(l.closed)
	out := slices.Compact(l.closed)
	l.closed = nil
	return out
}

// watch gives the agent a current usage stream with one connection per slot.
func (l *slotLab) watch(conns map[string]string) {
	collector := &usageCollector{agent: l.Agent, subscribed: true}
	collector.st.Conns = map[string]*usageConn{}
	for id, user := range conns {
		collector.st.Conns[id] = &usageConn{User: user}
	}
	l.usage = collector
}

func slotConfig(slots ...string) map[string]any {
	var users []any
	for _, slot := range slots {
		users = append(users, map[string]any{"name": slot, "uuid": flowAlice1})
	}
	return map[string]any{
		"inbounds": []any{map[string]any{"type": "vless", "tag": "user-alice", "users": users}},
		"route":    map[string]any{"rules": []any{map[string]any{"action": "sniff"}}},
	}
}

func (l *slotLab) install(t *testing.T, path string, slots ...string) {
	t.Helper()
	config := slotConfig(slots...)
	if err := l.credentialGate.decorate(config); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(config)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (l *slotLab) wantDenied(t *testing.T, want map[string]bool) {
	t.Helper()
	got := map[string]bool{}
	for slot := range want {
		data, err := os.ReadFile(l.credentialGate.rulePath(slot))
		if err != nil {
			t.Fatal(err)
		}
		got[slot] = strings.Contains(string(data), "network")
		if l.credentialGate.denies(slot) != got[slot] {
			t.Fatalf("%s: the gate disagrees with its file", slot)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("denied %v, want %v", got, want)
	}
}

func TestCredentialGateChoosesTheConfiguration(t *testing.T) {
	lab := newSlotLab(t)
	lab.answer(503)
	if _, err := lab.syncConfig(); err == nil || len(lab.configs) != 0 {
		t.Fatalf("fetched %v before knowing which slots are active (%v)", lab.configs, err)
	}
	for _, step := range []struct {
		status int
		want   string
	}{{404, "/agent/server-config"}, {200, "/agent/server-config?credential_slots=1"},
		{503, "/agent/server-config?credential_slots=1"}, {404, "/agent/server-config"}} {
		lab.answer(step.status)
		if _, err := lab.syncConfig(); err != nil {
			t.Fatal(err)
		}
		if got := lab.configs[len(lab.configs)-1]; got != step.want {
			t.Fatalf("after HTTP %d the agent asked for %s", step.status, got)
		}
	}
}

func TestCredentialGateDeniesUntilActive(t *testing.T) {
	lab := newSlotLab(t)
	if err := lab.credentialGate.decorate(slotConfig("alice/slot 1")); err == nil {
		t.Fatal("accepted slots without a list of active ones")
	}
	lab.answer(200, "alice/slot 1")
	config := slotConfig("alice/slot 1", "alice/slot 2")
	if err := lab.credentialGate.decorate(config); err != nil {
		t.Fatal(err)
	}
	route := config["route"].(map[string]any)
	rules, sets := route["rules"].([]any), route["rule_set"].([]any)
	if len(rules) != 3 || len(sets) != 2 || rules[2].(map[string]any)["action"] != "sniff" {
		t.Fatalf("unexpected route: %v", route)
	}
	for i, slot := range []string{"alice/slot 1", "alice/slot 2"} {
		rule, set := rules[i].(map[string]any), sets[i].(map[string]any)
		if !reflect.DeepEqual(rule["auth_user"], []string{slot}) || rule["action"] != "reject" ||
			rule["rule_set"] != set["tag"] || set["path"] != lab.credentialGate.rulePath(slot) {
			t.Fatalf("slot %s is not gated: %v %v", slot, rule, set)
		}
	}
	lab.wantDenied(t, map[string]bool{"alice/slot 1": false, "alice/slot 2": true})
	lab.answer(200, "alice/slot 1", "alice/slot 2")
	lab.wantDenied(t, map[string]bool{"alice/slot 1": false, "alice/slot 2": false})
	lab.answer(503)
	lab.wantDenied(t, map[string]bool{"alice/slot 1": false, "alice/slot 2": false})
	if closed := lab.flows(); len(closed) != 0 {
		t.Fatalf("closed %v without a sign-out", closed)
	}
}

func TestCredentialGateClosesOnlyTheRevokedDevice(t *testing.T) {
	lab := newSlotLab(t)
	lab.answer(200, "alice/slot 1", "alice/slot 2")
	lab.install(t, lab.opt.Config, "alice/slot 1", "alice/slot 2")
	lab.watch(map[string]string{flowAlice1: "alice/slot 1", flowAlice2: "alice/slot 2", flowBob: "bob/slot 3"})
	lab.answer(200, "alice/slot 2")
	lab.wantDenied(t, map[string]bool{"alice/slot 1": true, "alice/slot 2": false})
	if closed := lab.flows(); !slices.Equal(closed, []string{flowAlice1}) {
		t.Fatalf("closed %v", closed)
	}

	// Without the usage stream the agent cannot tell a user's devices apart, but other users are never touched.
	lab.usage = nil
	lab.answer(200)
	if closed := lab.flows(); !slices.Equal(closed, []string{flowAlice1, flowAlice2}) {
		t.Fatalf("closed %v", closed)
	}
}

func TestCredentialGateRetriesClosing(t *testing.T) {
	lab := newSlotLab(t)
	lab.answer(200, "alice/slot 1")
	lab.install(t, lab.opt.Config, "alice/slot 1")
	state, err := os.ReadFile(lab.confirmedStatePath())
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(lab.confirmedStatePath())
	lab.answer(200)
	lab.wantDenied(t, map[string]bool{"alice/slot 1": true})
	if len(lab.credentialGate.cut) != 1 {
		t.Fatal("forgot connections it could not close")
	}
	if err := os.WriteFile(lab.confirmedStatePath(), state, 0o600); err != nil {
		t.Fatal(err)
	}
	lab.answer(200)
	if closed := lab.flows(); len(lab.credentialGate.cut) != 0 || !slices.Equal(closed, []string{flowAlice1, flowAlice2}) {
		t.Fatalf("closed %v", closed)
	}
}

func TestCredentialGateSurvivesAnAgentRestart(t *testing.T) {
	lab := newSlotLab(t)
	lab.answer(200, "alice/slot 1")
	lab.install(t, lab.opt.Config, "alice/slot 1", "alice/slot 2", "alice/slot 3")
	os.Remove(lab.credentialGate.rulePath("alice/slot 3"))
	lab.credentialGate = nil
	lab.prepareCredentialGate()
	lab.wantDenied(t, map[string]bool{"alice/slot 1": false, "alice/slot 2": true, "alice/slot 3": true})

	// A connection the previous process did not get to close goes with the first quiet poll.
	lab.watch(map[string]string{flowAlice1: "alice/slot 1", flowAlice2: "alice/slot 2"})
	lab.credentialGate.poll("/agent/credential-access", `"alice/slot 1"`)
	if closed := lab.flows(); !slices.Equal(closed, []string{flowAlice2}) {
		t.Fatalf("closed %v", closed)
	}
}

func TestCredentialGateKeepsRulesOfFallbackConfigurations(t *testing.T) {
	lab := newSlotLab(t)
	lab.answer(200)
	lab.install(t, lab.confirmedCopy(), "alice/slot 1")
	lab.install(t, lab.opt.Config, "alice/slot 2")
	lab.install(t, lab.candidateCopy(), "alice/slot 3")
	lab.wantDenied(t, map[string]bool{"alice/slot 1": true, "alice/slot 2": true, "alice/slot 3": true})
	lab.install(t, lab.confirmedCopy(), "alice/slot 3")
	lab.install(t, lab.opt.Config, "alice/slot 3")
	lab.install(t, lab.candidateCopy(), "alice/slot 3")
	for _, slot := range []string{"alice/slot 1", "alice/slot 2"} {
		if _, err := os.Stat(lab.credentialGate.rulePath(slot)); !os.IsNotExist(err) {
			t.Fatalf("the rule file of %s is still there: %v", slot, err)
		}
	}
}

func TestDeviceKeysOfSlots(t *testing.T) {
	for _, name := range []string{"alice/mac", "alice/slot 12"} {
		for _, credential := range []string{"", credentialHash(flowAlice1)} {
			if user, got := splitDeviceKey(deviceKey(name, credential)); user != name || got != credential {
				t.Fatalf("%q with %q came back as %q with %q", name, credential, user, got)
			}
		}
	}
}
