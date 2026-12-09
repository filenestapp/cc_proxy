package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// relayHarness is a relaySync against a fake GET /agent/relay, a fake relay frpc admin API, and shell scripts
// standing in for frpc and the service manager (restarts and stops are counted in files).
type relayHarness struct {
	t        *testing.T
	dir      string
	a        *Agent
	r        *relaySync
	mu       sync.Mutex
	desired  relayDesired
	status   int // when non-zero, GET /agent/relay answers this status without a body
	failStop string
}

func newRelayHarness(t *testing.T, desired relayDesired) *relayHarness {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts stand in for frpc and the service manager")
	}
	h := &relayHarness{t: t, dir: t.TempDir(), desired: desired}
	h.failStop = filepath.Join(h.dir, "stop-fails")
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/relay" {
			w.WriteHeader(404)
			return
		}
		h.mu.Lock()
		d, status := h.desired, h.status
		h.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		etag := fmt.Sprintf(`"relay-%d-%d"`, d.LineID, d.Revision)
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(304)
			return
		}
		json.NewEncoder(w).Encode(d)
	}))
	t.Cleanup(cp.Close)
	// frpc's admin API: every desired proxy (and the probe) registered, as frpc reports after a restart.
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		d := h.desired
		h.mu.Unlock()
		list := []frpcProxyStatus{{Name: d.ProbeProxyName, Status: "running"}}
		for _, m := range d.Mappings {
			list = append(list, frpcProxyStatus{Name: m.ProxyName, Status: "running"})
		}
		json.NewEncoder(w).Encode(map[string][]frpcProxyStatus{"stcp": list})
	}))
	t.Cleanup(admin.Close)

	script := func(name, body string) string {
		path := filepath.Join(h.dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	stop := fmt.Sprintf("if [ -e %s ]; then exit 1; fi\necho stop >> %s", h.failStop, filepath.Join(h.dir, "stops"))
	h.a = &Agent{opt: Options{CP: cp.URL, StateDir: h.dir, RelayFrpcBin: script("frpc", "exit 0"),
		RelayFrpcConfig: filepath.Join(h.dir, "relay.toml"), RelayFrpcCA: filepath.Join(h.dir, "relay-ca.pem"),
		RelayFrpcRestartCmd: script("restart", "echo restart >> "+filepath.Join(h.dir, "restarts")),
		RelayFrpcStopCmd:    script("stop", stop),
		RelayFrpcAdmin:      admin.Listener.Addr().String(), RelayFrpcConfirmTimeout: 5},
		token: testToken, cp: cp.Client(), logf: t.Logf, output: io.Discard}
	r, err := newRelaySync(h.a)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	h.r = r
	t.Cleanup(func() {
		if r.probe != nil {
			r.probe.Close()
		}
	})
	return h
}

func (h *relayHarness) set(f func(d *relayDesired, status *int)) {
	h.mu.Lock()
	f(&h.desired, &h.status)
	h.mu.Unlock()
}

func (h *relayHarness) count(file, word string) int {
	data, _ := os.ReadFile(filepath.Join(h.dir, file))
	return strings.Count(string(data), word)
}

func relayTestDesired(t *testing.T, port int) relayDesired {
	return relayDesired{LineID: 7, Revision: 2, ServerAddr: "relay.test", ServerPort: 7003, TLSServerName: "relay.test",
		CAPEM: testCA(t), AuthToken: "relay-token-0123456789", ProbeProxyName: "line-probe", ProbeSecretKey: "probe-secret-0123456789",
		Mappings: []relayMapping{{User: "alice", ProxyName: "line-a", SecretKey: "secret-a-0123456789", LocalPort: port}}}
}

func listenLoopback(t *testing.T) int {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

// A new user port reaches sing-box in a later pass of the Agent's cycle. The relay must not restart frpc for a
// revision whose listener is missing, must not back off for a minute, and must apply it once the listener exists.
func TestRelayDefersChangedApplyUntilTheNewListenerExists(t *testing.T) {
	portA := listenLoopback(t)
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	portB := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	h := newRelayHarness(t, relayTestDesired(t, portA))
	r, a := h.r, h.a
	restartCount := func() int { return h.count("restarts", "restart") }

	if err := r.Sync(); err != nil || r.status != relayApplied || r.state.Revision != 2 || restartCount() != 1 {
		t.Fatalf("revision 2: err %v, status %s (%s), applied %d, restarts %d", err, r.status, r.err, r.state.Revision, restartCount())
	}

	// Revision 3 adds bob on a port sing-box does not listen on yet.
	h.set(func(d *relayDesired, _ *int) {
		d.Revision = 3
		d.Mappings = append(d.Mappings, relayMapping{User: "bob", ProxyName: "line-b", SecretKey: "secret-b-0123456789", LocalPort: portB})
	})
	started := time.Now()
	if err := r.Sync(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("a missing listener held the cycle for %s", elapsed)
	}
	want := fmt.Sprintf("assigned exit listener on port %d is unavailable", portB)
	if r.status != relayPending || r.err != want || restartCount() != 1 || r.retryAfter.After(time.Now()) {
		t.Fatalf("missing listener: status %s (%s), restarts %d, retry after %v", r.status, r.err, restartCount(), r.retryAfter)
	}
	if r.state.Revision != 2 {
		t.Fatalf("the applied revision changed to %d", r.state.Revision)
	}
	if text, _ := os.ReadFile(a.opt.RelayFrpcConfig); !strings.Contains(string(text), `"line-a"`) || strings.Contains(string(text), `"line-b"`) {
		t.Fatalf("the applied relay configuration was replaced:\n%s", text)
	}
	report := r.report()
	if report["revision"] != int64(3) || report["state"] != relayPending || report["applied_revision"] != int64(2) || report["detail"] != want {
		t.Fatalf("report %v", report)
	}
	if names := report["registered"].([]string); len(names) != 0 {
		t.Fatalf("a pending revision reported registered proxies %v", names)
	}

	// sing-box installs bob's port on its next pass; the next relay pass applies revision 3 at once.
	listenerB, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", portB))
	if err != nil {
		t.Skipf("port %d was taken meanwhile: %v", portB, err)
	}
	t.Cleanup(func() { listenerB.Close() })
	if err := r.Sync(); err != nil || r.status != relayApplied || r.state.Revision != 3 || restartCount() != 2 {
		t.Fatalf("revision 3: err %v, status %s (%s), applied %d, restarts %d", err, r.status, r.err, r.state.Revision, restartCount())
	}
	if text, _ := os.ReadFile(a.opt.RelayFrpcConfig); !strings.Contains(string(text), `"line-b"`) {
		t.Fatalf("revision 3 configuration not written:\n%s", text)
	}
	if report := r.report(); report["state"] != relayApplied || report["revision"] != int64(3) {
		t.Fatalf("report %v", report)
	}
}

// Disabling the line answers GET /agent/relay with 204. The Agent must stop the relay frpc and remove its files,
// retry a failed stop on later cycles, and never report the retired line meanwhile (the control plane refuses a
// retired revision with 409, which would drop the whole heartbeat). A real error keeps the previous behavior.
func TestRelayWithdrawalStopsAndStopsReporting(t *testing.T) {
	h := newRelayHarness(t, relayTestDesired(t, listenLoopback(t)))
	r, a := h.r, h.a
	if err := r.Sync(); err != nil || r.status != relayApplied || r.report() == nil {
		t.Fatalf("apply: err %v, status %s (%s), report %v", err, r.status, r.err, r.report())
	}

	// A server error is still a failure that keeps the current line and reports it as failed.
	h.set(func(_ *relayDesired, status *int) { *status = http.StatusInternalServerError })
	if err := r.Sync(); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("HTTP 500: err %v", err)
	}
	if report := r.report(); report == nil || report["line_id"] != int64(7) || report["state"] != relayFailed {
		t.Fatalf("report after HTTP 500: %v", report)
	}
	if !isRegular(a.opt.RelayFrpcConfig) || h.count("stops", "stop") != 0 {
		t.Fatal("a server error stopped the relay")
	}

	// 204 with a failing stop command: the error is returned for the cycle log, the files stay for the retry, and
	// no retired line is reported.
	h.set(func(_ *relayDesired, status *int) { *status = http.StatusNoContent })
	if err := os.WriteFile(h.failStop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Sync(); err == nil || !strings.Contains(err.Error(), "stopping relay frpc") {
		t.Fatalf("failed stop: err %v", err)
	}
	if report := r.report(); report != nil {
		t.Fatalf("a withdrawn line was still reported: %v", report)
	}
	if !isRegular(a.opt.RelayFrpcConfig) || r.state.LineID != 7 {
		t.Fatal("a failed stop removed the relay files or forgot the applied line")
	}
	r.retryAfter = time.Now().Add(relayRetry)

	// The next cycle stops the relay frpc and removes its configuration, CA and persisted state.
	if err := os.Remove(h.failStop); err != nil {
		t.Fatal(err)
	}
	if err := r.Sync(); err != nil {
		t.Fatalf("stop retry: %v", err)
	}
	if h.count("stops", "stop") != 1 || isRegular(a.opt.RelayFrpcConfig) || isRegular(a.opt.RelayFrpcCA) || r.probe != nil {
		t.Fatalf("withdrawal did not converge: stops %d", h.count("stops", "stop"))
	}
	if data, _ := os.ReadFile(r.path("relay-state.json")); strings.Contains(string(data), `"line_id": 7`) {
		t.Fatalf("persisted state still names the retired line: %s", data)
	}
	if report := r.report(); report != nil {
		t.Fatalf("report after withdrawal: %v", report)
	}
	if err := r.Sync(); err != nil || h.count("stops", "stop") != 1 {
		t.Fatalf("a settled withdrawal ran stop again: err %v, stops %d", err, h.count("stops", "stop"))
	}

	// 404: a control plane without relay support is not an error either.
	h.set(func(_ *relayDesired, status *int) { *status = http.StatusNotFound })
	if err := r.Sync(); err != nil || r.report() != nil {
		t.Fatalf("HTTP 404: err %v, report %v", err, r.report())
	}

	// Enabling the line again applies and reports it.
	h.set(func(d *relayDesired, status *int) { *status, d.Revision = 0, 3 })
	if err := r.Sync(); err != nil || r.status != relayApplied {
		t.Fatalf("re-enable: err %v, status %s (%s)", err, r.status, r.err)
	}
	if report := r.report(); report == nil || report["revision"] != int64(3) || report["state"] != relayApplied {
		t.Fatalf("report after re-enable: %v", report)
	}
}
