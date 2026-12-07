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
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParallelRelayWorkersCarryTrafficToOneExit(t *testing.T) {
	frp := os.Getenv("CCPROXY_TEST_FRP_DIR")
	if frp == "" {
		t.Skip("set CCPROXY_TEST_FRP_DIR to the pinned frpc and frps binaries")
	}
	lab := t.TempDir()
	write := func(path string, body []byte) string {
		t.Helper()
		if err := writeFile(path, body); err != nil {
			t.Fatal(err)
		}
		return path
	}
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go func() {
		for {
			conn, err := listen.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	exitPort := listen.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var desired []relayDesired
	failFetch := false
	reports := make(chan relayState, 8)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch req.URL.Path {
		case "/agent/relay-extra":
			if failFetch {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(desired)
		case "/agent/relay/report":
			var report struct {
				relayState
				State string
			}
			if err := json.NewDecoder(req.Body).Decode(&report); err == nil && report.State == relayApplied {
				reports <- report.relayState
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cp.Close()
	agent := &Agent{opt: Options{CP: cp.URL, StateDir: lab, RelayFrpcBin: filepath.Join(frp, "frpc"),
		RelayFrpcConfirmTimeout: 7}, cp: cp.Client(), logf: t.Logf}
	agent.relay = &relaySync{}
	defer agent.Close()
	start := func(which, path string) {
		t.Helper()
		p, err := launchRelayNodeProcess(t.Context(), filepath.Join(frp, which), path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.stop)
	}
	freePort := func() int {
		t.Helper()
		address, err := relayAdminAddress()
		if err != nil {
			t.Fatal(err)
		}
		addr, err := net.ResolveTCPAddr("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		return addr.Port
	}
	visitors := make(map[int64]int)
	for _, id := range []int64{2, 3} {
		dir := filepath.Join(lab, fmt.Sprintf("node-%d", id))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ca, _, err := relayNodeTLS(dir, "127.0.0.1", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		caPath := write(filepath.Join(dir, "ca.pem"), ca)
		frps := relayNodeConfig{Port: freePort(), Token: fmt.Sprintf("parallel-test-token-%d", id)}
		settings := relayServerTOML(frps, filepath.Join(dir, "tls-server.pem"))
		settings = []byte(strings.Replace(string(settings), "0.0.0.0", "127.0.0.1", 1))
		start("frps", write(filepath.Join(dir, "server.toml"), settings))
		mapping := relayMapping{"alice", fmt.Sprintf("route-%d", id), fmt.Sprintf("fixture-route-secret-%d", id), exitPort}
		d := relayDesired{LineID: id, Revision: 1, ServerAddr: "127.0.0.1", ServerPort: frps.Port,
			TLSServerName: "127.0.0.1", CAPEM: string(ca), AuthToken: frps.Token, Mappings: []relayMapping{mapping},
			ProbeProxyName: mapping.ProxyName + "-probe", ProbeSecretKey: "fixture-probe-secret"}
		desired = append(desired, d)
		visitors[id] = freePort()
		config := fmt.Appendf(nil, `serverAddr = "127.0.0.1"
serverPort = %d
loginFailExit = false
auth.method = "token"
auth.token = %q
transport.tls.enable = true
transport.tls.trustedCaFile = %q
transport.tls.serverName = "127.0.0.1"
[[visitors]]
name = "parallel-test"
type = "stcp"
serverName = %q
secretKey = %q
bindAddr = "127.0.0.1"
bindPort = %d
`, frps.Port, frps.Token, caPath, mapping.ProxyName, mapping.SecretKey, visitors[id])
		start("frpc", write(filepath.Join(dir, "visitor.toml"), config))
	}
	if err := agent.syncRelayWorkers(); err != nil {
		t.Fatal(err)
	}
	ready := make(map[int64]bool)
	deadline := time.After(12 * time.Second)
	for len(ready) < len(desired) {
		select {
		case report := <-reports:
			ready[report.LineID] = true
		case <-deadline:
			t.Fatalf("expected both line reports, received %v", ready)
		}
	}
	relayRoundTrip := func(id int64) error {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", visitors[id]), time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		payload := fmt.Sprintf("payload through relay %d", id)
		if _, err := io.WriteString(conn, payload); err != nil {
			return err
		}
		body := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, body); err != nil {
			return err
		}
		if string(body) != payload {
			return fmt.Errorf("the exit returned different data")
		}
		return nil
	}
	for _, id := range []int64{2, 3} {
		deadline := time.Now().Add(8 * time.Second)
		for {
			if err := relayRoundTrip(id); err == nil {
				break
			} else if time.Now().After(deadline) {
				t.Fatalf("relay %d could not reach the shared exit: %v", id, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	mu.Lock()
	failFetch = true
	mu.Unlock()
	if err := agent.syncRelayWorkers(); err == nil || len(agent.relayWorkers) != 2 {
		t.Fatal("a temporary control-plane error must keep existing relay processes")
	}
	second := agent.relayWorkers[3]
	mu.Lock()
	desired, failFetch = desired[1:], false
	mu.Unlock()
	if err := agent.syncRelayWorkers(); err != nil || len(agent.relayWorkers) != 1 || agent.relayWorkers[3] != second {
		t.Fatal("withdrawing one line must keep the other process running")
	}
	if err := relayRoundTrip(3); err != nil {
		t.Fatalf("the second relay stopped serving traffic: %v", err)
	}
}
