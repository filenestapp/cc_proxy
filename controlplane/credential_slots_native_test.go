package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// nativeLab is this control plane, a real exit agent with a real sing-box, and real sing-box clients on loopback.
type nativeLab struct {
	*usageEnv
	dir, singbox string
	target       string // echo server
	log          string
}

func nativePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func (l *nativeLab) run(name string, args ...string) *exec.Cmd {
	l.t.Helper()
	log, err := os.Create(filepath.Join(l.dir, name+".log"))
	require(l.t, err)
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = log, log
	require(l.t, cmd.Start())
	l.t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		log.Close()
	})
	return cmd
}

func (l *nativeLab) write(name string, value any) string {
	l.t.Helper()
	data, err := json.Marshal(value)
	require(l.t, err)
	path := filepath.Join(l.dir, name)
	require(l.t, os.WriteFile(path, data, 0o600))
	return path
}

func newNativeLab(t *testing.T, slots bool) *nativeLab {
	ctx := t.Context()
	l := &nativeLab{usageEnv: &usageEnv{t: t, s: testStore(t)}, dir: t.TempDir(), singbox: os.Getenv("AIFREE_NATIVE_SING_BOX")}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	l.target = echo.Addr().String()
	decoy := httptest.NewUnstartedServer(http.NotFoundHandler()) // the Reality handshake target
	decoy.Config.ErrorLog = log.New(io.Discard, "", 0)
	decoy.StartTLS()
	t.Cleanup(decoy.Close)

	l.handler = newAPI(l.s, testAdminToken, "", []netip.Prefix{})
	first := 20000 + 21*(os.Getpid()%400) // below the ports nativePort gets
	if slots {
		first += 9000
	}
	l.hk, err = l.s.addHost(ctx, "hk", hostOptions{PublicHost: ptr("127.0.0.1"), ServerName: ptr("example.com"),
		HandshakeServer: ptr("127.0.0.1"), HandshakePort: ptr(integer(decoy.Listener.Addr().(*net.TCPAddr).Port)),
		PortMin: ptr(integer(first)), PortMax: ptr(integer(first + 20)), BlockPrivate: ptr(false)})
	require(t, err)
	_, err = l.s.addIPs(ctx, "hk", []string{"127.0.0.1"})
	require(t, err)
	for _, user := range []string{"alice", "bob"} {
		require(t, l.s.addUser(ctx, user, testPassword, "shared", 5))
		_, err = l.s.assign(ctx, user, assignment{IP: ptr("127.0.0.1")}, false)
		require(t, err)
	}
	l.signIn("alice", "mac")
	l.signIn("bob", "mac")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slots && r.URL.Path == "/agent/credential-access" {
			http.NotFound(w, r) // a control plane from before credential slots
			return
		}
		l.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	token := filepath.Join(l.dir, "token")
	require(t, os.WriteFile(token, []byte(l.hk), 0o600))
	state := filepath.Join(l.dir, "state")
	l.log = filepath.Join(l.dir, "agent.log")
	agent := l.run("agent", os.Getenv("AIFREE_NATIVE_AGENT"), "--cp", server.URL, "--token-file", token, "--run",
		"--singbox", l.singbox, "--config", filepath.Join(state, "exit.json"), "--state-dir", state, "--update", "off",
		"--interval", "1", "--settle", "1", "--usage-interval", "10",
		"--confirm-api", fmt.Sprintf("127.0.0.1:%d", nativePort(t)), "--usage-api", fmt.Sprintf("127.0.0.1:%d", nativePort(t)))
	t.Cleanup(func() { // runs before the agent is killed, which would leave its sing-box behind
		agent.Process.Signal(syscall.SIGTERM)
		time.Sleep(200 * time.Millisecond)
		if data, err := os.ReadFile(filepath.Join(state, "sing-box.pid")); err == nil {
			var pid int
			if fmt.Sscan(string(data), &pid); pid > 1 {
				if child, err := os.FindProcess(pid); err == nil {
					child.Kill()
				}
			}
		}
		if t.Failed() {
			log, _ := os.ReadFile(l.log)
			for line := range strings.Lines(string(log)) {
				if !strings.Contains(line, "INFO") {
					t.Log(strings.TrimSpace(line))
				}
			}
		}
	})
	return l
}

func (l *nativeLab) reloads() int {
	log, err := os.ReadFile(l.log)
	require(l.t, err)
	return strings.Count(string(log), "sent SIGHUP to sing-box")
}

// device starts a client with the credential the device has now, as a cached client configuration would.
func (l *nativeLab) device(user, device string) int {
	l.t.Helper()
	var uuid, public, short string
	var entry int
	require(l.t, l.s.pool.QueryRow(l.t.Context(), `SELECT d.uuid::text, u.port, h.reality_public, h.short_id
		FROM devices d JOIN users u ON u.name = d.user_name JOIN hosts h ON h.name = u.host
		WHERE d.user_name = $1 AND d.name = $2`, user, device).Scan(&uuid, &entry, &public, &short))
	port := nativePort(l.t)
	name := fmt.Sprintf("client-%d", port)
	l.run(name, l.singbox, "run", "-c", l.write(name+".json", object{
		"inbounds": []object{{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []object{{"type": "vless", "server": "127.0.0.1", "server_port": entry, "uuid": uuid, "flow": vlessFlow,
			"tls": object{"enabled": true, "server_name": "example.com", "utls": object{"enabled": true, "fingerprint": "chrome"},
				"reality": object{"enabled": true, "public_key": public, "short_id": short}}}},
	}))
	return port
}

// open sends one byte through the exit and back.
func (l *nativeLab) open(port int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", l.target, l.target)
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil && response.StatusCode != http.StatusOK {
		err = errors.New(response.Status)
	}
	if err == nil {
		err = ping(conn)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func ping(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("x")); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err
}

func (l *nativeLab) works(port int) bool {
	conn, err := l.open(port)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (l *nativeLab) eventually(what string, limit time.Duration, check func() bool) time.Duration {
	l.t.Helper()
	start := time.Now()
	for !check() {
		if time.Since(start) > limit {
			l.t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(start)
}

// hold keeps a connection busy and reports whether it is still open.
func (l *nativeLab) hold(port int) *atomic.Bool {
	l.t.Helper()
	conn, err := l.open(port)
	require(l.t, err)
	open := &atomic.Bool{}
	open.Store(true)
	l.t.Cleanup(func() { conn.Close() })
	go func() {
		defer open.Store(false)
		for ping(conn) == nil {
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return open
}

// TestNativeCredentialSlots signs devices in and out while others keep connections open.
func TestNativeCredentialSlots(t *testing.T) {
	if os.Getenv("AIFREE_NATIVE_AGENT") == "" || os.Getenv("AIFREE_NATIVE_SING_BOX") == "" {
		t.Skip("set AIFREE_NATIVE_AGENT and AIFREE_NATIVE_SING_BOX to run with a real agent and sing-box")
	}
	if runtime.GOOS == "windows" {
		t.Skip("counts SIGHUP reloads")
	}
	t.Run("before slots", func(t *testing.T) {
		l := newNativeLab(t, false)
		bob := l.device("bob", "mac")
		l.eventually("bob connects", 20*time.Second, func() bool { return l.works(bob) })
		held, before := l.hold(bob), l.reloads()
		token := l.signIn("alice", "laptop")
		l.eventually("alice's sign-in drops bob", 20*time.Second, func() bool { return !held.Load() })
		laptop := l.device("alice", "laptop")
		l.eventually("alice connects", 10*time.Second, func() bool { return l.works(laptop) && l.works(bob) })
		held = l.hold(bob)
		l.signOut(token)
		l.eventually("alice's sign-out drops bob", 20*time.Second, func() bool { return !held.Load() })
		if got := l.reloads() - before; got != 2 {
			t.Fatalf("%d reloads, want 2", got)
		}
	})
	t.Run("with slots", func(t *testing.T) {
		l := newNativeLab(t, true)
		bob, mac := l.device("bob", "mac"), l.device("alice", "mac")
		l.eventually("both connect", 20*time.Second, func() bool { return l.works(bob) && l.works(mac) })
		others := []*atomic.Bool{l.hold(bob), l.hold(mac)}
		before := l.reloads()
		for round := range credentialSpares - 1 { // alice's mac took the first
			token := l.signIn("alice", "laptop")
			laptop := l.device("alice", "laptop")
			up := l.eventually("the new device connects", 10*time.Second, func() bool { return l.works(laptop) })
			held := l.hold(laptop)
			time.Sleep(500 * time.Millisecond) // the agent learns about connections from a stream
			l.signOut(token)
			down := l.eventually("the signed-out device is cut", 5*time.Second, func() bool { return !held.Load() })
			for range 10 {
				if l.works(laptop) {
					t.Fatal("a signed-out credential still works")
				}
			}
			t.Logf("round %d: connected after %v, cut after %v", round+1, up.Round(time.Millisecond), down.Round(time.Millisecond))
		}
		for i, open := range others {
			if !open.Load() {
				t.Fatalf("connection %d was dropped", i)
			}
		}
		if got := l.reloads() - before; got != 0 {
			t.Fatalf("%d reloads", got)
		}
		var measured int
		l.eventually("usage arrives for the devices", 25*time.Second, func() bool {
			require(t, l.s.pool.QueryRow(t.Context(), `SELECT count(DISTINCT d.name) FROM usage_device_hours h
				JOIN devices d ON d.id = h.device_id WHERE d.user_name = 'alice' AND h.up > 0`).Scan(&measured))
			return measured == 2
		})

		// The next sign-in finds no spare, so the exit reloads once and has spares again.
		l.signIn("alice", "laptop")
		laptop := l.device("alice", "laptop")
		l.eventually("a device without a spare connects", 20*time.Second, func() bool { return l.works(laptop) })
		if got := l.reloads() - before; got != 1 {
			t.Fatalf("%d reloads after running out of spares, want 1", got)
		}
	})
}
