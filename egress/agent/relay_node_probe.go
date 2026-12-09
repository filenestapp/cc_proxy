package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"time"
)

type relayNodeProbeSpec struct {
	LineID   int64  `json:"line_id"`
	Revision int64  `json:"revision"`
	Port     int    `json:"server_port"`
	TLSName  string `json:"tls_server_name"`
	CA       string `json:"ca_pem"`
	Token    string `json:"auth_token"`
	Proxy    string `json:"probe_proxy_name"`
	Secret   string `json:"probe_secret_key"`
	Observer string `json:"observer_token"`
}

func (p relayNodeProbeSpec) valid() bool {
	return p.LineID > 0 && p.Revision > 0 && p.Port >= 1024 && p.Port <= 65535 &&
		relayHostPattern.MatchString(p.TLSName) && checkCA(p.CA) == nil && relayNamePattern.MatchString(p.Proxy) &&
		relaySecretPattern.MatchString(p.Token) && relaySecretPattern.MatchString(p.Secret) &&
		relaySecretPattern.MatchString(p.Observer)
}

type relayNodeProbe struct {
	spec    relayNodeProbeSpec
	port    int
	process *relayNodeProcess
}

func (n *relayNode) syncObserver(ctx context.Context, desired *relayNodeProbeSpec) error {
	if desired == nil {
		n.probe.process.stop()
		n.probe = relayNodeProbe{}
		return nil
	}
	if !desired.valid() {
		return errors.New("invalid relay probe configuration")
	}
	if n.probe.spec != *desired || !n.probe.process.running() {
		n.probe.process.stop()
		probe, err := n.startObserver(ctx, *desired)
		if err != nil {
			return err
		}
		n.probe = probe
	}
	rtt, err := n.probe.measure(ctx)
	sample := map[string]any{"revision": desired.Revision, "state": "ok", "rtt_ms": rtt, "measured_at": float64(time.Now().UnixNano()) / 1e9}
	if err != nil {
		sample["state"], sample["rtt_ms"] = "unavailable", nil
		var timeout net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
			sample["state"] = "timeout"
		}
	}
	path := fmt.Sprintf("/relay-observer/%d/latency", desired.LineID)
	return n.request(ctx, "POST", path, desired.Observer, sample, nil)
}

func (n *relayNode) startObserver(ctx context.Context, p relayNodeProbeSpec) (relayNodeProbe, error) {
	probe := relayNodeProbe{spec: p}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return probe, err
	}
	probe.port = listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	ca, config := filepath.Join(n.dir, "probe-ca.pem"), filepath.Join(n.dir, "probe.toml")
	if err := writeFile(ca, []byte(p.CA)); err != nil {
		return probe, err
	}
	// The observer rendezvouses locally, while frps authenticates as the public relay address.
	data := fmt.Appendf(nil, `serverAddr = "127.0.0.1"
serverPort = %d
loginFailExit = true
auth.method = "token"
auth.token = "%s"
transport.tls.enable = true
transport.tls.trustedCaFile = %s
transport.tls.serverName = "%s"
[[visitors]]
name = "relay-observer"
type = "stcp"
serverName = "%s"
secretKey = "%s"
bindAddr = "127.0.0.1"
bindPort = %d
`, p.Port, p.Token, strconv.Quote(ca), p.TLSName, p.Proxy, p.Secret, probe.port)
	if err := writeFile(config, data); err != nil {
		return probe, err
	}
	probe.process, err = launchRelayNodeProcess(ctx, n.frpc, config)
	if err != nil {
		return probe, err
	}
	if err := waitRelayNode(ctx, probe.process, func() error {
		dialer := net.Dialer{Timeout: 200 * time.Millisecond}
		c, err := dialer.DialContext(ctx, "tcp4", probe.endpoint())
		if err == nil {
			_ = c.Close()
		}
		return err
	}); err != nil {
		probe.process.stop()
		return probe, err
	}
	return probe, nil
}

func (p relayNodeProbe) endpoint() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(p.port))
}

func (p relayNodeProbe) measure(ctx context.Context) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	socket, err := dialer.DialContext(ctx, "tcp4", p.endpoint())
	if err != nil {
		return 0, err
	}
	defer socket.Close()
	deadline, _ := ctx.Deadline()
	_ = socket.SetDeadline(deadline)
	stream := bufio.NewReader(socket)
	var elapsed time.Duration
	for i := 0; i < 2; i++ {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return 0, err
		}
		id := hex.EncodeToString(nonce)
		req, err := http.NewRequest("GET", "http://"+p.endpoint()+"/rtt/"+id, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		if err := req.Write(socket); err != nil {
			return 0, err
		}
		resp, err := http.ReadResponse(stream, req)
		if err != nil {
			return 0, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 193))
		_ = resp.Body.Close()
		if err != nil {
			return 0, err
		}
		elapsed = time.Since(start)
		expected := relayProbeResponse(p.spec.LineID, p.spec.Revision, p.spec.Secret, id)
		if resp.StatusCode != http.StatusOK || !hmac.Equal(body, []byte(expected)) {
			return 0, errors.New("relay exit probe did not return a valid proof")
		}
	}
	return max(0.001, float64(elapsed)/float64(time.Millisecond)), nil
}
