package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const relayNodePoll = 10 * time.Second

type relayNodeHTTPError int

func (e relayNodeHTTPError) Error() string { return fmt.Sprintf("control plane returned HTTP %d", e) }

func (e relayNodeHTTPError) denied() bool { return e == 401 || e == 403 || e == 404 }

type relayNodeIdentity struct {
	CP  string `json:"cp"`
	ID  int64  `json:"id"`
	Key string `json:"node_key"`
}

type relayNodeConfig struct {
	ID       int64               `json:"id"`
	Address  string              `json:"address"`
	Port     int                 `json:"port"`
	Token    string              `json:"auth_token"`
	Observer *relayNodeProbeSpec `json:"observer"`
	Forward  *relayForwardSpec   `json:"forward"`
}

type relayNode struct {
	address, ticketFile, dir, frps, frpc string
	id                                   int64
	http                                 *http.Client
	ingress                              *relayNodeProcess
	probe                                relayNodeProbe
	forward                              *relayForward
}

func relayNodeCommand(args []string) error {
	var n relayNode
	var caFile string
	flags := flag.NewFlagSet("relay-node", flag.ContinueOnError)
	flags.StringVar(&n.address, "cp", "", "control-plane HTTPS URL")
	flags.Int64Var(&n.id, "id", 0, "relay installation ID")
	flags.StringVar(&n.ticketFile, "ticket-file", "", "private installation code file")
	flags.StringVar(&n.dir, "state-dir", "", "private persistent state directory")
	flags.StringVar(&n.frps, "frps", "", "path to the pinned frps executable")
	flags.StringVar(&n.frpc, "frpc", "", "path to the pinned frpc executable")
	flags.StringVar(&caFile, "ca-file", "", "additional PEM CA for a private control plane")
	check := flags.Bool("check", false, "validate service arguments without starting")
	if err := flags.Parse(args); err != nil {
		return err
	}
	n.address = strings.TrimRight(n.address, "/")
	if err := checkControlPlaneURL(n.address); err != nil {
		return err
	}
	origin, err := url.Parse(n.address)
	if err != nil || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" {
		return errors.New("invalid relay control plane URL")
	}
	if flags.NArg() != 0 || n.id < 1 || !filepath.IsAbs(n.dir) || !filepath.IsAbs(n.ticketFile) ||
		!filepath.IsAbs(n.frps) || !filepath.IsAbs(n.frpc) {
		return errors.New("relay-node needs a positive installation ID and absolute paths")
	}
	if *check {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(ca) {
			return errors.New("the control plane CA file contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	n.http = &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return n.loop(ctx)
}

func (n *relayNode) request(ctx context.Context, method, path, token string, payload, out any) error {
	var input io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		input = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, n.address+path, input)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "ccproxy-relay-agent/"+version)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := n.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil && resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if out == nil || resp.StatusCode != http.StatusOK {
		return relayNodeHTTPError(resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(out)
}

var nodeCredentialPattern = regexp.MustCompile(`^rn_[A-Za-z0-9_-]{43}$`)
var installCodePattern = regexp.MustCompile(`^ri_[A-Za-z0-9_-]{43}$`)

func (n *relayNode) identity() (relayNodeIdentity, error) {
	path := filepath.Join(n.dir, "identity.json")
	var id relayNodeIdentity
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if json.Unmarshal(data, &id) != nil || id.ID != n.id || id.CP != n.address || !nodeCredentialPattern.MatchString(id.Key) {
			return id, errors.New("relay node state belongs to a different installation or is invalid")
		}
	case errors.Is(err, os.ErrNotExist):
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return id, err
		}
		id = relayNodeIdentity{CP: n.address, ID: n.id, Key: "rn_" + base64.RawURLEncoding.EncodeToString(key)}
		data, err = json.Marshal(id)
		if err == nil {
			err = writeFile(path, data)
		}
	}
	return id, err
}

func (n *relayNode) config(ctx context.Context, base string, id relayNodeIdentity) (relayNodeConfig, error) {
	var cfg relayNodeConfig
	err := n.request(ctx, "GET", base+"/config", id.Key, nil, &cfg)
	if err != relayNodeHTTPError(401) {
		return cfg, err
	}
	ticket, ticketErr := readToken(n.ticketFile)
	if ticketErr != nil {
		return cfg, fmt.Errorf("read relay installation code: %w", ticketErr)
	}
	if !installCodePattern.MatchString(ticket) {
		return cfg, errors.New("invalid relay installation code file")
	}
	if err = n.request(ctx, "POST", base+"/claim", ticket, map[string]string{"node_key": id.Key}, nil); err != nil {
		return cfg, fmt.Errorf("claim relay installation: %w", err)
	}
	err = n.request(ctx, "GET", base+"/config", id.Key, nil, &cfg)
	return cfg, err
}

func (n *relayNode) cycle(ctx context.Context, base string, id relayNodeIdentity) error {
	cfg, err := n.config(ctx, base, id)
	if err != nil {
		return err
	}
	if cfg.ID != id.ID || !relayHostPattern.MatchString(cfg.Address) || cfg.Port < 1024 || cfg.Port > 65535 ||
		!relaySecretPattern.MatchString(cfg.Token) {
		return errors.New("invalid relay ingress configuration")
	}
	if cfg.Forward != nil {
		return n.forwardCycle(ctx, base, id, cfg)
	}
	n.forward.stop()
	n.forward = nil
	ca, err := n.ensureIngress(ctx, cfg)
	if err != nil {
		return err
	}
	var confirmed relayNodeConfig
	if err := n.request(ctx, "POST", base+"/ready", id.Key, map[string]any{"ca_pem": ca, "chain_capable": true, "chain_probe": true}, &confirmed); err != nil {
		return err
	}
	if err := n.syncObserver(ctx, confirmed.Observer); err != nil {
		log.Printf("Relay backhaul measurement: %v", err)
	}
	return nil
}

func (n *relayNode) forwardCycle(ctx context.Context, base string, id relayNodeIdentity, cfg relayNodeConfig) error {
	n.ingress.stop()
	n.ingress = nil
	n.probe.process.stop()
	n.probe = relayNodeProbe{}
	spec := *cfg.Forward
	ca, _, err := relayNodeTLS(n.dir, cfg.Address, time.Now())
	if err != nil {
		return err
	}
	ms, probeErr := n.syncForward(ctx, cfg.Port, spec, filepath.Join(n.dir, "tls-server.pem"))
	var confirmed relayNodeConfig
	if err := n.request(ctx, "POST", base+"/ready", id.Key, map[string]any{"ca_pem": string(ca), "chain_capable": true, "chain_probe": true}, &confirmed); err != nil {
		return err
	}
	if confirmed.Forward == nil || *confirmed.Forward != spec {
		n.forward.stop()
		n.forward = nil
		return nil
	}
	report := map[string]any{"chain_id": spec.ID, "revision": spec.Revision, "measured_at": float64(time.Now().UnixMilli()) / 1000}
	switch {
	case probeErr == nil:
		report["state"], report["rtt_ms"] = "ok", ms
	case errors.Is(probeErr, context.DeadlineExceeded) || os.IsTimeout(probeErr):
		report["state"] = "timeout"
	default:
		report["state"] = "unavailable"
	}
	if err := n.request(ctx, "POST", base+"/chain-latency", id.Key, report, nil); err != nil {
		return err
	}
	return probeErr
}

func (n *relayNode) loop(ctx context.Context) error {
	if err := os.MkdirAll(n.dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Stat(n.dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("relay node state directory must be private")
	}
	id, err := n.identity()
	if err != nil {
		return err
	}
	base := fmt.Sprintf("/relay-installations/%d", id.ID)
	defer func() {
		n.probe.process.stop()
		n.ingress.stop()
		n.forward.stop()
	}()
	for ctx.Err() == nil {
		if err := n.cycle(ctx, base, id); err != nil && ctx.Err() == nil {
			var status relayNodeHTTPError
			if errors.As(err, &status) && status.denied() {
				return fmt.Errorf("relay installation rejected: %w", err)
			}
			log.Printf("Relay sync: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(relayNodePoll):
		}
	}
	return nil
}

type relayNodeProcess struct {
	child *exec.Cmd
	done  chan struct{}
}

func launchRelayNodeProcess(ctx context.Context, executable, config string) (*relayNodeProcess, error) {
	cmd := exec.CommandContext(ctx, executable, "-c", config)
	configureChild(cmd)
	// Configuration and vendor diagnostics can include authentication material.
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &relayNodeProcess{child: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *relayNodeProcess) running() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *relayNodeProcess) stop() {
	if !p.running() {
		return
	}
	_ = p.child.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
		_ = p.child.Process.Kill()
		<-p.done
	}
}
