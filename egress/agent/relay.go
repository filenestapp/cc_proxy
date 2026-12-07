package main

// Relay sync maintains a second frpc service used only for relayed traffic.
// Keeping it separate from XTCP prevents a relay rollout from replacing an
// existing hole-punching service on the same exit host.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	relayApplied     = "ready"
	relayPending     = "pending"
	relayFailed      = "failed"
	relayRetry       = 60 * time.Second
	relayAdminSecret = "relay-frpc-admin.secret"
)

var (
	relayHostPattern   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	relaySecretPattern = regexp.MustCompile(`^[A-Za-z0-9_.~+/=-]{16,256}$`)
	relayNamePattern   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type relayMapping struct {
	User      string `json:"user"`
	ProxyName string `json:"proxy_name"`
	SecretKey string `json:"secret_key"`
	LocalPort int    `json:"local_port"`
}

type relayDesired struct {
	LineID         int64          `json:"line_id"`
	Revision       int64          `json:"revision"`
	ServerAddr     string         `json:"server_addr"`
	ServerPort     int            `json:"server_port"`
	TLSServerName  string         `json:"tls_server_name"`
	CAPEM          string         `json:"ca_pem"`
	AuthToken      string         `json:"auth_token"`
	ProbeProxyName string         `json:"probe_proxy_name"`
	ProbeSecretKey string         `json:"probe_secret_key"`
	Mappings       []relayMapping `json:"mappings"`
}

type relayState struct {
	LineID   int64  `json:"line_id"`
	Revision int64  `json:"revision"`
	Digest   string `json:"digest"`
}

type relaySync struct {
	a           *Agent
	admin       string
	password    string
	client      *http.Client
	desired     *relayDesired
	etag        string
	lineAbsent  bool // the control plane confirmed that this exit has no relay line
	state       relayState
	status, err string
	retryAfter  time.Time
	now         func() time.Time
	poll        time.Duration
	probe       *relayProbe
	extra       *relayWorker
}

func newRelaySync(a *Agent) (*relaySync, error) {
	o := a.opt
	if o.RelayFrpcBin == "" || o.RelayFrpcCA == "" || o.RelayFrpcRestartCmd == "" || o.RelayFrpcStopCmd == "" {
		return nil, errors.New("--relay-frpc-config needs --relay-frpc, --relay-frpc-ca, --relay-frpc-restart-cmd and --relay-frpc-stop-cmd")
	}
	if !filepath.IsAbs(o.RelayFrpcConfig) || !filepath.IsAbs(o.RelayFrpcCA) || (o.RelayFrpcLog != "" && !filepath.IsAbs(o.RelayFrpcLog)) {
		return nil, errors.New("--relay-frpc-config, --relay-frpc-ca and --relay-frpc-log must be absolute paths")
	}
	if _, err := splitCommand(o.RelayFrpcRestartCmd); err != nil {
		return nil, fmt.Errorf("--relay-frpc-restart-cmd: %w", err)
	}
	if _, err := splitCommand(o.RelayFrpcStopCmd); err != nil {
		return nil, fmt.Errorf("--relay-frpc-stop-cmd: %w", err)
	}
	admin, err := loopbackAPI(o.RelayFrpcAdmin)
	if err != nil {
		return nil, errors.New(strings.Replace(err.Error(), "--confirm-api", "--relay-frpc-admin", 1))
	}
	if admin == a.confirmAddress || (a.xtcp != nil && admin == a.xtcp.admin) {
		return nil, errors.New("--relay-frpc-admin must differ from the sing-box and XTCP admin APIs")
	}
	return &relaySync{a: a, admin: admin, now: time.Now, poll: 250 * time.Millisecond, client: relayAdminClient()}, nil
}

func relayAdminClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (r *relaySync) files() (config, ca, log string) {
	if r.extra != nil {
		return r.extra.path("frpc.toml"), r.extra.path("frpc-ca.pem"), r.extra.path("frpc.log")
	}
	return r.a.opt.RelayFrpcConfig, r.a.opt.RelayFrpcCA, r.a.opt.RelayFrpcLog
}

func (r *relaySync) path(name string) string {
	if r.extra != nil {
		return r.extra.path(name)
	}
	return filepath.Join(r.a.opt.StateDir, name)
}

func (r *relaySync) load() error {
	if data, err := os.ReadFile(r.path("relay-state.json")); err == nil {
		if err := json.Unmarshal(data, &r.state); err != nil {
			r.a.logf("relay: ignoring unreadable state file: %v", err)
			r.state = relayState{}
		}
	}
	data, err := os.ReadFile(r.path(relayAdminSecret))
	r.password = strings.TrimSpace(string(data))
	if err == nil && frpcPasswordPattern.MatchString(r.password) {
		return nil
	}
	r.password = randomHex()
	tmp, err := writeTemp(r.a.opt.StateDir, []byte(r.password+"\n"))
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path(relayAdminSecret)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (r *relaySync) save() {
	data, _ := json.MarshalIndent(r.state, "", "  ")
	if tmp, err := writeTemp(r.a.opt.StateDir, data); err == nil {
		if err := os.Rename(tmp, r.path("relay-state.json")); err != nil {
			os.Remove(tmp)
			r.a.logf("relay: could not save state: %v", err)
		}
	}
}

func (r *relaySync) adminBlock() string {
	host, port, _ := net.SplitHostPort(r.admin)
	return "# Local admin API for the CC Proxy relay frpc service: loopback only.\n" +
		"webServer.addr = \"" + host + "\"\n" +
		"webServer.port = " + port + "\n" +
		"webServer.user = \"" + frpcAdminUser + "\"\n" +
		"webServer.password = \"" + r.password + "\"\n\n"
}

func relayDigest(d relayDesired) string {
	// Hash all fields, including credential rotations, without mutating the mappings.
	b, _ := json.Marshal(d)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validRelayText(d relayDesired) error {
	if d.LineID < 1 || d.Revision < 1 {
		return errors.New("the relay configuration has no line id or revision")
	}
	if !relayHostPattern.MatchString(d.ServerAddr) || !relayHostPattern.MatchString(d.TLSServerName) {
		return errors.New("the relay configuration has an invalid relay host or TLS name")
	}
	if d.ServerPort < 1 || d.ServerPort > 65535 || !relaySecretPattern.MatchString(d.AuthToken) {
		return errors.New("the relay configuration has an invalid relay port or token")
	}
	if !relayNamePattern.MatchString(d.ProbeProxyName) || !relaySecretPattern.MatchString(d.ProbeSecretKey) {
		return errors.New("the relay configuration has an invalid probe mapping")
	}
	if err := checkCA(d.CAPEM); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, m := range d.Mappings {
		if m.User == "" || !relayNamePattern.MatchString(m.ProxyName) || !relaySecretPattern.MatchString(m.SecretKey) ||
			m.LocalPort < 1 || m.LocalPort > 65535 || names[m.ProxyName] {
			return errors.New("the relay configuration has an invalid or duplicate mapping")
		}
		names[m.ProxyName] = true
	}
	if names[d.ProbeProxyName] {
		return errors.New("the relay probe mapping conflicts with a user mapping")
	}
	return nil
}

func (r *relaySync) render(d relayDesired) string {
	_, ca, log := r.files()
	var b strings.Builder
	fmt.Fprintf(&b, "# Relay frpc for CC Proxy line %d, managed by the exit agent.\nserverAddr = \"%s\"\nserverPort = %d\nloginFailExit = false\n\nauth.method = \"token\"\nauth.token = \"%s\"\n\ntransport.tls.enable = true\ntransport.tls.trustedCaFile = '%s'\ntransport.tls.serverName = \"%s\"\n\nlog.to = ", d.LineID, d.ServerAddr, d.ServerPort, d.AuthToken, ca, d.TLSServerName)
	if log == "" {
		b.WriteString("\"console\"\n")
	} else {
		fmt.Fprintf(&b, "'%s'\nlog.maxDays = 7\n", log)
	}
	b.WriteString("log.level = \"info\"\n\n")
	for _, m := range d.Mappings {
		fmt.Fprintf(&b, "[[proxies]]\nname = \"%s\"\ntype = \"stcp\"\nsecretKey = \"%s\"\nlocalIP = \"127.0.0.1\"\nlocalPort = %d\n\n", m.ProxyName, m.SecretKey, m.LocalPort)
	}
	fmt.Fprintf(&b, "[[proxies]]\nname = \"%s\"\ntype = \"stcp\"\nsecretKey = \"%s\"\nlocalIP = \"127.0.0.1\"\nlocalPort = %d\n\n", d.ProbeProxyName, d.ProbeSecretKey, r.probe.port)
	return b.String()
}

func (r *relaySync) fetch() error {
	status, etag, body, err := r.a.get("/agent/relay", r.etag)
	// This endpoint uses 204 for an absent line. An older control plane returns 404. Handle both before
	// the generic status error from Agent.get.
	if status == http.StatusNoContent || status == http.StatusNotFound {
		r.desired, r.etag, r.lineAbsent = nil, "", true
		return nil
	}
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
		var d relayDesired
		if err := json.Unmarshal(body, &d); err != nil {
			return fmt.Errorf("GET /agent/relay: invalid JSON: %w", err)
		}
		if err := validRelayText(d); err != nil {
			return fmt.Errorf("GET /agent/relay: %w", err)
		}
		r.desired, r.etag, r.lineAbsent = &d, etag, false
		return nil
	default:
		return fmt.Errorf("GET /agent/relay: HTTP %d", status)
	}
}

func (r *relaySync) adminGet(path string) (*http.Response, error) {
	req, err := http.NewRequest("GET", "http://"+r.admin+path, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(frpcAdminUser, r.password)
	return r.client.Do(req)
}

func (r *relaySync) live() (map[string]frpcProxyStatus, error) {
	resp, err := r.adminGet("/api/status")
	if err != nil {
		return nil, fmt.Errorf("no answer from relay frpc admin API at %s", r.admin)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay frpc admin API answered HTTP %d", resp.StatusCode)
	}
	var byType map[string][]frpcProxyStatus
	if err := json.NewDecoder(resp.Body).Decode(&byType); err != nil {
		return nil, err
	}
	out := map[string]frpcProxyStatus{}
	for _, group := range byType {
		for _, proxy := range group {
			out[proxy.Name] = proxy
		}
	}
	return out, nil
}

func (r *relaySync) health(d relayDesired, checkListeners bool) error {
	live, err := r.live()
	if err != nil {
		return err
	}
	if len(live) != len(d.Mappings)+1 || live[d.ProbeProxyName].Status != "running" {
		return errors.New("relay registration is incomplete or contains retired mappings")
	}
	for _, m := range d.Mappings {
		if live[m.ProxyName].Status != "running" {
			return fmt.Errorf("relay mapping %s is not running", m.ProxyName)
		}
	}
	if checkListeners {
		return assignedListenersReady(d)
	}
	return nil
}

// assignedListenersReady checks that sing-box listens on every mapped user port.
func assignedListenersReady(d relayDesired) error {
	for _, m := range d.Mappings {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", m.LocalPort), 300*time.Millisecond)
		if err != nil {
			return fmt.Errorf("assigned exit listener on port %d is unavailable", m.LocalPort)
		}
		conn.Close()
	}
	return nil
}

func (r *relaySync) await(d relayDesired) error {
	deadline := r.now().Add(time.Duration(r.a.opt.RelayFrpcConfirmTimeout * float64(time.Second)))
	for {
		err := r.health(d, true)
		if err == nil || !r.now().Before(deadline) {
			return err
		}
		if r.extra == nil {
			time.Sleep(r.poll)
		} else {
			select {
			case <-r.extra.ctx.Done():
				return r.extra.ctx.Err()
			case <-time.After(r.poll):
			}
		}
	}
}

func (r *relaySync) stop() error {
	if err := runCommandTimeout(r.a.opt.RelayFrpcStopCmd, r.a.output, frpcRestartTimeout); err != nil {
		return fmt.Errorf("stopping relay frpc: %w", err)
	}
	for _, name := range []string{r.a.opt.RelayFrpcConfig, r.a.opt.RelayFrpcCA, r.path("relay-frpc-candidate.toml")} {
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if r.probe != nil {
		r.probe.Close()
		r.probe = nil
	}
	r.state, r.status, r.err, r.retryAfter = relayState{}, "", "", time.Time{}
	r.save()
	return nil
}

func (r *relaySync) apply(d relayDesired) {
	r.status, r.err = relayPending, ""
	config, ca, _ := r.files()
	if r.extra != nil {
		admin, err := relayAdminAddress()
		if err != nil {
			r.status, r.err, r.retryAfter = relayFailed, "allocating the relay admin address: "+err.Error(), r.now().Add(relayRetry)
			return
		}
		r.admin = admin
	}
	probe := r.probe
	newProbe := false
	var err error
	if probe == nil {
		probe, err = newRelayProbe(d.LineID, d.Revision, d.ProbeSecretKey, 0)
		if err != nil {
			r.status, r.err = relayFailed, "starting loopback relay probe: "+err.Error()
			return
		}
		newProbe = true
	} else {
		probe.Set(d.LineID, d.Revision, d.ProbeSecretKey)
	}
	r.probe = probe
	text := spliceAdmin(r.render(d), r.adminBlock())
	candidate := r.path("relay-frpc-candidate.toml")
	defer os.Remove(candidate)
	err = writeFile(ca, []byte(d.CAPEM))
	if err == nil {
		err = writeFile(candidate, []byte(text))
	}
	if err == nil {
		parent := context.Background()
		if r.extra != nil {
			parent = r.extra.ctx
		}
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		check := exec.CommandContext(ctx, r.a.opt.RelayFrpcBin, "verify", "-c", candidate)
		if check.Run() != nil {
			err = errors.New("frpc rejected the relay configuration")
		}
		cancel()
	}
	if err == nil {
		err = writeFile(config, []byte(text))
	}
	if err == nil {
		if r.extra != nil {
			r.extra.child.stop()
			r.extra.child, err = launchRelayNodeProcess(r.extra.ctx, r.a.opt.RelayFrpcBin, config)
		} else {
			err = runCommandTimeout(r.a.opt.RelayFrpcRestartCmd, r.a.output, frpcRestartTimeout)
		}
	}
	if err == nil {
		err = r.await(d)
	}
	if err != nil {
		if newProbe {
			probe.Close()
			r.probe = nil
		}
		r.status, r.err, r.retryAfter = relayFailed, err.Error(), r.now().Add(relayRetry)
		return
	}
	r.state = relayState{LineID: d.LineID, Revision: d.Revision, Digest: relayDigest(d)}
	r.status, r.err = relayApplied, ""
	if r.extra == nil {
		r.save()
	}
}

func (r *relaySync) Sync() error {
	if err := r.fetch(); err != nil {
		r.status, r.err = relayFailed, "relay configuration could not be refreshed"
		return err
	}
	if r.desired == nil {
		if r.state.LineID != 0 || r.probe != nil || isRegular(r.a.opt.RelayFrpcConfig) {
			if err := r.stop(); err != nil {
				// Retried on the next cycle. The retired line is not reported meanwhile (see report).
				r.status, r.err = relayFailed, err.Error()
				return err
			}
		}
		return nil
	}
	r.a.stopRelayWorker(r.desired.LineID)
	r.syncDesired(*r.desired)
	return nil
}

func (r *relaySync) syncDesired(d relayDesired) {
	if r.probe != nil && r.state.LineID == d.LineID && r.state.Revision == d.Revision && r.state.Digest == relayDigest(d) {
		if err := r.health(d, false); err == nil {
			r.status, r.err = relayApplied, ""
			return
		} else {
			r.status, r.err = relayFailed, err.Error()
		}
	}
	if r.now().Before(r.retryAfter) {
		return
	}
	// A new user port is installed by sing-box in a later pass of the same Agent cycle loop. Restarting frpc now
	// would only wait for a listener this loop cannot create meanwhile, then back off. Keep the applied relay
	// configuration, report the desired revision as pending, and try again on the next pass.
	if err := assignedListenersReady(d); err != nil {
		r.status, r.err = relayPending, err.Error()
		return
	}
	r.apply(d)
}

func (r *relaySync) report() map[string]any {
	// After a confirmed 204 or 404 the control plane has no current line for this exit: a retired line id or
	// revision would be refused (HTTP 409) and take the rest of the heartbeat with it, even while a local stop is
	// still being retried.
	if r.lineAbsent || (r.desired == nil && r.state.LineID == 0) {
		return nil
	}
	lineID, revision := r.state.LineID, r.state.Revision
	if r.desired != nil {
		lineID, revision = r.desired.LineID, r.desired.Revision
	}
	names := []string{}
	if r.desired != nil && r.status == relayApplied {
		for _, m := range r.desired.Mappings {
			names = append(names, m.ProxyName)
		}
	}
	sort.Strings(names)
	return map[string]any{"line_id": lineID, "revision": revision, "state": r.status, "detail": r.err,
		"applied_revision": r.state.Revision, "registered": names}
}
