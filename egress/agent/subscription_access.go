package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const subscriptionRulePrefix = "subscription-access-"

type subscriptionGate struct {
	agent *Agent
	dir   string

	mu       sync.Mutex
	allowed  map[string]int64
	files    map[string]bool      // Inbound user -> last state written to its rule set.
	cut      map[string]time.Time // A second pass covers flows opened during the file watch notification.
	prepared bool
}

func (a *Agent) startSubscriptionGate() {
	if a.opt.Once {
		return
	}
	dir, err := filepath.Abs(filepath.Join(a.opt.StateDir, "subscription-access"))
	if err != nil {
		a.logf("subscription access: %v", err)
		return
	}
	gate := &subscriptionGate{agent: a, dir: dir, files: make(map[string]bool), cut: make(map[string]time.Time)}
	if a.applied != "" {
		gate.adoptRules()
	}
	status, etag, body, err := a.get("/agent/subscription-access", "")
	if status == http.StatusNotFound {
		return
	}
	a.subscriptionGate = gate
	if err == nil {
		err = gate.apply(body)
	}
	if err != nil {
		a.logf("subscription access: %v", err)
		etag = ""
	}
	go gate.watch(etag)
}

func (g *subscriptionGate) watch(etag string) {
	for {
		status, next, body, err := g.agent.get("/agent/subscription-access?wait=1", etag)
		if err == nil && status == http.StatusOK {
			err = g.apply(body)
			if err == nil {
				etag = next
			}
		} else if err == nil {
			g.mu.Lock()
			err = g.reconcile()
			g.mu.Unlock()
		}
		if err != nil {
			g.agent.logf("subscription access: %v", err)
			time.Sleep(time.Second)
		}
	}
}

func (g *subscriptionGate) apply(body []byte) error {
	var reply struct {
		Allowed map[string]int64 `json:"allowed"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return err
	}
	if reply.Allowed == nil {
		return fmt.Errorf("subscription access did not include the host's eligible users")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for user, denied := range g.files {
		next, eligible := reply.Allowed[user]
		old, wasEligible := g.allowed[user]
		revoked := wasEligible && (!eligible || next != old)
		recovering := g.allowed == nil && (denied || !eligible)
		if revoked || recovering {
			g.cut[user] = time.Time{}
		}
	}
	g.allowed = reply.Allowed
	return g.reconcile()
}

func (g *subscriptionGate) reconcile() error {
	if g.allowed == nil {
		return nil
	}
	for user, denied := range g.files {
		_, allowed := g.allowed[user]
		_, cutting := g.cut[user]
		stop := !allowed || cutting
		if stop != denied {
			if err := g.writeRule(user, stop); err != nil {
				return err
			}
			g.files[user] = stop
		}
	}
	if len(g.cut) == 0 {
		return nil
	}
	for _, first := range g.cut {
		if first.IsZero() {
			// The pinned sing-box waits 100 ms to coalesce file changes. Install the
			// reject rules before closing flows so cached credentials cannot reopen them.
			time.Sleep(200 * time.Millisecond)
			break
		}
	}
	if err := g.closeFlows(g.cut); err != nil {
		return err
	}
	now := time.Now()
	for user, first := range g.cut {
		if first.IsZero() {
			g.cut[user] = now
		} else if now.Sub(first) >= 200*time.Millisecond {
			if _, eligible := g.allowed[user]; eligible {
				if err := g.writeRule(user, false); err != nil {
					return err
				}
				g.files[user] = false
			}
			delete(g.cut, user)
		}
	}
	return nil
}

func hashedRuleName(prefix, name string) string {
	hash := sha256.Sum256([]byte(name))
	return prefix + hex.EncodeToString(hash[:12])
}

func subscriptionRuleName(user string) string { return hashedRuleName(subscriptionRulePrefix, user) }

func (g *subscriptionGate) writeRule(user string, deny bool) error {
	return writeAccessRule(g.dir, subscriptionRuleName(user), deny)
}

// writeAccessRule replaces a local rule set that matches everything (deny) or nothing. sing-box watches the file.
func writeAccessRule(dir, name string, deny bool) error {
	contents := `{"version":1,"rules":[]}`
	if deny {
		contents = `{"version":1,"rules":[{"network":["tcp","udp"]}]}`
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := writeTemp(dir, []byte(contents))
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, filepath.Join(dir, name+".json"))
}

func configuredProxyUsers(config map[string]any) []string {
	var users []string
	inbounds, _ := config["inbounds"].([]any)
	for _, value := range inbounds {
		inbound, _ := value.(map[string]any)
		tag, _ := inbound["tag"].(string)
		user, prefix := strings.CutPrefix(tag, "user-")
		if prefix && user != "" && inbound["type"] == "vless" {
			users = append(users, user)
		}
	}
	return users
}

func (g *subscriptionGate) adoptRules() {
	data, err := os.ReadFile(g.agent.opt.Config)
	if err != nil {
		return
	}
	var config map[string]any
	if json.Unmarshal(data, &config) != nil {
		return
	}
	route, _ := config["route"].(map[string]any)
	sets, _ := route["rule_set"].([]any)
	if len(sets) == 0 {
		return
	}
	for _, user := range configuredProxyUsers(config) {
		name := filepath.Join(g.dir, subscriptionRuleName(user)+".json")
		for _, value := range sets {
			set, _ := value.(map[string]any)
			if set["path"] != name {
				continue
			}
			data, err := os.ReadFile(name)
			if err == nil {
				g.files[user] = strings.Contains(string(data), `"network"`)
			}
			break
		}
	}
	g.prepared = len(g.files) == len(configuredProxyUsers(config))
}

func (g *subscriptionGate) needsInstall() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.allowed != nil && !g.prepared
}

func (g *subscriptionGate) decorate(config map[string]any) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.allowed == nil {
		return false, nil
	}
	users := configuredProxyUsers(config)
	if len(users) == 0 {
		return true, nil
	}
	route, ok := config["route"].(map[string]any)
	if !ok {
		return false, fmt.Errorf("server config needs a route object for subscription access")
	}
	rules, _ := route["rules"].([]any)
	sets, _ := route["rule_set"].([]any)
	gates := make([]any, 0, len(users))
	for _, user := range users {
		name := subscriptionRuleName(user)
		if _, exists := g.files[user]; !exists {
			_, eligible := g.allowed[user]
			if err := g.writeRule(user, !eligible); err != nil {
				return false, err
			}
			g.files[user] = !eligible
		}
		sets = append(sets, map[string]any{"type": "local", "tag": name, "format": "source",
			"path": filepath.Join(g.dir, name+".json")})
		gates = append(gates, map[string]any{"inbound": "user-" + user, "rule_set": name, "action": "reject"})
	}
	route["rule_set"] = sets
	route["rules"] = append(gates, rules...)
	return true, nil
}

func (g *subscriptionGate) markPrepared() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.prepared = true
}

var flowID = regexp.MustCompile(`^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$`)

func (g *subscriptionGate) closeFlows(users map[string]time.Time) error {
	return g.agent.closeUserFlows(func(user string) bool { _, target := users[user]; return target })
}

// connectionsAPI calls the running sing-box's connections API.
func (a *Agent) connectionsAPI(method, suffix string) (*http.Response, error) {
	// Obtain the last actual confirmed secret from its atomic snapshot. The candidate and
	// running configurations can briefly have different secrets during a regular reload.
	data, err := os.ReadFile(a.confirmedStatePath())
	if err != nil {
		return nil, err
	}
	var state confirmedState
	if json.Unmarshal(data, &state) != nil || state.Secret == "" {
		return nil, fmt.Errorf("there is no confirmed sing-box API")
	}
	req, err := http.NewRequest(method, "http://"+a.confirmAddress+"/connections"+suffix, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+state.Secret)
	res, err := a.confirm.Do(req)
	if err == nil && res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		res.Body.Close()
		return nil, fmt.Errorf("sing-box connections API returned HTTP %d", res.StatusCode)
	}
	return res, err
}

func (a *Agent) closeFlow(id string) error {
	if !flowID.MatchString(id) {
		return nil
	}
	res, err := a.connectionsAPI(http.MethodDelete, "/"+id)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

// closeUserFlows closes every open connection that entered through a matching user's inbound.
func (a *Agent) closeUserFlows(match func(user string) bool) error {
	res, err := a.connectionsAPI(http.MethodGet, "")
	if err != nil {
		return err
	}
	var snapshot struct {
		Connections []struct {
			ID       string `json:"id"`
			Metadata struct {
				Inbound string `json:"type"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, confirmMaxBytes)).Decode(&snapshot)
	res.Body.Close()
	if err != nil {
		return err
	}
	for _, flow := range snapshot.Connections {
		if user, ok := strings.CutPrefix(flow.Metadata.Inbound, "vless/user-"); ok && match(user) {
			if err := a.closeFlow(flow.ID); err != nil {
				return err
			}
		}
	}
	return nil
}
