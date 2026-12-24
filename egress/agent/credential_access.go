package main

// Device credential slots (controlplane/credential_slots.go).
//
// Changing the VLESS users of sing-box takes a reload, and a reload drops every connection on the exit. The control
// plane therefore renders spare credentials ahead of time, named "<user>/slot <id>", and publishes separately which
// of them belong to a signed-in device (GET /agent/credential-access). Every slot has a local rule set that rejects
// its traffic until the slot is active. sing-box watches those files, so signing a device in or out only rewrites
// one small file, and a revoked device's open connections are closed one by one.
//
// A slot is denied unless the control plane listed it. The rule files outlive the agent: while the control plane is
// unreachable, sing-box keeps the last decisions, and the agent installs no slot configuration it cannot gate.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	credentialRulePrefix  = "credential-access-"
	credentialSlotMark    = "/slot " // device names cannot contain a space
	credentialRuleSettle  = 200 * time.Millisecond
	credentialSecondPass  = 2 * usageUpdateInterval
	credentialLegacyRetry = 30 * time.Second
)

type credentialSupport int

const (
	credentialUnknown credentialSupport = iota // no answer from the control plane yet
	credentialLegacy                           // it predates slots: signing in and out changes the configuration
	credentialSlots
)

type credentialGate struct {
	agent *Agent
	dir   string

	mu      sync.Mutex
	support credentialSupport
	active  map[string]bool
	files   map[string]bool // slot -> whether its rule set currently denies it
	cut     map[string]bool // denied slots whose open connections still have to be closed

	denied atomic.Pointer[map[string]bool] // copy of files for readers that must not wait for mu
}

func isCredentialSlot(name string) bool { return strings.Contains(name, credentialSlotMark) }

// prepareCredentialGate takes over the state on disk. The gate starts polling in start, once usage collection, which
// it closes connections with, is set up.
func (a *Agent) prepareCredentialGate() {
	if a.opt.Once {
		return
	}
	dir, err := filepath.Abs(filepath.Join(a.opt.StateDir, "credential-access"))
	if err != nil {
		a.logf("credential access: %v", err)
		return
	}
	g := &credentialGate{agent: a, dir: dir, files: map[string]bool{}, cut: map[string]bool{}}
	g.adopt()
	a.credentialGate = g
}

func (g *credentialGate) start() {
	if g == nil {
		return
	}
	etag, _ := g.poll("/agent/credential-access", "")
	go func() {
		for {
			var pause time.Duration
			etag, pause = g.poll("/agent/credential-access?wait=1", etag)
			time.Sleep(pause)
		}
	}()
}

// poll asks once and applies the answer. It returns the ETag to send next and how long to wait before asking.
func (g *credentialGate) poll(path, etag string) (string, time.Duration) {
	status, next, body, err := g.agent.get(path, etag)
	if status == http.StatusNotFound {
		g.mu.Lock()
		g.support, g.active = credentialLegacy, nil
		g.mu.Unlock()
		return "", credentialLegacyRetry
	}
	if err == nil && status == http.StatusOK {
		err = g.apply(body)
	} else if err == nil {
		g.mu.Lock()
		if err = g.closeCut(); err == nil { // connections an earlier pass could not close
			err = g.sweep()
		}
		g.mu.Unlock()
	}
	if err != nil {
		g.agent.logf("credential access: %v", err)
		return "", time.Second // without an ETag the next answer is applied in full again
	}
	return next, 0
}

// configPath is the server configuration to ask for. Until the control plane has said which slots are active, the
// running configuration stays: a new one could not be gated.
func (g *credentialGate) configPath() (string, error) {
	const path = "/agent/server-config"
	if g == nil {
		return path, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch g.support {
	case credentialSlots:
		return path + "?credential_slots=1", nil
	case credentialLegacy:
		return path, nil
	}
	return "", errors.New("waiting for the control plane's credential access list")
}

func (g *credentialGate) apply(body []byte) error {
	var reply struct {
		Active []string `json:"active"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return err
	}
	if reply.Active == nil {
		return errors.New("the control plane sent no list of active credentials")
	}
	active := make(map[string]bool, len(reply.Active))
	for _, slot := range reply.Active {
		active[slot] = true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.support, g.active = credentialSlots, active
	defer g.publish()
	for slot, denied := range g.files {
		if deny := !active[slot]; deny != denied {
			if err := g.write(slot, deny); err != nil {
				return err
			}
			g.files[slot] = deny
			if deny {
				g.cut[slot] = true
			} else {
				delete(g.cut, slot)
			}
		}
	}
	return g.closeCut()
}

// closeCut ends the connections of slots that were just denied. sing-box needs a moment to load a changed rule set,
// and the agent sees new connections with a delay, so a second pass covers those accepted in between.
func (g *credentialGate) closeCut() error {
	if len(g.cut) == 0 {
		return nil
	}
	for _, wait := range []time.Duration{credentialRuleSettle, credentialSecondPass} {
		time.Sleep(wait)
		if err := g.agent.closeCredentialFlows(g.cut); err != nil {
			return err
		}
	}
	clear(g.cut)
	return nil
}

// sweep closes connections of denied slots that no pass covered, such as those of a previous agent process.
func (g *credentialGate) sweep() error {
	denied := make(map[string]bool)
	for slot, deny := range g.files {
		if deny {
			denied[slot] = true
		}
	}
	ids, _ := g.agent.usage.openConnections(denied)
	for _, id := range ids {
		if err := g.agent.closeFlow(id); err != nil {
			return err
		}
	}
	return nil
}

func (g *credentialGate) publish() {
	denied := make(map[string]bool, len(g.files))
	for slot, deny := range g.files {
		denied[slot] = deny
	}
	g.denied.Store(&denied)
}

// denies reports whether a configured name is a slot without a signed-in device.
func (g *credentialGate) denies(name string) bool {
	if g == nil || !isCredentialSlot(name) {
		return false
	}
	denied := g.denied.Load()
	return denied == nil || (*denied)[name]
}

func credentialRuleName(slot string) string { return hashedRuleName(credentialRulePrefix, slot) }

func (g *credentialGate) rulePath(slot string) string {
	return filepath.Join(g.dir, credentialRuleName(slot)+".json")
}

func (g *credentialGate) write(slot string, deny bool) error {
	return writeAccessRule(g.dir, credentialRuleName(slot), deny)
}

func configuredSlots(config map[string]any) []string {
	var slots []string
	inbounds, _ := config["inbounds"].([]any)
	for _, value := range inbounds {
		inbound, _ := value.(map[string]any)
		if inbound["type"] != "vless" {
			continue
		}
		users, _ := inbound["users"].([]any)
		for _, value := range users {
			user, _ := value.(map[string]any)
			if name, _ := user["name"].(string); isCredentialSlot(name) {
				slots = append(slots, name)
			}
		}
	}
	return slots
}

// diskSlots lists the slots of every configuration sing-box runs or may be sent back to.
func (g *credentialGate) diskSlots() []string {
	var slots []string
	for _, path := range []string{g.agent.opt.Config, g.agent.candidateCopy(), g.agent.confirmedCopy(), g.agent.previousCopy()} {
		var config map[string]any
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &config) == nil {
			slots = append(slots, configuredSlots(config)...)
		}
	}
	return slots
}

// adopt takes over the rule sets a previous agent process left for the configuration on disk.
func (g *credentialGate) adopt() {
	for _, slot := range g.diskSlots() {
		data, err := os.ReadFile(g.rulePath(slot))
		if err != nil {
			// sing-box refuses to start without the file, and a running one has kept what it last read.
			if err := g.write(slot, true); err != nil {
				g.agent.logf("credential access: %v", err)
				continue
			}
			g.files[slot] = true
			continue
		}
		g.files[slot] = strings.Contains(string(data), `"network"`)
	}
	g.publish()
}

// decorate puts a gate in front of every slot of a candidate configuration.
func (g *credentialGate) decorate(config map[string]any) error {
	slots := configuredSlots(config)
	if g == nil {
		if len(slots) != 0 {
			return errors.New("the server config has credential slots this agent did not ask for")
		}
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(slots) == 0 {
		return nil
	}
	if g.support != credentialSlots {
		return errors.New("the server config has credential slots without a list of active ones")
	}
	route, ok := config["route"].(map[string]any)
	if !ok {
		return fmt.Errorf("server config needs a route object for credential access")
	}
	// sing-box refuses a configuration whose rule files are gone, so those of the fallbacks stay too.
	keep := make(map[string]bool)
	for _, slot := range append(g.diskSlots(), slots...) {
		keep[slot] = true
	}
	for slot := range g.files {
		if !keep[slot] {
			os.Remove(g.rulePath(slot))
			delete(g.files, slot)
			delete(g.cut, slot)
		}
	}
	defer g.publish()
	rules, _ := route["rules"].([]any)
	sets, _ := route["rule_set"].([]any)
	gates := make([]any, 0, len(slots)+len(rules))
	for _, slot := range slots {
		if _, exists := g.files[slot]; !exists {
			if err := g.write(slot, !g.active[slot]); err != nil {
				return err
			}
			g.files[slot] = !g.active[slot]
		}
		tag := credentialRuleName(slot)
		sets = append(sets, map[string]any{"type": "local", "tag": tag, "format": "source", "path": g.rulePath(slot)})
		gates = append(gates, map[string]any{"auth_user": []string{slot}, "rule_set": tag, "action": "reject"})
	}
	route["rule_set"], route["rules"] = sets, append(gates, rules...)
	return nil
}

// closeCredentialFlows closes the open connections of the given slots. The connections API does not name the
// credential, so the IDs come from the usage stream. Without that stream every connection of the affected users is
// closed: their other devices reconnect, and other users notice nothing.
func (a *Agent) closeCredentialFlows(slots map[string]bool) error {
	if ids, ok := a.usage.openConnections(slots); ok {
		for _, id := range ids {
			if err := a.closeFlow(id); err != nil {
				return err
			}
		}
		return nil
	}
	users := make(map[string]bool, len(slots))
	for slot := range slots {
		user, _, _ := strings.Cut(slot, "/")
		users[user] = true
	}
	return a.closeUserFlows(func(user string) bool { return users[user] })
}

// openConnections lists the open connections of the given VLESS user names; false when the stream is not current.
func (c *usageCollector) openConnections(names map[string]bool) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.subscribed {
		return nil, false
	}
	var ids []string
	for id, conn := range c.st.Conns {
		if !conn.Closed && names[conn.User] {
			ids = append(ids, id)
		}
	}
	return ids, true
}
