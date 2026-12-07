package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type relayWorker struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	dir    string
	digest string
	child  *relayNodeProcess
}

func (w *relayWorker) path(name string) string { return filepath.Join(w.dir, name) }

func relayAdminAddress() (string, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer listener.Close()
	return listener.Addr().String(), nil
}

func (a *Agent) stopRelayWorker(id int64) {
	if worker := a.relayWorkers[id]; worker != nil {
		worker.cancel()
		<-worker.done
		delete(a.relayWorkers, id)
	}
}

func (a *Agent) syncRelayWorkers() error {
	status, _, body, err := a.get("/agent/relay-extra", "")
	var desired []relayDesired
	switch {
	case status == http.StatusNotFound: // An older control plane has only the legacy line.
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(body, &desired); err != nil || desired == nil {
			return fmt.Errorf("GET /agent/relay-extra: invalid relay configuration list")
		}
	}
	next := make(map[int64]relayDesired, len(desired))
	for _, line := range desired {
		if err := validRelayText(line); err != nil {
			return fmt.Errorf("GET /agent/relay-extra: %w", err)
		}
		if _, duplicate := next[line.LineID]; duplicate {
			return fmt.Errorf("GET /agent/relay-extra: duplicate relay line")
		}
		if a.relay.desired == nil || line.LineID != a.relay.desired.LineID {
			next[line.LineID] = line
		}
	}
	for id, worker := range a.relayWorkers {
		line, present := next[id]
		if present && worker.digest == relayDigest(line) {
			delete(next, id)
		} else {
			a.stopRelayWorker(id)
		}
	}
	if len(next) > 0 && a.relayWorkers == nil {
		a.relayWorkers = make(map[int64]*relayWorker)
	}
	for id, line := range next {
		dir := filepath.Join(a.opt.StateDir, "relay-lines", strconv.FormatInt(id, 10))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			a.logf("relay line %d: create state directory: %v", id, err)
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		worker := &relayWorker{ctx: ctx, cancel: cancel, done: make(chan struct{}), dir: dir, digest: relayDigest(line)}
		a.relayWorkers[id] = worker
		go worker.run(a, line)
	}
	return nil
}

func (w *relayWorker) run(a *Agent, line relayDesired) {
	defer close(w.done)
	r := &relaySync{a: a, extra: w, desired: &line, password: randomHex(), now: time.Now,
		poll: 250 * time.Millisecond, client: relayAdminClient()}
	defer func() {
		w.child.stop()
		if r.probe != nil {
			r.probe.Close()
		}
		config, ca, _ := r.files()
		os.Remove(config)
		os.Remove(ca)
	}()
	for w.ctx.Err() == nil {
		r.syncDesired(line)
		if w.ctx.Err() != nil {
			return
		}
		if err := a.postContext(w.ctx, "/agent/relay/report", r.report()); err != nil && w.ctx.Err() == nil {
			a.logf("relay line %d: report failed: %v", line.LineID, err)
		}
		select {
		case <-w.ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}
