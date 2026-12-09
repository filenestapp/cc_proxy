package main

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// The first relay and its sample were stored on the chain in the two-hop pilot.
// Copy existing rows once into the ordered forwarding table.
const relayChainSQL = `CREATE TABLE IF NOT EXISTS relay_chains (
	id bigint PRIMARY KEY DEFAULT nextval('relay_line_id_seq'),
	line_id bigint NOT NULL UNIQUE REFERENCES host_relay(line_id) ON DELETE CASCADE,
	first_id bigint NOT NULL UNIQUE REFERENCES relay_installations(id) ON DELETE CASCADE,
	revision bigint NOT NULL DEFAULT 0,
	state text NOT NULL DEFAULT 'unavailable',
	rtt_ms double precision,
	measured_at double precision NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS relay_chain_hops (
	chain_id bigint NOT NULL REFERENCES relay_chains(id) ON DELETE CASCADE,
	position integer NOT NULL CHECK (position >= 0),
	installation_id bigint NOT NULL UNIQUE REFERENCES relay_installations(id) ON DELETE CASCADE,
	revision bigint NOT NULL DEFAULT 0,
	state text NOT NULL DEFAULT 'unavailable',
	rtt_ms double precision,
	measured_at double precision NOT NULL DEFAULT 0,
	PRIMARY KEY (chain_id, position)
);
INSERT INTO relay_chain_hops(chain_id,position,installation_id,revision,state,rtt_ms,measured_at)
	SELECT id,0,first_id,revision,state,rtt_ms,measured_at FROM relay_chains
	ON CONFLICT (chain_id,position) DO NOTHING`

type relayHop struct {
	Name   string `json:"name"`
	Region string `json:"region,omitempty"`
}

type relayIngressProbe struct {
	ServerName string `json:"tls_server_name"`
	CA         string `json:"ca_pem"`
}

type chainHop struct {
	ID           int64
	Name         string
	Region       string
	Address      string
	Port         int
	CAPEM        string   `db:"ca_pem"`
	LastSeen     *float64 `db:"last_seen"`
	ChainCapable bool     `db:"chain_capable"`
	ChainProbe   bool     `db:"chain_probe"`
	Revoked      bool
	linkReading
}

type relayChain struct {
	ID        int64
	TailID    int64  `db:"tail_id"`
	RouteName string `db:"route_name"`
	Forwards  []chainHop
}

func getRelayChain(ctx context.Context, db database, line int64) (relayChain, error) {
	c, err := rowOf[relayChain](ctx, db, `SELECT c.id,t.id AS tail_id,c.route_name FROM relay_chains c
		JOIN relay_installations t ON t.line_id=c.line_id WHERE c.line_id=$1`, line)
	if err != nil {
		return c, err
	}
	c.Forwards, err = rowsOf[chainHop](ctx, db, `SELECT n.id,n.name,n.region,n.address,n.port,n.ca_pem,n.last_seen,
		n.chain_capable,n.chain_probe,n.revoked,h.revision,h.state,h.rtt_ms,h.measured_at
		FROM relay_chain_hops h JOIN relay_installations n ON n.id=h.installation_id
		WHERE h.chain_id=$1 ORDER BY h.position`, c.ID)
	if err == nil && len(c.Forwards) == 0 {
		return relayChain{}, pgx.ErrNoRows
	}
	return c, err
}

func (c relayChain) ids() []int64 {
	ids := make([]int64, 0, len(c.Forwards)+1)
	for _, hop := range c.Forwards {
		ids = append(ids, hop.ID)
	}
	if c.TailID != 0 {
		ids = append(ids, c.TailID)
	}
	return ids
}

func (c relayChain) hops(tail relaySettings) []relayHop {
	hops := make([]relayHop, 0, len(c.Forwards)+1)
	for _, hop := range c.Forwards {
		hops = append(hops, relayHop{hop.Name, hop.Region})
	}
	return append(hops, relayHop{tail.Name, tail.Region})
}

func (c relayChain) ready(tail relaySettings, tailState string, now float64) string {
	if !tail.Enabled {
		return "failed"
	}
	state := tailState
	for position, hop := range c.Forwards {
		if hop.Revoked || !hop.ChainCapable || (position > 0 && !hop.ChainProbe) ||
			hop.LastSeen == nil || *hop.LastSeen < now-relayReportFreshFor {
			return "failed"
		}
		if state == "ready" && (hop.Revision != tail.Revision || hop.State != "ok" ||
			now-hop.MeasuredAt >= relayLatencyFreshFor) {
			state = "pending"
		}
	}
	return state
}

func (c relayChain) operatorView(tail relaySettings, tailState string, now float64) object {
	hops := make([]object, 0, len(c.Forwards)+1)
	for _, hop := range c.Forwards {
		reading := hop.linkReading
		if reading.Revision != tail.Revision {
			reading = linkReading{}
		}
		reading.expire(now)
		hops = append(hops, object{"id": hop.ID, "name": hop.Name, "region": hop.Region,
			"address": hop.Address, "port": hop.Port, "latency": reading})
	}
	hops = append(hops, object{"id": c.TailID, "name": tail.Name, "region": tail.Region,
		"address": tail.ServerAddr, "port": tail.ServerPort})
	return object{"transport": "chain", "id": c.ID, "display_name": c.RouteName, "relay_ids": c.ids(),
		"hops": hops, "state": c.ready(tail, tailState, now)}
}

func addRelayForwardConfiguration(ctx context.Context, db database, out object, node relayInstallation) error {
	var forward struct {
		ID          int64  `json:"chain_id"`
		Revision    int64  `json:"revision"`
		Address     string `json:"address"`
		Port        int    `json:"port"`
		ServerName  string `json:"tls_server_name"`
		CA          string `json:"ca_pem"`
		ForwardPeer bool   `json:"forward_peer,omitempty"`
	}
	err := db.QueryRow(ctx, `SELECT c.id,r.revision,COALESCE(n.address,r.server_addr),COALESCE(n.port,r.server_port),
		COALESCE(n.address,r.tls_server_name),COALESCE(n.ca_pem,r.ca_pem),n.id IS NOT NULL
		FROM relay_chain_hops h JOIN relay_chains c ON c.id=h.chain_id JOIN host_relay r ON r.line_id=c.line_id
		LEFT JOIN relay_chain_hops next ON next.chain_id=h.chain_id AND next.position=h.position+1
		LEFT JOIN relay_installations n ON n.id=next.installation_id
		WHERE h.installation_id=$1 AND r.host=$2 AND r.enabled
		AND (n.id IS NULL OR (n.chain_probe AND NOT n.revoked))`, node.ID, node.Host).
		Scan(&forward.ID, &forward.Revision, &forward.Address, &forward.Port, &forward.ServerName, &forward.CA, &forward.ForwardPeer)
	if err == nil {
		out["forward"] = forward
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return nil
}

func conflictingRelayForward(ctx context.Context, db database, node, editingChain int64) error {
	var assigned bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM relay_chain_hops
		WHERE installation_id=$1 AND chain_id<>$2)`, node, editingChain).Scan(&assigned)
	if err == nil && assigned {
		err = failure(409, "the relay already forwards another route on this port")
	}
	return err
}

func requireRelayNotForwarding(ctx context.Context, db database, node int64) error {
	return conflictingRelayForward(ctx, db, node, 0)
}

func (a *api) deviceChainLatency(req *apiRequest) (response, error) {
	id, err := relayQueryID(req, "route_id")
	if err != nil {
		return response{}, err
	}
	ctx, now := req.Context(), a.store.now()
	var out object
	err = a.store.snapshot(ctx, func(tx pgx.Tx) error {
		assignment, err := deviceRelayAssignment(req, tx)
		if err != nil || assignment.Host == nil || assignment.Port == nil {
			return err
		}
		tail, found, err := findDeviceRelay(ctx, tx, *assignment.Host, true, id)
		if err != nil || !found || !tail.Enabled {
			return err
		}
		line, revision := tail.LineID, tail.Revision
		chain, err := getRelayChain(ctx, tx, line)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		backhaul, err := rowOf[linkReading](ctx, tx, "SELECT revision,state,rtt_ms,measured_at FROM relay_latency WHERE line_id=$1 AND revision=$2", line, revision)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		lastReport := func(p linkReading) object {
			if p.MeasuredAt == 0 || p.Revision != revision {
				return object{"state": "unavailable", "rtt_ms": nil, "age_ms": 0}
			}
			age := p.expire(now)
			return object{"state": p.State, "rtt_ms": p.RTT, "age_ms": int64(age * 1000)}
		}
		readings := make([]object, 0, len(chain.Forwards))
		for _, hop := range chain.Forwards {
			reading := hop.linkReading
			if hop.Revoked {
				reading = linkReading{}
			}
			readings = append(readings, lastReport(reading))
		}
		out = lastReport(backhaul)
		out["line_id"], out["revision"], out["relay_links"] = chain.ID, revision, readings
		if len(readings) == 1 {
			out["middle"] = readings[0]
		}
		return nil
	})
	if err != nil || out == nil {
		return noContent, err
	}
	return ok(out, nil)
}

func (a *api) relayChainRoutes() {
	a.bind("GET /admin/hosts/{name}/relay-chain", "admin", "", a.relayChainGet)
	a.bind("PUT /admin/hosts/{name}/relay-chain", "admin", "relay_chain_update", a.relayChainPut)
	a.bind("POST /admin/hosts/{name}/relay-chain/move", "admin", "relay_chain_move", a.moveRelayBetweenRoutes)
	a.bind("DELETE /admin/hosts/{name}/relay-chain/{chain}", "admin", "relay_chain_remove", a.relayChainDelete)
	a.bind("POST /relay-installations/{id}/chain-latency", "", "", a.recordChainLatency)
}

func (a *api) relayChainGet(req *apiRequest) (response, error) {
	id, err := relayQueryID(req, "line_id")
	if err != nil {
		return response{}, err
	}
	return a.relayChainView(req.Context(), req.PathValue("name"), id)
}

func (a *api) relayChainView(ctx context.Context, host string, lineID int64) (response, error) {
	out := object{"transport": "none"}
	err := a.store.snapshot(ctx, func(tx pgx.Tx) error {
		tail, found, err := findDeviceRelay(ctx, tx, host, false, lineID)
		if err != nil || !found {
			return err
		}
		chain, err := getRelayChain(ctx, tx, tail.LineID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		now := a.store.now()
		_, state, err := relayReadiness(ctx, tx, tail, now)
		if err != nil {
			return err
		}
		out = chain.operatorView(tail, state, now)
		return nil
	})
	return ok(out, err)
}

type relayChainVersion struct {
	LineID   int64 `json:"current_line_id"`
	Revision int64 `json:"current_revision"`
	ChainID  int64 `json:"current_chain_id"`
}

func relayChainForUpdate(ctx context.Context, tx pgx.Tx, host string, expected relayChainVersion) (relaySettings, relayChain, error) {
	tail, _, err := findDeviceRelay(ctx, tx, host, false, expected.LineID)
	if err != nil {
		return tail, relayChain{}, err
	}
	current, err := getRelayChain(ctx, tx, tail.LineID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return tail, current, err
	}
	if (relayChainVersion{tail.LineID, tail.Revision, current.ID}) != expected {
		return tail, current, failure(409, "the relay configuration changed; refresh and try again")
	}
	return tail, current, nil
}

func (a *api) relayChainPut(req *apiRequest) (response, error) {
	var body struct {
		relayChainVersion
		RelayIDs []int64 `json:"relay_ids"`
		FirstID  int64   `json:"first_id"`
		SecondID int64   `json:"second_id"`
	}
	if err := req.decode(&body, "current_line_id", "current_revision", "current_chain_id"); err != nil {
		return response{}, err
	}
	ids := body.RelayIDs
	pilotRequest := ids == nil && body.FirstID != 0 && body.SecondID != 0
	if pilotRequest {
		ids = []int64{body.FirstID, body.SecondID}
	}
	if len(ids) == 0 {
		return response{}, failure(400, "select at least one relay")
	}

	ctx, now, host := req.Context(), a.store.now(), req.PathValue("name")
	var applied relayChainVersion
	err := a.store.write(ctx, func(tx pgx.Tx) error {
		var err error
		applied, err = applyRelayOrder(ctx, tx, host, now, body.relayChainVersion, ids, pilotRequest)
		return err
	})
	if err != nil {
		return response{}, err
	}
	out, err := a.relayChainView(ctx, host, applied.LineID)
	if err == nil {
		// Undo must use the exact revision written by this request, even if another editor has loaded or changed the route.
		out.body.(object)["applied"] = applied
	}
	return out, err
}

func applyRelayOrder(ctx context.Context, tx pgx.Tx, host string, now float64, expected relayChainVersion, ids []int64, pilotRequest bool) (relayChainVersion, error) {
	tail, current, err := relayChainForUpdate(ctx, tx, host, expected)
	if err != nil {
		return relayChainVersion{}, err
	}
	seen := make(map[int64]bool, len(ids))
	endpoints := make(map[string]bool, len(ids))
	var terminal relayInstallation
	for position, id := range ids {
		if id < 1 || seen[id] {
			return relayChainVersion{}, failure(400, "select distinct relays in forwarding order")
		}
		seen[id] = true
		node, err := findRelayInstallation(ctx, tx, id)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && node.Host != host {
			return relayChainVersion{}, failure(404, "relay installation not found on this exit")
		}
		if err != nil {
			return relayChainVersion{}, err
		}
		if !node.online(now) || node.CAPEM == "" {
			return relayChainVersion{}, failure(409, "every relay in the route must be online")
		}
		if position < len(ids)-1 && (!node.ChainCapable || !pilotRequest && !node.ChainProbe) {
			return relayChainVersion{}, failure(409, "a relay before the final hop requires an Agent that supports forwarding and link probes")
		}
		if err := conflictingRelayForward(ctx, tx, node.ID, current.ID); err != nil {
			return relayChainVersion{}, err
		}
		if node.LineID != nil && *node.LineID != tail.LineID {
			existing, _, err := getRelayLine(ctx, tx, host, *node.LineID)
			if err != nil {
				return relayChainVersion{}, err
			}
			if position == len(ids)-1 || existing.Enabled {
				return relayChainVersion{}, failure(409, "the relay already serves a separate route on this port")
			}
		}
		endpoint := node.Address + ":" + strconv.Itoa(node.Port)
		if endpoints[endpoint] {
			return relayChainVersion{}, failure(400, "the relay endpoints must be different")
		}
		endpoints[endpoint] = true
		terminal = node
	}
	if tail.Enabled && slices.Equal(current.ids(), ids) {
		return expected, nil
	}

	name := tail.RouteName
	if current.ID != 0 {
		name = current.RouteName
	}
	if (terminal.LineID == nil || *terminal.LineID != tail.LineID) && tail.LineID != 0 {
		if _, err := tx.Exec(ctx, "DELETE FROM host_relay WHERE line_id=$1 AND host=$2", tail.LineID, host); err != nil {
			return relayChainVersion{}, err
		}
	}
	if err := enableRelayInstallation(ctx, tx, &terminal, now); err != nil {
		return relayChainVersion{}, err
	}
	applied := relayChainVersion{LineID: *terminal.LineID}
	if _, err := tx.Exec(ctx, "DELETE FROM relay_chains WHERE line_id=$1", applied.LineID); err != nil {
		return applied, err
	}
	if len(ids) == 1 {
		if name != "" {
			if _, err := tx.Exec(ctx, "UPDATE host_relay SET route_name=$2 WHERE line_id=$1", applied.LineID, name); err != nil {
				return applied, err
			}
		}
	} else {
		if err := tx.QueryRow(ctx, "INSERT INTO relay_chains(line_id,first_id,route_name) VALUES($1,$2,$3) RETURNING id", applied.LineID, ids[0], name).Scan(&applied.ChainID); err != nil {
			return applied, err
		}
		for position, id := range ids[:len(ids)-1] {
			if _, err := tx.Exec(ctx, "INSERT INTO relay_chain_hops(chain_id,position,installation_id) VALUES($1,$2,$3)", applied.ChainID, position, id); err != nil {
				return applied, err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE relay_installations SET auto_attach=false WHERE id=ANY($1)", ids); err != nil {
			return applied, err
		}
	}
	err = tx.QueryRow(ctx, "SELECT revision FROM host_relay WHERE line_id=$1", applied.LineID).Scan(&applied.Revision)
	return applied, err
}

func (a *api) moveRelayBetweenRoutes(req *apiRequest) (response, error) {
	var body struct {
		RelayID     int64              `json:"relay_id"`
		Source      relayChainVersion  `json:"source"`
		Destination *relayChainVersion `json:"destination"`
		Position    *int               `json:"position"`
	}
	if err := req.decode(&body, "relay_id", "source"); err != nil {
		return response{}, err
	}
	if body.RelayID < 1 || body.Source.LineID < 1 || body.Source.ChainID < 1 {
		return response{}, failure(400, "select a relay in a multi-hop route")
	}
	if body.Destination != nil && (body.Destination.LineID < 1 || body.Destination.LineID == body.Source.LineID || body.Position == nil) {
		return response{}, failure(400, "select a position on a separate route")
	}
	ctx, now, host := req.Context(), a.store.now(), req.PathValue("name")
	err := a.store.write(ctx, func(tx pgx.Tx) error {
		source, chain, err := relayChainForUpdate(ctx, tx, host, body.Source)
		if err != nil {
			return err
		}
		ids := chain.ids()
		index := slices.Index(ids, body.RelayID)
		if !source.Enabled || len(ids) < 2 || index < 0 {
			return failure(409, "the relay configuration changed; refresh and try again")
		}
		if _, err := applyRelayOrder(ctx, tx, host, now, body.Source, slices.Delete(ids, index, index+1), false); err != nil {
			return err
		}
		if body.Destination == nil {
			node, err := findRelayInstallation(ctx, tx, body.RelayID)
			if err != nil {
				return err
			}
			if !node.online(now) || node.CAPEM == "" {
				return failure(409, "the relay installation must be online before activation")
			}
			if err := requireRelayNotForwarding(ctx, tx, node.ID); err != nil {
				return err
			}
			return enableRelayInstallation(ctx, tx, &node, now)
		}

		target, targetChain, err := relayChainForUpdate(ctx, tx, host, *body.Destination)
		if err != nil {
			return err
		}
		if !target.Enabled {
			return failure(409, "the relay configuration changed; refresh and try again")
		}
		order := targetChain.ids()
		if len(order) == 0 {
			var id int64
			if err := tx.QueryRow(ctx, "SELECT id FROM relay_installations WHERE line_id=$1", target.LineID).Scan(&id); err != nil {
				return missing(err, "managed relay for destination route")
			}
			order = []int64{id}
		}
		if *body.Position < 0 || *body.Position > len(order) {
			return failure(400, "invalid relay position")
		}
		_, err = applyRelayOrder(ctx, tx, host, now, *body.Destination, slices.Insert(order, *body.Position, body.RelayID), false)
		return err
	})
	return noContent, err
}

func (a *api) relayChainDelete(req *apiRequest) (response, error) {
	id, err := strconv.ParseInt(req.PathValue("chain"), 10, 64)
	if err != nil || id < 1 {
		return response{}, failure(404, "relay chain not found")
	}
	err = a.store.write(req.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(req.Context(), "DELETE FROM relay_chains c USING host_relay r WHERE c.id=$1 AND c.line_id=r.line_id AND r.host=$2",
			id, req.PathValue("name"))
		return err
	})
	return noContent, err
}

func (a *api) recordChainLatency(req *apiRequest) (response, error) {
	id, err := relayInstallID(req)
	if err != nil {
		return response{}, err
	}
	var body struct {
		ChainID int64 `json:"chain_id"`
		linkReading
	}
	if err := req.decode(&body, "chain_id", "revision", "state", "measured_at"); err != nil {
		return response{}, err
	}
	ctx, now := req.Context(), a.store.now()
	if err := validateLinkReading(body.linkReading, now); err != nil {
		return response{}, err
	}
	err = a.store.write(ctx, func(tx pgx.Tx) error {
		i, err := authorizeRelayNode(ctx, tx, id, relayInstallBearer(req))
		if err != nil {
			return err
		}
		if !i.ChainCapable {
			return failure(409, "the relay has not confirmed forwarding support")
		}
		tag, err := tx.Exec(ctx, `UPDATE relay_chain_hops h SET revision=$3,state=$4,rtt_ms=$5,measured_at=$6
			FROM relay_chains c JOIN host_relay r ON r.line_id=c.line_id
			WHERE h.chain_id=$1 AND h.installation_id=$2 AND c.id=h.chain_id AND r.enabled AND r.revision=$3
			AND (h.revision<$3 OR (h.revision=$3 AND h.measured_at<=$6))`,
			body.ChainID, id, body.Revision, body.State, body.RTT, body.MeasuredAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return failure(409, "relay chain revision or measurement was superseded")
		}
		return nil
	})
	return noContent, err
}
