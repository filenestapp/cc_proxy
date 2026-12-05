package main

import (
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const relayChainSQL = `CREATE TABLE IF NOT EXISTS relay_chains (
	id bigint PRIMARY KEY DEFAULT nextval('relay_line_id_seq'),
	line_id bigint NOT NULL UNIQUE REFERENCES host_relay(line_id) ON DELETE CASCADE,
	first_id bigint NOT NULL UNIQUE REFERENCES relay_installations(id) ON DELETE CASCADE,
	revision bigint NOT NULL DEFAULT 0,
	state text NOT NULL DEFAULT 'unavailable',
	rtt_ms double precision,
	measured_at double precision NOT NULL DEFAULT 0
)`

type relayHop struct {
	Name   string `json:"name"`
	Region string `json:"region,omitempty"`
}

type relayChain struct {
	ID           int64
	FirstID      int64 `db:"first_id"`
	SecondID     int64 `db:"second_id"`
	Name         string
	Region       string
	Address      string
	Port         int
	LastSeen     *float64 `db:"last_seen"`
	ChainCapable bool     `db:"chain_capable"`
	Revoked      bool
	linkReading
}

func getRelayChain(ctx context.Context, db database, line int64) (relayChain, error) {
	return rowOf[relayChain](ctx, db, `SELECT c.id,c.first_id,t.id AS second_id,f.name,f.region,f.address,f.port,
		f.last_seen,f.chain_capable,f.revoked,c.revision,c.state,c.rtt_ms,c.measured_at
		FROM relay_chains c JOIN relay_installations f ON f.id=c.first_id
		JOIN relay_installations t ON t.line_id=c.line_id WHERE c.line_id=$1`, line)
}

func (c relayChain) hops(tail relaySettings) []relayHop {
	return []relayHop{{Name: c.Name, Region: c.Region}, {Name: tail.Name, Region: tail.Region}}
}

func (c relayChain) ready(tail relaySettings, tailState string, now float64) string {
	switch {
	case !tail.Enabled || c.Revoked || !c.ChainCapable || c.LastSeen == nil || *c.LastSeen < now-relayReportFreshFor:
		return "failed"
	case tailState != "ready":
		return tailState
	case c.Revision != tail.Revision || c.State != "ok" || now-c.MeasuredAt >= relayLatencyFreshFor:
		return "pending"
	default:
		return "ready"
	}
}

func addRelayForwardConfiguration(ctx context.Context, db database, out object, first relayInstallation) error {
	var forward struct {
		ID         int64  `json:"chain_id"`
		Revision   int64  `json:"revision"`
		Address    string `json:"address"`
		Port       int    `json:"port"`
		ServerName string `json:"tls_server_name"`
		CA         string `json:"ca_pem"`
	}
	err := db.QueryRow(ctx, `SELECT c.id,r.revision,r.server_addr,r.server_port,r.tls_server_name,r.ca_pem
		FROM relay_chains c JOIN host_relay r ON r.line_id=c.line_id
		WHERE c.first_id=$1 AND r.host=$2 AND r.enabled`, first.ID, first.Host).
		Scan(&forward.ID, &forward.Revision, &forward.Address, &forward.Port, &forward.ServerName, &forward.CA)
	if err == nil {
		out["forward"] = forward
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return nil
}

func (a *api) deviceChainLatency(req *apiRequest) (response, error) {
	ctx, now := req.Context(), a.store.now()
	var out object
	err := a.store.snapshot(ctx, func(tx pgx.Tx) error {
		var line, revision int64
		err := tx.QueryRow(ctx, `SELECT r.line_id,r.revision FROM devices d JOIN users u ON u.name=d.user_name
			JOIN host_relay r ON r.host=u.host WHERE d.token_hash=$1 AND d.revoked_at IS NULL AND r.enabled`,
			req.Device.TokenHash).Scan(&line, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		chain, err := getRelayChain(ctx, tx, line)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || chain.Revoked {
			return err
		}
		backhaul, err := rowOf[linkReading](ctx, tx, "SELECT revision,state,rtt_ms,measured_at FROM relay_latency WHERE line_id=$1 AND revision=$2", line, revision)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		middle := chain.linkReading
		if middle.Revision != revision {
			middle = linkReading{}
		}
		lastReport := func(p linkReading) object {
			if p.MeasuredAt == 0 {
				return object{"state": "unavailable", "rtt_ms": nil, "age_ms": 0}
			}
			age := p.expire(now)
			return object{"state": p.State, "rtt_ms": p.RTT, "age_ms": int64(age * 1000)}
		}
		out = lastReport(backhaul)
		out["line_id"], out["revision"], out["middle"] = chain.ID, revision, lastReport(middle)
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
	a.bind("DELETE /admin/hosts/{name}/relay-chain/{chain}", "admin", "relay_chain_remove", a.relayChainDelete)
	a.bind("POST /relay-installations/{id}/chain-latency", "", "", a.recordChainLatency)
}

func (a *api) relayChainGet(req *apiRequest) (response, error) {
	ctx := req.Context()
	out := object{"transport": "none"}
	err := a.store.snapshot(ctx, func(tx pgx.Tx) error {
		tail, found, err := getRelay(ctx, tx, req.PathValue("name"))
		if err != nil || !found {
			return err
		}
		c, err := getRelayChain(ctx, tx, tail.LineID)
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
		out = object{"transport": "chain", "id": c.ID, "first_id": c.FirstID, "second_id": c.SecondID,
			"hops": c.hops(tail), "state": c.ready(tail, state, now)}
		return nil
	})
	return ok(out, err)
}

func (a *api) relayChainPut(req *apiRequest) (response, error) {
	var body struct {
		FirstID         int64 `json:"first_id"`
		SecondID        int64 `json:"second_id"`
		CurrentLineID   int64 `json:"current_line_id"`
		CurrentRevision int64 `json:"current_revision"`
		CurrentChainID  int64 `json:"current_chain_id"`
	}
	if err := req.decode(&body, "first_id", "second_id", "current_line_id", "current_revision", "current_chain_id"); err != nil {
		return response{}, err
	}
	if body.FirstID < 1 || body.SecondID < 1 || body.FirstID == body.SecondID {
		return response{}, failure(400, "select two distinct relays in order")
	}
	ctx, now, host := req.Context(), a.store.now(), req.PathValue("name")
	err := a.store.write(ctx, func(tx pgx.Tx) error {
		tail, _, err := getRelay(ctx, tx, host)
		if err != nil {
			return err
		}
		c, err := getRelayChain(ctx, tx, tail.LineID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if tail.LineID != body.CurrentLineID || tail.Revision != body.CurrentRevision || c.ID != body.CurrentChainID {
			return failure(409, "the relay configuration changed; refresh and try again")
		}
		first, err := findRelayInstallation(ctx, tx, body.FirstID)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && first.Host != host {
			return failure(404, "first relay installation not found on this exit")
		}
		if err != nil {
			return err
		}
		second, err := findRelayInstallation(ctx, tx, body.SecondID)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && second.Host != host {
			return failure(404, "second relay installation not found on this exit")
		}
		if err != nil {
			return err
		}
		if !first.online(now) || !second.online(now) || !first.ChainCapable || second.CAPEM == "" {
			return failure(409, "both relays must be online and the first must support two-hop routes")
		}
		if first.Address == second.Address && first.Port == second.Port {
			return failure(400, "the relay endpoints must be different")
		}
		if c.FirstID == first.ID && c.SecondID == second.ID && tail.Enabled {
			return nil
		}
		line := tail.LineID
		if second.LineID == nil || *second.LineID != line || !tail.Enabled {
			if _, err = tx.Exec(ctx, "DELETE FROM host_relay WHERE host=$1", host); err != nil {
				return err
			}
			if err = attachRelayInstallation(ctx, tx, &second, now); err != nil {
				return err
			}
			line = *second.LineID
		}
		if _, err = tx.Exec(ctx, "DELETE FROM relay_chains WHERE line_id=$1", line); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO relay_chains(line_id,first_id) VALUES($1,$2)", line, first.ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE relay_installations SET auto_attach=false WHERE id=$1", first.ID)
		return err
	})
	if err != nil {
		return response{}, err
	}
	return a.relayChainGet(req)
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
			return failure(409, "the first relay has not confirmed forwarding support")
		}
		tag, err := tx.Exec(ctx, `UPDATE relay_chains c SET revision=$3,state=$4,rtt_ms=$5,measured_at=$6
			FROM host_relay r WHERE c.id=$1 AND c.first_id=$2 AND r.line_id=c.line_id AND r.enabled AND r.revision=$3
			AND (c.revision<$3 OR (c.revision=$3 AND c.measured_at<=$6))`,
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
