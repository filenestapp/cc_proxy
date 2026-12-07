package main

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

func relayQueryID(req *apiRequest, name string) (int64, error) {
	query := req.URL.Query()
	if !query.Has(name) {
		return 0, nil
	}
	id, err := strconv.ParseInt(query.Get(name), 10, 64)
	if err != nil || id < 1 {
		return 0, failure(400, "%s must be positive", name)
	}
	return id, nil
}

func adminRelayLine(req *apiRequest, db database, host string) (relaySettings, bool, error) {
	id, err := relayQueryID(req, "line_id")
	if err != nil {
		return relaySettings{}, false, err
	}
	if id == 0 {
		return getRelay(req.Context(), db, host)
	}
	return getRelayLine(req.Context(), db, host, id)
}

type relayAssignment struct {
	Host *string
	Port *int
}

func deviceRelayAssignment(req *apiRequest, db database) (relayAssignment, error) {
	assignment, err := rowOf[relayAssignment](req.Context(), db, `SELECT u.host,u.port FROM devices d
		JOIN users u ON u.name=d.user_name WHERE d.token_hash=$1 AND d.revoked_at IS NULL`, req.Device.TokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		err = failure(401, "unauthorized")
	}
	return assignment, err
}

func findDeviceRelay(ctx context.Context, db database, host string, chained bool, id int64) (relaySettings, bool, error) {
	if id == 0 {
		return getRelay(ctx, db, host)
	}
	if chained {
		return readRelay(ctx, db, " WHERE host=$1 AND line_id=(SELECT line_id FROM relay_chains WHERE id=$2)", host, id)
	}
	return getRelayLine(ctx, db, host, id)
}

type relayPath struct {
	ID            int64      `json:"id"`
	Revision      int64      `json:"revision"`
	Name          string     `json:"name"`
	Region        string     `json:"region"`
	ExitState     string     `json:"exit_state"`
	Hops          []relayHop `json:"hops,omitempty"`
	LegacyDefault bool       `json:"legacy_default,omitempty"`
}

func singleRelayPath(r relaySettings, state string) relayPath {
	return relayPath{ID: r.LineID, Revision: r.Revision, Name: r.Name, Region: r.Region, ExitState: state}
}

func (c relayChain) relayPath(r relaySettings, state string, now float64) relayPath {
	hops := c.hops(r)
	names := make([]string, len(hops))
	for i, hop := range hops {
		names[i] = hop.Name
	}
	return relayPath{ID: c.ID, Revision: r.Revision, Name: strings.Join(names, " → "),
		Region: hops[0].Region, ExitState: c.ready(r, state, now), Hops: hops}
}

func (a *api) deviceRelayPaths(req *apiRequest) (response, error) {
	ctx, now := req.Context(), a.store.now()
	paths := make([]relayPath, 0)
	err := a.store.snapshot(ctx, func(tx pgx.Tx) error {
		assignment, err := deviceRelayAssignment(req, tx)
		if err != nil || assignment.Host == nil || assignment.Port == nil {
			return err
		}
		legacy, _, err := getRelay(ctx, tx, *assignment.Host)
		if err != nil {
			return err
		}
		lines, err := rowsOf[relaySettings](ctx, tx, "SELECT "+relayColumns+" WHERE host=$1 AND enabled ORDER BY line_id", *assignment.Host)
		if err != nil {
			return err
		}
		for _, line := range lines {
			_, state, err := relayReadiness(ctx, tx, line, now)
			if err != nil {
				return err
			}
			entry := singleRelayPath(line, state)
			entry.LegacyDefault = line.LineID == legacy.LineID
			paths = append(paths, entry)
			chain, err := getRelayChain(ctx, tx, line.LineID)
			if err == nil {
				chained := chain.relayPath(line, state, now)
				chained.LegacyDefault = entry.LegacyDefault
				paths = append(paths, chained)
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		return nil
	})
	return ok(paths, err)
}
