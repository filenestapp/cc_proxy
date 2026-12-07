package main

import (
	"errors"
	"math"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const relayLatencyTableSQL = `CREATE TABLE IF NOT EXISTS relay_latency (
	line_id bigint PRIMARY KEY REFERENCES host_relay(line_id) ON DELETE CASCADE,
	revision bigint NOT NULL,
	state text NOT NULL,
	rtt_ms double precision,
	measured_at double precision NOT NULL
)`

func (a *api) relayLatencyRoutes() {
	a.bind("POST /v1/route-latency/enable", "device", "", a.enableExitLatency)
	a.bind("GET /admin/hosts/{name}/relay/observer", "admin", "", a.provisionRelayObserver)
	a.bind("GET /relay-observer/{id}/config", "relay-observer", "", a.relayObserverConfig)
	a.bind("POST /relay-observer/{id}/latency", "relay-observer", "", a.recordRelayLatency)
	a.bind("GET /v1/relay-latency", "device", "", a.deviceRelayLatency)
}

// Legacy Agents retain their byte-identical configuration until a desktop using the
// exit advertises support. A capability follows its device when an assignment moves.
func (a *api) enableExitLatency(req *apiRequest) (response, error) {
	err := a.store.write(req.Context(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(req.Context(), "UPDATE devices SET route_latency=true WHERE token_hash=$1 AND revoked_at IS NULL AND NOT route_latency", req.Device.TokenHash)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return bumpVersion(req.Context(), tx)
	})
	return noContent, err
}

func observerToken(r relaySettings) string {
	return userSecretKey(r.MappingSecret, "relay-observer-report", strconv.FormatInt(r.LineID, 10))
}

func (a *api) authorizeRelayObserver(req *apiRequest) error {
	id, err := strconv.ParseInt(req.PathValue("id"), 10, 64)
	if err != nil || id < 1 || req.Token == "" {
		return failure(401, "unauthorized")
	}
	var r relaySettings
	err = a.store.pool.QueryRow(req.Context(), "SELECT host,line_id,mapping_secret FROM host_relay WHERE line_id=$1", id).
		Scan(&r.Host, &r.LineID, &r.MappingSecret)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !equalSecret(req.Token, observerToken(r))) {
		return failure(401, "unauthorized")
	}
	req.Agent = r.Host
	return err
}

func (a *api) provisionRelayObserver(req *apiRequest) (response, error) {
	r, found, err := adminRelayLine(req, a.store.pool, req.PathValue("name"))
	if err != nil {
		return response{}, err
	}
	if !found {
		return response{}, failure(404, "relay line not found")
	}
	return ok(object{"line_id": r.LineID, "observer_token": observerToken(r)}, nil)
}

func (a *api) relayObserverConfig(req *apiRequest) (response, error) {
	id, _ := strconv.ParseInt(req.PathValue("id"), 10, 64)
	r, found, err := getRelayLine(req.Context(), a.store.pool, req.Agent, id)
	if err != nil || !found || !r.Enabled {
		return noContent, err
	}
	return ok(relayProbeConfiguration(r), nil)
}

func relayProbeConfiguration(r relaySettings) object {
	proxy := r.ProxyName + "-probe"
	return object{"line_id": r.LineID, "revision": r.Revision,
		"server_addr": r.ServerAddr, "server_port": r.ServerPort, "tls_server_name": r.TLSServerName,
		"ca_pem": r.CAPEM, "auth_token": r.AuthToken, "probe_proxy_name": proxy,
		"probe_secret_key": userSecretKey(r.MappingSecret, proxy, "relay-probe")}
}

type linkReading struct {
	Revision   int64    `json:"revision"`
	State      string   `json:"state"`
	RTT        *float64 `db:"rtt_ms" json:"rtt_ms"`
	MeasuredAt float64  `json:"measured_at"`
}

const relayLatencyFreshFor = 60

func (sample *linkReading) expire(now float64) float64 {
	age := math.Max(0, now-sample.MeasuredAt)
	if age >= relayLatencyFreshFor {
		sample.State, sample.RTT = "stale", nil
	}
	return age
}

func validateLinkReading(sample linkReading, now float64) error {
	if sample.Revision < 1 || sample.MeasuredAt < now-relayLatencyFreshFor || sample.MeasuredAt > now+5 {
		return failure(400, "invalid measurement revision or time")
	}
	switch sample.State {
	case "ok":
		if sample.RTT == nil || math.IsNaN(*sample.RTT) || *sample.RTT <= 0 || *sample.RTT > 5000 {
			return failure(400, "invalid round-trip time")
		}
	case "timeout", "unavailable":
		if sample.RTT != nil {
			return failure(400, "missing measurements must have a null round-trip time")
		}
	default:
		return failure(400, "unknown measurement state")
	}
	return nil
}

func (a *api) recordRelayLatency(req *apiRequest) (response, error) {
	var sample linkReading
	if err := req.decode(&sample, "revision", "state", "measured_at"); err != nil {
		return response{}, err
	}
	if err := validateLinkReading(sample, a.store.now()); err != nil {
		return response{}, err
	}
	var stored bool
	err := a.store.pool.QueryRow(req.Context(), `WITH sample AS (INSERT INTO relay_latency(line_id,revision,state,rtt_ms,measured_at)
		SELECT line_id,revision,$3,$4,$5 FROM host_relay WHERE host=$1 AND revision=$2 AND enabled AND line_id::text=$6
		ON CONFLICT(line_id) DO UPDATE SET revision=excluded.revision,state=excluded.state,rtt_ms=excluded.rtt_ms,measured_at=excluded.measured_at
		WHERE relay_latency.revision < excluded.revision OR (relay_latency.revision=excluded.revision AND relay_latency.measured_at <= excluded.measured_at)
		RETURNING line_id,revision),
		verified AS (UPDATE relay_installations i SET verified_revision=sample.revision FROM sample
			WHERE i.line_id=sample.line_id AND NOT i.revoked AND $3='ok' AND i.verified_revision<sample.revision)
		SELECT EXISTS(SELECT 1 FROM sample)`,
		req.Agent, sample.Revision, sample.State, sample.RTT, sample.MeasuredAt, req.PathValue("id")).Scan(&stored)
	if err != nil {
		return response{}, err
	}
	if !stored {
		return response{}, failure(409, "line revision or measurement was superseded")
	}
	return noContent, nil
}

func (a *api) deviceRelayLatency(req *apiRequest) (response, error) {
	if req.URL.Query().Get("route") == "chain" {
		return a.deviceChainLatency(req)
	}
	id, err := relayQueryID(req, "route_id")
	if err != nil {
		return response{}, err
	}
	ctx := req.Context()
	var line relaySettings
	var sample linkReading
	err = a.store.snapshot(ctx, func(tx pgx.Tx) error {
		assignment, err := deviceRelayAssignment(req, tx)
		if err != nil || assignment.Host == nil || assignment.Port == nil {
			return err
		}
		var found bool
		line, found, err = findDeviceRelay(ctx, tx, *assignment.Host, false, id)
		if err != nil || !found || !line.Enabled {
			return err
		}
		return tx.QueryRow(ctx, `SELECT revision,state,rtt_ms,measured_at FROM relay_latency
			WHERE line_id=$1 AND revision=$2`, line.LineID, line.Revision).
			Scan(&sample.Revision, &sample.State, &sample.RTT, &sample.MeasuredAt)
	})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && sample.Revision == 0) {
		return noContent, nil
	}
	if err != nil {
		return response{}, err
	}
	age := sample.expire(a.store.now())
	return ok(object{"line_id": line.LineID, "revision": sample.Revision, "state": sample.State,
		"rtt_ms": sample.RTT, "measured_at": sample.MeasuredAt, "age_ms": int64(age * 1000)}, nil)
}
