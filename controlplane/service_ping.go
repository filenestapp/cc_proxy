package main

import (
	"context"
	"math"
	"slices"

	"github.com/jackc/pgx/v5"
)

const servicePingFreshFor = 120

var servicePingTargets = []string{"claude.ai", "gemini.google.com", "chatgpt.com", "grok.com"}

const servicePingTableSQL = `CREATE TABLE IF NOT EXISTS service_pings (
	egress_ip inet NOT NULL REFERENCES egress_ips(ip) ON DELETE CASCADE,
	host text COLLATE "C" NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
	target text NOT NULL,
	latency_ms double precision,
	measured_at double precision NOT NULL,
	PRIMARY KEY (egress_ip, host, target)
)`

type servicePingReport struct {
	Subject    string   `json:"subject"`
	Target     string   `json:"target"`
	LatencyMS  *float64 `json:"latency_ms"`
	MeasuredAt float64  `json:"measured_at"`
}

func recordServicePings(ctx context.Context, tx pgx.Tx, host string, own map[string]bool, now float64, reports []servicePingReport) error {
	batch := new(pgx.Batch)
	for _, report := range reports {
		if !own[report.Subject] || !slices.Contains(servicePingTargets, report.Target) ||
			report.MeasuredAt <= now-servicePingFreshFor || report.MeasuredAt > now+5 {
			continue
		}
		if ms := report.LatencyMS; ms != nil && (math.IsNaN(*ms) || *ms <= 0 || *ms > 5000) {
			continue
		}
		batch.Queue(`INSERT INTO service_pings(egress_ip,host,target,latency_ms,measured_at)
			VALUES ($1::text::inet,$2,$3,$4,$5)
			ON CONFLICT (egress_ip,host,target) DO UPDATE
			SET latency_ms=excluded.latency_ms, measured_at=excluded.measured_at
			WHERE service_pings.measured_at <= excluded.measured_at`,
			report.Subject, host, report.Target, report.LatencyMS, report.MeasuredAt)
	}
	if batch.Len() == 0 {
		return nil
	}
	return tx.SendBatch(ctx, batch).Close()
}

type servicePingSample struct {
	Target     string   `json:"target"`
	LatencyMS  *float64 `json:"latency_ms"`
	ValidForMS int64    `json:"valid_for_ms"`
}

func (a *api) deviceServicePings(req *apiRequest) (response, error) {
	ctx, now := req.Context(), a.store.now()
	var user userSummary
	var readings []servicePingSample
	err := a.store.snapshot(ctx, func(tx pgx.Tx) error {
		var err error
		user, err = userInfo(ctx, tx, req.Device.User)
		if err != nil || user.Entry == nil || user.EgressIP == nil {
			return err
		}
		readings, err = rowsOf[servicePingSample](ctx, tx, `SELECT target, latency_ms,
			(LEAST($4::float8, measured_at+$4-$3)*1000)::bigint AS valid_for_ms
			FROM service_pings WHERE host=$1 AND egress_ip=$2::text::inet AND measured_at>$3-$4
			ORDER BY target`, user.Host, *user.EgressIP, now, float64(servicePingFreshFor))
		return err
	})
	if err != nil || user.Entry == nil || user.EgressIP == nil {
		return noContent, err
	}
	return ok(object{"host": user.Host, "entry": user.Entry, "egress_ip": user.EgressIP, "readings": orEmpty(readings)}, nil)
}
