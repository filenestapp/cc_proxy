package main

import (
	"context"
	"errors"
	"math"
	"regexp"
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

type systemTimeZoneSample struct {
	Name       string `json:"name"`
	ValidForMS int64  `json:"valid_for_ms"`
}

var systemTimeZonePattern = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)

func acceptedSystemTimeZone(zone string) string {
	if len(zone) > 96 || zone == "Etc/Unknown" || zone == "Local" || !systemTimeZonePattern.MatchString(zone) {
		return ""
	}
	return zone
}

func (a *api) deviceServicePings(req *apiRequest) (response, error) {
	ctx, now := req.Context(), a.store.now()
	var user userSummary
	var readings []servicePingSample
	var exitTimeZone *systemTimeZoneSample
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
		if err != nil {
			return err
		}
		zone, err := rowOf[systemTimeZoneSample](ctx, tx, `SELECT system_time_zone AS name,
			(LEAST($3::float8, last_seen+$3-$2)*1000)::bigint AS valid_for_ms
			FROM agents WHERE name=$1 AND system_time_zone IS NOT NULL AND last_seen>$2-$3`,
			user.Host, now, float64(servicePingFreshFor))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			exitTimeZone = &zone
		}
		return err
	})
	if err != nil || user.Entry == nil || user.EgressIP == nil {
		return noContent, err
	}
	return ok(object{"host": user.Host, "entry": user.Entry, "egress_ip": user.EgressIP,
		"readings": orEmpty(readings), "exit_time_zone": exitTimeZone}, nil)
}
