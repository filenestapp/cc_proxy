package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type topologyRoutes struct {
	P2P      *topologyP2P        `json:"p2p,omitempty"`
	Relay    *topologyRelay      `json:"relay,omitempty"`
	Chain    object              `json:"chain,omitempty"`
	Lines    []topologyLine      `json:"lines,omitempty"`
	Prepared []topologyRelayNode `json:"prepared,omitempty"`
}

type topologyLine struct {
	Relay *topologyRelay `json:"relay"`
	Chain object         `json:"chain,omitempty"`
}

type topologyP2P struct {
	Host       string `json:"-"`
	ServerAddr string `db:"server_addr" json:"server_addr"`
	ServerPort int    `db:"server_port" json:"server_port"`
	RouteName  string `db:"route_name" json:"display_name,omitempty"`
}

type topologyRelay struct {
	LineID         int64        `json:"line_id"`
	InstallationID int64        `json:"installation_id,omitempty"`
	Revision       int64        `json:"revision"`
	Name           string       `json:"name"`
	DisplayName    string       `json:"display_name,omitempty"`
	Region         string       `json:"region"`
	ServerAddr     string       `json:"server_addr"`
	ServerPort     int          `json:"server_port"`
	Enabled        bool         `json:"enabled"`
	State          string       `json:"state"`
	Latency        *linkReading `json:"latency,omitempty"`
}

type topologyRelayNode struct {
	InstallationID int64  `json:"installation_id"`
	Name           string `json:"name"`
	Region         string `json:"region"`
	Address        string `json:"address"`
	Port           int    `json:"port"`
	State          string `json:"state"`
}

func topologyTransportRoutes(ctx context.Context, db database, now float64) (map[string]*topologyRoutes, error) {
	out := make(map[string]*topologyRoutes)
	chainedNodes := make(map[int64]bool)
	lines := make(map[int64]*topologyRelay)
	hostRoutes := func(host string) *topologyRoutes {
		if out[host] == nil {
			out[host] = &topologyRoutes{}
		}
		return out[host]
	}
	// A host can have XTCP settings before its client entry is switched to a local visitor.
	direct, err := rowsOf[topologyP2P](ctx, db, `SELECT x.host, x.server_addr, x.server_port, x.route_name
		FROM host_xtcp x JOIN hosts h ON h.name = x.host WHERE h.public_host = $1`, xtcpVisitorBindAddr)
	if err != nil {
		return nil, err
	}
	for _, p2p := range direct {
		hostRoutes(p2p.Host).P2P = &p2p
	}

	relays, err := rowsOf[relaySettings](ctx, db, `SELECT host, line_id, revision, name, route_name, region, server_addr, server_port, enabled FROM host_relay ORDER BY line_id`)
	if err != nil {
		return nil, err
	}
	for _, r := range relays {
		_, state, err := relayReadiness(ctx, db, r, now)
		if err != nil {
			return nil, err
		}
		view := &topologyRelay{LineID: r.LineID, Revision: r.Revision, Name: r.Name, DisplayName: r.RouteName, Region: r.Region, ServerAddr: r.ServerAddr,
			ServerPort: r.ServerPort, Enabled: r.Enabled, State: state}
		if r.Enabled && state == "ready" {
			var sample linkReading
			err = db.QueryRow(ctx, `SELECT revision, state, rtt_ms, measured_at FROM relay_latency WHERE line_id = $1 AND revision = $2`,
				r.LineID, r.Revision).Scan(&sample.Revision, &sample.State, &sample.RTT, &sample.MeasuredAt)
			if err == nil {
				sample.expire(now)
				view.Latency = &sample
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
		}
		routes := hostRoutes(r.Host)
		line := topologyLine{Relay: view}
		chain, err := getRelayChain(ctx, db, r.LineID)
		if err == nil {
			line.Chain = chain.operatorView(r, state, now)
			for _, id := range chain.ids() {
				chainedNodes[id] = true
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if routes.Relay == nil {
			routes.Relay = view
			if r.Enabled {
				routes.Chain = line.Chain
			}
		}
		routes.Lines = append(routes.Lines, line)
		lines[r.LineID] = view
	}

	nodes, err := rowsOf[relayInstallation](ctx, db, `SELECT id,host,name,region,address,port,expires_at,node_hash,last_seen,line_id
		FROM relay_installations WHERE NOT revoked AND (node_hash IS NOT NULL OR expires_at > $1) ORDER BY id DESC`, now)
	if err != nil {
		return nil, err
	}
	for _, i := range nodes {
		routes := hostRoutes(i.Host)
		if i.LineID != nil {
			if line := lines[*i.LineID]; line != nil {
				line.InstallationID = i.ID
			}
			continue
		}
		if chainedNodes[i.ID] {
			continue
		}
		routes.Prepared = append(routes.Prepared, topologyRelayNode{
			InstallationID: i.ID, Name: i.Name, Region: i.Region, Address: i.Address, Port: i.Port, State: i.state(now),
		})
	}
	return out, nil
}
