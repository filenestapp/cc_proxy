package main

// Relay transport for an exit host. The exit Agent registers STCP proxies with
// the configured relay ingress. A device receives only its own visitor mapping.
// The normal client configuration stays unchanged; capable clients repoint it to
// their local visitor after the user selects this route.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

const relayBindAddr = "127.0.0.1"
const relayReportFreshFor = 90.0

var relaySQL = []string{
	`ALTER TABLE devices ADD COLUMN IF NOT EXISTS route_latency boolean NOT NULL DEFAULT false`,
	`CREATE SEQUENCE IF NOT EXISTS relay_line_id_seq`,
	`CREATE TABLE IF NOT EXISTS host_relay (
		host text COLLATE "C" NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
		line_id bigint NOT NULL UNIQUE DEFAULT nextval('relay_line_id_seq'),
		revision bigint NOT NULL DEFAULT 1,
		name text NOT NULL,
		region text NOT NULL DEFAULT '',
		server_addr text NOT NULL,
		server_port integer NOT NULL CHECK (server_port BETWEEN 1 AND 65535),
		tls_server_name text NOT NULL,
		ca_pem text NOT NULL,
		auth_token text NOT NULL,
		proxy_name text NOT NULL UNIQUE,
		mapping_secret text NOT NULL,
		enabled boolean NOT NULL DEFAULT true,
		updated_at double precision NOT NULL
	)`,
	`ALTER TABLE host_relay ADD COLUMN IF NOT EXISTS route_name text NOT NULL DEFAULT ''`,
	relayLatencyTableSQL,
	relayInstallSQL,
	`ALTER TABLE relay_installations ADD COLUMN IF NOT EXISTS chain_capable boolean NOT NULL DEFAULT false`,
	`ALTER TABLE relay_installations ADD COLUMN IF NOT EXISTS chain_probe boolean NOT NULL DEFAULT false`,
	relayChainSQL,
	`ALTER TABLE relay_chains ADD COLUMN IF NOT EXISTS route_name text NOT NULL DEFAULT ''`,
	`CREATE TABLE IF NOT EXISTS host_relay_agent (
		host text COLLATE "C" NOT NULL,
		line_id bigint PRIMARY KEY REFERENCES host_relay(line_id) ON DELETE CASCADE,
		revision bigint NOT NULL,
		reported_at double precision NOT NULL,
		state text NOT NULL DEFAULT '',
		detail text NOT NULL DEFAULT '',
		registered jsonb NOT NULL DEFAULT '[]'
	)`,
	`DO $$ BEGIN
		IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='host_relay'::regclass AND conname='host_relay_pkey'
			AND pg_get_constraintdef(oid)='PRIMARY KEY (host)') THEN
			ALTER TABLE host_relay_agent DROP CONSTRAINT host_relay_agent_host_fkey;
			ALTER TABLE host_relay_agent DROP CONSTRAINT host_relay_agent_pkey;
			ALTER TABLE host_relay_agent ADD PRIMARY KEY(line_id);
			ALTER TABLE host_relay_agent ADD FOREIGN KEY(line_id) REFERENCES host_relay(line_id) ON DELETE CASCADE;
			ALTER TABLE host_relay DROP CONSTRAINT host_relay_pkey;
		END IF;
	END $$`,
	`CREATE INDEX IF NOT EXISTS host_relay_host_line_idx ON host_relay(host,line_id)`,
	// A prior registration must not authorize a reused user port after reassignment.
	`CREATE OR REPLACE FUNCTION refresh_relay_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF TG_OP = 'INSERT' THEN UPDATE host_relay SET revision=revision+1 WHERE host=NEW.host;
			ELSIF TG_OP = 'DELETE' THEN UPDATE host_relay SET revision=revision+1 WHERE host=OLD.host;
			ELSIF (OLD.name,OLD.host,OLD.port,OLD.egress_ip) IS DISTINCT FROM (NEW.name,NEW.host,NEW.port,NEW.egress_ip) THEN
				UPDATE host_relay SET revision=revision+1 WHERE host IN (OLD.host,NEW.host);
			END IF;
			RETURN NULL;
		END $$`,
	`CREATE OR REPLACE TRIGGER relay_assignment_changed AFTER INSERT OR DELETE OR UPDATE OF name,host,port,egress_ip ON users
		FOR EACH ROW EXECUTE FUNCTION refresh_relay_assignment()`,
}

func ensureRelayTables(ctx context.Context, tx pgx.Tx) error {
	for _, query := range relaySQL {
		if _, err := tx.Exec(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

type relaySettings struct {
	Host          string  `db:"host"`
	LineID        int64   `db:"line_id"`
	Revision      int64   `db:"revision"`
	Name          string  `db:"name"`
	RouteName     string  `db:"route_name" json:"-"`
	Region        string  `db:"region"`
	ServerAddr    string  `db:"server_addr"`
	ServerPort    int     `db:"server_port"`
	TLSServerName string  `db:"tls_server_name"`
	CAPEM         string  `db:"ca_pem"`
	AuthToken     string  `db:"auth_token"`
	ProxyName     string  `db:"proxy_name"`
	MappingSecret string  `db:"mapping_secret"`
	Enabled       bool    `db:"enabled"`
	UpdatedAt     float64 `db:"updated_at"`
}

const relayColumns = `host, line_id, revision, name, route_name, region, server_addr, server_port,
		tls_server_name, ca_pem, auth_token, proxy_name, mapping_secret, enabled, updated_at
		FROM host_relay`

// Older agents and clients continue to use the first configured line.
func getRelay(ctx context.Context, db database, host string) (relaySettings, bool, error) {
	return readRelay(ctx, db, " WHERE host=$1 ORDER BY line_id LIMIT 1", host)
}

func getRelayLine(ctx context.Context, db database, host string, id int64) (relaySettings, bool, error) {
	return readRelay(ctx, db, " WHERE host=$1 AND line_id=$2", host, id)
}

func readRelay(ctx context.Context, db database, condition string, args ...any) (relaySettings, bool, error) {
	r, err := rowOf[relaySettings](ctx, db, "SELECT "+relayColumns+condition, args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

type relayRequest struct {
	Name          *string  `json:"name"`
	Region        *string  `json:"region"`
	ServerAddr    *string  `json:"server_addr"`
	ServerPort    *integer `json:"server_port"`
	TLSServerName *string  `json:"tls_server_name"`
	CAPEM         *string  `json:"ca_pem"`
	AuthToken     *string  `json:"auth_token"`
	ProxyName     *string  `json:"proxy_name"`
	Enabled       *bool    `json:"enabled"`
}

func (s *store) putRelay(ctx context.Context, hostName string, req relayRequest) error {
	return s.putRelayLine(ctx, hostName, 0, req)
}

func (s *store) putRelayLine(ctx context.Context, hostName string, id int64, req relayRequest) error {
	return s.mutate(ctx, func(tx pgx.Tx) error {
		_, err := getHost(ctx, tx, hostName)
		if err != nil {
			return err
		}
		var r relaySettings
		var exists bool
		if id == 0 {
			r, exists, err = getRelay(ctx, tx, hostName)
		} else {
			r, exists, err = getRelayLine(ctx, tx, hostName, id)
		}
		if err != nil {
			return err
		}
		if id != 0 && !exists {
			return failure(404, "relay line not found")
		}
		if exists {
			var revoked bool
			var installationID int64
			err = tx.QueryRow(ctx, "SELECT id,revoked FROM relay_installations WHERE line_id=$1", r.LineID).Scan(&installationID, &revoked)
			if err == nil {
				if req.Enabled == nil || req.ServerAddr != nil || req.ServerPort != nil || req.TLSServerName != nil ||
					req.CAPEM != nil || req.AuthToken != nil || req.ProxyName != nil || req.Name != nil || req.Region != nil {
					return failure(409, "change a managed relay through its installation")
				}
				if revoked && *req.Enabled {
					return failure(409, "the managed relay installation was revoked")
				}
				if *req.Enabled {
					if err := requireRelayNotForwarding(ctx, tx, installationID); err != nil {
						return err
					}
				}
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if !exists {
			r = relaySettings{Host: hostName, ServerPort: defaultFrpsPort, Name: hostName + " relay", ProxyName: "ccproxy-" + hostName + "-relay", Enabled: true, MappingSecret: newXTCPSecret()}
		}
		set := func(dst *string, src *string) {
			if src != nil {
				*dst = strings.TrimSpace(*src)
			}
		}
		set(&r.Name, req.Name)
		set(&r.Region, req.Region)
		set(&r.ServerAddr, req.ServerAddr)
		set(&r.TLSServerName, req.TLSServerName)
		set(&r.AuthToken, req.AuthToken)
		set(&r.ProxyName, req.ProxyName)
		if req.ServerPort != nil {
			r.ServerPort = int(*req.ServerPort)
		}
		if req.Enabled != nil {
			r.Enabled = *req.Enabled
		}
		if req.CAPEM != nil {
			r.CAPEM, _, err = normalizeCA(*req.CAPEM)
			if err != nil {
				return err
			}
		}
		if r.TLSServerName == "" {
			r.TLSServerName = r.ServerAddr
		}
		switch {
		case strings.TrimSpace(r.Name) == "" || len(r.Name) > 100:
			return failure(400, "name must be 1-100 characters")
		case len(r.Region) > 100:
			return failure(400, "region must be at most 100 characters")
		case !xtcpHostPattern.MatchString(r.ServerAddr):
			return failure(400, "server_addr must be the relay host name or IPv4 address")
		case r.ServerPort < 1 || r.ServerPort > 65535:
			return failure(400, "server_port must be 1-65535")
		case !xtcpHostPattern.MatchString(r.TLSServerName):
			return failure(400, "tls_server_name must be the name in the relay certificate")
		case r.CAPEM == "":
			return failure(400, "ca_pem is required: relay certificates are always verified")
		case !xtcpSecretPattern.MatchString(r.AuthToken):
			return failure(400, "auth_token is required: 16-256 characters of A-Z a-z 0-9 _ . ~ + / = -")
		case !xtcpNamePattern.MatchString(r.ProxyName) || len(r.ProxyName) > 58:
			return failure(400, "proxy_name must be 1-58 characters of A-Z a-z 0-9 _ . -")
		}
		var conflict bool
		err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM host_relay WHERE line_id<>$1 AND proxy_name=$2)", r.LineID, r.ProxyName).Scan(&conflict)
		if err != nil {
			return err
		}
		if conflict {
			return failure(409, "proxy_name is already in use by another exit")
		}

		if exists {
			_, err = tx.Exec(ctx, `UPDATE host_relay SET revision = revision + 1, name=$2, region=$3, server_addr=$4, server_port=$5,
				tls_server_name=$6, ca_pem=$7, auth_token=$8, proxy_name=$9, enabled=$10, updated_at=$11 WHERE line_id=$1`,
				r.LineID, r.Name, r.Region, r.ServerAddr, r.ServerPort, r.TLSServerName, r.CAPEM, r.AuthToken, r.ProxyName, r.Enabled, s.now())
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO host_relay(host,name,region,server_addr,server_port,tls_server_name,ca_pem,auth_token,proxy_name,mapping_secret,enabled,updated_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, hostName, r.Name, r.Region, r.ServerAddr, r.ServerPort, r.TLSServerName, r.CAPEM, r.AuthToken, r.ProxyName, r.MappingSecret, r.Enabled, s.now())
		}
		return err
	})
}

func (s *store) disableRelay(ctx context.Context, hostName string, lineID, revision int64, chainID *int64) error {
	return s.mutate(ctx, func(tx pgx.Tx) error {
		if chainID != nil {
			_, _, err := relayChainForUpdate(ctx, tx, hostName, relayChainVersion{lineID, revision, *chainID})
			if err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE host_relay SET enabled=false, revision=revision+1, updated_at=$2
			WHERE host=$1 AND (($3::bigint=0 AND line_id=(SELECT min(line_id) FROM host_relay WHERE host=$1))
				OR (line_id=$3 AND revision=$4))`,
			hostName, s.now(), lineID, revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			if lineID != 0 {
				return failure(409, "the current relay changed; refresh and try again")
			}
			return missing(pgx.ErrNoRows, "relay for host "+hostName)
		}
		return nil
	})
}

type relayMapping struct {
	User      string `json:"user"`
	Port      int    `json:"local_port"`
	ProxyName string `json:"proxy_name"`
	SecretKey string `json:"secret_key"`
}

func relayMappings(ctx context.Context, db database, r relaySettings) ([]relayMapping, error) {
	users, err := rowsOf[struct {
		Name string
		Port int
	}](ctx, db, "SELECT name, port FROM users WHERE host=$1 ORDER BY port", r.Host)
	if err != nil {
		return nil, err
	}
	out := make([]relayMapping, 0, len(users))
	for _, user := range users {
		name := userProxyName(r.ProxyName, user.Port)
		out = append(out, relayMapping{User: user.Name, Port: user.Port, ProxyName: name, SecretKey: userSecretKey(r.MappingSecret, name, user.Name)})
	}
	return out, nil
}

func relayFingerprint(r relaySettings, mappings []relayMapping) string {
	b, _ := json.Marshal(struct {
		R relaySettings
		M []relayMapping
	}{r, mappings})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func relayView(r relaySettings) object {
	return object{"transport": "relay", "line_id": r.LineID, "revision": r.Revision, "name": r.Name, "display_name": r.RouteName, "region": r.Region, "server_addr": r.ServerAddr, "server_port": r.ServerPort, "tls_server_name": r.TLSServerName, "proxy_name": r.ProxyName, "enabled": r.Enabled, "has_auth_token": r.AuthToken != ""}
}

func (a *api) relayRoutes() {
	a.bind("GET /admin/hosts/{name}/relay", "admin", "", a.relayGet)
	a.bind("PUT /admin/hosts/{name}/relay", "admin", "relay_update", a.relayPut)
	a.bind("DELETE /admin/hosts/{name}/relay", "admin", "relay_disable", a.relayDelete)
	a.bind("PUT /admin/hosts/{name}/relay-paths/{id}", "admin", "relay_path_rename", a.relayPathRename)
	a.bind("GET /agent/relay", "agent", "", a.agentRelay)
	a.bind("GET /agent/relay-extra", "agent", "", a.agentRelayExtra)
	a.bind("POST /agent/relay/report", "agent", "", a.agentRelayReport)
	a.bind("GET /v1/relay-route", "device", "", a.deviceRelayRoute)
	a.bind("GET /v1/relay-paths", "device", "", a.deviceRelayPaths)
	a.relayLatencyRoutes()
	a.relayInstallationRoutes()
	a.relayChainRoutes()
}

func (a *api) relayGet(req *apiRequest) (response, error) {
	name := req.PathValue("name")
	if _, err := getHost(req.Context(), a.store.pool, name); err != nil {
		return response{}, err
	}
	r, found, err := adminRelayLine(req, a.store.pool, name)
	if err != nil {
		return response{}, err
	}
	if !found {
		return ok(object{"transport": "none"}, nil)
	}
	view := relayView(r)
	managed, state, err := relayReadiness(req.Context(), a.store.pool, r, a.store.now())
	if err != nil {
		return response{}, err
	}
	view["managed"], view["state"] = managed, state
	return ok(view, nil)
}

func relayReadiness(ctx context.Context, db database, r relaySettings, now float64) (bool, string, error) {
	state := "pending"
	if !r.Enabled {
		return relayInstallationStatus(ctx, db, r, now, state)
	}
	var reported string
	err := db.QueryRow(ctx, `SELECT state FROM host_relay_agent WHERE host = $1
		AND line_id = $2 AND revision = $3 AND reported_at >= $4`, r.Host, r.LineID, r.Revision, now-relayReportFreshFor).Scan(&reported)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, "", err
	}
	if err == nil {
		state = reported
	}
	return relayInstallationStatus(ctx, db, r, now, state)
}

func (a *api) relayPut(req *apiRequest) (response, error) {
	var body relayRequest
	if err := req.decode(&body); err != nil {
		return response{}, err
	}
	name := req.PathValue("name")
	id, err := relayQueryID(req, "line_id")
	if err != nil {
		return response{}, err
	}
	if err := a.store.putRelayLine(req.Context(), name, id, body); err != nil {
		return response{}, err
	}
	r, _, err := adminRelayLine(req, a.store.pool, name)
	return ok(relayView(r), err)
}
func (a *api) relayDelete(req *apiRequest) (response, error) {
	var lineID, revision int64
	var chainID *int64
	query := req.URL.Query()
	if query.Has("current_line_id") || query.Has("current_revision") {
		var lineErr, revisionErr error
		lineID, lineErr = strconv.ParseInt(query.Get("current_line_id"), 10, 64)
		revision, revisionErr = strconv.ParseInt(query.Get("current_revision"), 10, 64)
		if lineErr != nil || revisionErr != nil || lineID < 1 || revision < 1 {
			return response{}, failure(400, "current relay line and revision must be positive")
		}
	}
	if query.Has("current_chain_id") {
		value, err := strconv.ParseInt(query.Get("current_chain_id"), 10, 64)
		if err != nil || value < 0 || lineID == 0 {
			return response{}, failure(400, "invalid relay chain revision")
		}
		chainID = &value
	}
	name := req.PathValue("name")
	return ok(object{"host": name, "transport": "relay", "enabled": false},
		a.store.disableRelay(req.Context(), name, lineID, revision, chainID))
}

type relayDesired struct {
	LineID         int64          `json:"line_id"`
	Revision       int64          `json:"revision"`
	ServerAddr     string         `json:"server_addr"`
	ServerPort     int            `json:"server_port"`
	TLSServerName  string         `json:"tls_server_name"`
	CAPEM          string         `json:"ca_pem"`
	AuthToken      string         `json:"auth_token"`
	ProbeProxyName string         `json:"probe_proxy_name"`
	ProbeSecretKey string         `json:"probe_secret_key"`
	Mappings       []relayMapping `json:"mappings"`
}

func (a *api) agentRelay(req *apiRequest) (response, error) {
	r, found, err := getRelay(req.Context(), a.store.pool, req.Agent)
	if err != nil || !found || !r.Enabled {
		return noContent, err
	}
	m, err := relayMappings(req.Context(), a.store.pool, r)
	if err != nil {
		return response{}, err
	}
	body, err := json.Marshal(desiredRelay(r, m))
	if err != nil {
		return response{}, err
	}
	return configResponse(req, renderedConfig{Body: body, ETag: "relay-" + strconv.FormatInt(r.LineID, 10) + "-" + strconv.FormatInt(r.Revision, 10) + "-" + relayFingerprint(r, m)[:16]}), nil
}

func desiredRelay(r relaySettings, mappings []relayMapping) relayDesired {
	probe := r.ProxyName + "-probe"
	return relayDesired{r.LineID, r.Revision, r.ServerAddr, r.ServerPort, r.TLSServerName, r.CAPEM, r.AuthToken,
		probe, userSecretKey(r.MappingSecret, probe, "relay-probe"), mappings}
}

func (a *api) agentRelayExtra(req *apiRequest) (response, error) {
	ctx := req.Context()
	desired := make([]relayDesired, 0)
	err := a.store.snapshot(ctx, func(tx pgx.Tx) error {
		lines, err := rowsOf[relaySettings](ctx, tx, "SELECT "+relayColumns+
			" WHERE host=$1 AND enabled AND line_id<>(SELECT min(line_id) FROM host_relay WHERE host=$1) ORDER BY line_id", req.Agent)
		if err != nil {
			return err
		}
		for _, line := range lines {
			mappings, err := relayMappings(ctx, tx, line)
			if err != nil {
				return err
			}
			desired = append(desired, desiredRelay(line, mappings))
		}
		return nil
	})
	return ok(desired, err)
}

type relayReport struct {
	LineID     int64    `json:"line_id"`
	Revision   int64    `json:"revision"`
	State      string   `json:"state"`
	Detail     string   `json:"detail"`
	Registered []string `json:"registered"`
}

func recordRelayReport(ctx context.Context, tx pgx.Tx, host string, now float64, rep relayReport) error {
	if rep.State != "" && rep.State != "ready" && rep.State != "pending" && rep.State != "failed" {
		return failure(400, "relay.state must be ready, pending or failed")
	}
	if len(rep.Registered) > 4096 {
		return failure(400, "relay.registered has too many proxies")
	}
	r, found, err := getRelayLine(ctx, tx, host, rep.LineID)
	if err != nil {
		return err
	}
	if !found {
		_, configured, err := getRelay(ctx, tx, host)
		if err != nil || !configured {
			return err
		}
	}
	if !found || rep.Revision != r.Revision {
		return failure(409, "relay report does not match the current relay line")
	}
	if rep.State == "ready" {
		mappings, err := relayMappings(ctx, tx, r)
		if err != nil {
			return err
		}
		registered := make(map[string]bool, len(rep.Registered))
		for _, name := range rep.Registered {
			registered[name] = true
		}
		for _, mapping := range mappings {
			if !registered[mapping.ProxyName] {
				return failure(409, "relay report is missing registered proxy %s", mapping.ProxyName)
			}
		}
	}
	registered, _ := json.Marshal(rep.Registered)
	_, err = tx.Exec(ctx, `INSERT INTO host_relay_agent(host,line_id,revision,reported_at,state,detail,registered) VALUES($1,$2,$3,$4,$5,$6,$7)
	ON CONFLICT(line_id) DO UPDATE SET revision=excluded.revision,reported_at=excluded.reported_at,state=excluded.state,detail=excluded.detail,registered=excluded.registered`, host, rep.LineID, rep.Revision, now, rep.State, truncate(redactXTCPError(rep.Detail), 500), registered)
	return err
}
func (a *api) agentRelayReport(req *apiRequest) (response, error) {
	var report relayReport
	if err := req.decode(&report); err != nil {
		return response{}, err
	}
	err := a.store.write(req.Context(), func(tx pgx.Tx) error { return recordRelayReport(req.Context(), tx, req.Agent, a.store.now(), report) })
	return ok(object{"recorded": err == nil}, err)
}

type deviceRelay struct {
	LineID        int64              `json:"id"`
	Revision      int64              `json:"revision"`
	Name          string             `json:"name"`
	Region        string             `json:"region,omitempty"`
	ServerAddr    string             `json:"server_addr"`
	ServerPort    int                `json:"server_port"`
	TLSServerName string             `json:"tls_server_name"`
	CAPEM         string             `json:"ca_pem"`
	AuthToken     string             `json:"auth_token"`
	ProxyName     string             `json:"proxy_name"`
	SecretKey     string             `json:"secret_key"`
	BindAddr      string             `json:"bind_addr"`
	BindPort      int                `json:"bind_port"`
	ExitState     string             `json:"exit_state"`
	Hops          []relayHop         `json:"hops,omitempty"`
	IngressProbe  *relayIngressProbe `json:"ingress_probe,omitempty"`
}

func (a *api) deviceRelayRoute(req *apiRequest) (response, error) {
	summary := req.URL.Query().Get("view") == "summary"
	chained := req.URL.Query().Get("route") == "chain"
	id, err := relayQueryID(req, "route_id")
	if err != nil {
		return response{}, err
	}
	ctx, now := req.Context(), a.store.now()
	var out *deviceRelay
	var view *relayPath
	err = a.store.snapshot(ctx, func(tx pgx.Tx) error {
		assignment, err := deviceRelayAssignment(req, tx)
		if err != nil {
			return err
		}
		if assignment.Host == nil || assignment.Port == nil {
			return failure(409, "no exit IP is assigned to %s yet; ask the admin", req.Device.User)
		}
		r, found, err := findDeviceRelay(ctx, tx, *assignment.Host, chained, id)
		if err != nil || !found || !r.Enabled {
			return err
		}
		_, state, err := relayReadiness(ctx, tx, r, now)
		if err != nil {
			return err
		}
		entry := singleRelayPath(r, state)
		addr, port := r.ServerAddr, r.ServerPort
		var ingressProbe *relayIngressProbe
		if chained {
			chain, err := getRelayChain(ctx, tx, r.LineID)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			entry = chain.relayPath(r, state, now)
			head := chain.Forwards[0]
			addr, port = head.Address, head.Port
			if head.ChainProbe {
				ingressProbe = &relayIngressProbe{ServerName: head.Address, CA: head.CAPEM}
			}
		}
		if !summary && entry.ExitState != "ready" {
			return failure(409, "relay route is %s; wait for the exit Agent to confirm it", entry.ExitState)
		}
		mappings, err := relayMappings(ctx, tx, r)
		if err != nil {
			return err
		}
		for _, m := range mappings {
			if m.User == req.Device.User && m.Port == *assignment.Port {
				view = &entry
				out = &deviceRelay{LineID: entry.ID, Revision: entry.Revision, Name: entry.Name, Region: entry.Region, ServerAddr: addr, ServerPort: port,
					TLSServerName: r.TLSServerName, CAPEM: r.CAPEM, AuthToken: r.AuthToken, ProxyName: m.ProxyName,
					SecretKey: m.SecretKey, BindAddr: relayBindAddr, BindPort: *assignment.Port, ExitState: entry.ExitState, Hops: entry.Hops, IngressProbe: ingressProbe}
				return nil
			}
		}
		return failure(409, "your exit IP has no relay mapping yet; ask the admin")
	})
	if err != nil || out == nil {
		return noContent, err
	}
	if summary {
		return ok(view, nil)
	}
	if req.URL.Query().Get("exit_dns") == "1" {
		out.ServerAddr, err = bootstrapAddress(ctx, out.ServerAddr)
		if err != nil {
			return response{}, err
		}
	}
	body, err := json.Marshal(out)
	if err != nil {
		return response{}, err
	}
	sum := sha256.Sum256(body)
	return configResponse(req, renderedConfig{Body: body, ETag: "relay-visitor-" + hex.EncodeToString(sum[:16])}), nil
}
