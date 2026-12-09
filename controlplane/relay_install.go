package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

const relayInstallLifetime = 1800.0

const relayInstallSQL = `CREATE TABLE IF NOT EXISTS relay_installations (
	id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	host text COLLATE "C" NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
	name text NOT NULL,
	region text NOT NULL,
	address text NOT NULL,
	port integer NOT NULL CHECK (port BETWEEN 1024 AND 65535),
	ticket_hash text,
	expires_at double precision NOT NULL,
	node_hash text,
	frps_token text NOT NULL,
	ca_pem text NOT NULL DEFAULT '',
	last_seen double precision,
	line_id bigint UNIQUE REFERENCES host_relay(line_id) ON DELETE SET NULL,
	verified_revision bigint NOT NULL DEFAULT 0,
	auto_attach boolean NOT NULL DEFAULT true,
	revoked boolean NOT NULL DEFAULT false
)`

var relayTicketPattern = regexp.MustCompile(`^ri_[A-Za-z0-9_-]{43}$`)
var relayNodePattern = regexp.MustCompile(`^rn_[A-Za-z0-9_-]{43}$`)

type relayInstallation struct {
	ID               int64
	Host             string
	Name             string
	Region           string
	Address          string
	Port             int
	TicketHash       *string
	ExpiresAt        float64
	NodeHash         *string
	FRPSToken        string
	CAPEM            string
	LastSeen         *float64
	LineID           *int64
	VerifiedRevision int64
	AutoAttach       bool
	Revoked          bool
	ChainCapable     bool `db:"chain_capable"`
	ChainProbe       bool `db:"chain_probe"`
}

const relayInstallColumns = "id,host,name,region,address,port,ticket_hash,expires_at,node_hash,frps_token,ca_pem,last_seen,line_id,verified_revision,auto_attach,revoked,chain_capable,chain_probe"

func findRelayInstallation(ctx context.Context, db database, id int64) (relayInstallation, error) {
	return rowOf[relayInstallation](ctx, db, "SELECT "+relayInstallColumns+" FROM relay_installations WHERE id=$1", id)
}

func (i relayInstallation) online(now float64) bool {
	return !i.Revoked && i.LastSeen != nil && *i.LastSeen >= now-relayReportFreshFor
}

func (i relayInstallation) state(now float64) string {
	switch {
	case i.NodeHash == nil && now >= i.ExpiresAt:
		return "expired"
	case i.online(now):
		return "online"
	case i.LastSeen != nil:
		return "offline"
	case i.NodeHash != nil:
		return "starting"
	default:
		return "waiting"
	}
}

func (i relayInstallation) view(now float64) object {
	return object{"id": i.ID, "name": i.Name, "region": i.Region, "address": i.Address, "port": i.Port,
		"expires_at": i.ExpiresAt, "line_id": i.LineID, "state": i.state(now),
		"chain_capable": i.ChainCapable, "chain_probe": i.ChainProbe}
}

func relayInstallID(r *apiRequest) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, failure(404, "relay installation not found")
	}
	return id, nil
}

func relayInstallBearer(r *apiRequest) string {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token
}

func relayInstallToken(stored *string, received string, pattern *regexp.Regexp) bool {
	return stored != nil && pattern.MatchString(received) && equalSecret(hashToken(received), *stored)
}

func (i relayInstallation) acceptsTicket(token string, now float64) bool {
	return !i.Revoked && i.NodeHash == nil && now < i.ExpiresAt && relayInstallToken(i.TicketHash, token, relayTicketPattern)
}

func relayInstallAuth(err error) error {
	if errors.Is(err, pgx.ErrNoRows) || err == nil {
		return failure(401, "relay installation credential was rejected")
	}
	return err
}

func (a *api) relayInstallationRoutes() {
	a.bind("GET /admin/hosts/{name}/relay-installations", "admin", "", a.relayInstallationList)
	a.bind("POST /admin/hosts/{name}/relay-installations", "admin", "relay_installation_create", a.relayInstallationCreate)
	a.bind("PUT /admin/hosts/{name}/relay-installations/{id}", "admin", "relay_installation_update", a.relayInstallationUpdate)
	a.bind("POST /admin/hosts/{name}/relay-installations/{id}/installation-code", "admin", "relay_installation_renew", a.relayInstallationRenew)
	a.bind("POST /admin/hosts/{name}/relay-installations/{id}/activate", "admin", "relay_installation_activate", a.relayInstallationActivate)
	a.bind("DELETE /admin/hosts/{name}/relay-installations/{id}", "admin", "relay_installation_revoke", a.relayInstallationRevoke)
	a.bind("POST /relay-installations/{id}/claim", "", "", a.relayInstallationClaim)
	a.bind("GET /relay-installations/{id}/config", "", "", a.relayInstallationConfig)
	a.bind("POST /relay-installations/{id}/ready", "", "", a.relayInstallationReady)
	a.bind("GET /install/relay-agent/{id}/{platform}", "", "", a.relayInstallationBinary)
}

func (a *api) relayInstallationList(r *apiRequest) (response, error) {
	ctx := r.Context()
	host := r.PathValue("name")
	if _, err := getHost(ctx, a.store.pool, host); err != nil {
		return response{}, err
	}
	rows, err := rowsOf[relayInstallation](ctx, a.store.pool, "SELECT "+relayInstallColumns+
		" FROM relay_installations WHERE host=$1 AND NOT revoked ORDER BY id DESC LIMIT 100", host)
	if err != nil {
		return response{}, err
	}
	out := make([]object, 0, len(rows))
	for _, i := range rows {
		out = append(out, i.view(a.store.now()))
	}
	return ok(out, nil)
}

type relayInstallSettings struct {
	Name    string  `json:"name"`
	Region  string  `json:"region"`
	Address string  `json:"address"`
	Port    integer `json:"port"`
}

func (cfg *relayInstallSettings) validate() error {
	cfg.Name, cfg.Region, cfg.Address = strings.TrimSpace(cfg.Name), strings.TrimSpace(cfg.Region), strings.ToLower(strings.TrimSpace(cfg.Address))
	switch {
	case len(cfg.Name) < 1 || len(cfg.Name) > 100 || len(cfg.Region) > 100:
		return failure(400, "relay name and region are too long or missing")
	case !xtcpHostPattern.MatchString(cfg.Address):
		return failure(400, "relay address must be a DNS name or IPv4 address")
	case cfg.Port < 1024 || cfg.Port > 65535:
		return failure(400, "managed relay port must be 1024-65535")
	}
	return nil
}

func availableRelayEndpoint(ctx context.Context, db database, address string, port int, now float64, except int64) error {
	var inUse bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM relay_installations
		WHERE address=$1 AND port=$2 AND NOT revoked AND id<>$4 AND (node_hash IS NOT NULL OR expires_at>$3))`,
		address, port, now, except).Scan(&inUse); err != nil {
		return err
	}
	if inUse {
		return failure(409, "this endpoint already has a relay installation")
	}
	return nil
}

func (a *api) relayInstallationCreate(r *apiRequest) (response, error) {
	cfg := relayInstallSettings{Port: defaultFrpsPort}
	if err := r.decode(&cfg, "name", "address"); err != nil {
		return response{}, err
	}
	if err := cfg.validate(); err != nil {
		return response{}, err
	}
	host, now, ticket := r.PathValue("name"), a.store.now(), "ri_"+randomToken(32)
	var id int64
	err := a.store.write(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		if _, err := getHost(ctx, tx, host); err != nil {
			return err
		}
		if err := availableRelayEndpoint(ctx, tx, cfg.Address, int(cfg.Port), now, 0); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO relay_installations(host,name,region,address,port,ticket_hash,expires_at,frps_token)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, host, cfg.Name, cfg.Region, cfg.Address, int(cfg.Port),
			hashToken(ticket), now+relayInstallLifetime, newXTCPSecret()).Scan(&id)
	})
	if err != nil {
		return response{}, err
	}
	return created(a.relayInstallResponse(id, ticket, now+relayInstallLifetime), nil)
}

func (a *api) relayInstallResponse(id int64, ticket string, expires float64) object {
	command := fmt.Sprintf(`(f=$(mktemp) || exit; curl -q --proto '=https' --max-time 30 -fsS '%s/install/relay.sh' -o "$f" && `+
		`sh "$f" --cp '%s' --id %d; s=$?; rm -f "$f"; exit $s)`, a.publicURL, a.publicURL, id)
	return object{"id": id, "expires_at": expires, "install": command, "install_code": ticket}
}

func relayInstallationForHost(ctx context.Context, db database, host string, id int64) (relayInstallation, error) {
	i, err := rowOf[relayInstallation](ctx, db, "SELECT "+relayInstallColumns+" FROM relay_installations WHERE id=$1 FOR UPDATE", id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (i.Host != host || i.Revoked) {
		return relayInstallation{}, failure(404, "relay installation not found")
	}
	return i, err
}

func (a *api) relayInstallationUpdate(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	var cfg relayInstallSettings
	if err := r.decode(&cfg, "name", "address", "port"); err != nil {
		return response{}, err
	}
	if err := cfg.validate(); err != nil {
		return response{}, err
	}
	ctx, host, now := r.Context(), r.PathValue("name"), a.store.now()
	var view object
	err = a.store.write(ctx, func(tx pgx.Tx) error {
		i, err := relayInstallationForHost(ctx, tx, host, id)
		if err != nil {
			return err
		}
		if i.Address != cfg.Address || i.Port != int(cfg.Port) {
			if i.NodeHash != nil {
				return failure(409, "the relay address and port are fixed after the Agent claims the installation")
			}
			if err := availableRelayEndpoint(ctx, tx, cfg.Address, int(cfg.Port), now, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE relay_installations SET name=$2,region=$3,address=$4,port=$5 WHERE id=$1",
			id, cfg.Name, cfg.Region, cfg.Address, int(cfg.Port)); err != nil {
			return err
		}
		if i.LineID != nil {
			if _, err := tx.Exec(ctx, "UPDATE host_relay SET name=$2,region=$3 WHERE line_id=$1",
				*i.LineID, cfg.Name, cfg.Region); err != nil {
				return err
			}
		}
		i.Name, i.Region, i.Address, i.Port = cfg.Name, cfg.Region, cfg.Address, int(cfg.Port)
		view = i.view(now)
		return nil
	})
	return ok(view, err)
}

func (a *api) relayInstallationRenew(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	ctx, now := r.Context(), a.store.now()
	ticket := "ri_" + randomToken(32)
	expires := now + relayInstallLifetime
	err = a.store.write(ctx, func(tx pgx.Tx) error {
		i, err := relayInstallationForHost(ctx, tx, r.PathValue("name"), id)
		if err != nil {
			return err
		}
		if i.NodeHash != nil {
			return failure(409, "the relay Agent has already claimed this installation")
		}
		if err := availableRelayEndpoint(ctx, tx, i.Address, i.Port, now, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE relay_installations SET ticket_hash=$2,expires_at=$3 WHERE id=$1", id, hashToken(ticket), expires)
		return err
	})
	if err != nil {
		return response{}, err
	}
	return ok(a.relayInstallResponse(id, ticket, expires), nil)
}

func (a *api) relayInstallationClaim(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	var body struct {
		NodeKey string `json:"node_key"`
	}
	if err := r.decode(&body, "node_key"); err != nil {
		return response{}, err
	}
	ticket := relayInstallBearer(r)
	if !relayTicketPattern.MatchString(ticket) || !relayNodePattern.MatchString(body.NodeKey) {
		return response{}, relayInstallAuth(nil)
	}
	tag, err := a.store.pool.Exec(r.Context(), `UPDATE relay_installations SET node_hash=$3,ticket_hash=NULL
		WHERE id=$1 AND ticket_hash=$2 AND node_hash IS NULL AND expires_at>$4 AND NOT revoked`,
		id, hashToken(ticket), hashToken(body.NodeKey), a.store.now())
	if err != nil {
		return response{}, err
	}
	if tag.RowsAffected() != 1 {
		return response{}, relayInstallAuth(nil)
	}
	return noContent, nil
}

func relayNodeConfiguration(ctx context.Context, db database, i relayInstallation) (response, error) {
	data := object{"id": i.ID, "address": i.Address, "port": i.Port, "auth_token": i.FRPSToken}
	if i.LineID != nil {
		r, found, err := getRelayLine(ctx, db, i.Host, *i.LineID)
		if err != nil {
			return response{}, err
		}
		if found && r.Enabled {
			probe := relayProbeConfiguration(r)
			probe["observer_token"] = observerToken(r)
			data["observer"] = probe
		}
	}
	if i.ChainCapable && data["observer"] == nil {
		if err := addRelayForwardConfiguration(ctx, db, data, i); err != nil {
			return response{}, err
		}
	}
	return ok(data, nil)
}

func authorizeRelayNode(ctx context.Context, db database, id int64, token string) (relayInstallation, error) {
	i, err := findRelayInstallation(ctx, db, id)
	if err != nil || i.Revoked || !relayInstallToken(i.NodeHash, token, relayNodePattern) {
		return relayInstallation{}, relayInstallAuth(err)
	}
	return i, nil
}

func (a *api) relayInstallationConfig(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	var out response
	err = a.store.snapshot(r.Context(), func(tx pgx.Tx) error {
		i, err := authorizeRelayNode(r.Context(), tx, id, relayInstallBearer(r))
		if err != nil {
			return err
		}
		out, err = relayNodeConfiguration(r.Context(), tx, i)
		return err
	})
	return out, err
}

func (a *api) relayInstallationReady(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	var body struct {
		CA           string `json:"ca_pem"`
		ChainCapable bool   `json:"chain_capable"`
		ChainProbe   bool   `json:"chain_probe"`
	}
	if err := r.decode(&body, "ca_pem"); err != nil {
		return response{}, err
	}
	ctx, now := r.Context(), a.store.now()
	var out response
	err = a.store.write(ctx, func(tx pgx.Tx) error {
		i, err := authorizeRelayNode(ctx, tx, id, relayInstallBearer(r))
		if err != nil {
			return err
		}
		ca, _, err := normalizeCA(body.CA)
		if err != nil {
			return err
		}
		if i.CAPEM != "" && i.CAPEM != ca {
			return failure(409, "the relay installation is pinned to a different CA")
		}
		i.CAPEM, i.LastSeen, i.ChainCapable, i.ChainProbe = ca, &now, body.ChainCapable, body.ChainProbe
		if _, err = tx.Exec(ctx, "UPDATE relay_installations SET ca_pem=$2,last_seen=$3,chain_capable=$4,chain_probe=$5 WHERE id=$1",
			id, ca, now, body.ChainCapable, body.ChainProbe); err != nil {
			return err
		}
		if i.AutoAttach && i.LineID == nil {
			_, found, err := getRelay(ctx, tx, i.Host)
			if err != nil {
				return err
			}
			if !found {
				if err = attachRelayInstallation(ctx, tx, &i, now); err != nil {
					return err
				}
			}
		}
		out, err = relayNodeConfiguration(ctx, tx, i)
		return err
	})
	return out, err
}

func attachRelayInstallation(ctx context.Context, tx pgx.Tx, i *relayInstallation, now float64) error {
	var line int64
	if err := tx.QueryRow(ctx, `INSERT INTO host_relay(host,name,region,server_addr,server_port,tls_server_name,
		ca_pem,auth_token,proxy_name,mapping_secret,updated_at) VALUES($1,$2,$3,$4,$5,$4,$6,$7,$8,$9,$10) RETURNING line_id`,
		i.Host, i.Name, i.Region, i.Address, i.Port, i.CAPEM, i.FRPSToken, "ccproxy-rn-"+strconv.FormatInt(i.ID, 10),
		newXTCPSecret(), now).Scan(&line); err != nil {
		return err
	}
	i.LineID, i.AutoAttach = &line, false
	if _, err := tx.Exec(ctx, "UPDATE relay_installations SET line_id=$2,auto_attach=false,verified_revision=0 WHERE id=$1", i.ID, line); err != nil {
		return err
	}
	return bumpVersion(ctx, tx)
}

func enableRelayInstallation(ctx context.Context, tx pgx.Tx, node *relayInstallation, now float64) error {
	if node.LineID == nil {
		return attachRelayInstallation(ctx, tx, node, now)
	}
	tag, err := tx.Exec(ctx, `UPDATE host_relay SET enabled=true,revision=revision+1,updated_at=$2
		WHERE line_id=$1 AND NOT enabled`, *node.LineID, now)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return bumpVersion(ctx, tx)
}

func (a *api) relayInstallationActivate(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	var expected struct {
		LineID        int64              `json:"current_line_id"`
		Revision      int64              `json:"current_revision"`
		DisabledRoute *relayChainVersion `json:"disabled_route"`
	}
	if err := r.decode(&expected, "current_line_id", "current_revision"); err != nil {
		return response{}, err
	}
	ctx, now := r.Context(), a.store.now()
	out := object{"activated": true}
	err = a.store.write(ctx, func(tx pgx.Tx) error {
		i, err := findRelayInstallation(ctx, tx, id)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (i.Host != r.PathValue("name") || i.Revoked) {
			return failure(404, "relay installation not found")
		}
		if err != nil {
			return err
		}
		if !i.online(now) {
			return failure(409, "the relay installation must be online before activation")
		}
		if expected.DisabledRoute != nil {
			tail, _, err := relayChainForUpdate(ctx, tx, i.Host, *expected.DisabledRoute)
			if err != nil {
				return err
			}
			if i.LineID == nil || *i.LineID != tail.LineID || tail.Enabled {
				return failure(409, "the relay configuration changed; refresh and try again")
			}
		}
		if i.LineID != nil {
			line, _, err := getRelayLine(ctx, tx, i.Host, *i.LineID)
			if err != nil || line.Enabled {
				return err
			}
		}
		active, _, err := getRelay(ctx, tx, i.Host)
		if err != nil {
			return err
		}
		if expected.LineID != active.LineID || expected.Revision != active.Revision {
			return failure(409, "the default relay changed; refresh and try again")
		}
		if err := requireRelayNotForwarding(ctx, tx, i.ID); err != nil {
			return err
		}
		if err := enableRelayInstallation(ctx, tx, &i, now); err != nil {
			return err
		}
		applied := relayChainVersion{LineID: *i.LineID}
		if err := tx.QueryRow(ctx, `SELECT r.revision,coalesce(c.id,0) FROM host_relay r
			LEFT JOIN relay_chains c ON c.line_id=r.line_id WHERE r.line_id=$1`, applied.LineID).Scan(&applied.Revision, &applied.ChainID); err != nil {
			return err
		}
		out["applied"] = applied
		return nil
	})
	return ok(out, err)
}

func (a *api) relayInstallationRevoke(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	ctx := r.Context()
	return ok(object{"revoked": true}, a.store.write(ctx, func(tx pgx.Tx) error {
		var line *int64
		err := tx.QueryRow(ctx, `UPDATE relay_installations SET revoked=true,ticket_hash=NULL,auto_attach=false
			WHERE id=$1 AND host=$2 AND NOT revoked RETURNING line_id`, id, r.PathValue("name")).Scan(&line)
		if errors.Is(err, pgx.ErrNoRows) {
			return failure(404, "relay installation not found")
		}
		if err != nil || line == nil {
			return err
		}
		if _, err = tx.Exec(ctx, "UPDATE host_relay SET enabled=false,revision=revision+1 WHERE line_id=$1", *line); err != nil {
			return err
		}
		return bumpVersion(ctx, tx)
	}))
}

func (a *api) relayInstallationBinary(r *apiRequest) (response, error) {
	id, err := relayInstallID(r)
	if err != nil {
		return response{}, err
	}
	i, err := findRelayInstallation(r.Context(), a.store.pool, id)
	token := relayInstallBearer(r)
	if err != nil || i.Revoked || !(i.acceptsTicket(token, a.store.now()) || relayInstallToken(i.NodeHash, token, relayNodePattern)) {
		return response{}, relayInstallAuth(err)
	}
	switch r.PathValue("platform") {
	case "linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64":
		return a.installAgent(r)
	default:
		return response{}, failure(404, "no relay Agent build for this platform")
	}
}

func relayInstallationStatus(ctx context.Context, db database, line relaySettings, now float64, state string) (bool, string, error) {
	var live, verified bool
	err := db.QueryRow(ctx, `SELECT COALESCE(last_seen>=$3,false) AND NOT revoked,verified_revision=$2
		FROM relay_installations WHERE line_id=$1`, line.LineID, line.Revision, now-relayReportFreshFor).Scan(&live, &verified)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, state, nil
	}
	if err != nil {
		return false, state, err
	}
	if !live {
		return true, "failed", nil
	}
	if state == "ready" && !verified {
		return true, "pending", nil
	}
	return true, state, nil
}
