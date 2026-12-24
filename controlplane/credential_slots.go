package main

// Device credential slots. sing-box can change its VLESS users only by reloading, and a reload drops every connection
// on the exit. Each assigned user therefore has spare credentials in the exit's configuration before a device needs
// them. Signing in claims a spare, and the exit's Agent learns separately (GET /agent/credential-access) which slots
// belong to a signed-in device. Neither signing in nor signing out changes the configuration.
//
// A slot is spare (never claimed), active (its UUID belongs to a device that is not revoked), or retired. A retired
// slot is never handed out again, because the device that signed out still knows its UUID. It stays in the
// configuration, denied, until the next refill, so revoking it needs no reload either.
//
// Refilling changes the configuration. It happens together with changes that reload the exit anyway (assigning or
// releasing a user), at night for exits whose users run low, and as a last resort when a device signs in and its
// user has no spare left.
//
// Agents opt in with GET /agent/server-config?credential_slots=1. Others keep the configuration that lists signed-in
// devices. devices.uuid always holds the device's credential, so a previous binary keeps working on this database.

import (
	"context"
	"errors"
	"log"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	credentialSpares     = 5 // per user after a refill
	credentialSparesLow  = 2 // refill at night at or below this
	credentialRefillHour = 4 // in usageZone
)

const credentialSlotsSQL = `
CREATE TABLE IF NOT EXISTS credential_slots (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_name text COLLATE "C" NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    uuid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    claimed boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS credential_slots_user ON credential_slots(user_name, id);
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS credential_slots boolean NOT NULL DEFAULT false;
`

// activeSlotSQL tells whether slot c belongs to a signed-in device.
const activeSlotSQL = `EXISTS (SELECT 1 FROM devices d WHERE d.uuid = c.uuid AND d.revoked_at IS NULL)`

// slotNameSQL is the VLESS user name of slot c. Device names cannot contain a space, so it never equals the
// "<user>/<device>" name of a device.
const slotNameSQL = `c.user_name || '/slot ' || c.id`

// ensureCredentialSlots also adopts devices that a previous binary signed in.
func ensureCredentialSlots(ctx context.Context, tx pgx.Tx) error {
	for _, statement := range []string{
		credentialSlotsSQL,
		`INSERT INTO credential_slots(user_name) SELECT u.name FROM users u, generate_series(1, ` + sparesSQL + `)
			WHERE u.host IS NOT NULL AND NOT EXISTS (SELECT 1 FROM credential_slots c WHERE c.user_name = u.name)`,
		`INSERT INTO credential_slots(user_name, uuid, claimed) SELECT user_name, uuid, true FROM devices
			WHERE revoked_at IS NULL ON CONFLICT (uuid) DO NOTHING`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

var sparesSQL = strconv.Itoa(credentialSpares)

// refillCredentials drops the retired slots of a host's users and tops up their spares. The caller's change must
// already be one that may reload the exit.
func refillCredentials(ctx context.Context, db database, host string) error {
	return refillCredentialsWhere(ctx, db, "u.host = $1", host)
}

func refillCredentialsWhere(ctx context.Context, db database, users string, arg string) error {
	if _, err := db.Exec(ctx, `DELETE FROM credential_slots c USING users u
		WHERE u.name = c.user_name AND `+users+` AND c.claimed AND NOT `+activeSlotSQL, arg); err != nil {
		return err
	}
	_, err := db.Exec(ctx, `INSERT INTO credential_slots(user_name) SELECT u.name FROM users u, generate_series(1, `+sparesSQL+`) n
		WHERE `+users+` AND n > (SELECT count(*) FROM credential_slots c WHERE c.user_name = u.name AND NOT c.claimed)`, arg)
	return err
}

// claimCredential takes a spare credential for a device that signs in.
func claimCredential(ctx context.Context, db database, u userRow) (string, error) {
	claim := func() (string, error) {
		var uuid string
		err := db.QueryRow(ctx, `UPDATE credential_slots SET claimed = true WHERE id =
			(SELECT id FROM credential_slots WHERE user_name = $1 AND NOT claimed ORDER BY id LIMIT 1)
			RETURNING uuid::text`, u.Name).Scan(&uuid)
		return uuid, err
	}
	uuid, err := claim()
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid, err
	}
	// The exit has to reload for this device, so refill everyone on it at the same time.
	if u.Host != nil {
		err = refillCredentials(ctx, db, *u.Host)
	} else {
		err = refillCredentialsWhere(ctx, db, "u.name = $1", u.Name)
	}
	if err != nil {
		return "", err
	}
	return claim()
}

func slotCredentials(ctx context.Context, db database, host string) ([]credential, error) {
	// Always include the round-trip responder: deriving it from the signed-in devices would change the
	// configuration when they sign out.
	return rowsOf[credential](ctx, db, `SELECT c.user_name AS "user", 'slot ' || c.id AS name, c.uuid::text AS uuid,
		true AS route_latency FROM credential_slots c JOIN users u ON u.name = c.user_name
		WHERE u.host = $1 ORDER BY c.id`, host)
}

// setSlotSupport remembers which configuration the host's Agent asked for, so that its state can be compared with
// the same one elsewhere.
func (s *store) setSlotSupport(ctx context.Context, host string, supported bool) error {
	_, err := s.pool.Exec(ctx, "UPDATE hosts SET credential_slots = $2 WHERE name = $1 AND credential_slots <> $2", host, supported)
	return err
}

// agentCredentialAccess lists the slots of signed-in devices. The Agent denies every other slot.
func (a *api) agentCredentialAccess(r *apiRequest) (response, error) {
	var served []servedDevice
	out, err := a.watchAccess(r, func() (configObject, error) {
		ctx := r.Context()
		active, err := columnOf[string](ctx, a.store.pool, `SELECT `+slotNameSQL+` FROM credential_slots c
			JOIN users u ON u.name = c.user_name WHERE u.host = $1 AND `+activeSlotSQL+` ORDER BY c.id`, r.Agent)
		if err != nil {
			return nil, err
		}
		served, err = servedDevices(ctx, a.store.pool, r.Agent)
		return configObject{{"active", orEmpty(active)}}, err
	})
	if err == nil {
		a.recordServed(r.Context(), r.Agent, served) // a device can sign in without a new configuration
	}
	return out, err
}

// refillLowHosts refills the exits that have a user with few spares left and returns their names.
func (s *store) refillLowHosts(ctx context.Context) ([]string, error) {
	var hosts []string
	err := s.write(ctx, func(tx pgx.Tx) error {
		var err error
		hosts, err = columnOf[string](ctx, tx, `SELECT DISTINCT u.host FROM users u JOIN hosts h ON h.name = u.host
			WHERE h.credential_slots AND (SELECT count(*) FROM credential_slots c
				WHERE c.user_name = u.name AND NOT c.claimed) <= $1 ORDER BY 1`, credentialSparesLow)
		if err != nil || len(hosts) == 0 {
			return err
		}
		for _, host := range hosts {
			if err := refillCredentials(ctx, tx, host); err != nil {
				return err
			}
		}
		return bumpVersion(ctx, tx)
	})
	return hosts, err
}

func (s *store) runCredentialRefill(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var last string
	for {
		now := s.clock().In(usageZone)
		if day := now.Format(time.DateOnly); now.Hour() == credentialRefillHour && day != last {
			hosts, err := s.refillLowHosts(ctx)
			if err == nil {
				last = day
				if len(hosts) != 0 {
					log.Printf("refilled device credentials on %v", hosts)
				}
			} else if !errors.Is(err, context.Canceled) {
				log.Printf("refill device credentials: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
