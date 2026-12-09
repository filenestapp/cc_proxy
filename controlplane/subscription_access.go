package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const paidProxyAccess = "s.status='active' AND s.current_period_end > $2"

// subscriptionAccess contains display fields and the current proxy decision for the authenticated account.
type subscriptionAccess struct {
	Plan              string   `json:"plan,omitempty"`
	Status            string   `json:"status"`
	PeriodEnd         *float64 `json:"period_end,omitempty"`
	CancelAtPeriodEnd bool     `json:"cancel_at_period_end,omitempty"`
	Allowed           bool     `json:"allowed"`
	Reason            string   `json:"reason,omitempty"`
	Epoch             int64    `json:"epoch"`
}

const desktopAccountAccessQuery = `SELECT c.status, COALESCE(p.name,''), COALESCE(sub.status,'none'),
	sub.current_period_end, COALESCE(sub.cancel_at_period_end,false), COALESCE(cp.access_epoch,0),
	COALESCE(sub.paid,false), u.egress_ip IS NOT NULL, COALESCE(sub.failed_payment,false)
	FROM customers c
	LEFT JOIN customer_proxy cp ON cp.customer_id=c.id
	LEFT JOIN users u ON u.name=cp.user_name
	LEFT JOIN LATERAL (SELECT s.plan_code,s.status,s.current_period_end,s.cancel_at_period_end,
		(` + paidProxyAccess + `) AS paid, s.status='pending' AND EXISTS
			(SELECT 1 FROM orders o WHERE o.subscription_id=s.id AND o.status='failed') AS failed_payment
		FROM subscriptions s WHERE s.customer_id=c.id
		ORDER BY (s.status IN ('pending','active','past_due')) DESC,s.created_at DESC,s.id DESC LIMIT 1) sub ON true
	LEFT JOIN plans p ON p.code=sub.plan_code`

func readSubscriptionAccess(ctx context.Context, db database, query string, identity any, now float64) (subscriptionAccess, error) {
	var access subscriptionAccess
	var account string
	var paid, assigned, failed bool
	err := db.QueryRow(ctx, query, identity, now).Scan(&account, &access.Plan, &access.Status,
		&access.PeriodEnd, &access.CancelAtPeriodEnd, &access.Epoch, &paid, &assigned, &failed)
	if err != nil {
		return access, err
	}
	switch {
	case account != "active":
		access.Reason = "account_disabled"
	case access.Status == "past_due" || failed:
		access.Reason = "payment_failed"
	case access.Status == "pending":
		access.Reason = "payment_pending"
	case access.Status == "none":
		access.Reason = "subscription_required"
	case !paid:
		if access.Status == "active" {
			access.Status = "expired"
		}
		access.Reason = "subscription_ended"
	case !assigned:
		access.Reason = "setup_pending"
	default:
		access.Allowed = true
	}
	return access, nil
}

func proxyAccess(ctx context.Context, db database, user string, now float64) (subscriptionAccess, error) {
	access, err := readSubscriptionAccess(ctx, db, desktopAccountAccessQuery+" WHERE cp.user_name=$1", user, now)
	if errors.Is(err, pgx.ErrNoRows) {
		return subscriptionAccess{Status: "managed", Allowed: true}, nil
	}
	return access, err
}

func blockedSubscription(access subscriptionAccess, code string) error {
	return &httpError{status: http.StatusForbidden, code: code,
		message: "proxy access is unavailable for this subscription", access: &access}
}

// Access decisions arrive independently of the normal configuration poll. The fallback wait
// also rechecks wall-clock expiry and updates committed by another control plane process.
type accessChanges struct {
	mu   sync.Mutex
	next chan struct{}
}

func (c *accessChanges) wait() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.next == nil {
		c.next = make(chan struct{})
	}
	return c.next
}

func (c *accessChanges) notify() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.next != nil {
		close(c.next)
		c.next = nil
	}
}

func (a *api) watchAccess(r *apiRequest, read func() (configObject, error)) (response, error) {
	// Register before reading so a commit between the read and wait cannot be missed.
	changed := a.store.accessChanges.wait()
	cfg, err := readAccess(read)
	if err != nil {
		return response{}, err
	}
	if r.URL.Query().Get("wait") == "1" && configResponse(r, cfg).status == http.StatusNotModified {
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return response{}, r.Context().Err()
		case <-changed:
		case <-timer.C:
		}
		cfg, err = readAccess(read)
		if err != nil {
			return response{}, err
		}
	}
	return configResponse(r, cfg), nil
}

func readAccess(read func() (configObject, error)) (renderedConfig, error) {
	view, err := read()
	if err != nil {
		return renderedConfig{}, err
	}
	return renderConfig(view)
}

func (a *api) deviceSubscriptionAccess(r *apiRequest) (response, error) {
	return a.watchAccess(r, func() (configObject, error) {
		ctx := r.Context()
		identity, err := a.store.readDevice(ctx, r.Token)
		if err != nil {
			return nil, err
		}
		access, err := proxyAccess(ctx, a.store.pool, identity.User, a.store.now())
		return configObject{{"subscription", access}}, err
	})
}

// The host receives only its eligible users and their access epochs. Missing users are denied
// even if an older sing-box configuration still contains their inbound and credentials.
func (a *api) agentSubscriptionAccess(r *apiRequest) (response, error) {
	return a.watchAccess(r, func() (configObject, error) {
		ctx := r.Context()
		userRows, err := a.store.pool.Query(ctx, `SELECT u.name,COALESCE(cp.access_epoch,0)
			FROM users u LEFT JOIN customer_proxy cp ON cp.user_name=u.name
			LEFT JOIN customers c ON c.id=cp.customer_id WHERE u.host=$1
			AND (cp.customer_id IS NULL OR (c.status='active' AND EXISTS
				(SELECT 1 FROM subscriptions s WHERE s.customer_id=c.id AND `+paidProxyAccess+`)))`, r.Agent, a.store.now())
		if err != nil {
			return nil, err
		}
		defer userRows.Close()
		allowed := make(map[string]int64)
		for userRows.Next() {
			var user string
			var epoch int64
			if err := userRows.Scan(&user, &epoch); err != nil {
				return nil, err
			}
			allowed[user] = epoch
		}
		return configObject{{"allowed", allowed}}, userRows.Err()
	})
}
