package main

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

type planChangeFixture struct {
	*testing.T
	s       *store
	stripe  *fakeStripe
	handler http.Handler
	now     time.Time
	events  int
}

func newPlanChangeFixture(t *testing.T, ips ...string) *planChangeFixture {
	t.Helper()
	ctx := t.Context()
	f := &planChangeFixture{T: t, s: testStore(t), now: time.Unix(2_000_000, 0)}
	f.s.clock = func() time.Time { return f.now }
	t.Setenv("STRIPE_WEBHOOK_SECRET", "fixture-signing-secret")
	f.stripe = &fakeStripe{subscriptions: make(map[string]stripeSubscription)}
	f.handler = billingAPI(f.s, f.stripe)
	_, err := f.s.addHost(ctx, "exit", hostOptions{
		PublicHost: ptr("203.0.113.2"), ServerName: ptr("www.example.com"),
		PortMin: ptr(integer(20000)), PortMax: ptr(integer(20009)),
	})
	require(t, err)
	_, err = f.s.addIPs(ctx, "exit", ips)
	require(t, err)
	_, err = f.s.pool.Exec(ctx, "UPDATE plans SET stripe_price_id='price_' || code")
	require(t, err)
	return f
}

func (f *planChangeFixture) customer(name string) customer {
	f.Helper()
	c, _, _, _, err := f.s.registerCustomer(f.Context(), name+"@example.com", testPassword, "", "")
	require(f.T, err)
	_, err = f.s.setCustomerStripeID(f.Context(), c.ID, fmt.Sprintf("cus_%d", c.ID))
	require(f.T, err)
	return c
}

// subscribe delivers the state Stripe reports for one subscription after a purchase, plan change or cancellation.
func (f *planChangeFixture) subscribe(c customer, id, plan, status string) userRow {
	f.Helper()
	cus := fmt.Sprintf("cus_%d", c.ID)
	subscription := stripeSubscriptionFixture(f.T, id, cus, "price_"+plan, f.now)
	subscription.Status = status
	f.stripe.subscriptions[id] = subscription
	f.events++
	stripeFixtureEvent(f.T, f.handler, "customer.subscription.updated", fmt.Sprintf("evt_%d", f.events),
		fmt.Sprintf(`{"id":%q,"customer":%q}`, id, cus), f.now, http.StatusOK)
	return f.user(c)
}

func (f *planChangeFixture) user(c customer) userRow {
	f.Helper()
	user, err := getUser(f.Context(), f.s.pool, fmt.Sprintf("c%d", c.ID))
	require(f.T, err)
	return user
}

func (f *planChangeFixture) wantBinding(user userRow, ip, mode string) {
	f.Helper()
	if user.IP == nil || *user.IP != ip || user.Mode != mode {
		f.Fatalf("%s: got IP %v, mode %s; want %s, %s", user.Name, user.IP, user.Mode, ip, mode)
	}
}

func (f *planChangeFixture) waitingAlerts() int {
	f.Helper()
	_, err := f.s.evaluateAlerts(f.Context(), func(context.Context, string, object) error { return nil })
	require(f.T, err)
	alerts, err := listAlerts(f.Context(), f.s.pool, false)
	require(f.T, err)
	count := 0
	for _, alert := range alerts {
		if alert.Rule == "subscription_waiting_ip" {
			count++
		}
	}
	return count
}

func TestUpgradeMovesCustomerOffSharedIP(t *testing.T) {
	for _, plan := range []string{"standard", "premium"} {
		t.Run(plan, func(t *testing.T) {
			f := newPlanChangeFixture(t, "203.0.113.3", "203.0.113.4")
			alice, bob, carol := f.customer("alice"), f.customer("bob"), f.customer("carol")
			f.wantBinding(f.subscribe(alice, "sub_a", "residential_ip", "active"), "203.0.113.3", "shared")
			f.wantBinding(f.subscribe(bob, "sub_b", "residential_ip", "active"), "203.0.113.3", "shared")
			token, _, err := f.s.loginCustomerProxy(t.Context(), alice.ID, "desktop", "darwin")
			require(t, err)
			before, err := version(t.Context(), f.s.pool)
			require(t, err)

			upgraded := f.subscribe(alice, "sub_a", plan, "active")
			f.wantBinding(upgraded, "203.0.113.4", "exclusive")
			f.wantBinding(f.user(bob), "203.0.113.3", "shared")
			after, err := version(t.Context(), f.s.pool)
			require(t, err)
			if after <= before {
				t.Fatal("the exit agent was not notified of the move")
			}
			_, err = f.s.identifyDevice(t.Context(), token)
			require(t, err)

			// A renewal keeps the binding, and a new residential customer stays off the dedicated IP.
			renewed := f.subscribe(alice, "sub_a", plan, "active")
			f.wantBinding(renewed, "203.0.113.4", "exclusive")
			if *renewed.Port != *upgraded.Port {
				t.Fatalf("renewal moved the entry port from %d to %d", *upgraded.Port, *renewed.Port)
			}
			f.wantBinding(f.subscribe(carol, "sub_c", "residential_ip", "active"), "203.0.113.3", "shared")
		})
	}
}

func TestUpgradeKeepsIPHeldAlone(t *testing.T) {
	f := newPlanChangeFixture(t, "203.0.113.3", "203.0.113.4")
	alice, bob := f.customer("alice"), f.customer("bob")
	before := f.subscribe(alice, "sub_a", "residential_ip", "active")
	after := f.subscribe(alice, "sub_a", "standard", "active")
	f.wantBinding(after, *before.IP, "exclusive")
	if *after.Port != *before.Port {
		t.Fatalf("upgrade moved the entry port from %d to %d", *before.Port, *after.Port)
	}
	f.wantBinding(f.subscribe(bob, "sub_b", "residential_ip", "active"), "203.0.113.4", "shared")
}

func TestReturningResidentialCustomerGetsExclusiveIP(t *testing.T) {
	f := newPlanChangeFixture(t, "203.0.113.3", "203.0.113.4", "203.0.113.5")
	alice, bob := f.customer("alice"), f.customer("bob")
	f.subscribe(alice, "sub_a", "residential_ip", "active")
	if user := f.subscribe(alice, "sub_a", "residential_ip", "canceled"); user.IP != nil {
		t.Fatalf("cancellation kept %s", *user.IP)
	}
	f.wantBinding(f.subscribe(alice, "sub_a2", "standard", "active"), "203.0.113.4", "exclusive")
	f.wantBinding(f.subscribe(bob, "sub_b", "residential_ip", "active"), "203.0.113.5", "shared")
}

func TestUpgradeWithoutFreeIPKeepsServiceAndQueues(t *testing.T) {
	f := newPlanChangeFixture(t, "203.0.113.3")
	alice, bob := f.customer("alice"), f.customer("bob")
	f.subscribe(alice, "sub_a", "residential_ip", "active")
	f.subscribe(bob, "sub_b", "residential_ip", "active")
	_, _, err := f.s.loginCustomerProxy(t.Context(), alice.ID, "desktop", "darwin")
	require(t, err)

	f.wantBinding(f.subscribe(alice, "sub_a", "standard", "active"), "203.0.113.3", "shared")
	f.subscribe(alice, "sub_a", "standard", "active")
	access, err := proxyAccess(t.Context(), f.s.pool, f.user(alice).Name, f.s.now())
	require(t, err)
	if !access.Allowed {
		t.Fatalf("the upgrade interrupted service: %+v", access)
	}
	sub, err := f.s.currentSubscription(t.Context(), alice.ID)
	require(t, err)
	if sub.Proxy.State != "waiting_ip" || f.waitingAlerts() != 1 {
		t.Fatalf("the missing dedicated IP must be visible: %+v", sub.Proxy)
	}
	var item int64
	count := 0
	queue, err := f.s.listProvisioning(t.Context())
	require(t, err)
	for _, entry := range queue {
		if entry.Kind == "waiting_ip" {
			item = entry.ID
			count++
		}
	}
	if count != 1 {
		t.Fatalf("got %d waiting IP tasks, want 1: %+v", count, queue)
	}
	wantStatus(t, f.s.completeProvisioning(t.Context(), item, ""), http.StatusConflict)

	_, err = f.s.addIPs(t.Context(), "exit", []string{"203.0.113.4"})
	require(t, err)
	require(t, f.s.completeProvisioning(t.Context(), item, ""))
	f.wantBinding(f.user(alice), "203.0.113.4", "exclusive")
	sub, err = f.s.currentSubscription(t.Context(), alice.ID)
	require(t, err)
	if sub.Proxy.State != "ready" || f.waitingAlerts() != 0 {
		t.Fatalf("the dedicated IP did not clear the waiting state: %+v", sub.Proxy)
	}
}

func (f *planChangeFixture) ip(address string) ipView {
	f.Helper()
	ips, err := listIPs(f.Context(), f.s.pool, "", f.s.now())
	require(f.T, err)
	for _, ip := range ips {
		if ip.IP == address {
			return ip
		}
	}
	f.Fatalf("IP %s does not exist", address)
	return ipView{}
}

func TestDowngradeReleasesDedicatedIP(t *testing.T) {
	for _, plan := range []string{"standard", "premium"} {
		t.Run(plan, func(t *testing.T) {
			f := newPlanChangeFixture(t, "203.0.113.3", "203.0.113.4")
			alice, bob, carol := f.customer("alice"), f.customer("bob"), f.customer("carol")
			f.wantBinding(f.subscribe(alice, "sub_a", plan, "active"), "203.0.113.3", "exclusive")
			f.wantBinding(f.subscribe(bob, "sub_b", "residential_ip", "active"), "203.0.113.4", "shared")
			token, _, err := f.s.loginCustomerProxy(t.Context(), alice.ID, "desktop", "darwin")
			require(t, err)
			before, err := version(t.Context(), f.s.pool)
			require(t, err)

			downgraded := f.subscribe(alice, "sub_a", "residential_ip", "active")
			f.wantBinding(downgraded, "203.0.113.4", "shared")
			if released := f.ip("203.0.113.3"); released.Status != "cooldown" {
				t.Fatalf("the dedicated IP must be released into cooldown: %+v", released)
			}
			after, err := version(t.Context(), f.s.pool)
			require(t, err)
			if after <= before {
				t.Fatal("the exit agent was not notified of the move")
			}
			_, err = f.s.identifyDevice(t.Context(), token)
			require(t, err)
			access, err := proxyAccess(t.Context(), f.s.pool, downgraded.Name, f.s.now())
			require(t, err)
			if !access.Allowed || f.waitingAlerts() != 0 {
				t.Fatalf("the downgrade interrupted service: %+v", access)
			}

			// Later events, such as a renewal, must not move the customer again.
			renewed := f.subscribe(alice, "sub_a", "residential_ip", "active")
			f.wantBinding(renewed, "203.0.113.4", "shared")
			if *renewed.Port != *downgraded.Port {
				t.Fatalf("renewal moved the entry port from %d to %d", *downgraded.Port, *renewed.Port)
			}

			f.now = f.now.Add((defaultCooldown + 1) * time.Second)
			f.wantBinding(f.subscribe(carol, "sub_c", "standard", "active"), "203.0.113.3", "exclusive")
		})
	}
}

func TestDowngradeSharesCurrentIPWhenNoSharedIPHasRoom(t *testing.T) {
	for _, test := range []struct {
		name string
		full bool
	}{{"no shared IP in use", false}, {"shared IP full", true}} {
		t.Run(test.name, func(t *testing.T) {
			f := newPlanChangeFixture(t, "203.0.113.3", "203.0.113.4", "203.0.113.5")
			alice, bob, carol := f.customer("alice"), f.customer("bob"), f.customer("carol")
			before := f.subscribe(alice, "sub_a", "standard", "active")
			if test.full {
				f.wantBinding(f.subscribe(bob, "sub_b", "residential_ip", "active"), "203.0.113.4", "shared")
				_, err := f.s.pool.Exec(t.Context(), `INSERT INTO settings(key,value) VALUES('shared_ip_user_limit','1')
					ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`)
				require(t, err)
			}

			// Moving to the free 203.0.113.5 would interrupt service without saving an IP.
			after := f.subscribe(alice, "sub_a", "residential_ip", "active")
			f.wantBinding(after, *before.IP, "shared")
			if *after.Port != *before.Port {
				t.Fatalf("downgrade moved the entry port from %d to %d", *before.Port, *after.Port)
			}
			if f.waitingAlerts() != 0 {
				t.Fatal("a downgraded customer must not wait for an IP")
			}
			if !test.full {
				f.wantBinding(f.subscribe(carol, "sub_c", "residential_ip", "active"), *before.IP, "shared")
			}
		})
	}
}

func TestDowngradeWhileWaitingForDedicatedIP(t *testing.T) {
	f := newPlanChangeFixture(t, "203.0.113.3")
	alice, bob := f.customer("alice"), f.customer("bob")
	f.subscribe(alice, "sub_a", "residential_ip", "active")
	f.subscribe(bob, "sub_b", "residential_ip", "active")
	f.subscribe(alice, "sub_a", "standard", "active")
	f.wantBinding(f.subscribe(alice, "sub_a", "residential_ip", "active"), "203.0.113.3", "shared")
	queue, err := f.s.listProvisioning(t.Context())
	require(t, err)
	if len(queue) != 0 || f.waitingAlerts() != 0 {
		t.Fatalf("the downgrade left the customer in the queue: %+v", queue)
	}
}
