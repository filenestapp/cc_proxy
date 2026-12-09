package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Use the regular billing API and PostgreSQL in the native transport test.
// The fixture endpoint changes the current Stripe response and delivers a signed webhook.
func TestNativeSubscriptionTransport(t *testing.T) {
	agent := os.Getenv("AIFREE_NATIVE_AGENT")
	manual := os.Getenv("AIFREE_DESKTOP_AUTHORITY")
	if agent == "" && manual == "" {
		t.Skip("set AIFREE_NATIVE_AGENT to run the native transport acceptance")
	}
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("native acceptance requires an isolated PostgreSQL database")
	}
	s := testStore(t)
	ctx := t.Context()
	agentToken := testHost(t, s, "native-exit", "203.0.113", 20000)
	customer, _, _ := billingCustomer(t, s)
	_, err := s.pool.Exec(ctx, "UPDATE customers SET stripe_customer_id='cus_native' WHERE id=$1", customer.ID)
	require(t, err)
	_, err = s.pool.Exec(ctx, "UPDATE plans SET stripe_price_id='price_native' WHERE code='residential_ip'")
	require(t, err)
	t.Setenv("STRIPE_WEBHOOK_SECRET", "fixture-signing-secret")
	now := time.Now()
	subscription := stripeSubscriptionFixture(t, "sub_native", "cus_native", "price_native", now.Add(-29*24*time.Hour))
	stripe := &fakeStripe{subscriptions: map[string]stripeSubscription{"sub_native": subscription}}
	api := billingAPI(s, stripe)
	stripeFixtureEvent(t, api, "customer.subscription.created", "evt_native_started",
		`{"id":"sub_native","customer":"cus_native"}`, now, http.StatusOK)
	token, alice, err := s.loginCustomerProxy(ctx, customer.ID, "native-client", "test")
	require(t, err)
	require(t, s.addUser(ctx, "native-witness", testPassword, "shared", 5))
	_, err = s.assign(ctx, "native-witness", assignment{Host: "native-exit"}, false)
	require(t, err)
	witness, _, err := s.loginUser(ctx, "native-witness", testPassword, "native-client", "test")
	require(t, err)

	var events sync.Mutex
	var eventSequence int
	var lastEvent time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recovering := r.URL.Path == "/fixture/payment-recovered"
		if r.Method != http.MethodPost || !recovering && r.URL.Path != "/fixture/payment-failed" {
			api.ServeHTTP(w, r)
			return
		}
		events.Lock()
		defer events.Unlock()
		stamp := time.Now()
		if !stamp.After(lastEvent.Add(time.Second)) {
			stamp = lastEvent.Add(time.Second)
		}
		lastEvent = stamp
		eventSequence++
		event, id, invoiceStatus := "invoice.payment_failed", "evt_native_failure", "open"
		subscription.Status = "past_due"
		if recovering {
			event, id, invoiceStatus = "invoice.paid", "evt_native_recovery", "paid"
			subscription.Status = "active"
		}
		id = fmt.Sprintf("%s_%d", id, eventSequence)
		subscription.LatestInvoice = stripeInvoice{Created: stamp.Unix(), Status: invoiceStatus}
		subscription.Items.Data[0].CurrentPeriodStart = stamp.Unix()
		subscription.Items.Data[0].CurrentPeriodEnd = stamp.Add(30 * 24 * time.Hour).Unix()
		stripe.subscriptions["sub_native"] = subscription
		payload := fmt.Sprintf(`{"id":%q,"type":%q,"created":%d,"data":{"object":
			{"id":"in_native_renewal","customer":"cus_native","subscription":"sub_native","amount_due":40000,"amount_paid":40000}}}`,
			id, event, stamp.Unix())
		out := signedWebhook(t, api, payload, "fixture-signing-secret", stamp)
		if out.Code != http.StatusOK {
			http.Error(w, out.Body.String(), out.Code)
			return
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/config?mode=proxy", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		status := httptest.NewRecorder()
		api.ServeHTTP(status, req)
		if recovering && status.Code != http.StatusOK || !recovering &&
			(status.Code != http.StatusForbidden || !strings.Contains(status.Body.String(), `"reason":"payment_failed"`)) {
			http.Error(w, fmt.Sprintf("unexpected device authorization after signed webhook: %d", status.Code), http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Fixture-Commit-At", time.Now().UTC().Format(time.RFC3339Nano))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	deviceUUID := func(token string) string {
		var id string
		require(t, s.pool.QueryRow(ctx, "SELECT uuid::text FROM devices WHERE token_hash=$1", hashToken(token)).Scan(&id))
		return id
	}
	fixture, err := json.Marshal(object{
		"base": server.URL, "agent_token": agentToken,
		"account": alice.User, "account_uuid": deviceUUID(token), "desktop_token": token,
		"witness": "native-witness", "witness_uuid": deviceUUID(witness),
	})
	require(t, err)
	if manual != "" {
		require(t, os.WriteFile(manual, fixture, 0o600))
		t.Cleanup(func() { _ = os.Remove(manual) })
		t.Log("The isolated billing authority is ready.")
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-ticker.C:
				if _, err := os.Stat(manual + ".done"); err == nil {
					return
				}
			}
		}
	}
	manifest := filepath.Join(t.TempDir(), "authority.json")
	require(t, os.WriteFile(manifest, fixture, 0o600))
	command := "python3"
	if runtime.GOOS == "windows" {
		command = "python"
	}
	python, err := exec.LookPath(command)
	require(t, err)
	output := os.Getenv("AIFREE_NATIVE_OUTPUT")
	if output == "" {
		output = t.TempDir()
	}
	args := []string{"test/subscription/native_transport.py", "--agent", agent, "--authority", manifest, "--output", output}
	if desktop := os.Getenv("AIFREE_RELEASE_DESKTOP"); desktop != "" {
		args[0] = "test/subscription/released_desktop.py"
		args = append(args, "--desktop", desktop)
		run := exec.CommandContext(ctx, python, args...)
		body, err := run.CombinedOutput()
		t.Logf("released desktop results:\n%s", body)
		require(t, err)
		return
	}
	if singbox := os.Getenv("AIFREE_NATIVE_SING_BOX"); singbox != "" {
		args = append(args, "--sing-box", singbox, "--frps", os.Getenv("AIFREE_NATIVE_FRPS"), "--frpc", os.Getenv("AIFREE_NATIVE_FRPC"))
	} else {
		args = append(args, "--download")
	}
	run := exec.CommandContext(ctx, python, args...)
	body, err := run.CombinedOutput()
	t.Logf("native transport results:\n%s", body)
	require(t, err)
}
