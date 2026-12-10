package main

import (
	"context"
	"net/netip"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestServicePingTrimsTheFastestAndSlowestResponses(t *testing.T) {
	mean := trimmedPing([]float64{5000, 70, 10, 80, 20, 90, 30, 60, 40, 50})
	if mean == nil || *mean != 55 {
		t.Fatalf("unexpected trimmed mean: %v", mean)
	}
	if trimmedPing([]float64{10, 50}) != nil {
		t.Fatal("made a timing from fewer than three samples")
	}
}

func TestServicePingNativeIPv4Replies(t *testing.T) {
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("ping"); err != nil {
			t.Skip("ping is unavailable on this runner")
		}
	case "darwin", "windows":
	default:
		t.Skip("no native ICMP implementation on this platform")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	address := netip.MustParseAddr("127.0.0.1")
	replies := pingIPv4(ctx, address, address)
	if len(replies) != servicePingCount || trimmedPing(replies) == nil {
		t.Fatalf("expected %d source-bound loopback replies, got %v", servicePingCount, replies)
	}
}
