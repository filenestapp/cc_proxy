package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"
)

const servicePingCount = 10

var servicePingTargets = []string{"claude.ai", "gemini.google.com", "chatgpt.com", "grok.com"}

func servicePing(target, sourceIP string) ProbeResult {
	source, err := netip.ParseAddr(sourceIP)
	if err != nil || !source.Is4() {
		return ProbeResult{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", target)
	if err != nil {
		return ProbeResult{}
	}
	for _, destination := range addresses {
		if destination.Is4() && destination.IsGlobalUnicast() && !destination.IsPrivate() {
			mean := trimmedPing(pingIPv4(ctx, source, destination))
			return ProbeResult{OK: mean != nil, LatencyMS: mean}
		}
	}
	return ProbeResult{}
}

func trimmedPing(samples []float64) *float64 {
	if len(samples) < 3 {
		return nil
	}
	slices.Sort(samples)
	var sum float64
	for _, ms := range samples[1 : len(samples)-1] {
		sum += ms
	}
	mean := sum / float64(len(samples)-2)
	return &mean
}
