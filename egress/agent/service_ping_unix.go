//go:build !windows

package main

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
)

var pingReply = regexp.MustCompile(`icmp_seq[= ]([0-9]+)[^\n]* time[=<]([0-9]+(?:\.[0-9]+)?)\s*ms`)

func pingIPv4(ctx context.Context, source, destination netip.Addr) []float64 {
	count := strconv.Itoa(servicePingCount)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/sbin/ping", "-n", "-c", count, "-i", "0.2", "-W", "1000", "-S", source.String(), destination.String())
	case "linux":
		cmd = exec.CommandContext(ctx, "ping", "-4", "-n", "-c", count, "-i", "0.2", "-W", "1", "-I", source.String(), destination.String())
	default:
		return nil
	}
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, _ := cmd.Output()
	return parsePingReplies(output)
}

func parsePingReplies(output []byte) []float64 {
	samples := make([]float64, 0, servicePingCount)
	seen := make(map[string]bool, servicePingCount)
	for _, match := range pingReply.FindAllSubmatch(output, -1) {
		sequence := string(match[1])
		if seen[sequence] {
			continue
		}
		ms, err := strconv.ParseFloat(string(match[2]), 64)
		if err != nil || ms > 5000 {
			continue
		}
		seen[sequence] = true
		samples = append(samples, max(ms, 0.001))
		if len(samples) == servicePingCount {
			break
		}
	}
	return samples
}
