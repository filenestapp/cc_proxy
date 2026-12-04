package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRelayProbeAnswersOnlyTheBoundedRTTRequest(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	probe, err := newRelayProbe(19, 4, "probe-secret-0123456789", port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(probe.Close)

	request := func(line string) string {
		conn, err := net.DialTimeout("tcp4", probe.listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, line); err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(conn)
		return string(body)
	}
	const nonce = "0123456789abcdef0123456789abcdef"
	if got := request("GET /rtt/" + nonce + " HTTP/1.1\r\nHost: probe\r\n\r\n"); !strings.Contains(got, "200 OK") || !strings.Contains(got, "ccproxy-relay 19 4 "+nonce+" ") {
		t.Fatalf("valid response: %q", got)
	}
	if got := request("GET /anything HTTP/1.1\r\n"); got != "" {
		t.Fatalf("unexpected response: %q", got)
	}
	probe.Set(19, 5, "probe-secret-0123456789")
	if got := request("GET /rtt/" + nonce + " HTTP/1.1\r\nHost: probe\r\n\r\n"); !strings.Contains(got, "ccproxy-relay 19 5 "+nonce+" ") {
		t.Fatalf("updated response: %q", got)
	}
}
