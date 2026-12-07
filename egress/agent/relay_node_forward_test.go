package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type countedRelayListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countedRelayListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func TestOrderedRelaysAuthenticateEachHopAndForwardTraffic(t *testing.T) {
	listen := func() (*countedRelayListener, string, []byte) {
		t.Helper()
		dir := t.TempDir()
		ca, _, err := relayNodeTLS(dir, "127.0.0.1", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return &countedRelayListener{Listener: listener}, filepath.Join(dir, "tls-server.pem"), ca
	}
	tail, tailCertificate, tailCA := listen()
	certificate, err := tls.LoadX509KeyPair(tailCertificate, tailCertificate)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			client, err := tail.Accept()
			if err != nil {
				return
			}
			go serveRelayTestExit(client, certificate)
		}
	}()

	startForwarder := func(next *countedRelayListener, ca []byte, forwardPeer bool) (*countedRelayListener, []byte) {
		t.Helper()
		listener, certificatePath, ownCA := listen()
		spec := relayForwardSpec{ID: 1, Revision: 1, Address: "127.0.0.1",
			Port: next.Addr().(*net.TCPAddr).Port, ServerName: "127.0.0.1", CA: string(ca), ForwardPeer: forwardPeer}
		peer, ms, err := spec.measure(t.Context())
		if err != nil || peer != next.Addr().String() || ms <= 0 {
			t.Fatalf("next-hop measurement returned peer %q, %f ms, %v", peer, ms, err)
		}
		go acceptRelayForward(t.Context(), listener, peer, certificatePath)
		return listener, ownCA
	}
	middle, middleCA := startForwarder(tail, tailCA, false)
	head, headCA := startForwarder(middle, middleCA, true)
	probe := relayForwardSpec{ID: 1, Revision: 1, Address: "127.0.0.1",
		Port: head.Addr().(*net.TCPAddr).Port, ServerName: "127.0.0.1", CA: string(headCA), ForwardPeer: true}
	if _, _, err := probe.measure(t.Context()); err != nil {
		t.Fatalf("head relay did not answer its own probe: %v", err)
	}
	probe.CA = string(tailCA)
	if _, _, err := probe.measure(t.Context()); err == nil {
		t.Fatal("a terminal certificate was accepted for the head-to-client probe")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(tailCA) {
		t.Fatal("could not read the terminal CA")
	}
	exchange := func() (string, error) {
		raw, err := net.DialTimeout("tcp4", head.Addr().String(), 2*time.Second)
		if err != nil {
			return "", err
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := raw.Write([]byte{frpsTLSPrefix}); err != nil {
			return "", err
		}
		stream := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "127.0.0.1"})
		if _, err := stream.Write([]byte("relay-check!")); err != nil {
			return "", err
		}
		var received [12]byte
		_, err = io.ReadFull(stream, received[:])
		return string(received[:]), err
	}
	beforeMiddle, beforeTail := middle.accepted.Load(), tail.accepted.Load()
	if result, err := exchange(); err != nil || result != "relay-check!" {
		t.Fatalf("encrypted traffic did not reach the terminal relay: %q %v", result, err)
	}
	if middle.accepted.Load() != beforeMiddle+1 || tail.accepted.Load() != beforeTail+1 {
		t.Fatal("the application stream did not pass through both remaining relays")
	}
	_ = middle.Close()
	if _, err := exchange(); err == nil {
		t.Fatal("the ordered route bypassed its stopped middle relay")
	}
}

func serveRelayTestExit(client net.Conn, certificate tls.Certificate) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	var prefix [1]byte
	if _, err := io.ReadFull(client, prefix[:]); err != nil || prefix[0] != frpsTLSPrefix {
		return
	}
	stream := tls.Server(client, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
	for range 2 {
		var frame [12]byte
		if _, err := io.ReadFull(stream, frame[:]); err != nil {
			return
		}
		if [8]byte(frame[:8]) != [8]byte{0, 2, 0, 1} {
			_, _ = stream.Write(frame[:])
			return
		}
		frame[3] = 2
		if _, err := stream.Write(frame[:]); err != nil {
			return
		}
	}
}
