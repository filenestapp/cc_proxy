package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

type relayForwardSpec struct {
	ID         int64  `json:"chain_id"`
	Revision   int64  `json:"revision"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ServerName string `json:"tls_server_name"`
	CA         string `json:"ca_pem"`
}

type relayForward struct {
	spec     relayForwardSpec
	peer     string
	listener net.Listener
	cancel   context.CancelFunc
}

func (f *relayForward) stop() {
	if f != nil {
		_ = f.listener.Close()
		f.cancel()
	}
}

func (p relayForwardSpec) measure(ctx context.Context) (string, float64, error) {
	roots := x509.NewCertPool()
	if p.ID < 1 || p.Revision < 1 || p.Port < 1024 || p.Port > 65535 ||
		!relayHostPattern.MatchString(p.Address) || !relayHostPattern.MatchString(p.ServerName) ||
		len(p.CA) > 64<<10 || !roots.AppendCertsFromPEM([]byte(p.CA)) {
		return "", 0, errors.New("invalid second relay configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", p.Address)
	if err != nil {
		return "", 0, err
	}
	var conn net.Conn
	var rtt float64
	for _, address := range addresses {
		start := time.Now()
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(address.String(), strconv.Itoa(p.Port)))
		if err == nil {
			rtt = float64(time.Since(start)) / float64(time.Millisecond)
			break
		}
	}
	if conn == nil {
		if err == nil {
			err = errors.New("the second relay has no IPv4 address")
		}
		return "", 0, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	// frps recognizes this discriminator before the TLS ClientHello.
	if _, err := conn.Write([]byte{0x17}); err != nil {
		return "", 0, err
	}
	stream := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: p.ServerName})
	if err := stream.HandshakeContext(ctx); err != nil {
		return "", 0, err
	}
	// Forward to the address whose certificate was checked, without resolving it again.
	return conn.RemoteAddr().String(), max(rtt, 0.001), nil
}

func (n *relayNode) syncForward(ctx context.Context, port int, desired relayForwardSpec) (float64, error) {
	if n.forward != nil && n.forward.spec != desired {
		n.forward.stop()
		n.forward = nil
	}
	peer, rtt, err := desired.measure(ctx)
	if err != nil {
		return 0, err
	}
	if n.forward != nil && n.forward.peer == peer {
		return rtt, nil
	}
	n.forward.stop()
	n.forward = nil
	listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithCancel(ctx)
	n.forward = &relayForward{spec: desired, peer: peer, listener: listener, cancel: cancel}
	go acceptRelayForward(ctx, listener, peer)
	log.Printf("Relay chain %d forwarding on TCP %d", desired.ID, port)
	return rtt, nil
}

func acceptRelayForward(ctx context.Context, listener net.Listener, peer string) {
	slots := make(chan struct{}, 256)
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				forwardRelayConnection(ctx, client, peer)
			}()
		default:
			_ = client.Close()
		}
	}
}

func forwardRelayConnection(ctx context.Context, client net.Conn, peer string) {
	defer client.Close()
	server, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", peer)
	if err != nil {
		return
	}
	defer server.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = server.Close()
	})
	defer stop()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(server, client)
		_ = server.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	_, _ = io.Copy(client, server)
	_ = client.(*net.TCPConn).CloseWrite()
	<-done
}
