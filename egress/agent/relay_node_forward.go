package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

// A forwarding node handles this prefix locally. FRP's TLS stream starts with
// a different byte and is forwarded intact to the terminal relay.
const relayProbePrefix byte = 0
const frpsTLSPrefix byte = 0x17

type relayForwardSpec struct {
	ID          int64  `json:"chain_id"`
	Revision    int64  `json:"revision"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	ServerName  string `json:"tls_server_name"`
	CA          string `json:"ca_pem"`
	ForwardPeer bool   `json:"forward_peer"`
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
		return "", 0, errors.New("invalid next relay configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", p.Address)
	if err != nil {
		return "", 0, err
	}
	var conn net.Conn
	for _, address := range addresses {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(address.String(), strconv.Itoa(p.Port)))
		if err == nil {
			break
		}
	}
	if conn == nil {
		if err == nil {
			err = errors.New("the next relay has no IPv4 address")
		}
		return "", 0, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	prefix := frpsTLSPrefix
	if p.ForwardPeer {
		prefix = relayProbePrefix
	}
	if _, err := conn.Write([]byte{prefix}); err != nil {
		return "", 0, err
	}
	stream := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: p.ServerName})
	if err := stream.HandshakeContext(ctx); err != nil {
		return "", 0, err
	}
	if _, err := relayProbePing(stream); err != nil {
		return "", 0, err
	}
	rtt, err := relayProbePing(stream)
	if err != nil {
		return "", 0, err
	}
	// Forward to the address whose certificate was checked, without resolving it again.
	return conn.RemoteAddr().String(), max(rtt, 0.001), nil
}

func relayProbePing(stream io.ReadWriter) (float64, error) {
	frame := [12]byte{0, 2, 0, 1}
	if _, err := rand.Read(frame[8:]); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := stream.Write(frame[:]); err != nil {
		return 0, err
	}
	var response [12]byte
	if _, err := io.ReadFull(stream, response[:]); err != nil {
		return 0, err
	}
	elapsed := time.Since(start)
	frame[3] = 2
	if response != frame {
		return 0, errors.New("relay returned an invalid ping acknowledgment")
	}
	return float64(elapsed) / float64(time.Millisecond), nil
}

func answerRelayProbe(client net.Conn, certificatePath string) {
	certificate, err := tls.LoadX509KeyPair(certificatePath, certificatePath)
	if err != nil {
		return
	}
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	stream := tls.Server(client, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
	for range 2 {
		var frame [12]byte
		if _, err := io.ReadFull(stream, frame[:]); err != nil ||
			[8]byte(frame[:8]) != [8]byte{0, 2, 0, 1} {
			return
		}
		frame[3] = 2
		if _, err := stream.Write(frame[:]); err != nil {
			return
		}
	}
}

func (n *relayNode) syncForward(ctx context.Context, port int, desired relayForwardSpec, certificatePath string) (float64, error) {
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
	go acceptRelayForward(ctx, listener, peer, certificatePath)
	log.Printf("Relay chain %d forwarding on TCP %d", desired.ID, port)
	return rtt, nil
}

func acceptRelayForward(ctx context.Context, listener net.Listener, peer, certificatePath string) {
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
				defer client.Close()
				var prefix [1]byte
				_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(client, prefix[:]); err != nil {
					return
				}
				if prefix[0] == relayProbePrefix {
					answerRelayProbe(client, certificatePath)
					return
				}
				_ = client.SetReadDeadline(time.Time{})
				forwardRelayConnection(ctx, client, peer, prefix[:])
			}()
		default:
			_ = client.Close()
		}
	}
}

func forwardRelayConnection(ctx context.Context, client net.Conn, peer string, prefix []byte) {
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
	if _, err := server.Write(prefix); err != nil {
		return
	}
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
