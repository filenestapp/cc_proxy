package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// relayProbe is deliberately small. It only listens on numeric loopback and
// only answers the STCP-authenticated relay observer's bounded GET /rtt
// request. The response binds a timing sample to its line and revision.
type relayProbe struct {
	listener net.Listener
	port     int
	mu       sync.RWMutex
	lineID   int64
	revision int64
	secret   string
	done     chan struct{}
}

func newRelayProbe(lineID, revision int64, secret string, port int) (*relayProbe, error) {
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	p := &relayProbe{listener: listener, port: listener.Addr().(*net.TCPAddr).Port, lineID: lineID, revision: revision, secret: secret, done: make(chan struct{})}
	go p.serve()
	return p, nil
}

func (p *relayProbe) Set(lineID, revision int64, secret string) {
	p.mu.Lock()
	p.lineID, p.revision, p.secret = lineID, revision, secret
	p.mu.Unlock()
}

func (p *relayProbe) response(nonce string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return relayProbeResponse(p.lineID, p.revision, p.secret, nonce)
}

func relayProbeResponse(lineID, revision int64, secret, nonce string) string {
	payload := fmt.Sprintf("ccproxy-relay %d %d %s", lineID, revision, nonce)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(payload))
	return payload + " " + hex.EncodeToString(mac.Sum(nil)) + "\n"
}

var relayNonce = regexp.MustCompile("^[0-9a-f]{32}$")

func (p *relayProbe) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.done:
				return
			default:
				return
			}
		}
		go p.handle(conn)
	}
}

func (p *relayProbe) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(io.LimitReader(conn, 2048))
	for requestNumber := 0; requestNumber < 2; requestNumber++ {
		request, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(request)
		if len(fields) != 3 || fields[0] != "GET" || fields[2] != "HTTP/1.1" {
			return
		}
		nonce, ok := strings.CutPrefix(fields[1], "/rtt/")
		if !ok || !relayNonce.MatchString(nonce) {
			return
		}
		for {
			header, err := reader.ReadString('\n')
			if err != nil || header == "\r\n" {
				if err != nil {
					return
				}
				break
			}
		}
		body := p.response(nonce)
		connection := "keep-alive"
		if requestNumber == 1 {
			connection = "close"
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "+fmt.Sprint(len(body))+"\r\nConnection: "+connection+"\r\n\r\n"+body); err != nil {
			return
		}
	}
}

func (p *relayProbe) Close() {
	select {
	case <-p.done:
		return
	default:
		close(p.done)
		_ = p.listener.Close()
	}
}
