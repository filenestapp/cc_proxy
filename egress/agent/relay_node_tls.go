package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

const relayLeafRenewBefore = 7 * 24 * time.Hour

// The node's private CA stays on disk and signs only its own ingress certificate.
func relayNodeTLS(dir, host string, now time.Time) (ca []byte, renewed bool, err error) {
	authority := filepath.Join(dir, "tls-ca.pem")
	leaf := filepath.Join(dir, "tls-server.pem")
	caFile, err := os.ReadFile(authority)
	if errors.Is(err, os.ErrNotExist) {
		template := &x509.Certificate{Subject: pkix.Name{CommonName: "aifree relay CA"}, BasicConstraintsValid: true,
			IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, NotAfter: now.AddDate(5, 0, 0)}
		caFile, err = createRelayCertificate(template, nil, nil, now)
		if err == nil {
			err = writeFile(authority, caFile)
		}
	}
	if err != nil {
		return nil, false, err
	}
	pair, err := tls.X509KeyPair(caFile, caFile)
	if err != nil {
		return nil, false, errors.New("relay CA key pair is invalid")
	}
	cert := pair.Leaf
	if cert == nil || !cert.IsCA || now.Before(cert.NotBefore) || cert.NotAfter.Sub(now) < relayLeafRenewBefore {
		return nil, false, errors.New("relay CA is expired or nearing expiry; replace this installation")
	}
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	if existing, err := tls.LoadX509KeyPair(leaf, leaf); err == nil && relayLeafUsable(existing.Leaf, cert, host, now) {
		return ca, false, nil
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: host}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotAfter: minTime(now.AddDate(0, 3, 0), cert.NotAfter),
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	data, err := createRelayCertificate(template, cert, pair.PrivateKey, now)
	if err != nil {
		return nil, false, err
	}
	return ca, true, writeFile(leaf, data)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func relayLeafUsable(leaf, ca *x509.Certificate, host string, now time.Time) bool {
	if leaf == nil || leaf.NotAfter.Sub(now) < relayLeafRenewBefore {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, CurrentTime: now})
	return err == nil
}

func createRelayCertificate(template, parent *x509.Certificate, signer any, now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template.NotBefore = now.Add(-time.Hour)
	if parent == nil {
		parent, signer = template, key
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	secret, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: secret})...), nil
}

func relayServerTOML(cfg relayNodeConfig, leaf string) []byte {
	// Only the FRP control listener is public. STCP needs no remote port.
	return fmt.Appendf(nil, `bindAddr = "0.0.0.0"
bindPort = %[1]d
proxyBindAddr = "127.0.0.1"
allowPorts = [{single = %[1]d}]
auth.method = "token"
auth.token = "%[2]s"
transport.tls.force = true
transport.tls.certFile = %[3]s
transport.tls.keyFile = %[3]s
`, cfg.Port, cfg.Token, strconv.Quote(leaf))
}

func (n *relayNode) ensureIngress(ctx context.Context, cfg relayNodeConfig) (string, error) {
	ca, renewed, err := relayNodeTLS(n.dir, cfg.Address, time.Now())
	if err != nil {
		return "", err
	}
	path := filepath.Join(n.dir, "frps.toml")
	data := relayServerTOML(cfg, filepath.Join(n.dir, "tls-server.pem"))
	old, _ := os.ReadFile(path)
	if renewed || !bytes.Equal(old, data) || !n.ingress.running() {
		candidate := filepath.Join(n.dir, "candidate-frps.toml")
		if err := writeFile(candidate, data); err != nil {
			return "", err
		}
		defer os.Remove(candidate)
		verify, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := exec.CommandContext(verify, n.frps, "verify", "-c", candidate).Run()
		cancel()
		if err != nil {
			return "", errors.New("frps rejected the relay configuration")
		}
		if err := os.Rename(candidate, path); err != nil {
			return "", err
		}
		n.ingress.stop()
		n.ingress, err = launchRelayNodeProcess(ctx, n.frps, path)
		if err != nil {
			return "", err
		}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Address, RootCAs: roots}
	if err := waitRelayNode(ctx, n.ingress, func() error {
		return checkRelayIngress(ctx, cfg.Port, tlsConfig)
	}); err != nil {
		return "", err
	}
	return string(ca), nil
}

func checkRelayIngress(ctx context.Context, port int, config *tls.Config) error {
	ctx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()
	dialer := net.Dialer{}
	sock, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer sock.Close()
	deadline, _ := ctx.Deadline()
	_ = sock.SetDeadline(deadline)
	// FRP's TLS discriminator precedes the standard TLS handshake.
	if _, err := sock.Write([]byte{0x17}); err != nil {
		return err
	}
	return tls.Client(sock, config).HandshakeContext(ctx)
}

func waitRelayNode(ctx context.Context, p *relayNodeProcess, check func() error) error {
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		if !p.running() {
			return errors.New("the relay process exited; check the port and installation")
		}
		if err := check(); err == nil && p.running() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout.C:
			return errors.New("the relay process did not become reachable")
		case <-time.After(200 * time.Millisecond):
		}
	}
}
