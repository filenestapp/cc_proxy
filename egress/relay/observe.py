#!/usr/bin/env python3
"""Measure a relay's established STCP link to its assigned exit. Run next to frps."""

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_control_plane(url, cafile):
    parts = urllib.parse.urlsplit(url)
    loopback = parts.hostname == "localhost"
    try:
        loopback = loopback or ipaddress.ip_address(parts.hostname).is_loopback
    except ValueError:
        pass
    if parts.username or parts.password or parts.query or parts.fragment or not parts.hostname:
        raise ValueError("invalid control-plane URL")
    if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
        raise ValueError("the control plane requires HTTPS")
    return urllib.request.build_opener(
        NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cafile))
    )


def api(opener, url, token, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    )
    with opener.open(req, timeout=5) as res:
        if res.status == 204:
            return None
        body = res.read(131073)
        if len(body) > 131072:
            raise ValueError("oversized control-plane response")
        return json.loads(body)


def stop(child):
    if child and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def start_visitor(frpc, config, state_dir):
    for key in ("server_addr", "tls_server_name", "probe_proxy_name"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", config[key]):
            raise ValueError("invalid relay endpoint")
    for key in ("probe_secret_key", "auth_token"):
        if not re.fullmatch(r"[A-Za-z0-9_.~+/=-]{16,256}", config[key]):
            raise ValueError("invalid relay credential")
    if not isinstance(config["server_port"], int) or not 0 < config["server_port"] <= 65535:
        raise ValueError("invalid relay port")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    ca = state_dir / "ca.pem"
    ca.write_text(config["ca_pem"])
    settings = state_dir / "observer.toml"
    # The private directory is removed on exit. Credentials never enter argv.
    settings.write_text(
        f"serverAddr = {json.dumps(config['server_addr'])}\nserverPort = {config['server_port']}\n"
        'loginFailExit = true\nauth.method = "token"\nauth.token = "{{ .Envs.FRP_AUTH_TOKEN }}"\n'
        f"transport.tls.enable = true\ntransport.tls.trustedCaFile = {json.dumps(str(ca))}\n"
        f"transport.tls.serverName = {json.dumps(config['tls_server_name'])}\n"
        '[[visitors]]\nname = "link-observer"\ntype = "stcp"\n'
        f"serverName = {json.dumps(config['probe_proxy_name'])}\nsecretKey = {json.dumps(config['probe_secret_key'])}\n"
        f'bindAddr = "127.0.0.1"\nbindPort = {port}\n'
    )
    settings.chmod(0o600)
    child = subprocess.Popen(
        [frpc, "-c", str(settings)],
        env={**os.environ, "FRP_AUTH_TOKEN": config["auth_token"]},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return child, port


def backhaul_sample(port, cfg):
    deadline = time.monotonic() + 5
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        for sample in range(2):
            # The first challenge establishes the STCP work connection. Time the
            # second on that same socket, including the return of the signed body.
            nonce = secrets.token_hex(16)
            prefix = f"ccproxy-relay {cfg['line_id']} {cfg['revision']} {nonce}"
            signature = hmac.new(
                cfg["probe_secret_key"].encode(), prefix.encode(), hashlib.sha256
            ).hexdigest()
            if sample:
                if connection.sock is None:
                    raise ValueError("responder closed the warmed connection")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                connection.sock.settimeout(remaining)
            start = time.monotonic_ns()
            connection.request("GET", "/rtt/" + nonce)
            response = connection.getresponse()
            body = response.read(193)
            elapsed = (time.monotonic_ns() - start) / 1_000_000
            if response.status != 200 or not hmac.compare_digest(body, f"{prefix} {signature}\n".encode()):
                raise ValueError("invalid exit response")
        if time.monotonic() > deadline:
            raise TimeoutError()
        return {"state": "ok", "rtt_ms": max(0.001, elapsed)}
    except TimeoutError:
        return {"state": "timeout", "rtt_ms": None}
    except (OSError, ValueError, http.client.HTTPException):
        return {"state": "unavailable", "rtt_ms": None}
    finally:
        connection.close()


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--cp", required=True)
    args.add_argument(
        "--credentials", required=True, type=Path, help="private JSON file from the admin observer endpoint"
    )
    args.add_argument("--frpc", default="frpc")
    args.add_argument("--cafile")
    args.add_argument("--once", action="store_true")
    opts = args.parse_args()
    bootstrap = json.loads(opts.credentials.read_text())
    line, token = int(bootstrap["line_id"]), bootstrap["observer_token"]
    opener = open_control_plane(opts.cp, opts.cafile)
    base = opts.cp.rstrip("/") + f"/relay-observer/{line}"
    child, current, port = None, None, 0
    with tempfile.TemporaryDirectory(prefix="aifree-observer-") as tmp:
        try:
            while True:
                try:
                    cfg = api(opener, base + "/config", token)
                    if cfg and cfg["line_id"] != line:
                        raise ValueError("line mismatch")
                    if cfg != current or (cfg and (not child or child.poll() is not None)):
                        stop(child)
                        child, current = None, None
                        if cfg:
                            child, port = start_visitor(opts.frpc, cfg, Path(tmp))
                            current = cfg
                            # frpc starts its local listener after an authenticated login.
                            deadline = time.monotonic() + 5
                            while child.poll() is None and time.monotonic() < deadline:
                                try:
                                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                                        break
                                except OSError:
                                    time.sleep(0.1)
                    if cfg:
                        sample = (
                            backhaul_sample(port, cfg)
                            if child.poll() is None
                            else {"state": "unavailable", "rtt_ms": None}
                        )
                        api(
                            opener,
                            base + "/latency",
                            token,
                            dict(sample, revision=cfg["revision"], measured_at=time.time()),
                        )
                        if opts.once:
                            return int(sample["state"] != "ok")
                except (OSError, ValueError, KeyError, http.client.HTTPException) as err:
                    stop(child)
                    child, current = None, None
                    print("Relay measurement failed (" + type(err).__name__ + ")", flush=True)
                    if opts.once:
                        return 1
                if opts.once:
                    return 0
                time.sleep(10)
        finally:
            stop(child)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    raise SystemExit(main())
