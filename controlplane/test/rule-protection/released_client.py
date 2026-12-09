"""Exercise signed desktop tunnel helpers and real HTTPS on isolated native runners."""

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "subscription"))
from native_transport import LOOPBACK, pinned_binaries, port, write

HEALTH = "aifree.sg"
PROTECTED = "downloads.aifree.sg"
FRESH = "app.aifree.sg"
ASSET = f"https://{PROTECTED}/desktop/stable.json"
ORDINARY = "https://example.com/"
REALITY_NAME = "www.microsoft.com"
FAKE = ipaddress.ip_network("198.18.0.0/15")


def resolve(host):
    return socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]


def is_fake(address):
    return ipaddress.ip_address(address) in FAKE


def run(args, **kwargs):
    return subprocess.run([str(arg) for arg in args], encoding="utf-8", errors="replace", capture_output=True, **kwargs)


def eventually(condition, message, timeout=40):
    expires = time.monotonic() + timeout
    while time.monotonic() < expires:
        try:
            value = condition()
            if value:
                return value
        except (OSError, ValueError):
            pass
        time.sleep(0.35)
    raise AssertionError(message)


@contextlib.contextmanager
def child(command, log):
    with log.open("wb") as output:
        process = subprocess.Popen([str(arg) for arg in command], stdout=output,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def open_port(number):
    with socket.create_connection((LOOPBACK, number), timeout=1):
        return True


def request(url, forced_ip=None):
    host = url.split("/")[2]
    args = ["curl.exe" if os.name == "nt" else "/usr/bin/curl", "--noproxy", "*",
            "--ipv4", "--http1.1", "--silent", "--show-error", "--connect-timeout", "3",
            "--max-time", "8", "--write-out", "\n%{http_code}", url]
    if forced_ip:
        args += ["--resolve", f"{host}:443:{forced_ip}"]
    result = run(args, timeout=10)
    body, _, code = result.stdout.rpartition("\n")
    return result.returncode, code, body


def require_https(url, expected_version=None):
    returncode, code, body = request(url)
    assert returncode == 0 and code == "200", f"{url} returned HTTP {code} with curl exit {returncode}"
    if expected_version:
        assert json.loads(body)["version"] == expected_version, "unexpected stable version"


def require_blocked(address=None):
    returncode, code, _ = request(ASSET, address)
    assert returncode != 0 and code == "000", f"protected HTTPS received HTTP {code} during hold"


def client_config(sample, client_port, vpn_id, public_key, short_id):
    config = json.loads(sample.read_text())
    entry = config["outbounds"][0]
    entry.update(server=LOOPBACK, server_port=client_port, uuid=vpn_id)
    entry["tls"]["server_name"] = REALITY_NAME
    entry["tls"]["reality"].update(public_key=public_key, short_id=short_id)
    for rule in config["dns"]["rules"] + config["route"]["rules"]:
        if "domain_suffix" in rule:
            rule["domain_suffix"] = [HEALTH]
    return config


def exit_config(listen_port, route, vpn_id, private_key, short_id, addresses, reject_health):
    rules = []
    if reject_health:
        rules.append({"domain": [HEALTH], "action": "reject"})
    rules.extend({"domain": [host], "action": "route", "override_address": addresses[host],
                  "outbound": "internet"} for host in (HEALTH, PROTECTED))
    return {
        "log": {"level": "info", "timestamp": True},
        "inbounds": [{"type": "vless", "tag": route, "listen": LOOPBACK, "listen_port": listen_port,
                      "users": [{"uuid": vpn_id, "name": "test-device", "flow": "xtls-rprx-vision"}],
                      "tls": {"enabled": True, "server_name": REALITY_NAME,
                              "reality": {"enabled": True, "private_key": private_key, "short_id": [short_id],
                                          "handshake": {"server": addresses[REALITY_NAME], "server_port": 443}}}}],
        "outbounds": [{"type": "direct", "tag": "internet"}],
        "route": {"rules": rules, "final": "internet", "auto_detect_interface": True},
    }


def start_relay(lab, out, frps, frpc, exit_port):
    broker_port, visitor_port = port(), port()
    token, secret = uuid.uuid4().hex, uuid.uuid4().hex
    broker = write(out / "frps.toml", f'bindAddr = "{LOOPBACK}"\nbindPort = {broker_port}\n'
                                     f'auth.method = "token"\nauth.token = "{token}"\n')
    lab.enter_context(child([frps, "-c", broker], out / "frps.log"))
    eventually(lambda: open_port(broker_port), "relay did not listen")
    common = f'serverAddr = "{LOOPBACK}"\nserverPort = {broker_port}\nauth.method = "token"\n' \
             f'auth.token = "{token}"\nloginFailExit = false\n'
    export = write(out / "relay-export.toml", common + '\n[[proxies]]\nname = "test-vless"\ntype = "stcp"\n'
                   f'localIP = "{LOOPBACK}"\nlocalPort = {exit_port}\nsecretKey = "{secret}"\n')
    visitor = write(out / "relay-visitor.toml", common + '\n[[visitors]]\nname = "test-visitor"\ntype = "stcp"\n'
                    f'serverName = "test-vless"\nbindAddr = "{LOOPBACK}"\nbindPort = {visitor_port}\n'
                    f'secretKey = "{secret}"\n')
    lab.enter_context(child([frpc, "-c", export], out / "relay-export.log"))
    lab.enter_context(child([frpc, "-c", visitor], out / "relay-visitor.log"))
    eventually(lambda: open_port(visitor_port), "relay visitor did not listen")
    return visitor_port


def active_status(status_path, connection):
    value = json.loads(status_path.read_text())
    if value.get("connection_id") != connection:
        return None
    if value.get("state") == "failed":
        raise RuntimeError(value.get("message") or "released supervisor failed")
    return value if value.get("guard_scope") else None


def wait_verified(status_path, connection, expected, replaced_pid=None):
    def check():
        current = active_status(status_path, connection)
        return current if (current and current.get("guard_verified") is expected
                           and current.get("pid") and current["pid"] != replaced_pid) else None

    return eventually(check, f"the released supervisor did not report guard_verified={expected}")


def kill_transport(pid):
    if os.name == "nt":
        run(["taskkill", "/PID", pid, "/F"], timeout=10, check=True)
    else:
        os.kill(pid, signal.SIGKILL)


def qualify(mode, args, binaries, proof, sample, status_path, addresses, keys):
    out = args.output / mode
    out.mkdir()
    state = out / "device"
    state.mkdir()
    connection, vpn_id, short_id = uuid.uuid4().hex, str(uuid.uuid4()), uuid.uuid4().hex[:8]
    exit_port = port()
    private_key, public_key = keys
    with contextlib.ExitStack() as lab:
        client_port = exit_port
        if mode == "relay":
            client_port = start_relay(lab, out, proof["frps"], binaries["frpc"], exit_port)
        client = client_config(sample, client_port, vpn_id, public_key, short_id)
        write(state / "sing-box.json", client)
        write(state / "connection-id", connection)
        write(state / "protect-proxy-rules", "1")
        heartbeat = write(state / "heartbeat", "1")
        stopped = threading.Event()
        beat = threading.Thread(target=lambda: heartbeat_loop(heartbeat, stopped), daemon=True)
        beat.start()
        lab.callback(stopped.set)
        exit_file = out / "exit.json"

        def exit_command(reject_health, phase):
            write(exit_file, exit_config(exit_port, mode, vpn_id, private_key, short_id, addresses, reject_health))
            log = out / f"exit-{phase}.log"
            cmd = [binaries["sing_box"], "run", "-c", exit_file]
            return cmd, log

        tunnel_cmd = [binaries["aifree"], "--state-dir", state, "tunnel",
                      "--singbox", binaries["sing_box"], "--heartbeat-timeout", "30",
                      "--connection-id", connection]
        with child(tunnel_cmd, out / "supervisor.log") as supervisor:
            try:
                cmd, before_log = exit_command(False, "before")
                with child(cmd, before_log):
                    initial = wait_verified(status_path, connection, True)
                    fake = eventually(lambda: fake_dns(PROTECTED), "system DNS did not return a Fake-IP")
                    require_https(ASSET, args.version)
                    require_https(ORDINARY)
                failure_started = time.monotonic()
                # The owned transport is killed while the exit is down, leaving the policy process alive.
                kill_transport(initial["pid"])
                blocked = wait_verified(status_path, connection, False, replaced_pid=initial["pid"])
                assert blocked["supervisor_pid"] == initial["supervisor_pid"]
                assert blocked["pid"] != initial["pid"], "transport was not replaced"
                assert resolve(PROTECTED) == fake, "the cached Fake-IP changed during the outage"
                fresh_before = eventually(lambda: fake_dns(FRESH), "new rule lookup did not return a Fake-IP")
                require_blocked()
                require_blocked(fake)
                require_blocked(addresses[PROTECTED])
                require_https(ORDINARY)
                outage_ms = round((time.monotonic() - failure_started) * 1000)

                cmd, verifying_log = exit_command(True, "verify-held")
                with child(cmd, verifying_log):
                    probe_file = write(out / "unprivileged-exit-check.json", {
                        "log": {"disabled": True}, "outbounds": [client["outbounds"][0]],
                        "route": {"auto_detect_interface": True},
                    })

                    def usable_backend():
                        direct = run([binaries["sing_box"], "-c", probe_file, "tools", "fetch",
                                      "--outbound", "egress", ASSET], timeout=6)
                        return direct.returncode == 0 and json.loads(direct.stdout)["version"] == args.version

                    def candidate_available():
                        try:
                            return usable_backend()
                        except subprocess.TimeoutExpired:
                            return False

                    eventually(candidate_available, "restored transport never carried the independent test request")
                    eventually(lambda: f"connection to {HEALTH}:443" in verifying_log.read_text(errors="replace"),
                               "the health check did not reach the verifying exit")
                    assert wait_verified(status_path, connection, False)["supervisor_pid"] == initial["supervisor_pid"]
                    require_blocked()
                    require_https(ORDINARY)

                recovery_started = time.monotonic()
                cmd, after_log = exit_command(False, "after")
                with child(cmd, after_log):
                    recovered = wait_verified(status_path, connection, True)
                    assert recovered["supervisor_pid"] == initial["supervisor_pid"]
                    recovery_ms = round((time.monotonic() - recovery_started) * 1000)
                    assert resolve(PROTECTED) == fake and resolve(FRESH) == fresh_before
                    require_https(ASSET, args.version)
                    require_https(ORDINARY)
                for witness in (before_log, verifying_log, after_log):
                    logs = witness.read_text(errors="replace")
                    assert f"inbound/vless[{mode}]" in logs and f"{PROTECTED}:443" in logs, "missing exit-side HTTPS witness"
                return {"mode": mode, "fake_ip": fake, "fresh_fake_ip": fresh_before,
                        "blocked_new_and_cached_addresses": True, "ordinary_https": True,
                        "held_until_verified": True, "proxy_https_restored": True,
                        "outage_observed_ms": outage_ms, "verified_recovery_ms": recovery_ms,
                        "exit_log_witness": True}
            finally:
                write(state / "stop", "1")
                (state / "protect-proxy-rules").unlink(missing_ok=True)
                supervisor.wait(timeout=15)


def heartbeat_loop(heartbeat, stopped):
    while not stopped.wait(1):
        heartbeat.touch()


def fake_dns(host):
    address = resolve(host)
    return address if is_fake(address) else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--helpers", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("AIFREE_ISOLATED_RELEASE_TEST") != "1":
        parser.error("Run this privileged test only in a disposable QA environment.")
    args.output.mkdir(parents=True, exist_ok=True)
    ext = ".exe" if os.name == "nt" else ""
    binaries = {name.replace("-", "_"): args.helpers / (name + ext)
                for name in ("aifree", "sing-box", "frpc")}
    version = run([binaries["aifree"], "--version"], check=True, timeout=10).stdout.strip()
    assert version == f"aifree {args.version}", version
    addresses = {host: resolve(host) for host in (HEALTH, PROTECTED, REALITY_NAME)}
    assert not is_fake(addresses[PROTECTED]), "runner began with a lingering Fake-IP mapping"
    require_https(ASSET, args.version)
    require_https(ORDINARY)
    generators = run([binaries["sing_box"], "generate", "reality-keypair"], check=True, timeout=10)
    keys = [re.search(rf"{kind}Key:\s*(\S+)", generators.stdout).group(1) for kind in ("Private", "Public")]
    pins = pinned_binaries(args.output)
    base = Path(os.environ["ProgramData"]) if os.name == "nt" else Path("/Library/Application Support")
    status_path = base / "CCProxy" / "status.json"
    source = Path(__file__).resolve().parents[3]
    sample = source / "client/core/tests/fixtures/app-domains.json"
    proof = {"frps": pins["frps"]}
    result = {"version": version, "platform": sys.platform, "modes": []}
    for mode in ("direct", "relay"):
        result["modes"].append(qualify(mode, args, binaries, proof, sample, status_path, addresses, keys))
        write(args.output / "result.json", result)
        print(json.dumps(result["modes"][-1]), flush=True)
