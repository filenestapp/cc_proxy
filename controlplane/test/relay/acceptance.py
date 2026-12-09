#!/usr/bin/env python3
"""Run the desktop route contract on isolated client, relay, exit and destination networks.

Default: the public Direct/Relay regression (exit on a shared network, Direct, relay, optional timing checks).

--nat: the exit sits behind an explicit test-owned NAT gateway on a home bridge without Docker masquerade. It
reaches the control plane and the relay only by outbound connections through the gateway; inbound forwarding stays
closed for the whole run. The destination must observe the gateway's public IPv4 for relayed application requests.

--headless-cli: run the Linux CLI on the default lab with a real TUN and a separate unprivileged client user.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
USER_PORT, OTHER_PORT = 20443, 20444
LARGE = 262144
NAT_CHAINS = ("EXIT_CP", "EXIT_RELAY", "INBOUND_NEW")


def command(*args, cwd=None, env=None, check=True, input=None):
    result = subprocess.run(args, cwd=cwd, env=env, input=input, capture_output=True, text=True, check=False)
    if check and result.returncode:
        # Command arguments may contain short-lived credentials.
        detail = result.stderr[-1000:]
        if args[0] == "cargo":
            detail += result.stdout[-1800:]
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {detail}")
    return result


def wait_for(label, test, seconds=45):
    end = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < end:
        try:
            result = test()
            if result:
                return result
        except (OSError, ValueError, RuntimeError, AssertionError) as error:
            last_error = error
        time.sleep(0.4)
    raise RuntimeError("timed out waiting for " + label) from last_error


def save(path, content):
    path.write_text(content)
    path.chmod(0o600)


# --- pure helpers (unit-tested in test_acceptance_helpers.py) ----------------------------------------------------


def override_toml(text, overrides):
    """Replace the value of each key named in overrides; other lines stay as they are."""
    out = []
    for line in text.splitlines():
        key = line.partition("=")[0].strip()
        out.append(key + " = " + overrides[key] if "=" in line and key in overrides else line)
    return "\n".join(out) + "\n"


def forward_counters(listing):
    """Sum packets and bytes per jump target in `iptables -L FORWARD -v -n -x` output."""
    counters = {}
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0].isdigit() and fields[1].isdigit() and fields[2] in NAT_CHAINS:
            packets, size = counters.get(fields[2], (0, 0))
            counters[fields[2]] = (packets + int(fields[0]), size + int(fields[1]))
    return {chain: counters.get(chain, (0, 0)) for chain in NAT_CHAINS}


def interface_for(addr_listing, address):
    """The interface carrying address in `ip -o -4 addr show` output."""
    for line in addr_listing.splitlines():
        fields = line.split()
        if "inet" in fields and fields[fields.index("inet") + 1].split("/")[0] == address:
            return fields[1].split("@")[0]
    raise ValueError("no interface has " + address)


def established_peers(ss_listing, port):
    """Peer IPv4 addresses of established TCP connections to local port, from `ss -tnH` output."""
    peers = set()
    for line in ss_listing.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[0] == "ESTAB" and fields[3].rsplit(":", 1)[-1] == str(port):
            peers.add(fields[4].rsplit(":", 1)[0].removeprefix("[::ffff:").removesuffix("]"))
    return peers


def destination_saw(log, path):
    """Source addresses the destination logged for exactly this request path."""
    seen = []
    for line in log.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("path") == path:
            seen.append(entry.get("src"))
    return seen


def sanitize(evidence, secret_values, prefix):
    """Evidence JSON with container names reduced to role names and every known credential removed."""
    text = json.dumps(evidence, indent=2, sort_keys=True).replace(prefix + "-", "")
    for value in secret_values:
        if value and len(value) >= 8:
            text = text.replace(value, "[redacted]")
    return text + "\n"


# --- lab setup ----------------------------------------------------------------------------------------------------


def extract_pinned(assets, out, pins_file, arch, programs):
    pins = json.loads((ROOT / "controlplane/install" / pins_file).read_text())
    asset = pins["assets"]["linux-" + arch]
    archive = assets / asset["file"]
    if hashlib.sha256(archive.read_bytes()).hexdigest() != asset["sha256"]:
        raise ValueError("incorrect SHA-256 for " + archive.name)
    with tarfile.open(archive) as tar:
        for program in programs:
            member = archive.name.removesuffix(".tar.gz") + "/" + program
            with tar.extractfile(member) as src, (out / program).open("wb") as dest:
                shutil.copyfileobj(src, dest)
            (out / program).chmod(0o755)


def certificates(directory):
    def openssl(*args):
        command("openssl", *args, cwd=directory)

    openssl(
        "req",
        "-new",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=relay-lab CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    for name in ("cp", "frps", "handshake.test"):
        openssl(
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=" + name,
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
        )
        save(
            directory / "ext",
            f"subjectAltName=DNS:{name},IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n",
        )
        openssl(
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            name + ".pem",
        )


class Lab:
    def __init__(self, directory, image, nat_image=None, managed=False):
        self.directory = directory
        self.image = image
        self.prefix = "ccrelay-" + secrets.token_hex(4)
        self.containers = []
        self.networks = []
        self.admin = secrets.token_hex(24)
        self.frp_token = secrets.token_hex(24)
        self.nat_image = nat_image
        self.managed = managed
        self.owned_images = []
        self.secret_values = [self.admin, self.frp_token]
        self.evidence = {"mode": "nat", "roles": {}, "checks": []}

    def network(self, label, *options):
        name = self.prefix + "-" + label
        command("docker", "network", "create", *options, name)
        self.networks.append(name)
        return name

    def start(self, role, network, args, options=(), image=None):
        name = self.prefix + "-" + role
        command(
            "docker",
            "run",
            "-d",
            "--name",
            name,
            "--network",
            network,
            "--network-alias",
            role,
            *options,
            image or self.image,
            *args,
        )
        self.containers.append(name)
        return name

    def exec(self, name, *args, check=True):
        return command("docker", "exec", name, *args, check=check)

    def request(self, path, token=None, body=None, method=None):
        req = urllib.request.Request(
            self.url + path, method=method, data=json.dumps(body).encode() if body is not None else None
        )
        if token:
            req.add_header("Authorization", "Bearer " + token)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=5) as response:
            raw = response.read()
            return json.loads(raw) if raw else None

    def close(self):
        for name in reversed(self.containers):
            command("docker", "rm", "-f", name, check=False)
        for network in reversed(self.networks):
            command("docker", "network", "rm", network, check=False)
        for image in self.owned_images:
            command("docker", "image", "rm", "-f", image, check=False)

    def native_timings(self, client_dir, frps, ca, frpc, singbox):
        gateway_port = command("docker", "port", frps, "7003/tcp").stdout.strip().rsplit(":", 1)[1]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        # The same visitor mapping is reached through Docker's loopback publication.
        lines = (client_dir / "frpc-visitor.toml").read_text().splitlines()
        overrides = {"serverAddr": '"127.0.0.1"', "serverPort": gateway_port, "bindPort": str(port)}
        visitor = client_dir / "native-visitor.toml"
        save(
            visitor,
            "\n".join(
                key + " = " + overrides[key] if (key := line.partition("=")[0].strip()) in overrides else line
                for line in lines
            )
            + "\n",
        )
        config = json.loads((client_dir / "sing-box.json").read_text())
        outbound = config["outbounds"][0]
        outbound["server_port"] = port
        fingerprint = hashlib.sha256(
            json.dumps(outbound, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        path = client_dir / "native-app.json"
        save(path, json.dumps(config))
        environment = {**os.environ, "FRP_AUTH_TOKEN": (client_dir / "frp-token").read_text().strip()}
        process = subprocess.Popen(
            [str(frpc), "-c", str(visitor)],
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:

            def listening():
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    return True

            wait_for("native visitor", listening, 8)
            measured = command(
                "cargo",
                "test",
                "--locked",
                "-q",
                "-p",
                "ccproxy-desktop",
                "latency::tests::measure_native_lab_path",
                "--",
                "--ignored",
                "--nocapture",
                cwd=ROOT / "client",
                env={
                    **os.environ,
                    "AIFREE_NATIVE_LAB_CONFIG": str(path),
                    "AIFREE_NATIVE_LAB_FINGERPRINT": fingerprint,
                    "AIFREE_NATIVE_LAB_SINGBOX": str(singbox),
                    "AIFREE_NATIVE_LAB_CA": str(ca),
                    "AIFREE_NATIVE_LAB_INGRESS_PORT": gateway_port,
                },
            )
            values = next(
                line.split() for line in measured.stdout.splitlines() if line.startswith("NATIVE_RTT ")
            )
            return float(values[1]), float(values[2])
        finally:
            process.terminate()
            process.wait(timeout=5)

    def delay_check(self, frps, client_dir, token, observer, ca, native_frpc, native_singbox):
        """Apply delay to each side of the relay and compare actual desktop and observer readings."""

        def native():
            return self.native_timings(client_dir, frps, ca, native_frpc, native_singbox)

        def observed():
            creds = self.request("/admin/hosts/exit/relay/observer", self.admin)
            save(observer / "credentials.json", json.dumps(creds))
            self.exec(
                frps,
                "python3",
                "/observe.py",
                "--once",
                "--cp",
                "https://cp:8443",
                "--cafile",
                "/tls/ca.pem",
                "--credentials",
                "/observer/credentials.json",
                "--frpc",
                "/bin/lab/frpc",
            )
            return self.request("/v1/relay-latency", token)["rtt_ms"]

        baseline_total, baseline_ingress = native()
        baseline_backhaul = observed()
        readings = {
            "baseline_total_ms": baseline_total,
            "baseline_ingress_ms": baseline_ingress,
            "baseline_backhaul_ms": baseline_backhaul,
        }
        try:
            for interface, label in (("eth0", "client_relay"), ("eth1", "relay_exit")):
                self.exec(frps, "tc", "qdisc", "replace", "dev", interface, "root", "netem", "delay", "80ms")
                time.sleep(1)
                delayed_total, delayed_ingress = native()
                delayed_backhaul = observed()
                readings[label + "_ingress_ms"] = delayed_ingress
                readings[label + "_total_ms"] = delayed_total
                readings[label + "_backhaul_ms"] = delayed_backhaul
                if delayed_total < baseline_total + 35:
                    raise RuntimeError(f"{label} delay did not raise end-to-end latency: {readings}")
                if label == "client_relay" and delayed_ingress < baseline_ingress + 35:
                    raise RuntimeError(
                        f"front link delay did not raise the desktop ingress value: {readings}"
                    )
                if label == "relay_exit" and delayed_ingress > baseline_ingress + 45:
                    raise RuntimeError(f"back link delay changed the desktop ingress value: {readings}")
                if label == "relay_exit" and delayed_backhaul < baseline_backhaul + 35:
                    raise RuntimeError(f"relay_exit delay did not raise backhaul latency: {readings}")
                if label == "client_relay" and delayed_backhaul > baseline_backhaul + 45:
                    raise RuntimeError(f"client_relay delay changed backhaul latency: {readings}")
                self.exec(frps, "tc", "qdisc", "del", "dev", interface, "root", check=False)
                time.sleep(1)
            print("DELAY_CHECK " + json.dumps(readings, sort_keys=True), flush=True)
        finally:
            for interface in ("eth0", "eth1"):
                self.exec(frps, "tc", "qdisc", "del", "dev", interface, "root", check=False)

    def headless_cli(self, bins, front, back, exit_ip, image, route_name):
        doctor = ROOT / "client/cli/doctor.sh"
        client = self.start(
            "headless",
            front,
            ["sleep", "infinity"],
            [
                "--init", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
                "-v", f"{bins}:/bin/lab:ro",
                "-v", f"{doctor}:/doctor.sh:ro",
            ],
            image=image,
        )
        command("docker", "network", "connect", back, client)
        # Use an off-link resolver so application lookups enter the real TUN. Keep the fixture
        # control plane and FRP endpoint resolvable while the TUN is being replaced.
        cp_ip = self.address(self.prefix + "-local-cp", back)
        relay_ip = self.address(self.prefix + "-frps", front)
        self.exec(
            client, "sh", "-ec",
            'printf "%s local-cp\n%s frps\n" "$1" "$2" >> /etc/hosts; '
            'printf "nameserver 192.0.2.53\noptions timeout:1 attempts:1\n" > /etc/resolv.conf',
            "sh", cp_ip, relay_ip,
        )
        endpoint = "http://local-cp:8080"
        self.exec(client, "install", "-d", "-m", "0755", "/opt/aifree")
        self.exec(client, "install", "-m", "0755", "/bin/lab/aifree", "/bin/lab/sing-box", "/bin/lab/frpc", "/opt/aifree")
        self.exec(client, "useradd", "-m", "routeqa")
        state = "/home/routeqa/aifree"
        sudoers = (
            "routeqa ALL=(root) NOPASSWD: /opt/aifree/aifree "
            f"^--state-dir {state} tunnel --singbox /opt/aifree/sing-box "
            "--heartbeat-timeout 60 --connection-id [0-9a-f]{32}$\n"
        )
        self.exec(client, "sh", "-ec", 'umask 022; printf "%s" "$1" > /etc/sudoers.d/aifree-routeqa; chmod 0440 /etc/sudoers.d/aifree-routeqa', "sh", sudoers)

        def cli(*args):
            return self.exec(client, "runuser", "-u", "routeqa", "--", "/opt/aifree/aifree", "--state-dir", state, *args).stdout

        report = self.exec(client, "bash", "/doctor.sh", "--server", endpoint).stdout
        assert "Control plane: HTTP 200" in report and "TUN device: present" in report
        first = json.loads(cli("doctor", "--server", endpoint, "--json"))
        assert any(row["name"] == "session" and row["outcome"] == "skipped" for row in first["checks"])
        self.exec(client, "test", "!", "-e", state)
        print("PASS standalone doctor and signed-out JSON report on headless Linux", flush=True)

        command("docker", "exec", "-i", client, "runuser", "-u", "routeqa", "--",
                "/opt/aifree/aifree", "--state-dir", state, "login", "--server", endpoint,
                "--user", "fixture", "--device", "headless-cli", input="fixture-only-password\n")
        routes = json.loads(cli("routes", "list", "--json"))
        direct = next(route for route in routes if route["key"] == "direct")
        relay = next(route for route in routes if route["name"] == route_name)
        assert direct["selected"] and direct["ready"] and relay["ready"]
        command("docker", "exec", "-d", client,
                "sh", "-c", 'exec "$@" > /tmp/aifree-headless.log 2>&1', "sh", "runuser", "-u", "routeqa", "--",
                "/opt/aifree/aifree", "--state-dir", state, "connect", "--interval", "600")

        def current():
            return json.loads(self.exec(client, "cat", "/var/lib/ccproxy/status.json").stdout)

        def reaches_exit(path):
            lookup = self.exec(client, "getent", "ahostsv4", "target.test", check=False)
            candidates = lookup.stdout.split()
            assert candidates and ipaddress.ip_address(candidates[0]) in ipaddress.ip_network("198.18.0.0/15"), (
                f"Rule DNS did not return a FakeIP: {lookup.stdout.strip() or lookup.stderr.strip()}"
            )
            result = self.exec(client, "curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "5",
                               "http://target.test:8080" + path, check=False)
            assert result.returncode == 0 and result.stdout.strip() == exit_ip, (
                f"Unexpected application source: {result.stdout.strip() or result.stderr.strip()}"
            )
            logs = command("docker", "logs", self.prefix + "-destination").stdout
            return set(destination_saw(logs, path)) == {exit_ip}

        try:
            wait_for("CLI direct tunnel", lambda: "tunnel: running" in cli("status") and reaches_exit("/cli-direct"))
        except RuntimeError as error:
            log = self.exec(client, "tail", "-20", "/tmp/aifree-headless.log", check=False).stdout
            status = cli("status")
            raise RuntimeError(f"Headless application traffic was not verified.\n{status}\n{log}") from error
        initial = current()
        self.exec(client, "ip", "link", "show", "dev", "tun-aifree")
        print("PASS direct application traffic through the real TUN with the assigned exit", flush=True)

        cli("routes", "select", relay["name"])
        try:
            wait_for("relay hot switch", lambda: "tunnel: running" in cli("status")
                     and current()["route_generation"] > initial["route_generation"] and reaches_exit("/cli-relay"))
        except RuntimeError as error:
            status = cli("status")
            visitor = self.exec(client, "cat", f"{state}/visitor-status.json", check=False).stdout
            raise RuntimeError(f"Headless relay traffic was not verified.\n{status}\n{visitor}") from error
        via_relay = current()
        assert via_relay["connection_id"] == initial["connection_id"]
        assert via_relay["egress_fingerprint"] != initial["egress_fingerprint"]
        assert any(row["selected"] and row["key"] == relay["key"] for row in json.loads(cli("routes", "list", "--json")))
        peering = self.exec(self.prefix + "-frps", "ss", "-tnH").stdout
        assert self.address(client, front) in established_peers(peering, 7003)
        print(f"PASS live switch to the named relay and independent application exit {exit_ip}", flush=True)

        def measure():
            result = json.loads(cli("routes", "test", "--json"))
            readings = result["readings"]
            if not all(row["state"] == "ok" and row["ms"] > 0 for row in readings) or len(readings) != len(routes):
                raise RuntimeError(f"Unexpected route readings: {result}")
            return result

        timings = wait_for("independent direct and relay latency", measure, 30)
        assert timings["method"] == "exit"
        samples = [row["ms"] for row in timings["readings"]]
        assert samples == sorted(samples)
        single = json.loads(cli("routes", "test", relay["name"], "--json"))
        assert len(single["readings"]) == 1 and single["readings"][0]["state"] == "ok"
        assert single["readings"][0]["route"]["key"] == relay["key"]
        assert current()["route_generation"] == via_relay["route_generation"]
        assert any(row["selected"] and row["key"] == relay["key"] for row in json.loads(cli("routes", "list", "--json")))
        readings = ", ".join(f"{row['route']['name']} {row['ms']:.2f} ms" for row in timings["readings"])
        print(f"PASS independent exit RTT while retaining the live connection ({readings})", flush=True)

        assigned = json.loads(cli("doctor", "--json"))
        for check in ("session", "tunnel", "control_plane"):
            assert any(row["name"] == check and row["outcome"] == "pass" for row in assigned["checks"])
        print("PASS authenticated doctor with a running tunnel", flush=True)
        blocked = f"{cp_ip}/32"
        self.exec(client, "ip", "route", "add", "unreachable", blocked)
        try:
            cli("routes", "select", "direct")
            wait_for(
                "CLI observes a temporary control-plane outage while switching",
                lambda: "config check failed:" in self.exec(client, "cat", "/tmp/aifree-headless.log").stdout,
                15,
            )
        finally:
            self.exec(client, "ip", "route", "del", "unreachable", blocked)
        wait_for("direct hot switch", lambda: "tunnel: running" in cli("status")
                 and current()["route_generation"] > via_relay["route_generation"] and reaches_exit("/cli-direct-again"))
        assert current()["connection_id"] == initial["connection_id"]
        assert current()["egress_fingerprint"] == initial["egress_fingerprint"]
        cli("disconnect")
        wait_for("headless disconnect", lambda: self.exec(client, "ip", "link", "show", "dev", "tun-aifree", check=False).returncode != 0)
        print("PASS live switch back to Direct after control-plane recovery and clean TUN removal", flush=True)

    def run(self, native_frpc, native_singbox, delay_check, headless_image=None):
        d = self.directory
        bins, tls = d / "bin", d / "tls"
        if headless_image:
            # Docker's default IPAM can use 172.19.0.0/16, which overlaps the client's 172.19.0.0/30 TUN.
            front = self.network("front", "--subnet", "10.203.22.0/24")
            back = self.network("back", "--subnet", "10.203.23.0/24")
        else:
            front, back = self.network("front"), self.network("back")
        pg = self.start(
            "pg",
            back,
            [],
            [
                "--tmpfs",
                "/var/lib/postgresql/data:rw",
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_DB=relay",
            ],
            "postgres:16-alpine",
        )
        wait_for(
            "PostgreSQL",
            lambda: (
                self.exec(pg, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres", check=False).returncode
                == 0
            ),
        )
        db = "postgres://postgres@pg:5432/relay?sslmode=disable"
        common = [
            "-v",
            f"{bins}:/bin/lab:ro",
            "-e",
            "DATABASE_URL=" + db,
            "-e",
            "CP_ADMIN_TOKEN=" + self.admin,
        ]
        cp = self.start(
            "cp",
            back,
            [
                "/bin/lab/cp",
                "serve",
                "--listen",
                "0.0.0.0",
                "--port",
                "8443",
                "--tls-cert",
                "/tls/cp.pem",
                "--tls-key",
                "/tls/cp.key",
            ],
            common + ["-v", f"{tls}:/tls:ro"],
        )
        command("docker", "network", "connect", "--alias", "cp", front, cp)
        # The client library accepts a loopback HTTP test control plane. The Agent and observer use TLS.
        local_cp = self.start(
            "local-cp",
            back,
            ["/bin/lab/cp", "serve", "--listen", "0.0.0.0", "--port", "8080"],
            common + ["-p", "127.0.0.1::8080"],
        )
        port = command("docker", "port", local_cp, "8080/tcp").stdout.strip().rsplit(":", 1)[1]
        self.url = "http://127.0.0.1:" + port
        wait_for("control plane", lambda: self.request("/healthz"))

        frps_conf = d / "frps.toml"
        save(
            frps_conf,
            f'bindPort=7003\nauth.method="token"\nauth.token="{self.frp_token}"\ntransport.tls.force=true\n'
            'transport.tls.certFile="/tls/frps.pem"\ntransport.tls.keyFile="/tls/frps.key"\n',
        )
        observer = d / "observer"
        observer.mkdir()
        frps = self.start(
            "frps",
            front,
            ["/bin/lab/frps", "-c", "/frps.toml"],
            [
                "--cap-add",
                "NET_ADMIN",
                "-v",
                f"{bins}:/bin/lab:ro",
                "-v",
                f"{tls}:/tls:ro",
                "-v",
                f"{frps_conf}:/frps.toml:ro",
                "-p",
                "127.0.0.1::7003",
                "-v",
                f"{ROOT / 'egress/relay/observe.py'}:/observe.py:ro",
                "-v",
                f"{observer}:/observer:ro",
            ],
        )
        command("docker", "network", "connect", "--alias", "frps", back, frps)
        echo = self.start(
            "destination",
            back,
            ["python3", "/destination.py"],
            [
                "--network-alias",
                "target.test",
                "-v",
                f"{HERE / 'destination.py'}:/destination.py:ro",
                "-v",
                f"{tls}:/tls:ro",
            ],
        )
        command(
            "docker", "network", "connect", "--alias", "destination", "--alias", "target.test", front, echo
        )
        exit_state = d / "exit"
        exit_state.mkdir()
        exit_node = self.start(
            "exit",
            back,
            ["sleep", "infinity"],
            ["-v", f"{bins}:/bin/lab:ro", "-v", f"{tls / 'ca.pem'}:/ca.pem:ro", "-v", f"{exit_state}:/exit"],
        )
        exit_ip = command(
            "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", exit_node
        ).stdout.strip()
        ipaddress.ip_address(exit_ip)
        client_dir = d / "desktop"
        client_dir.mkdir()
        client = self.start(
            "desktop",
            front,
            ["sleep", "infinity"],
            [
                "-v",
                f"{bins}:/bin/lab:ro",
                "-v",
                f"{client_dir}:{client_dir}:ro",
                "-v",
                f"{HERE / 'dns_probe.py'}:/dns_probe.py:ro",
            ],
        )
        command("docker", "network", "connect", back, client)
        host = self.request(
            "/admin/hosts",
            self.admin,
            {
                "name": "exit",
                "public_host": exit_ip,
                "server_name": "handshake.test",
                "handshake_server": "destination",
                "handshake_port": 9443,
                "port_min": 20443,
                "port_max": 20443,
                "block_private": False,
                "block_cidrs": [],
            },
        )
        self.request(
            "/admin/settings",
            self.admin,
            {"client_policy": {"domain_suffix": ["target.test"], "direct_dns": "127.0.0.11"}},
            "PUT",
        )
        self.request("/admin/hosts/exit/ips", self.admin, {"ips": [exit_ip]})
        self.request("/admin/users", self.admin, {"name": "fixture", "password": "fixture-only-password"})
        self.request("/admin/users/fixture/assign", self.admin, {"ip": exit_ip, "port": 20443})
        line = self.request(
            "/admin/hosts/exit/relay",
            self.admin,
            {
                "name": "Lab relay",
                "server_addr": "frps",
                "server_port": 7003,
                "tls_server_name": "frps",
                "ca_pem": (tls / "ca.pem").read_text(),
                "auth_token": self.frp_token,
            },
            "PUT",
        )
        assert "auth_token" not in line
        token = self.request(
            "/v1/login",
            body={
                "username": "fixture",
                "password": "fixture-only-password",
                "device": "desktop",
                "platform": "linux",
            },
        )["token"]
        self.request("/v1/route-latency/enable", token, {}, "POST")
        save(exit_state / "agent.token", host["agent_token"])
        for name, body in (
            (
                "stop",
                'if test -s /exit/frpc.pid; then kill "$(cat /exit/frpc.pid)" 2>/dev/null || true; fi\n',
            ),
            (
                "restart",
                "/exit/stop\n/bin/lab/frpc -c /exit/relay.toml >/exit/frpc.log 2>&1 &\necho $! >/exit/frpc.pid\n",
            ),
        ):
            save(exit_state / name, "#!/bin/sh\nset -eu\n" + body)
            (exit_state / name).chmod(0o700)
        command(
            "docker",
            "exec",
            "-d",
            exit_node,
            "/bin/lab/agent",
            "--cp",
            "https://cp:8443",
            "--cafile",
            "/ca.pem",
            "--token-file",
            "/exit/agent.token",
            "--state-dir",
            "/exit/state",
            "--config",
            "/exit/server.json",
            "--singbox",
            "/bin/lab/sing-box",
            "--run",
            "--update",
            "off",
            "--interval",
            "1",
            "--settle",
            "1",
            "--max-delay",
            "2",
            "--log-file",
            "/exit/agent.log",
            "--relay-frpc",
            "/bin/lab/frpc",
            "--relay-frpc-config",
            "/exit/relay.toml",
            "--relay-frpc-ca",
            "/exit/ca.pem",
            "--relay-frpc-restart-cmd",
            "/exit/restart",
            "--relay-frpc-stop-cmd",
            "/exit/stop",
        )
        wait_for(
            "registered relay and live exit listener",
            lambda: self.request("/admin/hosts/exit/relay", self.admin).get("state") == "ready",
            75,
        )
        summary = self.request("/v1/relay-route?view=summary", token)
        assert summary["exit_state"] == "ready" and "secret_key" not in summary
        print("PASS authenticated exit registration and scoped desktop discovery", flush=True)

        if headless_image:
            route_name = "Lab transit"
            self.request(f"/admin/hosts/exit/relay-paths/{summary['id']}", self.admin,
                         {"name": route_name}, "PUT")
            return self.headless_cli(bins, front, back, exit_ip, headless_image, route_name)

        cfg = str(client_dir / "probe.json")

        def choose(mode):
            command(
                "cargo",
                "test",
                "--locked",
                "-q",
                "-p",
                "ccproxy-core",
                "--test",
                "relay_lab",
                "--",
                "--ignored",
                cwd=ROOT / "client",
                env={
                    **os.environ,
                    "AIFREE_LAB_CP": self.url,
                    "AIFREE_LAB_TOKEN": token,
                    "AIFREE_LAB_STATE": str(client_dir),
                    "AIFREE_LAB_ROUTE": mode,
                },
            )
            data = json.loads((client_dir / "sing-box.json").read_text())
            save(
                client_dir / "probe.json",
                json.dumps(
                    {
                        "log": {"disabled": True},
                        "outbounds": [data["outbounds"][0]],
                        "dns": {"servers": [{"type": "local", "tag": "local"}]},
                        "route": {"final": "egress", "default_domain_resolver": "local"},
                    }
                ),
            )

        def through_exit(endpoint="ip", check=True):
            return self.exec(
                client,
                "timeout",
                "8",
                "/bin/lab/sing-box",
                "-c",
                cfg,
                "tools",
                "fetch",
                "--outbound",
                "egress",
                "http://target.test:8080/" + endpoint,
                check=check,
            )

        def relay_bytes():
            raw = self.exec(
                frps,
                "sh",
                "-c",
                "cat /sys/class/net/eth*/statistics/rx_bytes /sys/class/net/eth*/statistics/tx_bytes",
            ).stdout
            return sum(map(int, raw.split()))

        choose("direct")
        wait_for("direct application request", lambda: through_exit().stdout.strip() == exit_ip, 30)
        before = relay_bytes()
        assert len(through_exit("large").stdout) == 262144
        assert relay_bytes() - before < 32768, "direct payload reached relay"
        print("PASS direct exit IPv4 and independent relay traffic counter", flush=True)
        self.exec(client, "python3", "/dns_probe.py", cfg)
        command("docker", "network", "disconnect", back, client)
        assert (
            self.exec(
                client,
                "python3",
                "-c",
                "import socket,sys;socket.create_connection((sys.argv[1],20443),2)",
                exit_ip,
                check=False,
            ).returncode
            != 0
        )
        choose("relay")
        launch_visitor = (
            'cd "$1"; export FRP_AUTH_TOKEN="$(cat frp-token)"; exec /bin/lab/frpc -c frpc-visitor.toml'
        )
        command("docker", "exec", "-d", client, "sh", "-c", launch_visitor, "visitor", str(client_dir))
        wait_for("relayed application request", lambda: through_exit().stdout.strip() == exit_ip, 35)
        before = relay_bytes()
        assert len(through_exit("large").stdout) == 262144
        assert relay_bytes() - before >= 200000, "relayed payload missing at relay"
        self.exec(client, "python3", "/dns_probe.py", cfg)
        print("PASS relay payload and same exit IPv4 with the direct network disconnected", flush=True)
        if native_frpc:
            self.native_timings(client_dir, frps, tls / "ca.pem", native_frpc, native_singbox)
        if delay_check:
            self.delay_check(frps, client_dir, token, observer, tls / "ca.pem", native_frpc, native_singbox)
        creds = self.request("/admin/hosts/exit/relay/observer", self.admin)
        save(observer / "credentials.json", json.dumps(creds))
        self.exec(
            frps,
            "python3",
            "/observe.py",
            "--once",
            "--cp",
            "https://cp:8443",
            "--cafile",
            "/tls/ca.pem",
            "--credentials",
            "/observer/credentials.json",
            "--frpc",
            "/bin/lab/frpc",
        )
        sample = self.request("/v1/relay-latency", token)
        assert sample["line_id"] == summary["id"] and sample["revision"] == summary["revision"]
        assert sample["state"] == "ok" and 0 < sample["rtt_ms"] <= 5000
        print("PASS independent relay-to-exit HMAC timing and both end-to-end DNS challenges", flush=True)
        command("docker", "stop", "-t", "1", frps)
        assert through_exit(check=False).returncode != 0, "relay traffic survived stopped ingress"
        command("docker", "network", "connect", back, client)
        choose("direct")
        assert through_exit().stdout.strip() == exit_ip
        print("PASS explicit return to Direct after a relay outage", flush=True)

    # --- NAT mode -------------------------------------------------------------------------------------------------

    def address(self, container, network):
        networks = json.loads(command("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container).stdout)
        value = networks[network]["IPAddress"]
        ipaddress.IPv4Address(value)
        return value

    def subnet(self, network):
        config = json.loads(command("docker", "network", "inspect", "-f", "{{json .IPAM.Config}}", network).stdout)
        subnets = [ipaddress.ip_network(entry["Subnet"]) for entry in config if entry.get("Subnet")]
        return str(next(subnet for subnet in subnets if subnet.version == 4))

    def status(self, path, token):
        try:
            self.request(path, token)
            return 200
        except urllib.error.HTTPError as error:
            return error.code

    def record(self, check, **observed):
        self.evidence["checks"].append({"check": check, **observed})
        print("PASS " + check, flush=True)

    def build_nat_image(self):
        if self.nat_image:
            return self.nat_image
        tag = self.prefix + "-nat:lab"
        dockerfile = (
            f"FROM {self.image}\n"
            "RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iptables >/dev/null"
            " && rm -rf /var/lib/apt/lists/*\n"
        )
        self.owned_images.append(tag)
        command("docker", "build", "-q", "-t", tag, "-", input=dockerfile)
        return tag

    def nat_counters(self):
        return forward_counters(self.exec(self.gateway, "iptables", "-L", "FORWARD", "-v", "-n", "-x").stdout)

    def tcp_reachable(self, container, address, port):
        probe = "import socket,sys;socket.create_connection((sys.argv[1],int(sys.argv[2])),2)"
        return self.exec(container, "python3", "-c", probe, address, str(port), check=False).returncode == 0

    def run_observer(self, frps, observer):
        creds = self.request("/admin/hosts/exit/relay/observer", self.admin)
        self.secret_values.extend(str(value) for value in creds.values() if isinstance(value, str))
        save(observer / "credentials.json", json.dumps(creds))
        self.exec(
            frps, "python3", "/observe.py", "--once", "--cp", "https://cp:8443", "--cafile", "/tls/ca.pem",
            "--credentials", "/observer/credentials.json", "--frpc", "/bin/lab/frpc",
        )

    def install_managed_ingress(self, frps):
        install_path = "/admin/hosts/exit/relay-installations"
        setup = self.request(install_path, self.admin,
                             {"name": "Hong Kong Relay", "region": "HK", "address": "frps", "port": 7003}, "POST")
        install_id = setup["id"]
        self.secret_values.append(setup["install_code"])
        save(self.directory / "relay-setup" / "code", setup["install_code"] + "\n")
        assert setup["install_code"] not in setup["install"] and "https://cp:8443/install/relay.sh" in setup["install"]
        self.exec(frps, "install", "-m", "0644", "/tls/ca.pem", "/usr/local/share/ca-certificates/relay-lab.crt")
        self.exec(frps, "update-ca-certificates")
        # Exercise the console command with the install code supplied from a private file for automation.
        command_line = setup["install"].replace(f"--id {install_id};", f"--id {install_id} --token-file /setup/code;")
        wait_for("systemd control socket on relay server", lambda: self.exec(
            frps, "systemctl", "show", "-p", "Version", check=False).returncode == 0)
        self.exec(frps, "sh", "-c", command_line)
        try:
            wait_for("managed ingress auto-attaches to the exit", lambda: self.request(
                "/admin/hosts/exit/relay", self.admin).get("managed"), 45)
        except RuntimeError:
            logs = self.exec(frps, "journalctl", "-u", "ccproxy-relay.service", "-n", "15", "--no-pager", check=False)
            print(logs.stdout.replace(setup["install_code"], "[redacted]"), flush=True)
            raise
        pid = self.exec(frps, "systemctl", "show", "-p", "MainPID", "--value", "ccproxy-relay.service").stdout.strip()
        self.exec(frps, "sh", "-c", command_line)
        assert pid != "0" and pid == self.exec(
            frps, "systemctl", "show", "-p", "MainPID", "--value", "ccproxy-relay.service").stdout.strip()
        self.record("console command installed and enabled a persistent relay Agent", installation_id=install_id)
        return install_id

    def wait_observer(self, frps, observer, token, revision):
        if not self.managed:
            self.run_observer(frps, observer)
        def fresh():
            sample = self.request("/v1/relay-latency", token)
            return sample if sample and sample["revision"] == revision and sample["state"] == "ok" else None
        return wait_for("authenticated and current relay backhaul sample", fresh, 35)

    def run_nat(self):
        """Relay checks with the exit behind a test-owned NAT gateway; inbound forwarding is never opened."""
        d = self.directory
        bins, tls = d / "bin", d / "tls"
        nat_image = self.build_nat_image()
        client_net = self.network("client")
        public = self.network("public")
        # No Docker masquerade on the home bridge: the exit's only way out is the fixture gateway.
        home = self.network("home", "-o", "com.docker.network.bridge.enable_ip_masquerade=false")
        db_net = self.network("db")
        addresses = self.evidence["roles"]

        pg = self.start(
            "pg", db_net, [],
            ["--tmpfs", "/var/lib/postgresql/data:rw", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=relay"],
            "postgres:16-alpine",
        )
        wait_for(
            "PostgreSQL",
            lambda: self.exec(pg, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres", check=False).returncode == 0,
        )
        db = "postgres://postgres@pg:5432/relay?sslmode=disable"
        common = ["-v", f"{bins}:/bin/lab:ro", "-e", "DATABASE_URL=" + db, "-e", "CP_ADMIN_TOKEN=" + self.admin]
        if self.managed:
            common += ["-e", "CP_AGENT_DIST=/bin/lab/agent-dist"]
        cp = self.start(
            "cp", db_net,
            ["/bin/lab/cp", "serve", "--listen", "0.0.0.0", "--port", "8443", "--tls-cert", "/tls/cp.pem",
             "--tls-key", "/tls/cp.key"],
            common + ["-v", f"{tls}:/tls:ro"],
        )
        command("docker", "network", "connect", "--alias", "cp", public, cp)
        local_cp = self.start(
            "local-cp", db_net, ["/bin/lab/cp", "serve", "--listen", "0.0.0.0", "--port", "8080",
                                  "--public-url", "https://cp:8443"],
            common + ["-p", "127.0.0.1::8080"],
        )
        port = command("docker", "port", local_cp, "8080/tcp").stdout.strip().rsplit(":", 1)[1]
        self.url = "http://127.0.0.1:" + port
        wait_for("control plane", lambda: self.request("/healthz"))

        observer = d / "observer"
        observer.mkdir()
        if self.managed:
            setup_dir = d / "relay-setup"
            setup_dir.mkdir()
            frps = self.start("frps", client_net, [], [
                "--privileged", "--cgroupns=host", "--tmpfs", "/run", "--tmpfs", "/run/lock",
                "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", f"{tls}:/tls:ro",
                "-v", f"{setup_dir}:/setup:ro",
            ], "ccx-systemd")
        else:
            frps_conf = d / "frps.toml"
            save(
                frps_conf,
                f'bindPort=7003\nauth.method="token"\nauth.token="{self.frp_token}"\ntransport.tls.force=true\n'
                'transport.tls.certFile="/tls/frps.pem"\ntransport.tls.keyFile="/tls/frps.key"\n',
            )
            frps = self.start(
                "frps", client_net, ["/bin/lab/frps", "-c", "/frps.toml"],
                ["-v", f"{bins}:/bin/lab:ro", "-v", f"{tls}:/tls:ro", "-v", f"{frps_conf}:/frps.toml:ro",
                 "-v", f"{ROOT / 'egress/relay/observe.py'}:/observe.py:ro", "-v", f"{observer}:/observer:ro"],
            )
        command("docker", "network", "connect", "--alias", "frps", public, frps)
        destination = self.start(
            "destination", public, ["python3", "-u", "/destination.py"],
            ["-v", f"{HERE / 'destination.py'}:/destination.py:ro", "-v", f"{tls}:/tls:ro"],
        )
        gateway = self.start(
            "nat", public, ["sleep", "infinity"],
            ["--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1"], nat_image,
        )
        command("docker", "network", "connect", home, gateway)
        self.gateway = gateway
        addresses.update({
            "relay_client_side": self.address(frps, client_net),
            "relay_public_side": self.address(frps, public),
            "control_plane_public_side": self.address(cp, public),
            "destination": self.address(destination, public),
            "nat_public": self.address(gateway, public),
            "nat_home": self.address(gateway, home),
            "home_subnet": self.subnet(home),
        })
        listing = self.exec(gateway, "ip", "-o", "-4", "addr", "show").stdout
        public_if = interface_for(listing, addresses["nat_public"])
        home_if = interface_for(listing, addresses["nat_home"])
        rules = [
            ["-P", "FORWARD", "ACCEPT"],
            ["-t", "nat", "-A", "POSTROUTING", "-s", addresses["home_subnet"], "-o", public_if, "-j", "MASQUERADE"],
        ]
        for chain in NAT_CHAINS:
            action = "DROP" if chain == "INBOUND_NEW" else "RETURN"
            rules += [["-N", chain], ["-A", chain, "-j", action]]
        rules += [
            ["-A", "FORWARD", "-s", addresses["home_subnet"], "-d", addresses["control_plane_public_side"],
             "-p", "tcp", "--dport", "8443", "-j", "EXIT_CP"],
            ["-A", "FORWARD", "-s", addresses["home_subnet"], "-d", addresses["relay_public_side"],
             "-p", "tcp", "--dport", "7003", "-j", "EXIT_RELAY"],
            ["-A", "FORWARD", "-i", public_if, "-o", home_if, "-m", "conntrack", "--ctstate", "NEW",
             "-j", "INBOUND_NEW"],
        ]
        for rule in rules:
            self.exec(gateway, "iptables", *rule)

        exit_state = d / "exit"
        exit_state.mkdir()
        exit_node = self.start(
            "exit", home, ["sleep", "infinity"],
            [
                "--init", "--cap-add", "NET_ADMIN",
                "--add-host", "cp:" + addresses["control_plane_public_side"],
                "--add-host", "frps:" + addresses["relay_public_side"],
                "--add-host", "destination:" + addresses["destination"],
                "-v", f"{bins}:/bin/lab:ro", "-v", f"{tls / 'ca.pem'}:/ca.pem:ro", "-v", f"{exit_state}:/exit",
            ],
        )
        exit_home = addresses["exit_home"] = self.address(exit_node, home)
        client_dir = d / "desktop"
        client_dir.mkdir()
        client = self.start(
            "desktop", client_net, ["sleep", "infinity"],
            ["-v", f"{bins}:/bin/lab:ro", "-v", f"{client_dir}:{client_dir}:ro",
             "-v", f"{HERE / 'dns_probe.py'}:/dns_probe.py:ro"],
        )
        addresses["desktop"] = self.address(client, client_net)
        nat_ip, dest_ip = addresses["nat_public"], addresses["destination"]
        if nat_ip in {addresses["desktop"], addresses["relay_client_side"], addresses["relay_public_side"], exit_home}:
            raise RuntimeError("the NAT public address is not distinct from the client, relay and exit")

        # Roles are recorded; now route the exit through the gateway and wait for its outbound paths.
        self.exec(exit_node, "ip", "route", "replace", "default", "via", addresses["nat_home"])
        wait_for("exit outbound path to the control plane", lambda: self.tcp_reachable(exit_node, "cp", 8443), 20)

        host = self.request(
            "/admin/hosts", self.admin,
            {
                "name": "exit", "public_host": nat_ip, "server_name": "handshake.test", "handshake_server": dest_ip,
                "handshake_port": 9443, "port_min": USER_PORT, "port_max": OTHER_PORT, "block_private": False,
                "block_cidrs": [],
            },
        )
        self.secret_values.append(host["agent_token"])
        self.request(
            "/admin/settings", self.admin,
            {"client_policy": {"domain_suffix": ["target.test"], "direct_dns": "127.0.0.11"}}, "PUT",
        )
        self.request("/admin/hosts/exit/ips", self.admin, {"ips": [exit_home]})
        self.request("/admin/users", self.admin, {"name": "fixture", "password": "fixture-only-password"})
        self.request("/admin/users/fixture/assign", self.admin, {"ip": exit_home, "port": USER_PORT})
        if self.managed:
            install_id = self.install_managed_ingress(frps)
        else:
            line = self.request(
                "/admin/hosts/exit/relay", self.admin,
                {
                    "name": "Lab relay", "server_addr": "frps", "server_port": 7003, "tls_server_name": "frps",
                    "ca_pem": (tls / "ca.pem").read_text(), "auth_token": self.frp_token,
                },
                "PUT",
            )
            assert "auth_token" not in line

        wait_for("exit outbound path to the relay", lambda: self.tcp_reachable(exit_node, "frps", 7003), 20)

        def login(user, password, device):
            value = self.request(
                "/v1/login", body={"username": user, "password": password, "device": device, "platform": "linux"}
            )["token"]
            self.secret_values.append(value)
            return value

        token = login("fixture", "fixture-only-password", "desktop")
        self.request("/v1/route-latency/enable", token, {}, "POST")
        save(exit_state / "agent.token", host["agent_token"])
        for name, body in (
            ("stop", 'if test -s /exit/frpc.pid; then kill "$(cat /exit/frpc.pid)" 2>/dev/null || true; fi\n'),
            ("restart", "/exit/stop\n/bin/lab/frpc -c /exit/relay.toml >/exit/frpc.log 2>&1 &\necho $! >/exit/frpc.pid\n"),
        ):
            save(exit_state / name, "#!/bin/sh\nset -eu\n" + body)
            (exit_state / name).chmod(0o700)
        # Only count outbound flows after the Agent starts.
        nat_before_agent = self.nat_counters()
        command(
            "docker", "exec", "-d", exit_node, "/bin/lab/agent", "--cp", "https://cp:8443", "--cafile", "/ca.pem",
            "--token-file", "/exit/agent.token", "--state-dir", "/exit/state", "--config", "/exit/server.json",
            "--singbox", "/bin/lab/sing-box", "--run", "--update", "off", "--interval", "1", "--settle", "1",
            "--max-delay", "2", "--log-file", "/exit/agent.log", "--relay-frpc", "/bin/lab/frpc",
            "--relay-frpc-config", "/exit/relay.toml", "--relay-frpc-ca", "/exit/ca.pem",
            "--relay-frpc-restart-cmd", "/exit/restart", "--relay-frpc-stop-cmd", "/exit/stop",
        )

        def relay_view():
            return self.request("/admin/hosts/exit/relay", self.admin)

        def wait_ready(label, revision=None, seconds=75):
            def ready():
                view = relay_view()
                return view if view.get("state") == "ready" and revision in (None, view["revision"]) else None

            return wait_for(label, ready, seconds)

        view = wait_ready("registered relay and live exit listener")
        summary = self.request("/v1/relay-route?view=summary", token)
        assert summary["exit_state"] == "ready" and "secret_key" not in summary
        assert summary["id"] == view["line_id"] and summary["revision"] == view["revision"]
        after = self.nat_counters()
        nat = {chain: [after[chain][i] - nat_before_agent[chain][i] for i in (0, 1)] for chain in NAT_CHAINS}
        assert nat["EXIT_CP"][0] > 0 and nat["EXIT_RELAY"][0] > 0, nat
        assert after["INBOUND_NEW"][0] == 0, "a connection was forwarded into the home network"
        peers = established_peers(self.exec(frps, "ss", "-tnH").stdout, 7003)
        assert nat_ip in peers and exit_home not in peers, peers
        self.record(
            "exit registered outbound through NAT (registration only, not data-path readiness)",
            line_id=view["line_id"], revision=view["revision"], agent_state=view["state"],
            relay_peers_on_7003=sorted(peers), nat_counters=nat,
        )

        # Probe inbound reachability with the exit listener already running.
        for position, container in (("client", client), ("public", destination)):
            for target in (nat_ip, exit_home):
                if self.tcp_reachable(container, target, USER_PORT):
                    raise RuntimeError(f"{position} reached {target}:{USER_PORT} directly")
        self.record(
            "client and public peers cannot dial the NATed exit",
            refused_or_unroutable=[f"{nat_ip}:{USER_PORT}", f"{exit_home}:{USER_PORT}"],
            from_roles=["desktop", "destination"],
        )

        cfg = str(client_dir / "probe.json")

        def choose(mode, state=client_dir, session_token=token):
            command(
                "cargo", "test", "--locked", "-q", "-p", "ccproxy-core", "--test", "relay_lab", "--", "--ignored",
                cwd=ROOT / "client",
                env={
                    **os.environ, "AIFREE_LAB_CP": self.url, "AIFREE_LAB_TOKEN": session_token,
                    "AIFREE_LAB_STATE": str(state), "AIFREE_LAB_ROUTE": mode,
                },
            )
            data = json.loads((state / "sing-box.json").read_text())
            save(
                state / "probe.json",
                json.dumps(
                    {
                        "log": {"disabled": True},
                        "outbounds": [data["outbounds"][0]],
                        "dns": {"servers": [{"type": "local", "tag": "local"}]},
                        "route": {"final": "egress", "default_domain_resolver": "local"},
                    }
                ),
            )
            return data["outbounds"][0]

        def through_exit(endpoint="ip", check=True, config=cfg):
            return self.exec(
                client, "timeout", "8", "/bin/lab/sing-box", "-c", config, "tools", "fetch", "--outbound", "egress",
                f"http://{dest_ip}:8080/{endpoint}", check=check,
            )

        def relay_bytes():
            raw = self.exec(
                frps, "sh", "-c", "cat /sys/class/net/eth*/statistics/rx_bytes /sys/class/net/eth*/statistics/tx_bytes"
            ).stdout
            return sum(map(int, raw.split()))

        tags = iter(range(1, 1000))

        def destination_log(path):
            # The destination logs right after it writes the response; allow it a moment to flush.
            for _ in range(20):
                seen = destination_saw(command("docker", "logs", destination).stdout, path)
                if seen:
                    return seen
                time.sleep(0.15)
            return []

        def observe(label, config=cfg):
            """One real application request; both the response and the destination's own log must show NAT egress."""
            path = f"/ip?tag={label}-{next(tags)}"
            body = through_exit(path.lstrip("/"), config=config).stdout.strip()
            logged = destination_log(path)
            if body != nat_ip or logged != [nat_ip]:
                raise RuntimeError(f"{label}: destination saw {body!r} (logged {logged}), expected {nat_ip}")
            return {"path": path, "destination_observed": logged[0]}

        def payload(label):
            before_relay, before_nat = relay_bytes(), self.nat_counters()
            path = f"large?tag={label}"
            size = len(through_exit(path).stdout)
            relay_delta = relay_bytes() - before_relay
            after_nat = self.nat_counters()
            backhaul = after_nat["EXIT_RELAY"][1] - before_nat["EXIT_RELAY"][1]
            inbound = after_nat["INBOUND_NEW"][0] - before_nat["INBOUND_NEW"][0]
            logged = destination_log("/" + path)
            assert size == LARGE and logged == [nat_ip], (size, logged)
            assert relay_delta >= 200000, f"relayed payload missing at the relay: {relay_delta}"
            assert backhaul >= 200000, f"relayed payload missing on the NAT backhaul: {backhaul}"
            assert inbound == 0, "the relayed request used an inbound connection into the home network"
            return {"bytes": size, "relay_interface_delta": relay_delta, "nat_exit_to_relay_bytes": backhaul,
                    "nat_inbound_new": inbound, "destination_observed": logged[0]}

        # Relay: the device-side STCP visitor, real requests, payload evidence at the relay and on the NAT backhaul.
        outbound = choose("relay")
        assert (outbound["server"], outbound["server_port"]) == ("127.0.0.1", USER_PORT), outbound
        launch_visitor = 'cd "$1"; export FRP_AUTH_TOKEN="$(cat frp-token)"; exec /bin/lab/frpc -c "$2"'
        self.secret_values.append((client_dir / "frp-token").read_text().strip())

        def visitor(toml_name, directory=client_dir):
            command("docker", "exec", "-d", client, "sh", "-c", launch_visitor, "visitor", str(directory), toml_name)

        visitor("frpc-visitor.toml")
        wait_for("relayed application request", lambda: observe("relay"), 35)
        self.record("relayed request egress is the NAT IPv4", **observe("relay"), payload=payload("relay-payload"))
        self.exec(client, "python3", "/dns_probe.py", cfg)
        sample = self.wait_observer(frps, observer, token, summary["revision"])
        assert sample["line_id"] == summary["id"] and sample["revision"] == summary["revision"]
        assert sample["state"] == "ok" and 0 < sample["rtt_ms"] <= 5000
        self.record("observer HMAC sample for the current line revision", line_id=sample["line_id"],
                    revision=sample["revision"], state=sample["state"])

        # Break forwarding at the relay, restart it, and require the data path (not only registration) to recover.
        relay_ips = (addresses["relay_client_side"], addresses["relay_public_side"])
        command("docker", "stop", "-t", "1", frps)
        assert through_exit(check=False).returncode != 0, "relay traffic survived a stopped relay"
        stopped = time.monotonic()
        command("docker", "start", frps)
        if (self.address(frps, client_net), self.address(frps, public)) != relay_ips:
            raise RuntimeError("the relay restarted on different addresses; the exit's pinned name is stale")
        recovered = wait_for("relayed request after the relay restart", lambda: observe("relay-recovered"), 120)
        data_path_s = round(time.monotonic() - stopped, 1)
        view = wait_ready("Agent registration after the relay restart", seconds=90)
        self.record(
            "relay stop breaks forwarding; restart recovers the data path", **recovered,
            data_path_recovered_after_s=data_path_s, agent_state=view["state"], revision=view["revision"],
            payload=payload("relay-recovered-payload"),
        )

        # Revision: a line change is re-applied by the Agent and carried through device discovery and the observer.
        old_revision = view["revision"]
        if self.managed:
            self.request("/admin/hosts/exit/relay", self.admin, method="DELETE")
            wait_for("exit removes the disabled managed configuration", lambda: not (exit_state / "relay.toml").exists())
            changed = self.request("/admin/hosts/exit/relay", self.admin, {"enabled": True}, "PUT")
        else:
            changed = self.request("/admin/hosts/exit/relay", self.admin, {"name": "Lab relay revised"}, "PUT")
        assert changed["revision"] > old_revision, changed
        wait_ready("Agent confirmation of the new revision", changed["revision"])
        choose("relay")
        summary = self.request("/v1/relay-route?view=summary", token)
        assert summary["revision"] == changed["revision"] and summary["name"] == changed["name"], summary
        result = wait_for("relayed request at the new revision", lambda: observe("relay-revised"), 45)
        sample = self.wait_observer(frps, observer, token, changed["revision"])
        assert sample["revision"] == changed["revision"] and sample["state"] == "ok", sample
        self.record("revision change re-applied end to end", old_revision=old_revision,
                    revision=changed["revision"], observer_revision=sample["revision"], **result)

        # Scope: a second user on the same exit gets only its own mapping; secrets are not interchangeable.
        self.request("/admin/users", self.admin, {"name": "other", "password": "other-only-password"})
        self.request("/admin/users/other/assign", self.admin, {"ip": exit_home, "port": OTHER_PORT})
        expected = relay_view()["revision"]
        assert expected > changed["revision"], "assigning a user did not change the relay revision"
        view = wait_ready("Agent registration of both user mappings", expected)
        other_token = login("other", "other-only-password", "desktop")
        mine = self.request("/v1/relay-route", token)
        theirs = self.request("/v1/relay-route", other_token)
        self.secret_values += [mine["secret_key"], theirs["secret_key"], mine["auth_token"]]
        assert (mine["id"], mine["revision"]) == (theirs["id"], theirs["revision"]) == (view["line_id"], expected)
        assert (mine["bind_port"], theirs["bind_port"]) == (USER_PORT, OTHER_PORT)
        assert mine["proxy_name"] != theirs["proxy_name"] and mine["secret_key"] != theirs["secret_key"]
        assert theirs["secret_key"] not in json.dumps(mine) and theirs["proxy_name"] not in json.dumps(mine)
        template = (client_dir / "frpc-visitor.toml").read_text()
        probe_config = json.loads((client_dir / "probe.json").read_text())
        for label, secret, bind in (("own-secret", mine["secret_key"], 21443), ("other-secret", theirs["secret_key"], 21444)):
            save(client_dir / f"scope-{label}.toml", override_toml(template, {
                "name": f'"scope-{label}"', "serverName": json.dumps(mine["proxy_name"]),
                "secretKey": json.dumps(secret), "bindPort": str(bind),
            }))
            probe_config["outbounds"][0]["server_port"] = bind
            save(client_dir / f"scope-{label}.json", json.dumps(probe_config))
            visitor(f"scope-{label}.toml")
            wait_for(f"{label} visitor listener", lambda b=bind: self.tcp_reachable(client, "127.0.0.1", b), 15)
        own = wait_for(
            "control visitor with the device's own secret",
            lambda: observe("scope-own", str(client_dir / "scope-own-secret.json")), 30,
        )
        for _ in range(3):
            if through_exit(check=False, config=str(client_dir / "scope-other-secret.json")).returncode == 0:
                raise RuntimeError("another user's STCP secret reached this user's exit mapping")
        self.exec(client, "pkill", "-f", "scope-", check=False)
        self.record("scoped discovery and per-user STCP secrets", revision=expected,
                    bind_ports=[mine["bind_port"], theirs["bind_port"]], own_secret=own, other_secret="refused")

        # The second user's own visitor and sing-box credentials, on that user's own loopback bind port.
        second_dir = client_dir / "second"
        second_dir.mkdir()
        second_out = choose("relay", second_dir, other_token)
        assert (second_out["server"], second_out["server_port"]) == ("127.0.0.1", OTHER_PORT), second_out
        second_visitor = str(second_dir / "frpc-visitor.toml")
        assert f"bindPort = {OTHER_PORT}" in (second_dir / "frpc-visitor.toml").read_text()
        self.secret_values.append((second_dir / "frp-token").read_text().strip())
        # An absolute path keeps this visitor distinguishable from the first user's in pgrep/pkill.
        visitor(second_visitor, second_dir)
        second_cfg = str(second_dir / "probe.json")
        second = wait_for("second user's own relayed request", lambda: observe("second-user", second_cfg), 45)
        self.record("second user's own visitor and credentials reach the NAT IPv4", bind_port=OTHER_PORT,
                    second_user=second, first_user=observe("first-user-alongside-second"))

        # Revocation: the relay stays registered, but the revoked device is refused by the exit itself.
        laptop_dir = client_dir / "laptop"
        laptop_dir.mkdir()
        laptop = login("fixture", "fixture-only-password", "laptop")
        choose("relay", laptop_dir, laptop)
        laptop_cfg = str(laptop_dir / "probe.json")
        wait_for("second device through the shared user visitor", lambda: observe("laptop", laptop_cfg), 45)
        self.request("/admin/users/fixture/devices/laptop/revoke", self.admin, {}, "POST")
        assert self.status("/v1/relay-route?view=summary", laptop) == 401
        wait_for(
            "the exit to refuse the revoked device",
            lambda: through_exit(check=False, config=laptop_cfg).returncode != 0, 45,
        )
        view = relay_view()
        assert view["state"] == "ready" and view["revision"] == expected, view
        self.record("revoked device refused while the relay stays registered", agent_state=view["state"],
                    revision=view["revision"], still_authorized_device=observe("after-revoke"))

        # Withdrawal: releasing the second user removes its mapping from the applied line. Its visitor keeps
        # running but no longer reaches the exit; the first user's visitor still does.
        self.request("/admin/users/other/release", self.admin, {}, "POST")
        released = relay_view()["revision"]
        assert released > expected, "releasing a user did not change the relay revision"
        view = wait_ready("Agent confirmation of the withdrawn mapping", released)
        live_toml = (exit_state / "relay.toml").read_text()
        assert mine["proxy_name"] in live_toml and theirs["proxy_name"] not in live_toml, "relay.toml mappings"
        # The relay frpc's loopback admin API, with the disposable password the Agent wrote into relay.toml.
        admin = dict(re.findall(r'^webServer\.(port|password) = "?([^"\n]+)"?$', live_toml, re.M))
        self.secret_values.append(admin["password"])

        def frpc_proxies():
            raw = self.exec(
                exit_node, "curl", "-q", "-sS", "--max-time", "5", "-u", "ccproxy-agent:" + admin["password"],
                f"http://127.0.0.1:{admin['port']}/api/status",
            ).stdout
            return sorted(proxy["name"] for group in json.loads(raw).values() for proxy in group)

        def withdrawn():
            names = frpc_proxies()
            return names if mine["proxy_name"] in names and theirs["proxy_name"] not in names else None

        proxies = wait_for("frpc to drop the withdrawn proxy", withdrawn, 30)
        assert self.exec(client, "pgrep", "-f", second_visitor, check=False).returncode == 0, "second visitor exited"
        wait_for(
            "the withdrawn mapping to refuse the second user's running visitor",
            lambda: through_exit(check=False, config=second_cfg).returncode != 0, 45,
        )
        for _ in range(3):
            if through_exit(check=False, config=second_cfg).returncode == 0:
                raise RuntimeError("the released user's visitor still reached the exit")
        first = wait_for("first user after the withdrawal", lambda: observe("first-user-after-release"), 45)
        self.exec(client, "pkill", "-f", second_visitor, check=False)
        self.record(
            "released user's mapping withdrawn; its running visitor fails, the first user still succeeds",
            old_revision=expected, revision=view["revision"], agent_state=view["state"],
            frpc_proxies_after=proxies, second_user="refused", first_user=first,
        )

        # Disable the line. The Agent stops its relay frpc and removes the configuration, discovery offers no relay,
        # and the exit's heartbeat stays accepted: last_seen is written in the same transaction as the relay report,
        # so a refused (retired) relay report would stop it from advancing.
        def agent_last_seen():
            agents = self.request("/admin/topology", self.admin)["agents"]
            return next(agent["last_seen"] for agent in agents if agent["name"] == "exit")

        frpc_pid = (exit_state / "frpc.pid").read_text().strip()
        self.request("/admin/hosts/exit/relay", self.admin, method="DELETE")
        assert relay_view()["enabled"] is False
        wait_for("the Agent to remove the relay configuration", lambda: not (exit_state / "relay.toml").exists(), 45)
        wait_for(
            "the relay frpc process to stop",
            lambda: self.exec(exit_node, "kill", "-0", frpc_pid, check=False).returncode != 0, 30,
        )
        assert self.request("/v1/relay-route?view=summary", token) is None, "discovery still offers the line"
        marker = agent_last_seen()
        wait_for("an accepted heartbeat after the withdrawal", lambda: agent_last_seen() > marker, 30)
        wait_for(
            "relayed requests to stop after the withdrawal",
            lambda: through_exit(check=False).returncode != 0, 30,
        )
        self.record("disabled line: relay frpc stopped, configuration removed, heartbeat still accepted",
                    relay_enabled=False, discovery="no relay route", relay_config_removed=True)

        if self.managed:
            self.request("/admin/hosts/exit/relay-installations/" + str(install_id), self.admin, method="DELETE")
            wait_for("revoked Agent stops the public relay listener",
                     lambda: not self.tcp_reachable(client, "frps", 7003), 45)
            self.record("revoking the installation stops its relay service", installation_id=install_id)
        final = self.nat_counters()
        assert final["INBOUND_NEW"][0] == 0, "a connection was forwarded into the home network"
        self.record("no inbound connection reached the home network during the run", nat_counters=final)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--assets",
        type=Path,
        required=True,
        help="directory containing the frpc and sing-box pinned Linux archives",
    )
    parser.add_argument(
        "--image",
        default="ccx-tools",
        help="Debian image with Python, curl and OpenSSL (built by the XTCP suite)",
    )
    parser.add_argument("--native-frpc", type=Path, help="also test the native desktop probe implementation")
    parser.add_argument("--native-sing-box", type=Path, help="native sing-box paired with --native-frpc")
    parser.add_argument("--headless-cli", type=Path, help="exercise a rebuilt Linux CLI instead of the desktop fixture")
    parser.add_argument("--headless-image", default="ccx-desktop:latest",
                        help="Debian CLI test image with bash, curl, iproute2, procps, sudo and useradd")
    parser.add_argument(
        "--delay-check",
        action="store_true",
        help="add 80 ms netem to each relay hop and verify measured link separation",
    )
    parser.add_argument("--nat", action="store_true", help="run the NATed-exit relay acceptance instead")
    parser.add_argument("--managed", action="store_true", help="with --nat: use the one-command Linux relay installer")
    parser.add_argument("--nat-image", help="with --nat: image with iptables for the gateway (default: build a "
                        "test-owned image from --image and remove it afterwards)")
    parser.add_argument("--evidence", type=Path, help="with --nat: write sanitized evidence JSON")
    args = parser.parse_args()
    if args.delay_check and not args.native_frpc:
        parser.error("--delay-check requires both native binaries")
    if bool(args.native_frpc) != bool(args.native_sing_box):
        parser.error("pass both native binaries together")
    if args.nat and (args.native_frpc or args.delay_check):
        parser.error("the timing options run on the default public baseline, not with --nat")
    if args.headless_cli and (args.nat or args.native_frpc or args.delay_check):
        parser.error("--headless-cli runs on the plain relay lab")
    if not args.nat and (args.nat_image or args.evidence or args.managed):
        parser.error("--nat-image, --evidence and --managed require --nat")
    arch = command("docker", "info", "--format", "{{.Architecture}}").stdout.strip()
    arch = {"aarch64": "arm64", "arm64": "arm64", "amd64": "amd64", "x86_64": "amd64"}[arch]
    with tempfile.TemporaryDirectory(prefix="ccrelay-", dir="/tmp") as tmp:
        directory = Path(tmp)
        bins, tls = directory / "bin", directory / "tls"
        bins.mkdir()
        tls.mkdir()
        extract_pinned(args.assets, bins, "frpc.json", arch, ["frpc", "frps"])
        extract_pinned(args.assets, bins, "sing-box.json", arch, ["sing-box"])
        if args.headless_cli:
            shutil.copy2(args.headless_cli, bins / "aifree")
        certificates(tls)
        env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": arch}
        for name, module in (("cp", "controlplane"), ("agent", "egress/agent")):
            command("go", "build", "-o", str(bins / name), ".", cwd=ROOT / module, env=env)
        if args.managed:
            source = directory / "agent-build"
            shutil.copytree(ROOT / "egress/agent", source, ignore=shutil.ignore_patterns("dist"))
            command("sh", "build.sh", "relay-lab", cwd=source)
            (source / "dist").rename(bins / "agent-dist")
        lab = Lab(directory, args.image, args.nat_image, args.managed)
        outcome = "failed"
        try:
            if args.nat:
                lab.run_nat()
            else:
                lab.run(args.native_frpc, args.native_sing_box, args.delay_check,
                        args.headless_image if args.headless_cli else None)
            outcome = "passed"
        except Exception:
            # Restrict diagnostics to generated lab services and redact disposable credentials.
            for log in (directory / "exit/agent.log", directory / "exit/frpc.log"):
                if log.is_file():
                    text = log.read_text(errors="replace")[-1400:]
                    for value in lab.secret_values:
                        if value and len(value) >= 8:
                            text = text.replace(value, "[redacted]")
                    print(log.name, text, flush=True)
            raise
        finally:
            try:
                if args.evidence:
                    lab.evidence["outcome"] = outcome
                    args.evidence.parent.mkdir(parents=True, exist_ok=True)
                    args.evidence.write_text(sanitize(lab.evidence, lab.secret_values, lab.prefix))
            finally:
                lab.close()


if __name__ == "__main__":
    main()
