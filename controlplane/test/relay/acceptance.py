#!/usr/bin/env python3
"""Run the desktop route contract on isolated client, relay, exit and destination networks."""

import argparse
import hashlib
import ipaddress
import json
import os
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


def command(*args, cwd=None, env=None, check=True):
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, check=False)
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
        except (OSError, ValueError, RuntimeError) as error:
            last_error = error
        time.sleep(0.4)
    raise RuntimeError("timed out waiting for " + label) from last_error


def save(path, content):
    path.write_text(content)
    path.chmod(0o600)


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
    def __init__(self, directory, image):
        self.directory = directory
        self.image = image
        self.prefix = "ccrelay-" + secrets.token_hex(4)
        self.containers = []
        self.networks = []
        self.admin = secrets.token_hex(24)
        self.frp_token = secrets.token_hex(24)

    def network(self, label):
        name = self.prefix + "-" + label
        command("docker", "network", "create", name)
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

    def run(self, native_frpc, native_singbox, delay_check):
        d = self.directory
        bins, tls = d / "bin", d / "tls"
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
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
    parser.add_argument(
        "--delay-check",
        action="store_true",
        help="add 80 ms netem to each relay hop and verify measured link separation",
    )
    args = parser.parse_args()
    if args.delay_check and not args.native_frpc:
        parser.error("--delay-check requires both native binaries")
    if bool(args.native_frpc) != bool(args.native_sing_box):
        parser.error("pass both native binaries together")
    arch = command("docker", "info", "--format", "{{.Architecture}}").stdout.strip()
    arch = {"aarch64": "arm64", "arm64": "arm64", "amd64": "amd64", "x86_64": "amd64"}[arch]
    with tempfile.TemporaryDirectory(prefix="ccrelay-", dir="/tmp") as tmp:
        directory = Path(tmp)
        bins, tls = directory / "bin", directory / "tls"
        bins.mkdir()
        tls.mkdir()
        extract_pinned(args.assets, bins, "frpc.json", arch, ["frpc", "frps"])
        extract_pinned(args.assets, bins, "sing-box.json", arch, ["sing-box"])
        certificates(tls)
        env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": arch}
        for name, module in (("cp", "controlplane"), ("agent", "egress/agent")):
            command("go", "build", "-o", str(bins / name), ".", cwd=ROOT / module, env=env)
        lab = Lab(directory, args.image)
        try:
            lab.run(args.native_frpc, args.native_sing_box, args.delay_check)
        except Exception:
            # Restrict diagnostics to generated lab services and redact disposable credentials.
            for log in (directory / "exit/agent.log", directory / "exit/frpc.log"):
                if log.is_file():
                    print(
                        log.name,
                        log.read_text(errors="replace")[-1400:].replace(lab.frp_token, "[redacted]"),
                        flush=True,
                    )
            raise
        finally:
            lab.close()


if __name__ == "__main__":
    main()
