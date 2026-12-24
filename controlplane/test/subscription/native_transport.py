"""Check subscription revocation using native pinned sing-box and frp executables."""

import argparse
import contextlib
import hashlib
import http.server
import json
import os
import platform
import signal
import socket
import socketserver
import struct
import subprocess
import tarfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

LOOPBACK = "127.0.0.1"
PORTS = set()


def port():
    while True:
        with socket.socket() as listener:
            listener.bind((LOOPBACK, 0))
            value = listener.getsockname()[1]
        if value not in PORTS:
            PORTS.add(value)
            return value


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def serve(server, cleanup):
    cleanup.callback(server.server_close)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cleanup.callback(server.shutdown)
    return server.server_address[1]


class Authorization:
    def __init__(self, authority):
        self.authority = authority
        self.account = authority["account"] if authority else "alice"
        self.witness = authority["witness"] if authority else "bob"
        self.epoch = 0
        self.allowed = {self.account: 0, self.witness: 0}
        self.changed = threading.Condition()

    def change(self, paid):
        if self.authority:
            action = "payment-recovered" if paid else "payment-failed"
            request = urllib.request.Request(self.authority["base"] + "/fixture/" + action, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                assert response.status == 204
            return
        with self.changed:
            self.epoch += 1
            self.allowed = {self.witness: 0}
            if paid:
                self.allowed[self.account] = 1
            self.changed.notify_all()


def control_plane(config, authorization):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/agent/server-config":
                return self.config("server-config", config)
            if self.path.startswith("/agent/subscription-access"):
                if authorization.authority:
                    request = urllib.request.Request(authorization.authority["base"] + self.path)
                    for header in ("Authorization", "If-None-Match"):
                        if header in self.headers:
                            request.add_header(header, self.headers[header])
                    try:
                        response = urllib.request.urlopen(request, timeout=5)
                    except urllib.error.HTTPError as error:
                        response = error
                    with response:
                        return self.reply(response.code, response.read(), response.headers.get("ETag"))
                with authorization.changed:
                    if self.headers.get("If-None-Match") == str(authorization.epoch) and "?wait=1" in self.path:
                        wait_at = authorization.epoch
                        authorization.changed.wait_for(lambda: authorization.epoch != wait_at, timeout=1)
                    return self.config(str(authorization.epoch), {"allowed": authorization.allowed})
            if self.path.startswith("/agent/credential-access"):
                return self.reply(404, b"{}")  # this configuration has no credential slots
            return self.reply(200, b"" if self.path == "/agent/ips" else b"{}")

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.reply(200, b"{}")

        def config(self, etag, value):
            if self.headers.get("If-None-Match") == etag:
                return self.reply(304, b"", etag)
            self.reply(200, json.dumps(value).encode(), etag)

        def reply(self, status, data, etag=None):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if etag:
                self.send_header("ETag", etag)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)


def stun(cleanup):
    # Two ports make FRP's NAT discovery deterministic without an external STUN service.
    sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
    for listener in sockets:
        listener.bind((LOOPBACK, 0))
        cleanup.callback(listener.close)

    def respond(listener, alternate):
        while True:
            try:
                data, address = listener.recvfrom(2048)
                if len(data) < 20 or data[:2] != b"\x00\x01" or data[4:8] != b"\x21\x12\xa4\x42":
                    continue
                mapped = bytes(a ^ b for a, b in zip(socket.inet_aton(address[0]), data[4:8]))
                attributes = struct.pack("!HHBBH4s", 0x0020, 8, 0, 1, address[1] ^ 0x2112, mapped)
                attributes += struct.pack("!HHBBH4s", 0x802C, 8, 0, 1, alternate, socket.inet_aton(LOOPBACK))
                listener.sendto(struct.pack("!HH", 0x0101, len(attributes)) + data[4:20] + attributes, address)
            except OSError:
                return

    for index, listener in enumerate(sockets):
        threading.Thread(target=respond, args=(listener, sockets[1-index].getsockname()[1]), daemon=True).start()
    return sockets[0].getsockname()[1]


def start(cleanup, output, name, command):
    log = cleanup.enter_context((output / (name + ".log")).open("wb"))
    process = subprocess.Popen([str(arg) for arg in command], stdout=log, stderr=subprocess.STDOUT,
                               start_new_session=os.name != "nt")

    def stop():
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=10)

    cleanup.callback(stop)


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise EOFError("stream closed")
        data.extend(chunk)
    return bytes(data)


def exchange(stream):
    stream.sendall(b"test")
    assert read_exact(stream, 4) == b"test"


def dial(proxy, destination):
    stream = socket.create_connection((LOOPBACK, proxy), timeout=1.5)
    try:
        stream.sendall(b"\x05\x01\x00")
        assert read_exact(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", destination))
        assert read_exact(stream, 10)[:2] == b"\x05\x00"
        exchange(stream)
        return stream
    except BaseException:
        stream.close()
        raise


def wait_flow(proxy, destination, name, timeout=40):
    deadline = time.monotonic() + timeout
    while True:
        try:
            return dial(proxy, destination)
        except (OSError, EOFError, AssertionError) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{name} could not carry data") from error
            time.sleep(0.1)


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return path


def acceptance(args):
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    with contextlib.ExitStack() as lab:
        destination = serve(Server((LOOPBACK, 0), Echo), lab)
        stun_port = stun(lab)
        authority = None
        if args.authority:
            authority = json.loads(Path(args.authority).read_text())
            assert authority["base"].startswith("http://127.0.0.1:")
        access = Authorization(authority)
        alice, bob = (authority["account_uuid"], authority["witness_uuid"]) if authority else (str(uuid.uuid4()), str(uuid.uuid4()))
        user_ports = {access.account: port(), access.witness: port()}
        config = {"log": {"level": "info"}, "inbounds": [
            {"type": "vless", "tag": "user-" + user, "listen": LOOPBACK, "listen_port": user_ports[user],
             "users": [{"name": user + "/test-device", "uuid": key}]} for user, key in [(access.account, alice), (access.witness, bob)]
        ], "outbounds": [{"type": "direct", "tag": "destination"}], "route": {"final": "destination"}}
        api = serve(control_plane(config, access), lab)
        token = write(out / "agent-token", authority["agent_token"] if authority else "test-agent")
        start(lab, out, "agent", [args.agent, "--cp", f"http://{LOOPBACK}:{api}", "--token-file", token,
              "--run", "--interval", "30", "--singbox", args.sing_box, "--state-dir", out / "state",
              "--config", out / "exit.json", "--confirm-api", f"{LOOPBACK}:{port()}", "--usage-api", "off"])
        frps_port, direct_port, relay_port = port(), port(), port()
        frps = write(out / "frps.toml", f'bindAddr = "{LOOPBACK}"\nbindPort = {frps_port}\nauth.method = "token"\nauth.token = "test-frp"\n')
        start(lab, out, "frps", [args.frps, "-c", frps])
        common = f'serverAddr = "{LOOPBACK}"\nserverPort = {frps_port}\nnatHoleStunServer = "{LOOPBACK}:{stun_port}"\nauth.method = "token"\nauth.token = "test-frp"\nloginFailExit = false\n'
        exported, visitors = common, common
        for route, visitor_port in [("xtcp", direct_port), ("stcp", relay_port)]:
            exported += f'\n[[proxies]]\nname = "alice-{route}"\ntype = "{route}"\nlocalIP = "{LOOPBACK}"\nlocalPort = {user_ports[access.account]}\nsecretKey = "test-{route}"\n'
            visitors += f'\n[[visitors]]\nname = "{route}"\ntype = "{route}"\nserverName = "alice-{route}"\nbindAddr = "{LOOPBACK}"\nbindPort = {visitor_port}\nsecretKey = "test-{route}"\n'
        next_relay, bridge_port, chain_port = port(), port(), port()
        next_frps = out / "next-frps.toml"
        write(next_frps, frps.read_text().replace(f"bindPort = {frps_port}", f"bindPort = {next_relay}"))
        start(lab, out, "next-frps", [args.frps, "-c", next_frps])
        next_common = common.replace(f"serverPort = {frps_port}", f"serverPort = {next_relay}")
        upstream = next_common + exported[exported.index("\n[[proxies]]\nname = \"alice-stcp\""):]
        start(lab, out, "next-export", [args.frpc, "-c", write(out / "next-export.toml", upstream)])
        bridge_visitor = next_common + visitors[visitors.index("\n[[visitors]]\nname = \"stcp\""):]
        bridge_visitor = bridge_visitor.replace(f"bindPort = {relay_port}", f"bindPort = {bridge_port}")
        start(lab, out, "bridge-visitor", [args.frpc, "-c", write(out / "bridge-visitor.toml", bridge_visitor)])
        exported += f'\n[[proxies]]\nname = "chain-entry"\ntype = "stcp"\nlocalIP = "{LOOPBACK}"\nlocalPort = {bridge_port}\nsecretKey = "test-chain"\n'
        visitors += f'\n[[visitors]]\nname = "chain-entry"\ntype = "stcp"\nserverName = "chain-entry"\nbindAddr = "{LOOPBACK}"\nbindPort = {chain_port}\nsecretKey = "test-chain"\n'
        start(lab, out, "frpc-exit", [args.frpc, "-c", write(out / "exported.toml", exported)])
        start(lab, out, "frpc-client", [args.frpc, "-c", write(out / "visitors.toml", visitors)])
        routes = [("direct", direct_port, alice), ("relay", relay_port, alice),
                  ("two-hop", chain_port, alice), ("other-user", user_ports[access.witness], bob)]
        proxies = {name: port() for name, _, _ in routes}
        client = {"inbounds": [
            {"type": "mixed", "listen": LOOPBACK, "tag": name, "listen_port": proxies[name]} for name in proxies
        ], "outbounds": [
            {"type": "vless", "server": LOOPBACK, "server_port": upstream, "uuid": user, "tag": "out-"+name}
            for name, upstream, user in routes
        ], "route": {"rules": [{"inbound": name, "outbound": "out-"+name} for name in proxies]}}
        start(lab, out, "client", [args.sing_box, "run", "-c", write(out / "client.json", client)])
        monitored = ("direct", "relay", "two-hop")
        active = {name: lab.enter_context(wait_flow(proxies[name], destination, name)) for name in monitored}
        other = lab.enter_context(wait_flow(proxies["other-user"], destination, "other-user"))
        print(platform.platform(), "direct XTCP, STCP relay and two-hop relay transfers established", flush=True)
        t0 = time.monotonic()
        access.change(False)
        results = {}
        for name, stream in active.items():
            stream.settimeout(4)
            try:
                assert stream.recv(1) == b"", f"{name} still delivers data after revocation"
            except ConnectionResetError:
                pass
            results[name] = round((time.monotonic() - t0) * 1000)
            print(f"{name} existing transfer ended within {results[name]} ms", flush=True)
        exchange(other)
        for name in monitored:
            try:
                with dial(proxies[name], destination):
                    raise RuntimeError(f"{name} accepted its cached client configuration during revocation")
            except (EOFError, OSError):
                print(f"{name} reconnect blocked", flush=True)
        access.change(True)
        for name in monitored:
            with wait_flow(proxies[name], destination, name, timeout=12):
                print(f"{name} connected again after restoring the authorization", flush=True)
        exchange(other)
        print("The other user's established session kept transferring throughout.", flush=True)
        write(out / "result.json", {"platform": platform.platform(), "disconnect_ms": results,
                                   "reconnect_blocked": True, "restored": True, "other_session_preserved": True,
                                   "signed_billing_events": authority is not None})


def pinned_binaries(output):
    """Fetch the platform assets pinned by the exit installer."""
    pins = Path(__file__).resolve().parents[2] / "install"
    directory = Path(output).resolve() / "bin"
    directory.mkdir(parents=True, exist_ok=True)
    os_name = platform.system().lower()
    architecture = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64"
    suffix = ".exe" if os_name == "windows" else ""
    binaries = {}
    for manifest, programs in [("sing-box", ["sing-box"]), ("frpc", ["frpc", "frps"])]:
        pin = json.loads((pins / (manifest + ".json")).read_text())
        asset = pin["assets"][os_name + "-" + architecture]
        url = pin["url"].format(version=pin["version"], asset=asset["file"])
        archive = directory / asset["file"]
        digest = hashlib.sha256()
        with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as target:
            while data := response.read(1 << 20):
                digest.update(data)
                target.write(data)
        if digest.hexdigest() != asset["sha256"]:
            raise ValueError(f"SHA-256 mismatch for {archive.name}")
        is_zip = archive.suffix == ".zip"
        reader = zipfile.ZipFile(archive) if is_zip else tarfile.open(archive)
        with reader:
            names = reader.namelist() if is_zip else reader.getnames()
            for program in programs:
                file = program + suffix
                member, = (name for name in names if Path(name).name == file)
                target = directory / file
                source = reader.open(member) if is_zip else reader.extractfile(member)
                with source, target.open("wb") as destination:
                    while data := source.read(1 << 20):
                        destination.write(data)
                target.chmod(0o755)
                binaries[program.replace("-", "_")] = target
        archive.unlink()
    return binaries


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--authority", help="loopback billing test fixture manifest")
    for key in ("sing-box", "frps", "frpc"):
        parser.add_argument("--" + key)
    options = parser.parse_args()
    if options.download:
        vars(options).update(pinned_binaries(options.output))
    if not all((options.sing_box, options.frps, options.frpc)):
        parser.error("provide the native sing-box, frps and frpc executables or use --download")
    acceptance(options)
