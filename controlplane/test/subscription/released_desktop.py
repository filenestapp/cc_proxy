"""Exercise the signed Windows desktop with an isolated billing authority."""

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import threading
import urllib.error
import urllib.request
import uuid
from contextlib import ExitStack

if os.name == "nt":
    import websocket
    from windows_desktop_process import start_desktop

RETRY_ERRORS = (OSError, ValueError) + ((websocket.WebSocketException,) if os.name == "nt" else ())

from native_transport import (
    Authorization, Echo, LOOPBACK, Server, control_plane, exchange, pinned_binaries,
    port, serve, start, stun, wait_flow, write,
)

STREAM = "billing-fixture.example.test"
HEALTH = "aifree.sg"
TLS_HOST = "www.microsoft.com"
FRP_HOST = "relay.fixture.test"


def call(*arguments, **options):
    return subprocess.run([str(item) for item in arguments], capture_output=True, encoding="utf-8",
                          errors="replace", check=True, **options)


def eventually(check, label, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except RETRY_ERRORS:
            pass
        time.sleep(.18)
    raise AssertionError(label)


def event(authority, successful):
    name = "payment-recovered" if successful else "payment-failed"
    before = time.monotonic_ns()
    with urllib.request.urlopen(urllib.request.Request(authority["base"] + "/fixture/" + name, method="POST"),
                                timeout=10) as result:
        assert result.status == 204
        committed = result.headers.get("X-Fixture-Commit-At")
    assert committed
    return before, committed


def controller(authority, config, direct, relay, observer=None):
    summary = {k: relay[k] for k in ("id", "revision", "name", "region", "exit_state")}
    summary.update(display_name="QA Relay", hops=[], legacy_default=True)

    class Handler(http.server.BaseHTTPRequestHandler):
        def send_data(self, status, body=b"", etag=None):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            if etag:
                self.send_header("ETag", etag)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def actual(self, path, conditional=False):
            request = urllib.request.Request(authority["base"] + path)
            request.add_header("Authorization", self.headers.get("Authorization", ""))
            if conditional and "If-None-Match" in self.headers:
                request.add_header("If-None-Match", self.headers["If-None-Match"])
            try:
                return urllib.request.urlopen(request, timeout=25)
            except urllib.error.HTTPError as error:
                return error

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/v1/subscription-access":
                if observer is not None and observer.status_unavailable:
                    return self.send_data(503, b'{"error":"temporary fixture outage"}')
                with self.actual(self.path, conditional=True) as upstream:
                    return self.send_data(upstream.code, upstream.read(), upstream.headers.get("ETag"))
            if path == "/v1/me":
                with self.actual(self.path) as upstream:
                    body = upstream.read()
                    if upstream.code != 200:
                        return self.send_data(upstream.code, body)
                    value = json.loads(body)
                    value.update(entry={"host": LOOPBACK, "port": direct["bind_port"]}, egress_ip=None)
                    return self.send_data(200, json.dumps(value).encode())
            if path == "/v1/relay-latency" and observer is not None:
                print("Observer mode:", observer.mode, flush=True)
                return self.send_data(200, json.dumps(observer.report()).encode())
            if path == "/v1/relay-paths":
                return self.send_data(200, json.dumps([summary]).encode())
            if path in ("/v1/config", "/v1/xtcp-visitor", "/v1/relay-route"):
                with self.actual("/v1/config?mode=proxy") as authorized:
                    if authorized.code != 200:
                        return self.send_data(authorized.code, authorized.read())
                payload = config if path == "/v1/config" else direct if path == "/v1/xtcp-visitor" else relay
                if "view=summary" in self.path:
                    payload = summary
                raw = json.dumps(payload).encode()
                etag = '"' + hashlib.sha256(raw).hexdigest() + '"'
                if self.headers.get("If-None-Match") == etag:
                    return self.send_data(304, etag=etag)
                return self.send_data(200, raw, etag)
            self.send_data(404)

        def do_POST(self):
            self.send_data(404)

        def log_message(self, *_):
            pass

    return http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)


def configuration(root, direct_port, vpn_id, public, short):
    config = json.loads((root / "client/core/tests/fixtures/app-domains.json").read_text())
    entry = config["outbounds"][0]
    entry.update(server=LOOPBACK, server_port=direct_port, uuid=vpn_id)
    entry["tls"]["server_name"] = TLS_HOST
    entry["tls"]["reality"].update(public_key=public, short_id=short)
    for rule in config["route"]["rules"] + config["dns"]["rules"]:
        if "domain_suffix" in rule:
            rule["domain_suffix"] = [STREAM]
    config["dns"]["servers"][1] = {"type": "local", "tag": "direct-dns"}
    return config


def setup_relay(lab, out, frps, frpc, exit_port):
    cert, key = out / "frps.pem", out / "frps-key.pem"
    ca, ca_key = out / "ca.pem", out / "ca-key.pem"
    if sys.platform == "darwin":
        # Pin the exact pilot certificate as in the existing Mac transport test.
        call("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", f"/CN={FRP_HOST}", "-addext", f"subjectAltName=DNS:{FRP_HOST}",
             "-keyout", key, "-out", cert, timeout=20)
        ca = cert
    else:
        request = out / "frps.csr"
        extensions = write(out / "frps.ext", f"subjectAltName=DNS:{FRP_HOST}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
        call("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=PilotFixtureCA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-keyout", ca_key, "-out", ca, timeout=20)
        call("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-subj", f"/CN={FRP_HOST}", "-keyout", key, "-out", request, timeout=20)
        call("openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key,
             "-CAcreateserial", "-out", cert, "-days", "1", "-extfile", extensions, timeout=20)
    token, secret = uuid.uuid4().hex, uuid.uuid4().hex
    broker_port, direct_port, relay_port = port(), port(), port()
    stun_port = stun(lab)
    cert_path = json.dumps(cert.as_posix())
    key_path = json.dumps(key.as_posix())
    frps_config = write(out / "frps.toml", f'''bindAddr = "{LOOPBACK}"
bindPort = {broker_port}
auth.method = "token"
auth.token = "{token}"
transport.tls.certFile = {cert_path}
transport.tls.keyFile = {key_path}
''')
    start(lab, out, "frps", [frps, "-c", frps_config])
    exporter = f'''serverAddr = "{LOOPBACK}"
serverPort = {broker_port}
natHoleStunServer = "{LOOPBACK}:{stun_port}"
auth.method = "token"
auth.token = "{token}"
transport.tls.enable = true
transport.tls.trustedCaFile = {json.dumps(ca.as_posix())}
transport.tls.serverName = "{FRP_HOST}"
loginFailExit = false
'''
    observer = None
    if os.environ.get("AIFREE_WINDOWS_TOPOLOGY") == "1":
        from windows_topology import LinkObserver
        echo = serve(Server((LOOPBACK, 0), Echo), lab)
        observer = LinkObserver(port())
        visitor = exporter + f"""
[[visitors]]
name = "test-link"
type = "stcp"
serverName = "observer"
bindAddr = "{LOOPBACK}"
bindPort = {observer.port}
secretKey = "{secret}"
"""
        exporter += f"""
[[proxies]]
name = "observer"
type = "stcp"
localIP = "{LOOPBACK}"
localPort = {echo}
secretKey = "{secret}"
"""
        start(lab, out, "link-observer", [frpc, "-c", write(out / "link-observer.toml", visitor)])
    for name, kind in (("qa-direct", "xtcp"), ("qa-relay", "stcp")):
        exporter += f'''
[[proxies]]
name = "{name}"
type = "{kind}"
localIP = "{LOOPBACK}"
localPort = {exit_port}
secretKey = "{secret}"
'''
    start(lab, out, "frpc-exit", [frpc, "-c", write(out / "frpc-exit.toml", exporter)])
    common = dict(server_addr=LOOPBACK, server_port=broker_port, tls_server_name=FRP_HOST,
                  ca_pem=ca.read_text(), auth_token=token, secret_key=secret,
                  bind_addr=LOOPBACK, exit_state="ready")
    direct = dict(common, transport="xtcp", proxy_name="qa-direct", bind_port=direct_port,
                  stun_address=f"{LOOPBACK}:{stun_port}")
    relay = dict(common, transport="relay", proxy_name="qa-relay", bind_port=relay_port,
                 id=1, revision=1, name="QA Relay", region="HK")
    return direct, relay, observer


class Desktop:
    def __init__(self, executable, process, cdp_port):
        self.executable = executable
        self.process = process
        self.browser = None
        self.serial = 0
        self.cdp_port = cdp_port
        self.connect()
        self.handle = eventually(self.window, "official desktop window did not appear")

    def connect(self):
        def endpoint():
            with urllib.request.urlopen(f"http://{LOOPBACK}:{self.cdp_port}/json/list", timeout=2) as response:
                return next((page["webSocketDebuggerUrl"] for page in json.load(response)
                             if page.get("type") == "page"), None)

        self.browser = websocket.create_connection(eventually(endpoint, "desktop WebView2 did not start"),
                                                   timeout=25, suppress_origin=True)

    def eval(self, expression):
        self.serial += 1
        self.browser.send(json.dumps({"id": self.serial, "method": "Runtime.evaluate", "params":
            {"expression": expression, "awaitPromise": True, "returnByValue": True}}))
        while True:
            result = json.loads(self.browser.recv())
            if result.get("id") == self.serial:
                break
        if "error" in result or "exceptionDetails" in result["result"]:
            detail = result.get("error") or result["result"]["exceptionDetails"]
            message = detail.get("exception", {}).get("description") or detail.get("message") or detail.get("text")
            raise AssertionError(f"The published desktop rejected a test UI operation: {message}")
        return result["result"]["result"].get("value")

    def view(self, online=False):
        flag = "true" if online else "false"
        return self.eval("window.__TAURI__?.core?.invoke ? window.__TAURI__.core.invoke('get_state', {refresh:" + flag + "}) : ({})")

    def window(self):
        windows = []
        user = ctypes.windll.user32

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def collect(handle, _):
            owner = wintypes.DWORD()
            user.GetWindowThreadProcessId(handle, ctypes.byref(owner))
            if owner.value == self.process.pid and user.IsWindowVisible(handle):
                windows.append(handle)
            return True

        user.EnumWindows(collect, 0)
        return windows[0] if windows else None

    def hide(self):
        user = ctypes.windll.user32
        assert user.PostMessageW(self.handle, 0x10, 0, 0)
        eventually(lambda: not user.IsWindowVisible(self.handle), "native window did not hide to tray", 8)
        assert self.process.poll() is None, "window close terminated the desktop process"

    def reopen(self):
        # Opening the app again invokes the installed single-instance handler, which shows the existing tray window.
        opener = start_desktop(self.executable, os.environ.copy())
        try:
            self.handle = eventually(self.window, "existing tray window did not reappear", 10)
        finally:
            if opener.poll() is None:
                opener.terminate()
                opener.wait(timeout=6)
        assert self.process.poll() is None

    def select(self, route):
        current = self.view()["route"]["requested"]
        if current == route:
            return
        args = {"preference": route, "routeId": 1 if route == "relay" else None}
        script = "window.__TAURI__.core.invoke('set_route_preference', " + json.dumps(args) + ")"
        result = self.eval(script)
        assert result["route"]["requested"] == route

    def click_connection(self):
        eventually(lambda: self.eval("""(() => {
          const button = document.querySelector('#toggle');
          if (button.hidden || button.disabled) return false;
          button.click();
          return true;
        })()"""), "connection switch did not respond", 20)


def connected(desktop, mode):
    view = desktop.view()
    return view if view["tunnel"] == "running" and view["route"]["effective"] == mode else None


def proxy_stream():
    with socket.create_connection((STREAM, 443), timeout=2) as trial:
        exchange(trial)
    open_stream = socket.create_connection((STREAM, 443), timeout=4)
    exchange(open_stream)
    return open_stream


def require_no_reconnect(desktop):
    def rejected_by_subscription():
        error = desktop.eval("window.__TAURI__.core.invoke('connect').then(() => null, error => error)")
        assert error, "the signed desktop accepted reconnect with a revoked subscription"
        if error.get("key") == "subscription_blocked":
            return True
        assert error.get("key") == "operation_failed" and "already active or stopping" in error.get("detail", ""), error
        return False
    eventually(rejected_by_subscription, "the revoked session did not return the billing denial after cleanup", 12)


def qualify(desktop, authority, witness, route, in_tray):
    mode = "p2p_direct" if route == "direct" else "relay"
    desktop.select(route)
    desktop.click_connection()
    try:
        eventually(lambda: connected(desktop, mode), f"{route} did not reach verified Connected", 38)
    except AssertionError:
        view = desktop.view()
        print("Desktop connection state:", json.dumps({key:view.get(key) for key in
              ("tunnel", "tunnel_message", "message", "want_connected", "has_assignment", "route")}), flush=True)
        raise
    with eventually(proxy_stream, "the protected stream did not pass through the native tunnel") as stream:
        if in_tray:
            desktop.hide()
        desktop_status_at = []
        observer = threading.Thread(target=measure_desktop_stop, args=(desktop, desktop_status_at), daemon=True)
        observer.start()
        before, committed = event(authority, False)
        stream.settimeout(5)
        try:
            assert stream.recv(1) == b"", "the revoked user's transfer continued"
        except (ConnectionResetError, ConnectionAbortedError):
            pass
        exit_closed = time.monotonic_ns()
        observer.join(timeout=10)
        assert desktop_status_at and not observer.is_alive(), "official app did not report stopped during subscription revocation"
        stopped_at = desktop_status_at[0]
        exchange(witness)
        if in_tray:
            desktop.reopen()
        require_no_reconnect(desktop)
        alternate = "relay" if route == "direct" else "direct"

        # The signed desktop must deny the saved route command as a way back onto the proxy.
        desktop.select(alternate)
        require_no_reconnect(desktop)
        desktop.select(route)
    print("Revocation evidence:", json.dumps(dict(route=route,in_tray=in_tray,
        exit_closed_ms=(exit_closed-before)//10**6, desktop_stopped_ms=(stopped_at-before)//10**6,
        reconnect_and_switch_blocked=True, witness_continued=True)), flush=True)
    event(authority, True)
    eventually(lambda: (desktop.view().get("subscription") or {}).get("allowed"),
               "the signed paid webhook did not restore the desktop allowance")
    result = desktop.eval("window.__TAURI__.core.invoke('connect').then(view => ({view}), error => ({error}))")
    assert "error" not in result, "The signed desktop reconnect command after payment failed: " + json.dumps(result)
    try:
        eventually(lambda: connected(desktop, mode), "the released desktop did not reconnect after payment", 48)
    except AssertionError:
        view = desktop.view()
        print("Renewal desktop state:", json.dumps({key:view.get(key) for key in
              ("tunnel", "tunnel_message", "message", "want_connected", "has_assignment", "route")}), flush=True)
        raise
    with eventually(proxy_stream, "business stream did not resume after renewal"):
        exchange(witness)
    desktop.click_connection()
    eventually(lambda: desktop.view()["tunnel"] == "stopped", "disconnect did not stop the tunnel", 18)
    return {"route": route, "in_tray": in_tray, "signed_event": True, "exit_closed_ms": (exit_closed-before)//10**6,
            "desktop_stopped_ms": (stopped_at-before)//10**6, "billing_timestamp":committed,
            "reconnect_and_switch_blocked": True, "witness_continued": True, "restored":True}


def measure_desktop_stop(desktop, observed):
    def stopped():
        state = desktop.view()
        if state["tunnel"] == "stopped" and (state.get("subscription") or {}).get("allowed") is False:
            observed.append(time.monotonic_ns())
            return True
        return False

    eventually(stopped, "the official desktop did not publish the stopped state", 8)


def main(args):
    mac = sys.platform == "darwin"
    assert mac or os.name == "nt"
    assert os.environ.get("AIFREE_ISOLATED_RELEASE_TEST") == "1"
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    desktop_exe = Path(args.desktop)
    folder = desktop_exe.parent
    suffix = "" if mac else ".exe"
    box, frpc, cli = (folder / (name + suffix) for name in ("sing-box", "frpc", "aifree"))
    assert call(cli, "--version", timeout=8).stdout.strip() == "aifree 0.2.14"
    root = Path(__file__).resolve().parents[3]
    pins = pinned_binaries(out)
    authority = json.loads(Path(args.authority).read_text(encoding="utf-8"))
    access = Authorization(authority)
    support = Path.home() / "Library/Application Support" if mac else Path(os.environ["APPDATA"])
    profile = support / "cc-proxy"
    assert not (profile / "session.json").exists(), "A disposable desktop profile is required."
    profile.mkdir(exist_ok=True)
    reality = call(box, "generate", "reality-keypair", timeout=10).stdout
    private, public = [re.search(rf"{kind}Key:\s*(\S+)", reality).group(1) for kind in ("Private", "Public")]
    short = uuid.uuid4().hex[:8]
    with ExitStack() as lab:
        target = serve(Server((LOOPBACK, 0), Echo), lab)
        exit_port = port()
        rules = [{"domain": [STREAM], "action":"route", "override_address":LOOPBACK,
                  "override_port":target, "outbound":"origin"}]
        for host in (HEALTH,):
            rules.append({"domain":[host],"action":"route","override_address":socket.gethostbyname(host),
                          "outbound":"origin"})
        exit_config = {
            "log":{"level":"info"}, "inbounds":[{"type":"vless","tag":"exit","listen":LOOPBACK,
                "listen_port":exit_port,"users":[{"name":name+"/test-device","uuid":uid,
                "flow":"xtls-rprx-vision"} for name,uid in ((access.account,authority["account_uuid"]),
                                                          (access.witness,authority["witness_uuid"]))],
                "tls":{"enabled":True,"server_name":TLS_HOST,"reality":{"enabled":True,"private_key":private,
                         "short_id":[short],"handshake":{"server":socket.gethostbyname(TLS_HOST),"server_port":443}}}}],
            "outbounds":[{"type":"direct","tag":"origin"}],"route":{"final":"origin","auto_detect_interface":True,"rules":rules},
        }
        agent_api = serve(control_plane(exit_config, access), lab)
        agent_token = write(out / "agent-token", authority["agent_token"])
        start(lab, out, "agent", [args.agent, "--cp", f"http://{LOOPBACK}:{agent_api}", "--token-file", agent_token,
              "--run", "--interval", "30", "--singbox", box, "--state-dir", out / "agent-state",
              "--config", out / "exit.json", "--confirm-api", f"{LOOPBACK}:{port()}", "--usage-api", "off"])
        direct, relay, observer = setup_relay(lab, out, pins["frps"], frpc, exit_port)
        cfg = configuration(root, direct["bind_port"], authority["account_uuid"], public, short)
        api = serve(controller(authority, cfg, direct, relay, observer), lab)
        write(profile / "session.json", dict(server=f"http://{LOOPBACK}:{api}", user=access.account,
             device="native-client", token=authority["desktop_token"], id=uuid.uuid4().hex))
        # Start the normal privileged helper explicitly in the disposable runner. The official frontend stays
        # unprivileged and reuses this approved rule-protection process when its Connect control is used.
        bootstrap = uuid.uuid4().hex
        runtime = Path("/Library/Application Support/CCProxy") if mac else Path(os.environ["ProgramData"]) / "CCProxy"
        write(profile / "sing-box.json", cfg)
        write(profile / "connection-id", bootstrap)
        write(profile / "heartbeat", "1")
        write(profile / "protect-proxy-rules", "1")
        command = [cli, "--state-dir", profile, "tunnel", "--singbox", box,
                   "--heartbeat-timeout", "120", "--connection-id", bootstrap]
        if mac:
            from released_macos import start_supervisor
            start_supervisor(lab, out, profile, command)
        else:
            start(lab, out, "supervisor-launch", command)

        def guard_state(state):
            status = json.loads((runtime / "status.json").read_text())
            return status.get("connection_id") == bootstrap and status.get("guard_scope") and status.get("state") == state

        eventually(lambda: guard_state("running"), "the released rule-protection supervisor failed to start", 18)
        write(profile / "stop", "pre-authorized")
        eventually(lambda: guard_state("stopped"), "the released rule-protection supervisor did not go idle", 10)
        lab.callback(lambda: (profile / "protect-proxy-rules").unlink(missing_ok=True))
        witness_port = port()
        witness_out = configuration(root, exit_port, authority["witness_uuid"], public, short)["outbounds"][0]
        start(lab, out, "witness", [box, "run", "-c", write(out / "witness.json", {
            "inbounds":[{"type":"mixed","listen":LOOPBACK,"listen_port":witness_port}],
            "outbounds":[witness_out],"route":{"final":"egress","auto_detect_interface":True},
        })])
        witness = lab.enter_context(wait_flow(witness_port, target, "unaffected witness"))
        if mac:
            from released_macos import run_cases
            run_cases(desktop_exe, out, profile, runtime, authority, witness)
            return
        cdp_port = port()
        env = os.environ.copy()
        env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = (
            f"--remote-debugging-port={cdp_port} --remote-debugging-address=127.0.0.1")
        process = start_desktop(desktop_exe, env)
        print(f"Started the official desktop in its normal Windows user context, PID {process.pid}.", flush=True)
        lab.callback(lambda: process.terminate() if process.poll() is None else None)
        desktop = Desktop(desktop_exe, process, cdp_port)
        lab.callback(desktop.browser.close)
        def save_diagnostics():
            runtime = Path(os.environ["ProgramData"]) / "CCProxy"
            for source in (profile/"frpc.log", profile/"visitor-status.json", runtime/"tunnel.log", runtime/"status.json"):
                if source.is_file():
                    shutil.copy2(source, out / (source.name + ".log"))
        lab.callback(save_diagnostics)
        eventually(lambda: desktop.view(online=True).get("has_assignment"), "signed app did not load the disposable subscription")
        if observer is not None:
            from windows_topology import check
            check(desktop, observer)
        results = []
        for route in ("direct", "relay"):
            for tray in (False, True):
                result = qualify(desktop, authority, witness, route, tray)
                results.append(result)
                write(out / "result.json", {"version":"0.2.14","platform":os.name,"cases":results})
                print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("agent", "authority", "output", "desktop"):
        parser.add_argument("--" + name, required=True)
    main(parser.parse_args())
