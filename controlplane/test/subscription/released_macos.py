"""Run the published Mac app in a disposable GitHub runner with its signed helper."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import threading

from native_transport import exchange, write
from released_desktop import eventually, event, proxy_stream

UI = Path(__file__).resolve().parent / "macos"
COMMANDS = UI / "commands"


def start_supervisor(lab, out, profile, command):
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert not Path("/Library/Application Support/CCProxy/status.json").exists()
    diagnostics = lab.enter_context((out / "signed-guard.log").open("wb"))
    process = subprocess.Popen(["sudo", "-n", *command], stdout=diagnostics, stderr=diagnostics)

    def cleanup():
        (profile / "protect-proxy-rules").unlink(missing_ok=True)
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            subprocess.run(["sudo", "-n", "kill", "-TERM", str(process.pid)], check=True)
            process.wait(timeout=5)
        if process.returncode:
            print("Signed supervisor exit code", process.returncode)
            print((out / "signed-guard.log").read_text(errors="replace")[-500:])

    lab.callback(cleanup)


class MacUI:
    def __init__(self, target, out, route):
        self.counter = 0
        self.path = out / f"ui-{route}.log"
        self.log = self.path.open("wb")
        for file in COMMANDS.glob("*"):
            if file.name.startswith(("request-", "reply-")):
                file.unlink()
        write(COMMANDS / "bundle", str(target))
        self.process = subprocess.Popen([
            "xcodebuild", "test-without-building", "-project", str(UI / "SignedDesktop.xcodeproj"),
            "-scheme", "SignedDesktop", "-destination", "platform=macOS",
            "-derivedDataPath", str(Path(os.environ["RUNNER_TEMP"]) / "ui-build"),
            "-parallel-testing-enabled", "NO", "-test-timeouts-enabled", "NO",
            "-resultBundlePath", str(out / f"{route}.xcresult"),
        ], stdout=self.log, stderr=self.log)

    def send(self, action, timeout=24):
        number = self.counter
        self.counter += 1
        pending = write(COMMANDS / "next", action)
        pending.replace(COMMANDS / f"request-{number}")
        if action == "finish":
            return

        def result():
            if self.process.poll() is not None:
                raise AssertionError("XCTest exited during " + action)
            marker = f"AIFREE_UI_ACK_{number}:"
            for line in self.path.read_text(errors="replace").splitlines():
                if marker in line:
                    return line.split(marker, 1)[1].strip()
            return None

        return eventually(result, "XCTest did not acknowledge " + action, timeout)

    def finish(self):
        try:
            if self.process.poll() is None:
                self.send("finish")
                self.process.wait(timeout=24)
            assert self.process.returncode == 0, "the native UI checks failed"
        finally:
            self.log.close()
            notes = self.path.read_text(errors="replace")
            for line in notes.splitlines():
                if any(key in line for key in ("error:", "Failed to", "AIFREE_UI_ACK_", "Test Case", "Proxy connection", "Starting test action", "Visible billing notice", "Billing screenshot words", "StaticText,", "Payment failed", "Account center", "click ", "Closing", "Performing", "wait for")):
                    print(line[:320], flush=True)
            print(notes[-650:], flush=True)


def read(path):
    return json.loads(path.read_text())


def selected_route(profile, route):
    session = read(profile / "session.json")
    identity = [session[key] for key in ("server", "user", "device")]
    digest = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    settings = {key: session[key] for key in ("server", "user", "device")}
    settings.update(preference=route, relay_id=1 if route == "relay" else 0, explicit=route == "relay")
    write(profile / f"route-{digest}.json", settings)


def run_cases(executable, out, profile, runtime, authority, witness):
    COMMANDS.mkdir(exist_ok=False)
    results = []
    for route in ("direct", "relay"):
        selected_route(profile, route)
        ui = MacUI(executable.parents[2], out, route)
        try:
            ui.send("diagnose", 65)
            for tray in (False, True):
                verify_case(ui, profile, runtime, authority, witness, route, tray, results)
                write(out / "result.json", {"version": "0.2.14", "platform": "macos", "cases": results})
        except Exception:
            try:
                ui.send("diagnose", 8)
            except (AssertionError, OSError):
                pass
            for path in (runtime / "status.json", profile / "visitor-status.json"):
                if path.exists():
                    status = read(path)
                    print(path.name, {k: status.get(k) for k in ("state", "reason")})
                    if status.get("reason") == "certificate_rejected":
                        reason = status.get("message", "").lower()
                        for phrase in ("unknown authority", "not valid for", "not yet valid", "expired", "san", "handshake failure"):
                            if phrase in reason:
                                print("Pilot certificate issue:", phrase)
            raise
        finally:
            ui.finish()
    assert len(results) == 4 and all(row["blocked_notice"] for row in results), "missing billing notice"


def verify_case(ui, profile, runtime, authority, witness, route, tray, results):
    status_file = runtime / "status.json"

    def ready():
        visitor = read(profile / "visitor.json")
        expected = "relay" if route == "relay" else "xtcp"
        return (visitor.get("transport", "xtcp") == expected
                and read(status_file)["state"] == "running"
                and not (profile / "stop").exists())

    def connect():
        ui.send("connect")
        eventually(ready, "the signed app did not bring up the requested route", 46)
        return eventually(proxy_stream, "the signed Mac client did not carry the test flow", 45)

    print("Testing the signed Mac app", route, "tray" if tray else "foreground", flush=True)
    with connect() as stream:
        if tray:
            ui.send("hide")
        exchange(stream)
        exchange(witness)
        observed = []

        def monitor():
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    if (profile / "stop").exists() and read(status_file)["state"] == "stopped":
                        observed.append(time.monotonic_ns())
                        return
                except (ValueError, OSError):
                    pass
                time.sleep(0.02)

        observer = threading.Thread(target=monitor, daemon=True)
        observer.start()
        before, committed = event(authority, False)
        stream.settimeout(6)
        try:
            assert stream.recv(1) == b"", "revoked flow remained open"
        except (ConnectionAbortedError, ConnectionResetError):
            pass
        closed_at = time.monotonic_ns()
        observer.join(timeout=12)
        assert observed, "the signed app did not stop its tunnel"
        exchange(witness)
        if tray:
            ui.send("reopen")
        notice = ui.send("blocked")
        print("Signed desktop showed the payment block:", notice, flush=True)
        assert not (profile / "sing-box.json").exists(), "the denied session retained its proxy config"
        print("Verified revocation", route, tray, (closed_at-before)//1_000_000,
              (observed[0]-before)//1_000_000, flush=True)
    event(authority, True)
    time.sleep(3)
    with connect():
        exchange(witness)
    ui.send("disconnect")
    eventually(lambda: read(status_file)["state"] == "stopped", "clean disconnect failed", 15)
    result = {"route": route, "in_tray": tray, "signed_event": True,
              "exit_closed_ms": (closed_at-before)//1_000_000,
              "desktop_stopped_ms": (observed[0]-before)//1_000_000,
              "billing_timestamp": committed, "witness_continued": True,
              "blocked_notice": notice == "blocked", "restored": True}
    results.append(result)
    print(json.dumps(result), flush=True)
