"""Verify the published Windows UI using a live XTCP and relay pair in the disposable runner."""

import json
import socket
import time
from native_transport import exchange
from released_desktop import connected, eventually, proxy_stream


class LinkObserver:
    """Use a distinct STCP stream for the backhaul test, and exercise unavailable probe states."""

    def __init__(self, port):
        self.port = port
        self.mode = "ok"
        self.calls = 0
        self.status_unavailable = False

    def report(self):
        self.calls += 1
        report = dict(line_id=1, revision=1, state=self.mode, age_ms=0)
        if self.mode == "ok":
            with socket.create_connection(("127.0.0.1", self.port), timeout=4) as stream:
                exchange(stream)
                start = time.perf_counter_ns()
                exchange(stream)
                report["rtt_ms"] = (time.perf_counter_ns() - start) / 1_000_000
        print("Independent STCP response:", report, "monotonic resolution:",
              time.get_clock_info("monotonic").resolution, flush=True)
        return report


def click(desktop, selector):
    element = json.dumps(selector)
    eventually(lambda: desktop.eval(f"""(() => {{
        const node = document.querySelector({element});
        if (!node || node.disabled || !node.getClientRects().length) return false;
        node.click();
        return true;
    }})()"""), "inactive UI control: " + selector, 16)


def select(desktop, value):
    click(desktop, "#route-choice")
    click(desktop, f'#route-options button[data-route="{value}"]')


def languages(desktop, language):
    click(desktop, "#settings-open")
    click(desktop, f'#language button[data-value="{language}"]')
    click(desktop, "#settings-back")


def card(desktop):
    return desktop.eval("""(() => {
        const byID = id => document.getElementById(id);
        return {
            roles: Array.from(document.querySelectorAll('#route-map .map-pin'),
                el => el.dataset.roles).join(' ').split(' ').sort(),
            selected: byID('route-choice-name').textContent,
            details: !byID('route-hop-details').hidden,
            visible: byID('route-hop-details').open,
            segments: Array.from(document.querySelectorAll('#route-segments dd'),
                el => [el.dataset.state, el.textContent]),
            total: byID('route-total').dataset.state,
            verified: byID('v-public-exit').dataset.verified === 'true',
            connected: byID('toggle').getAttribute('aria-checked') === 'true',
            active: byID('route-plot').dataset.active === 'true'
        };
    })()""")


def ready_card(desktop, roles):
    view = card(desktop)
    return view if (view["active"] and view["connected"] and view["verified"]
                    and view["roles"] == sorted(roles) and view["total"] == "ok") else None


def check(desktop, observer):
    try:
        languages(desktop, "en")
        click(desktop, "#settings-open")
        summary = "document.getElementById('subscription-summary').textContent"
        eventually(lambda: "Residential IP" in desktop.eval(summary) and "Active" in desktop.eval(summary),
                   "the current plan and eligibility were not displayed")
        observer.status_unavailable = True
        try:
            eventually(lambda: "Could not check the latest subscription status" in desktop.eval(summary),
                       "the temporary outage did not show the status-check error", 18)
            assert "Payment failed" not in desktop.eval(summary)
        finally:
            observer.status_unavailable = False
        eventually(lambda: "Active" in desktop.eval(summary) and "Could not check" not in desktop.eval(summary),
                   "the account summary did not recover after the controller returned", 18)
        click(desktop, "#settings-back")
        print("Signed Windows account summary distinguished a status check outage from a billing failure and recovered.", flush=True)
        desktop.click_connection()
        eventually(lambda: connected(desktop, "p2p_direct"), "the Windows P2P path was not verified")
        direct = eventually(lambda: ready_card(desktop, ["local", "exit"]), "Direct card did not settle", 40)
        assert not direct["details"] and direct["selected"] == "Direct", direct
        with proxy_stream() as stream:
            exchange(stream)
        print("Native Windows XTCP Direct:", json.dumps(direct), flush=True)

        select(desktop, "relay:1")
        eventually(lambda: connected(desktop, "relay"), "the UI did not select Relay")
        eventually(lambda: card(desktop)["details"], "relay details missing")
        click(desktop, "#route-hop-details summary")
        relay = eventually(lambda: ready_card(desktop, ["local", "relay", "exit"]), "relay roles missing", 35)
        assert relay["selected"] == "QA Relay" and relay["visible"], relay
        eventually(lambda: [s[0] for s in card(desktop)["segments"]] == ["ok", "ok"],
                   "the relay readings never became fresh")
        print("Native Windows relay:", json.dumps(card(desktop)), flush=True)
        with proxy_stream() as stream:
            for phase in ("pending", "timeout", "unavailable", "ok"):
                observer.mode = phase
                previous = observer.calls
                eventually(lambda: not (desktop.view().get("latency") or {}).get("measuring"),
                           "an earlier measurement is still running")
                click(desktop, "#route-test")
                eventually(lambda: observer.calls > previous and
                           [s[0] for s in card(desktop)["segments"]] == ["ok", phase],
                           f"the native observer state did not become {phase}", 30)
                exchange(stream)
                print("Windows observer state and working stream:", phase, card(desktop)["segments"], flush=True)
        languages(desktop, "zh-Hans")
        assert "本机" in desktop.eval("document.getElementById('route-segments').textContent")
        select(desktop, "direct")
        eventually(lambda: connected(desktop, "p2p_direct"), "explicit Direct did not restore the peer path")
        restored = eventually(lambda: ready_card(desktop, ["local", "exit"]), "fresh Direct reading missing")
        assert not restored["details"] and restored["selected"] == "直连", restored
        with proxy_stream() as stream:
            exchange(stream)
        print("Native Windows Chinese Direct after the switch:", json.dumps(restored), flush=True)
        desktop.click_connection()
        eventually(lambda: desktop.view()["tunnel"] == "stopped", "the native disconnect did not finish")
        languages(desktop, "en")
        # The native owner releases its connection lock on the next background poll.
        eventually(lambda: desktop.eval("""(() => {
            const control = document.getElementById('toggle');
            return control.getAttribute('aria-checked') === 'false' &&
                control.dataset.state === 'stopped' && !control.disabled;
        })()"""), "the switch did not return to Disconnected")
        time.sleep(1.5)
    except Exception:
        state = desktop.view()
        print("Safe native measurements:", json.dumps(state.get("latency")), "observer calls", observer.calls, flush=True)
        print("Last native card:", json.dumps(card(desktop)), flush=True)
        raise
