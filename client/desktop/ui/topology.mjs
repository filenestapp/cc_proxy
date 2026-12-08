import { knownCode } from "./topology-geo.mjs";
import { drawRouteMap } from "./topology-map.mjs";

const byId = (id) => document.getElementById(id);
const services = ["claude", "gemini", "chatgpt", "grok"];

export function readingText(reading, translate) {
  if (reading?.state === "ok" && Number.isFinite(reading.ms) && reading.ms > 0) {
    return reading.ms < 1 ? "<1 ms" : Math.round(reading.ms) + " ms";
  }
  const keys = { pending: "route_measuring", timeout: "route_timeout", unavailable: "route_unavailable", stale: "route_stale" };
  return reading ? translate(keys[reading.state] || "route_unavailable") : "—";
}

function datedReading(el, reading, translate, language) {
  const value = readingText(reading, translate);
  el.textContent = value;
  el.dataset.state = reading?.state || "none";
  el.title = [
    value, reading?.http_status && "HTTP " + reading.http_status,
    reading?.at_ms && new Date(reading.at_ms).toLocaleTimeString(language),
  ].filter(Boolean).join(" · ");
  return value;
}

export function renderTopology(view, pending, stopping, translate, language) {
  const switching = pending === "set_route_preference" || pending === "connect" ||
    view.tunnel === "connecting" || view.tunnel === "starting";
  const changing = Boolean(stopping || switching || pending === "disconnect" || pending === "logout");
  const active = Boolean(!changing && view.has_assignment && view.route?.effective);
  const plot = byId("route-plot");
  plot.dataset.active = String(active);
  const sample = active ? view.latency : null;
  const https = sample?.total_method === "https";
  const totalLabel = translate(https ? "route_total_https" : "route_total_exit");
  const totalHelp = translate(https ? "route_https_help" : "route_total_exit_help");
  const total = datedReading(byId("route-total"), sample?.total, translate, language);
  byId("route-total-label").textContent = totalLabel;
  byId("route-total-label").title = totalHelp;

  const localCode = knownCode(view.topology_geo?.local);
  const exitCode = active ? knownCode(view.topology_geo?.exit) : null;
  const labelInMap = localCode && exitCode && localCode !== exitCode && sample?.total?.state === "ok";
  const drawn = drawRouteMap([{role: "local", code: localCode}, {role: "exit", code: exitCode}],
    [labelInMap ? totalLabel + " " + total : ""], translate, language);
  byId("route-total-fallback").hidden = drawn;

  const exit = active ? view.public_exit : null;
  const ip = byId("v-public-exit");
  ip.dataset.verified = String(exit?.state === "verified");
  ip.textContent = exit?.state === "verified" ? exit.ip
    : exit?.state === "checking" ? translate("exit_ip_checking")
    : exit?.state === "unavailable" ? translate("exit_ip_unavailable") : "—";

  const checks = active ? view.services : null;
  for (const service of services) {
    const reading = checks?.readings?.[service] || (checks?.measuring ? { state: "pending" } : null);
    datedReading(byId("service-" + service), reading, translate, language);
  }
  const measuring = Boolean(sample?.measuring || checks?.measuring);
  const button = byId("route-test");
  button.disabled = !active || measuring;
  button.setAttribute("aria-busy", String(measuring));
  const tested = byId("route-tested");
  const time = sample?.total?.at_ms;
  tested.textContent = measuring ? translate("route_measuring") : time ? translate("route_tested") + " " +
    new Date(time).toLocaleTimeString(language, {hour:"2-digit",minute:"2-digit",second:"2-digit"}) : "";
  const restart = byId("route-retry");
  restart.hidden = !(view.route?.requested !== "direct" && view.want_connected && view.tunnel === "failed");
  restart.disabled = Boolean(pending || stopping);
}
