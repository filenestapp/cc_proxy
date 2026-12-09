import { countryName, knownCode, relayCode } from "./topology-geo.mjs";
import { drawRouteMap } from "./topology-map.mjs";

const byId = (id) => document.getElementById(id);
const others = ["chatgpt", "gemini", "grok"];
const names = { claude: "Claude", chatgpt: "ChatGPT", gemini: "Gemini", grok: "Grok" };
const lastTestKey = "aifree.lastServiceTest";

export function readingText(reading, translate) {
  if (reading?.state === "ok" && Number.isFinite(reading.ms) && reading.ms > 0) {
    return reading.ms < 1 ? "<1 ms" : Math.round(reading.ms) + " ms";
  }
  const keys = { pending: "route_measuring", timeout: "route_timeout", unavailable: "route_unavailable", stale: "route_stale" };
  return reading ? translate(keys[reading.state] || "route_unavailable") : "";
}

function datedReading(el, reading, translate, language, value = readingText(reading, translate)) {
  if (el.textContent !== value) el.textContent = value;
  el.dataset.state = reading?.state || "none";
  el.title = [
    value, reading?.http_status && value !== "HTTP " + reading.http_status && "HTTP " + reading.http_status,
    reading?.at_ms && new Date(reading.at_ms).toLocaleTimeString(language),
  ].filter(Boolean).join(" · ");
  return value;
}

export function routeDiagram(view, active, translate, language) {
  const route = view.route;
  const kind = active ? route.effective : null;
  let line = null;
  if (kind === "relay" || kind === "relay_chain") {
    line = route.requested_id == null ? (kind === "relay" ? route.relay : route.chain)
      : route.paths?.find(candidate => candidate.id === route.requested_id
        && (candidate.hops?.length >= 2) === (kind === "relay_chain"));
  }
  const hops = kind === "relay_chain" ? line?.hops || [] : line ? [line] : [];
  const stops = [
    { role: "local", code: knownCode(view.topology_geo?.local), name: translate("route_local") },
    ...hops.map(hop => ({
      role: "relay",
      code: relayCode(hop.region, language),
      name: hop.display_name || hop.name || translate("route_relay"),
    })),
    { role: "exit", code: active ? knownCode(view.topology_geo?.exit) : null, name: translate("route_exit") },
  ];
  const sample = active ? view.latency : null;
  const readings = hops.length ? [sample?.ingress, ...hops.map((_, index) =>
    index === hops.length - 1 ? sample?.backhaul : sample?.relay_links?.[index])] : [];
  return { stops, readings };
}

function renderSegments(stops, readings, measuring, translate, language) {
  const details = byId("route-segments");
  const signature = JSON.stringify([stops, readings, measuring, language]);
  if (details.dataset.signature === signature) return;
  details.dataset.signature = signature;
  details.replaceChildren(...readings.map((reading, index) => {
    const row = document.createElement("div");
    const label = document.createElement("dt");
    const value = document.createElement("dd");
    label.textContent = stops[index].name + " → " + stops[index + 1].name;
    datedReading(value, reading || { state: measuring ? "pending" : "unavailable" }, translate, language);
    row.append(label, value);
    return row;
  }));
}

const set = (id, value) => {
  const el = byId(id);
  if (el.textContent !== value) el.textContent = value;
};

// The Claude line is the answer most people open the app for, so it sits in the status card.
function renderVerdict(active, checks, translate, language) {
  const verdict = byId("verdict");
  const reading = active ? checks?.readings?.claude || { state: "pending" } : null;
  const status = reading?.http_status;
  let tone = "idle", key = "claude_after_connect";
  if (reading?.state === "pending" || (active && checks?.measuring && !checks?.readings?.claude)) {
    tone = "pending"; key = "claude_checking";
  } else if (reading?.state === "ok") {
    tone = status >= 400 ? "warn" : "ok";
    key = status >= 400 ? "claude_http" : "claude_reachable";
  } else if (reading?.state === "timeout") {
    tone = "bad"; key = "claude_timeout";
  } else if (reading) {
    tone = "bad"; key = "claude_unreachable";
  }
  verdict.dataset.tone = tone;
  const verdictText = translate(key).replace("{status}", String(status ?? ""));
  set("verdict-text", verdictText);
  byId("verdict-text").title = verdictText;
  const output = byId("service-claude");
  if (tone === "ok" || tone === "warn") datedReading(output, reading, translate, language);
  else { set("service-claude", ""); output.title = ""; }
}

function rememberServices(checks) {
  const readings = {};
  for (const service of ["claude", ...others]) {
    const reading = checks?.readings?.[service];
    if (reading?.state === "ok" && !(reading.http_status >= 400) && Number.isFinite(reading.ms)) {
      readings[service] = Math.round(reading.ms);
    }
  }
  if (!Object.keys(readings).length) return;
  const at = Math.max(...Object.values(checks.readings).map((r) => r.at_ms || 0)) || Date.now();
  try { localStorage.setItem(lastTestKey, JSON.stringify({ at, readings })); } catch { /* Storage may be unavailable. */ }
}

function lastTestText(translate, language) {
  let saved;
  try { saved = JSON.parse(localStorage.getItem(lastTestKey) || "null"); } catch { return ""; }
  if (!saved?.readings || !saved.at) return "";
  const when = new Date(saved.at);
  const today = new Date().toDateString() === when.toDateString();
  const time = when.toLocaleString(language, today ? { hour: "2-digit", minute: "2-digit" }
    : { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" });
  const parts = Object.entries(saved.readings).map(([service, ms]) => names[service] + " " + ms + " ms");
  return translate("route_last_test") + " · " + parts.join(" · ") + " · " + time;
}

export function renderTopology(view, pending, stopping, translate, language) {
  const switching = pending === "set_route_preference" || pending === "connect" ||
    view.tunnel === "connecting" || view.tunnel === "starting";
  const changing = Boolean(stopping || switching || pending === "disconnect" || pending === "logout");
  const active = Boolean(!changing && view.has_assignment && view.route?.effective);
  const plot = byId("route-plot");
  plot.dataset.active = String(active);
  plot.dataset.connecting = String(Boolean(switching && view.want_connected !== false));
  const sample = active ? view.latency : null;
  const https = sample?.total_method === "https";
  set("route-total-label", translate(https ? "route_total_https" : "route_total_exit"));
  byId("route-total-label").title = translate(https ? "route_https_help" : "route_total_exit_help");
  datedReading(byId("route-total"), sample?.total || (sample?.measuring ? { state: "pending" } : null), translate, language);

  const { stops, readings } = routeDiagram(view, active, translate, language);
  const local = stops[0];
  const assignedExit = stops.at(-1);
  const exitCode = assignedExit.code;
  const details = byId("route-hop-details");
  details.hidden = !readings.length;
  if (details.hidden) details.open = false;
  renderSegments(stops, readings, sample?.measuring, translate, language);

  const exitRtt = sample?.total_method === "exit" && sample.total?.state === "ok" &&
    Number.isFinite(sample.total.ms) && sample.total.ms > 0 ? readingText(sample.total, translate) : "";
  byId("route-map").setAttribute("aria-label", translate(details.open ? "route_detailed_map_label" : "route_map_label"));
  const rttDrawn = drawRouteMap(
    details.open ? stops : [local, assignedExit],
    details.open ? [] : [exitRtt], translate, language,
  );
  const summary = byId("route-map-summary");
  const hasGeographicLine = local.code && exitCode && local.code !== exitCode;
  summary.hidden = details.open || !active || Boolean(hasGeographicLine && (!exitRtt || rttDrawn));
  if (!summary.hidden) {
    set("map-summary-local", local.code ? countryName(local.code, language) : translate("route_unknown_area"));
    set("map-summary-exit", exitCode ? countryName(exitCode, language) : translate("route_unknown_area"));
    byId("map-summary-rtt").hidden = !exitRtt;
    set("map-summary-rtt", exitRtt);
  }

  const exit = active ? view.public_exit : null;
  const ip = byId("v-public-exit");
  ip.dataset.verified = String(exit?.state === "verified");
  ip.classList.toggle("num", exit?.state === "verified");
  set("v-public-exit", exit?.state === "verified" ? exit.ip
    : exit?.state === "checking" ? translate("exit_ip_checking")
    : exit?.state === "unavailable" ? translate("exit_ip_unavailable") : "");
  set("v-exit-area", exitCode ? countryName(exitCode, language) : translate("route_unknown_area"));
  byId("route-stats").hidden = !active;

  const checks = active ? view.services : null;
  renderVerdict(active, checks, translate, language);
  for (const service of others) {
    const reading = checks?.readings?.[service] || (checks?.measuring ? { state: "pending" } : null);
    const output = byId("service-" + service);
    const httpError = reading?.state === "ok" && reading.http_status >= 400;
    const value = httpError ? "HTTP " + reading.http_status
      : reading?.state === "unavailable" ? translate("service_no_response") : undefined;
    datedReading(output, reading, translate, language, value);
    output.parentElement.dataset.state = httpError ? "http" : reading?.state || "none";
  }
  if (active && checks && !checks.measuring) rememberServices(checks);

  const measuring = Boolean(sample?.measuring || checks?.measuring);
  const button = byId("route-test");
  button.hidden = !active;
  button.disabled = measuring;
  button.setAttribute("aria-busy", String(measuring));
  const time = sample?.total?.at_ms;
  set("route-tested", measuring ? translate("route_measuring") : time ?
    new Date(time).toLocaleTimeString(language, {hour: "2-digit", minute: "2-digit"}) : "");
  byId("route-services").hidden = !active;
  const last = active ? "" : lastTestText(translate, language);
  set("last-test", last);
  byId("last-test").hidden = !last;
}
