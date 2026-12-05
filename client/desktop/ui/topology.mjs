import { knownCode, relayCode, countryName } from "./topology-geo.mjs";
import { drawRouteMap } from "./topology-map.mjs";

const byId = (id) => document.getElementById(id);

function readingText(reading, translate) {
  if (reading?.state === "ok" && Number.isFinite(reading.ms) && reading.ms > 0) {
    return reading.ms < 1 ? "<1 ms" : Math.round(reading.ms) + " ms";
  }
  const keys = { pending: "route_measuring", timeout: "route_timeout", unavailable: "route_unavailable", stale: "route_stale" };
  return reading ? translate(keys[reading.state] || "route_unavailable") : "—";
}

function setReading(id, reading, description, translate, language) {
  const el = byId(id);
  const value = readingText(reading, translate);
  el.textContent = value;
  el.dataset.state = reading?.state || "none";
  const at = reading?.at_ms ? " · " + new Date(reading.at_ms).toLocaleTimeString(language) : "";
  el.title = description + " · " + value + at;
  el.setAttribute("aria-label", el.title);
  return value;
}

export function renderTopology(view, pending, stopping, translate, language) {
  const route = view.route || {};
  const line = route.relay;
  const switching = pending === "set_route_preference" || view.tunnel === "connecting" || view.tunnel === "starting";
  const changing = Boolean(stopping || switching || pending === "disconnect" || pending === "logout");
  const active = changing ? null : route.effective;
  const requested = route.requested === "relay" ? "relay" : "direct";
  const relayed = active ? active === "relay" : requested === "relay";
  const plot = byId("route-plot");
  plot.dataset.path = relayed ? "relay" : "direct";
  plot.dataset.active = String(Boolean(active));

  const select = byId("route-choice");
  const relayOption = byId("route-relay-option");
  relayOption.textContent = line?.name || translate("route_relay_unavailable");
  relayOption.disabled = !line || line.exit_state !== "ready";
  select.value = requested;
  select.disabled = Boolean(pending || stopping || !view.has_assignment);
  const labels = { direct: "route_public", p2p_direct: "route_p2p", relay: "route_relay" };
  const state = labels[active] || (switching ? "route_switching" : view.tunnel === "failed" ? "route_unavailable" :
    view.want_connected ? "route_verifying" : "disconnected");
  const badge = byId("route-mode");
  badge.textContent = translate(state);
  badge.dataset.active = String(Boolean(active));

  byId("route-local-name").textContent = view.device || translate("this_computer");
  byId("route-middle-name").textContent = line?.name || "—";
  byId("route-exit-name").textContent = view.exit_name || "—";
  for (const id of ["route-local-name", "route-middle-name", "route-exit-name"]) byId(id).title = byId(id).textContent;
  const stops = [{ role: "local", code: knownCode(view.topology_geo?.local) }];
  if (relayed) stops.push({ role: "relay", code: relayCode(line?.region, language) });
  stops.push({ role: "exit", code: changing ? null : knownCode(view.topology_geo?.exit) });
  for (const stop of stops) {
    byId("route-" + stop.role + "-area").textContent = stop.code ? countryName(stop.code, language) : translate("route_unknown_area");
  }

  const sample = changing || !view.want_connected ? null : view.latency;
  const https = sample?.total_method === "https";
  const totalLabel = translate(https ? "route_total_https" : sample?.total_method === "exit" ? "route_total_exit" : "route_total");
  const totalHelp = translate(https ? "route_https_help" : "route_total_exit_help");
  const ingress = relayed ? sample?.ingress : https ? null : sample?.total;
  const firstText = setReading("route-first", ingress, translate(relayed ? "route_first_link" : "route_total_exit_help"), translate, language);
  const secondText = setReading("route-second", sample?.backhaul, translate("route_second_link"), translate, language);
  // A compatibility HTTPS sample includes the service beyond the exit. It
  // belongs in the footer, never on a physical device-to-exit segment.
  byId("route-first").hidden = !relayed;
  setReading("route-total", sample?.total, totalHelp, translate, language);
  byId("route-total-label").textContent = totalLabel;
  byId("route-total-label").title = totalHelp;
  const edgeLabels = [ingress?.state === "ok" ? firstText : "", sample?.backhaul?.state === "ok" ? secondText : ""];
  drawRouteMap(stops, edgeLabels, translate, language);

  byId("route-retry").hidden = !(requested === "relay" && view.want_connected && view.tunnel === "failed");
  byId("route-retry").disabled = Boolean(pending || stopping);
  const button = byId("route-test");
  button.disabled = !sample || Boolean(sample.measuring) || changing;
  button.setAttribute("aria-busy", String(Boolean(sample?.measuring)));
  const time = sample?.total?.at_ms;
  const tested = byId("route-tested");
  if (sample?.measuring) {
    tested.textContent = sample.total?.state === "ok" ? translate("route_measuring") : "";
  } else {
    tested.textContent = time ? translate("route_tested") + " " +
      new Date(time).toLocaleTimeString(language, {hour:"2-digit",minute:"2-digit",second:"2-digit"}) : "";
  }
}
