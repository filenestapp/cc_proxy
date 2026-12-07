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

function setReading(el, reading, description, translate, language) {
  const value = readingText(reading, translate);
  el.textContent = value;
  el.dataset.state = reading?.state || "none";
  const at = reading?.at_ms ? " · " + new Date(reading.at_ms).toLocaleTimeString(language) : "";
  el.title = description + " · " + value + at;
  el.setAttribute("aria-label", el.title);
}

export function renderTopology(view, pending, stopping, translate, language) {
  const route = view.route || {};
  const switching = pending === "set_route_preference" || view.tunnel === "connecting" || view.tunnel === "starting";
  const changing = Boolean(stopping || switching || pending === "disconnect" || pending === "logout");
  const active = changing ? null : route.effective;
  const requested = ["relay", "relay_chain"].includes(route.requested) ? route.requested : "direct";
  const path = active || requested;
  const chained = path === "relay_chain";
  const relayed = path === "relay" || chained;
  const hops = chained ? route.chain?.hops || [] : relayed ? [route.relay || {}] : [];
  const plot = byId("route-plot");
  plot.dataset.path = chained ? "chain" : relayed ? "relay" : "direct";
  plot.dataset.active = String(Boolean(active));

  const select = byId("route-choice");
  const relayOption = byId("route-relay-option");
  relayOption.textContent = route.relay?.name || translate("route_relay_unavailable");
  relayOption.disabled = route.relay?.exit_state !== "ready";
  const chainOption = byId("route-chain-option");
  chainOption.textContent = translate("route_relay_chain");
  chainOption.title = route.chain?.name || "";
  chainOption.hidden = !route.chain && requested !== "relay_chain";
  chainOption.disabled = route.chain?.exit_state !== "ready";
  select.value = requested;
  select.disabled = Boolean(pending || stopping || !view.has_assignment);
  const labels = { direct: "route_public", p2p_direct: "route_p2p", relay: "route_relay", relay_chain: "route_relay_chain" };
  const state = labels[active] || (switching ? "route_switching" : view.tunnel === "failed" ? "route_unavailable" :
    view.want_connected ? "route_verifying" : "disconnected");
  const badge = byId("route-mode");
  badge.textContent = translate(state);
  badge.dataset.active = String(Boolean(active));

  const sample = changing || !view.want_connected ? null : view.latency;
  const https = sample?.total_method === "https";
  const totalLabel = translate(https ? "route_total_https" : sample?.total_method === "exit" ? "route_total_exit" : "route_total");
  const totalHelp = translate(https ? "route_https_help" : "route_total_exit_help");
  const ingress = relayed ? sample?.ingress : https ? null : sample?.total;
  const first = byId("route-first");
  first.hidden = !relayed;
  setReading(first, ingress, translate(relayed ? "route_first_link" : "route_total_exit_help"), translate, language);

  const localCode = knownCode(view.topology_geo?.local);
  const exitCode = changing ? null : knownCode(view.topology_geo?.exit);
  const area = (code) => code ? countryName(code, language) : translate("route_unknown_area");
  byId("route-local-name").textContent = view.device || translate("this_computer");
  byId("route-local-area").textContent = area(localCode);
  byId("route-exit-name").textContent = view.exit_name || "—";
  byId("route-exit-area").textContent = area(exitCode);
  for (const id of ["route-local-name", "route-exit-name"]) byId(id).title = byId(id).textContent;

  const stops = [{role: "local", code: localCode}];
  const edgeReadings = [ingress];
  const exit = byId("route-exit-stop");
  const template = byId("route-relay-stop");
  const rows = [...exit.parentElement.querySelectorAll(".relay-hop")];
  rows.slice(hops.length).forEach((row) => row.remove());
  hops.forEach((hop, index) => {
    const row = rows[index] || template.content.firstElementChild.cloneNode(true);
    const code = relayCode(hop.region, language);
    const name = row.querySelector(".node-name");
    name.textContent = hop.name || "—";
    name.title = name.textContent;
    const role = chained ? translate("route_relay_hop").replace("{position}", String(index + 1)) : translate("route_relay");
    row.querySelector(".node-role").textContent = role + " · " + area(code);
    const last = index === hops.length - 1;
    const reading = last ? sample?.backhaul : sample?.relay_links?.[index];
    setReading(row.querySelector("output"), reading, translate(last ? "route_second_link" : "route_middle_link"), translate, language);
    if (!row.parentElement) exit.before(row);
    stops.push({role: "relay", code});
    edgeReadings.push(reading);
  });
  stops.push({role: "exit", code: exitCode});
  drawRouteMap(stops, edgeReadings.map((reading) => reading?.state === "ok" ? readingText(reading, translate) : ""), translate, language);

  setReading(byId("route-total"), sample?.total, totalHelp, translate, language);
  byId("route-total-label").textContent = totalLabel;
  byId("route-total-label").title = totalHelp;
  byId("route-retry").hidden = !(requested !== "direct" && view.want_connected && view.tunnel === "failed");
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
