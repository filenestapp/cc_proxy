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
  byId("route-mode").textContent = translate(state);
  byId("route-local-name").textContent = view.device || translate("this_computer");
  byId("route-middle-name").textContent = line?.region && !line.name?.includes(line.region) ? [line.region, line.name].filter(Boolean).join(" · ") : line?.name || "—";
  byId("route-exit-name").textContent = view.exit_name || "";
  for (const id of ["route-local-name", "route-middle-name", "route-exit-name"]) byId(id).title = byId(id).textContent;
  const sample = changing || !view.want_connected ? null : view.latency;
  setReading("route-first", relayed ? sample?.ingress : sample?.total, translate(relayed ? "route_first_link" : "route_total"), translate, language);
  setReading("route-second", sample?.backhaul, translate("route_second_link"), translate, language);
  setReading("route-total", sample?.total, translate("route_total"), translate, language);
  byId("route-retry").hidden = !(requested === "relay" && view.want_connected && view.tunnel === "failed");
  byId("route-retry").disabled = Boolean(pending || stopping);
  const button = byId("route-test");
  button.disabled = !sample || Boolean(sample.measuring) || changing;
  button.setAttribute("aria-busy", String(Boolean(sample?.measuring)));
  const time = sample?.total?.at_ms;
  byId("route-tested").textContent = sample?.measuring ? translate("route_measuring") :
    time ? translate("route_tested") + " " + new Date(time).toLocaleTimeString(language, {hour:"2-digit",minute:"2-digit",second:"2-digit"}) : "";
}
