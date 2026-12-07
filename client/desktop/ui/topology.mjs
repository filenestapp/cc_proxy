import { knownCode, countryName } from "./topology-geo.mjs";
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

function routeKind(line) {
  return line.hops?.length >= 2 ? "relay_chain" : "relay";
}

export function routeSelection(value) {
  const [preference, id] = value.split(":");
  return { preference, routeId: id ? Number(id) : null };
}

function renderRouteChoices(select, route, requested, translate) {
  const explicit = Array.isArray(route.paths);
  const available = explicit ? route.paths : [route.relay, route.chain].filter(Boolean);
  const options = [{ value: "direct", title: translate("route_direct"), disabled: false }];
  for (const line of available) {
    const kind = routeKind(line);
    const value = explicit ? kind + ":" + line.id : kind;
    options.push({
      value,
      title: line.display_name || line.name || translate("route_relay"),
      disabled: line.exit_state !== "ready",
    });
  }
  const selected = available.find((line) => routeKind(line) === requested &&
    (route.requested_id == null ? !explicit || line.legacy_default : route.requested_id === line.id));
  const value = requested === "direct" || !explicit ? requested :
    requested + ":" + (route.requested_id ?? selected?.id ?? "");
  if (!options.some((option) => option.value === value)) {
    options.push({ value, title: translate("route_relay_unavailable"), disabled: true });
  }
  const rendered = JSON.stringify(options);
  if (select.dataset.options !== rendered) {
    select.replaceChildren(...options.map(({value, title, disabled}) => {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = title;
      option.disabled = disabled;
      return option;
    }));
    select.dataset.options = rendered;
  }
  select.value = value;
  select.title = options.find((option) => option.value === value)?.title || "";
  return selected;
}

function renderSegments(stops, readings, translate, language) {
  const details = byId("route-segments");
  details.hidden = stops.length < 3;
  if (details.hidden) {
    details.open = false;
    return;
  }

  const list = byId("route-segment-list");
  const rows = [...list.children];
  rows.slice(readings.length).forEach((row) => row.remove());
  readings.forEach((reading, index) => {
    const row = rows[index] || document.createElement("li");
    if (!row.parentElement) {
      const name = document.createElement("span");
      const output = document.createElement("output");
      output.className = "edge-time";
      row.append(name, output);
      list.append(row);
    }
    const [name, output] = row.children;
    name.textContent = stops[index] + " → " + stops[index + 1];
    const description = translate(index === 0 ? "route_first_link" :
      index === readings.length - 1 ? "route_second_link" : "route_middle_link");
    setReading(output, reading, description, translate, language);
  });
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
  const select = byId("route-choice");
  const line = renderRouteChoices(select, route, requested, translate);
  const hops = chained ? line?.hops || [] : relayed && line ? [line] : [];
  const plot = byId("route-plot");
  plot.dataset.path = chained ? "chain" : relayed ? "relay" : "direct";
  plot.dataset.active = String(Boolean(active));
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

  const localCode = knownCode(view.topology_geo?.local);
  const exitCode = changing ? null : knownCode(view.topology_geo?.exit);
  const area = (code) => code ? countryName(code, language) : translate("route_unknown_area");
  byId("route-local-name").textContent = view.device || translate("this_computer");
  byId("route-local-area").textContent = area(localCode);
  byId("route-exit-name").textContent = view.exit_name || "—";
  byId("route-exit-area").textContent = area(exitCode);
  for (const id of ["route-local-name", "route-exit-name"]) byId(id).title = byId(id).textContent;

  const ingress = !relayed && !https && sample?.total?.state === "ok" ? readingText(sample.total, translate) : "";
  drawRouteMap([{role: "local", code: localCode}, {role: "exit", code: exitCode}], [ingress], translate, language);

  const names = [byId("route-local-name").textContent, ...hops.map((hop) => hop.name), byId("route-exit-name").textContent];
  const readings = [sample?.ingress, ...hops.map((_, index) =>
    index === hops.length - 1 ? sample?.backhaul : sample?.relay_links?.[index])];
  renderSegments(names, readings, translate, language);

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
