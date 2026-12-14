import { readingText } from "./topology.mjs";

function routeKind(line) {
  return line.hops?.length >= 2 ? "relay_chain" : "relay";
}

export function routeSelection(value) {
  const [preference, id] = value.split(":");
  return { preference, routeId: id ? Number(id) : null };
}

export function routeConfirmed(view, choice) {
  const route = view.route;
  if (!view.has_assignment || !view.want_connected || view.tunnel !== "running" ||
      route?.requested !== choice.preference) return false;
  if (choice.routeId != null && choice.routeId !== route.requested_id) return false;
  const effective = route.effective === "p2p_direct" ? "direct" : route.effective;
  return effective === choice.preference;
}

export function routeOptions(route, translate) {
  const explicit = Array.isArray(route.paths);
  const available = explicit ? route.paths : [route.relay, route.chain].filter(Boolean);
  const options = [{ value: "direct", title: translate("route_direct"), ready: true, revision: null }];
  for (const line of available) {
    const kind = routeKind(line);
    options.push({
      value: explicit ? kind + ":" + line.id : kind,
      id: line.id,
      title: line.display_name || line.name || translate("route_unnamed"),
      ready: line.exit_state === "ready",
      revision: line.revision,
    });
  }
  const requested = ["relay", "relay_chain"].includes(route.requested) ? route.requested : "direct";
  const defaultLine = available.find((line) => routeKind(line) === requested && line.legacy_default);
  const selected = requested === "direct" || !explicit ? requested
    : requested + ":" + (route.requested_id ?? defaultLine?.id ?? "");
  if (!options.some((option) => option.value === selected)) {
    options.push({ value: selected, title: translate("route_missing"), ready: false, revision: null });
  }
  const names = new Map();
  for (const {title} of options) names.set(title, (names.get(title) || 0) + 1);
  for (const option of options) {
    if (option.id && names.get(option.title) > 1) option.title += " · #" + option.id;
  }
  return { options, selected };
}

const refreshInterval = 120000;
const comparisonKey = "aifree.routeComparison";
const measurementKey = ({preference, route_id}) => route_id == null ? preference : preference + ":" + route_id;

function readComparison(scope) {
  if (!scope) return null;
  try {
    const saved = JSON.parse(localStorage.getItem(comparisonKey) || "null");
    if (saved?.assignment === scope && Number.isFinite(saved.receivedAt) &&
        Array.isArray(saved.readings) && saved.readings.every(sample => typeof sample?.preference === "string")) {
      return saved;
    }
  } catch { /* Storage may be unavailable. */ }
  return null;
}

export function createRouteDrawer({ invoke, translate, select }) {
  const byId = (id) => document.getElementById(id);
  const trigger = byId("route-choice");
  const drawer = byId("route-drawer");
  const scrim = byId("route-scrim");
  const main = byId("main-pane");
  const closeButton = byId("route-drawer-close");
  const list = byId("route-options");
  const test = byId("route-test-all");
  let view;
  let selected = "direct";
  let scope;
  let comparison;
  let checking = false;
  let failed = false;
  let disabled = true;
  let rendered = "";

  function needsComparison() {
    if (!comparison || Date.now() - comparison.receivedAt >= refreshInterval) return true;
    const { options } = routeOptions(view?.route || {}, translate);
    const readings = new Map(comparison.readings.map(sample => [measurementKey(sample), sample]));
    return options.some(option => option.ready && readings.get(option.value)?.revision !== option.revision);
  }

  function setOpen(open) {
    if (drawer.hidden === !open) return;
    const returnFocus = drawer.contains(document.activeElement);
    drawer.hidden = !open;
    scrim.hidden = !open;
    trigger.setAttribute("aria-expanded", String(open));
    if (open) closeButton.focus({ preventScroll: true });
    main.toggleAttribute("inert", open);
    if (open) main.setAttribute("aria-hidden", "true");
    else {
      main.removeAttribute("aria-hidden");
      if (returnFocus) trigger.focus({ preventScroll: true });
    }
  }

  function render(next, busy) {
    view = next;
    disabled = busy || !view?.has_assignment;
    trigger.disabled = disabled;
    if (scope !== view?.route_assignment) {
      scope = view?.route_assignment;
      comparison = readComparison(scope);
      failed = false;
    }
    if (!view?.signed_in || !view?.has_assignment) setOpen(false);

    const routes = routeOptions(view?.route || {}, translate);
    selected = routes.selected;
    const choice = routes.options.find(({value}) => value === selected);
    const current = choice.title;
    byId("route-choice-name").textContent = current;
    trigger.title = translate("route_choice") + " · " + current;

    if (drawer.hidden) return;
    const measurements = new Map(comparison?.readings.map(sample => [measurementKey(sample), sample]));
    const items = routes.options.map((option) => {
      const candidate = measurements.get(option.value);
      const sample = option.ready && candidate?.revision === option.revision ? candidate : null;
      const ms = sample?.state === "ok" && Number.isFinite(sample.ms) && sample.ms > 0 ? sample.ms : Infinity;
      const value = !option.ready ? translate("route_not_ready")
        : sample ? readingText(sample, translate)
        : translate(checking ? "route_measuring" : "route_unmeasured");
      return { ...option, ms, reading: value };
    }).sort((a, b) => (a.ms - b.ms) || (Number(b.ready) - Number(a.ready)));

    const measured = items.filter((item) => item.ready && Number.isFinite(item.ms));
    const fastest = measured.length > 1 ? measured[0].value : null;
    const method = comparison?.method === "https" ? "route_sort_https" : "route_sort_exit";
    byId("route-sort").textContent = translate(method);
    const tested = byId("route-comparison-tested");
    tested.textContent = comparison && measured.length
      ? translate("route_tested") + " · " + new Date(comparison.receivedAt).toLocaleString(
        document.documentElement.lang, { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" },
      ) : "";
    byId("route-compare-error").textContent = failed ? translate("route_comparison_failed") : "";
    test.disabled = disabled || checking;
    test.setAttribute("aria-busy", String(checking));
    byId("route-test-all-label").textContent = translate(checking ? "route_measuring" : "route_test_all");

    const signature = JSON.stringify([items, selected, disabled, fastest]);
    if (signature === rendered) return;
    rendered = signature;
    const focused = list.contains(document.activeElement) ? document.activeElement.dataset.route : null;
    list.replaceChildren(...items.map((option) => {
      const row = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "route-option";
      button.dataset.route = option.value;
      button.disabled = disabled || !option.ready;
      button.setAttribute("aria-pressed", String(option.value === selected));
      const name = document.createElement("strong");
      name.textContent = option.title;
      button.append(name);
      if (option.value === fastest) {
        const best = document.createElement("span");
        best.className = "tag tag-best";
        best.textContent = translate("route_fastest");
        button.append(best);
      }
      const reading = document.createElement("span");
      reading.className = Number.isFinite(option.ms) ? "route-option-ms" : "route-option-note";
      reading.textContent = option.reading;
      const check = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      check.setAttribute("class", "ui-icon route-check");
      check.setAttribute("aria-hidden", "true");
      const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
      use.setAttribute("href", "#dashboard-check");
      check.append(use);
      button.append(reading, check);
      row.append(button);
      return row;
    }));
    if (focused) {
      const button = [...list.querySelectorAll("button")].find((item) => item.dataset.route === focused && !item.disabled);
      (button || closeButton).focus();
    }
  }

  async function compare() {
    if (disabled || checking || !scope) return;
    const started = scope;
    checking = true;
    failed = false;
    render(view, disabled);
    try {
      const result = await invoke("test_all_routes");
      if (scope === started && result.assignment === scope) {
        comparison = { ...result, receivedAt: Date.now() };
        try { localStorage.setItem(comparisonKey, JSON.stringify(comparison)); } catch { /* Keep the in-memory result. */ }
      }
    } catch {
      if (scope === started) failed = true;
    } finally {
      checking = false;
      render(view, disabled);
    }
  }

  trigger.addEventListener("click", () => {
    setOpen(drawer.hidden);
    render(view, disabled);
    if (!drawer.hidden && needsComparison()) void compare();
  });
  closeButton.addEventListener("click", () => setOpen(false));
  scrim.addEventListener("click", () => setOpen(false));
  test.addEventListener("click", compare);
  list.addEventListener("click", (event) => {
    const item = event.target.closest("button[data-route]");
    if (!item || item.disabled) return;
    setOpen(false);
    if (item.dataset.route !== selected) select(routeSelection(item.dataset.route));
  });
  document.addEventListener("keydown", (event) => {
    if (drawer.hidden || event.defaultPrevented) return;
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      return;
    }
    if (event.key !== "Tab") return;
    const stops = [...drawer.querySelectorAll("button:not(:disabled)")];
    if (!drawer.contains(document.activeElement) ||
        (event.shiftKey ? document.activeElement === stops[0] : document.activeElement === stops.at(-1))) {
      event.preventDefault();
      (event.shiftKey ? stops.at(-1) : stops[0]).focus();
    }
  });
  return { render, close: () => setOpen(false), selection: () => routeSelection(selected) };
}
