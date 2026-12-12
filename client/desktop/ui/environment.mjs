const errors = {
  dns: "environment_dns_error",
  timeout: "environment_timeout",
  network: "environment_network_error",
  tls: "environment_tls_error",
  no_response: "environment_not_returned",
  http: "environment_http_error",
  invalid_response: "environment_invalid_response",
};

const stunVerdicts = {
  exit: "environment_stun_exit",
  leak: "environment_stun_leak",
  no_answer: "environment_stun_no_answer",
};

const findings = {
  exits: "environment_route_comparison",
  ipv6: "IPv6",
  udp: "environment_udp",
  dns: "environment_dns",
  tz: "environment_time_zone",
  lang: "environment_system_language",
  tls: "environment_tls_version",
  rtt: "environment_rtt",
  "proxy-path": "environment_proxy_path",
  "tcp-os": "TCP",
};

const list = (value) => Array.isArray(value) ? value : [];
const present = (value) => typeof value === "string" && value.length > 0;
const milliseconds = (value) => Number.isFinite(value) ? value.toFixed(1) + " ms" : "";
const family = (value) => value.includes(":") ? "IPv6" : "IPv4";
const join = (values) => values.filter(present).join(" · ");
const claudeHost = "claude.ai";
const anthropicHost = "www.anthropic.com";
const cloudflareHost = "1.1.1.1";

function element(tag, classes, value) {
  const node = document.createElement(tag);
  if (classes) node.className = classes;
  if (value !== undefined) node.textContent = String(value);
  return node;
}

function facts(entries) {
  const dl = element("dl", "environment-facts");
  for (const [label, value] of entries) {
    if (value !== null && value !== undefined && value !== "") {
      dl.append(element("dt", "", label), element("dd", "", value));
    }
  }
  return dl;
}

function details(label, content, options = {}) {
  const disclosure = element("details", "environment-section");
  disclosure.dataset.section = options.id;
  const summary = element("summary", "", label);
  if (options.count !== undefined) summary.append(element("span", "environment-count", options.count));
  disclosure.append(summary, content);
  return disclosure;
}

function rowList(rows) {
  const ul = element("ul", "environment-list");
  for (const row of rows) {
    const item = element("li", "environment-row");
    item.append(
      element("strong", "environment-key", row.label),
      element(row.code ? "code" : "span", "environment-value", row.value),
    );
    if (row.tone) item.dataset.tone = row.tone;
    if (row.note) {
      const note = element("span", "environment-secondary", row.note);
      if (row.lang) note.lang = row.lang;
      item.append(note);
    }
    ul.append(item);
  }
  return ul;
}

function probeFailure(row, t) {
  if (typeof row.status === "number" && row.status !== 200) return "HTTP " + row.status;
  return t(errors[row.error] ?? "environment_not_returned");
}

function exitRows(exits, t) {
  return exits.map((exit) => ({
    label: exit.host,
    value: exit.ip ?? probeFailure(exit, t),
    code: Boolean(exit.ip),
    note: join([
      exit.via === "proxy" ? t("environment_proxy_path") : "",
      exit.family === 6 ? "IPv6" : "",
      exit.cc, exit.colo, milliseconds(exit.ms),
    ]),
  }));
}

function networkRows(probes, t) {
  return probes.map((probe) => {
    const mode = probe.method === "system" ? t("environment_system_dns")
      : probe.method === "google-ecs" ? t("environment_ecs")
        : probe.method === "stun" ? "STUN" : "";
    const verdict = probe.method === "stun" && Object.hasOwn(stunVerdicts, probe.verdict)
      ? t(stunVerdicts[probe.verdict]) : "";
    return {
      label: join([probe.server, mode]),
      value: probe.ip ?? (verdict || (probe.fake ? t("environment_fake_ip") : probe.ecs ?? probeFailure(probe, t))),
      code: Boolean(probe.ip),
      note: join([
        probe.family ? "IPv" + probe.family : "",
        probe.ip ? verdict : "",
        verdict && !probe.ip && probe.error ? probeFailure(probe, t) : "",
        probe.ip && probe.ecs ? t("environment_ecs") + " " + probe.ecs : "",
        milliseconds(probe.ms),
      ]),
    };
  });
}

function hasStunLeak(report) {
  return list(report?.udp).some((probe) => probe.method === "stun" && probe.verdict === "leak");
}

function nativeTrace(report, host) {
  return list(report?.exits).find((reading) => reading.host === host && reading.via === "direct" && reading.family == null);
}

// Keep only display fields for the current IPs. Raw measurements and verdicts stay untouched.
export function createExitLocations() {
  const maxAge = 7 * 60 * 1000;
  let cache = new Map();
  return (report, now = Date.now()) => {
    const next = new Map();
    const geo = {};
    const details = report.claude;
    const readings = [nativeTrace(report, claudeHost), nativeTrace(report, cloudflareHost), details?.domestic];
    for (const reading of readings) {
      const ip = reading?.ip;
      if (!ip || next.has(ip)) continue;
      const row = details?.geo?.[ip];
      const riskCode = details?.risk?.countryCode?.toUpperCase();
      const rowCode = row?.country_code?.toUpperCase();
      const risk = details?.risk?.ip === ip && (!rowCode || !riskCode || rowCode === riskCode)
        ? details.risk : null;
      const code = rowCode || (risk && riskCode) || reading.cc?.toUpperCase();
      const fresh = {
        country_code: code,
        country: row?.country || risk?.country,
        region: row?.region,
        city: row?.city || risk?.city,
        isp: row?.isp || risk?.asOrganization || risk?.company_name,
      };
      const prior = cache.get(ip);
      const compatible = !details?.route_changed
        && (!code || !prior?.country_code || code === prior.country_code.value)
        && (!fresh.country || !prior?.country || fresh.country === prior.country.value);
      const saved = {};
      const location = {};
      for (const [key, value] of Object.entries(fresh)) {
        const old = compatible && prior?.[key];
        if (present(value)) saved[key] = { value, at: now };
        else if (old && now >= old.at && now - old.at < maxAge) saved[key] = old;
        if (saved[key]) location[key] = saved[key].value;
      }
      next.set(ip, saved);
      geo[ip] = location;
    }
    cache = details?.route_changed ? new Map() : next;
    return geo;
  };
}

function region(reading, geo) {
  const location = geo?.[reading?.ip];
  return join([...new Set([location?.country || reading?.cc || location?.country_code, location?.region, location?.city])]);
}

function probePanel(kind, title, rows) {
  const panel = element("section", "environment-panel");
  panel.dataset.panel = kind;
  panel.append(element("h2", "", title));
  if (rows) panel.append(rowList(rows));
  return panel;
}

function exitSummary(report, t, empty, geo) {
  const paths = [
    ["environment_domestic_exit", report?.claude?.domestic, ""],
    ["environment_cloudflare_exit", nativeTrace(report, cloudflareHost), cloudflareHost],
    ["environment_claude_exit", nativeTrace(report, claudeHost), claudeHost],
  ];
  const group = element("div", "environment-egress");
  group.dataset.panel = "exits";
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", t("environment_observed_exit"));
  for (const [label, reading, host] of paths) {
    const card = element("section", "environment-egress-card");
    const address = reading?.ip;
    card.append(
      element("h2", "", t(label)),
      element(address ? "code" : "span", "environment-egress-address",
        address ?? (reading ? probeFailure(reading, t) : empty)),
      element("p", "environment-egress-location", join([
        region(reading, geo), geo?.[address]?.isp,
      ]) || reading?.host || host || "—"),
    );
    group.append(card);
  }
  return group;
}

function availability(report, t, empty) {
  const rows = [claudeHost, anthropicHost].map((host) => {
    const reading = nativeTrace(report, host);
    const status = reading?.status;
    return {
      label: host,
      value: status ? join(["HTTP " + status, milliseconds(reading.ms)]) : reading ? probeFailure(reading, t) : empty,
      tone: status === 200 ? "ok" : (reading ? "warning" : ""),
    };
  });
  const service = report?.claude?.service;
  const label = { none: "environment_service_ok", maintenance: "environment_service_maintenance",
    minor: "environment_service_minor", major: "environment_service_major", critical: "environment_service_critical" }[service];
  rows.push({
    label: t("environment_service_status"),
    value: label ? t(label) : empty,
    tone: service === "none" ? "ok" : (label ? "warning" : ""),
  });
  return probePanel("access", t("environment_https_checks"), rows);
}

function trustScore(risk, t, empty) {
  const panel = probePanel("score", t("environment_trust_score"));
  const score = risk?.trust_score;
  const scored = Number.isInteger(score) && score >= 0 && score <= 100;
  const levels = [
    [95, "excellent", "good"],
    [80, "trusted", "good"],
    [50, "moderate", "fair"],
    [25, "caution", "warning"],
    [0, "high_risk", "danger"],
  ];
  const text = element("div", "environment-score-value");
  const meter = element("div", "environment-score-meter");
  meter.setAttribute("aria-hidden", "true");
  if (scored) {
    const [, rating, tone] = levels.find(([threshold]) => score >= threshold);
    text.append(element("strong", "", score), element("span", "environment-score-total", "/ 100"),
      element("span", "environment-score-rating", t("environment_score_" + rating)));
    meter.dataset.tone = tone;
    meter.style.setProperty("--score-width", score + "%");
  } else {
    text.append(element("span", "environment-score-missing", empty));
  }
  const scale = element("div", "environment-score-scale");
  scale.setAttribute("aria-hidden", "true");
  for (const tick of [0, 25, 50, 75, 100]) scale.append(element("span", "", tick));
  panel.append(text, meter, scale, element("p", "environment-detail", t("environment_risk_source")));
  return panel;
}

function claudeRisk(report, t, empty, geo) {
  const risk = report?.claude?.risk;
  const claude = nativeTrace(report, claudeHost);
  const location = geo?.[claude?.ip];
  const ipType = risk?.residential === true ? "environment_residential"
    : risk?.is_datacenter === true ? "environment_datacenter"
    : risk?.is_mobile === true ? "environment_mobile" : "environment_unavailable";
  const attributes = [
    { label: t("environment_region"), value: location?.country || location?.country_code || claude?.cc || empty },
    { label: t("environment_city"), value: location?.city || empty },
    { label: t("environment_network_type"), value: join([t(ipType), risk?.company_type]) },
    { label: "ASN", value: risk?.asn ? "AS" + risk.asn : empty, code: Boolean(risk?.asn) },
    { label: t("environment_isp"), value: location?.isp || empty },
  ];
  const flags = [
    ["VPN", risk?.is_vpn], [t("environment_proxy"), risk?.is_proxy],
    ["Tor", risk?.is_tor], [t("environment_crawler"), risk?.is_crawler],
    [t("environment_abuse"), risk?.is_abuser],
  ].map(([label, value]) => ({
    label,
    value: value === true ? t("environment_detected") : value === false ? t("environment_not_detected") : empty,
    tone: value === true ? "warning" : value === false ? "ok" : "",
  }));
  return [
    trustScore(risk, t, empty),
    probePanel("properties", t("environment_ip_properties"), attributes),
    probePanel("security", t("environment_claude_risk"), flags),
  ];
}

function dnsAndUdp(report, t, empty) {
  const data = report?.claude;
  const geo = data?.geo;
  const claude = nativeTrace(report, claudeHost);
  const sameFamily = new Map();
  for (const reading of list(report?.exits)) {
    if (reading.host === claudeHost && reading.via === "direct" && reading.ip) {
      sameFamily.set(family(reading.ip), reading.ip);
    }
  }
  if (claude?.ip) sameFamily.set(family(claude.ip), claude.ip);
  const country = (geo?.[claude?.ip]?.country_code ?? data?.risk?.countryCode ?? claude?.cc)?.toUpperCase();
  const dns = list(data?.dns_resolvers).map((ip) => ({
    label: t("environment_dns_exit"), value: ip, code: true,
    note: join([region({ ip }, geo), geo?.[ip]?.isp]),
    tone: !data.route_changed && country && country !== "CN" && geo?.[ip]?.country_code?.toUpperCase() === "CN"
      ? "warning" : "",
  }));
  const udp = list(report?.udp).filter((probe) => probe.method === "stun").map((probe) => {
    const expected = probe.ip && !data?.route_changed ? sameFamily.get(family(probe.ip)) : null;
    const mismatch = expected && expected !== probe.ip;
    return {
      label: t("environment_udp_exit"),
      value: probe.ip ?? probeFailure(probe, t),
      code: Boolean(probe.ip),
      note: join([probe.server, region(probe, geo), expected
        ? t(mismatch ? "environment_udp_mismatch" : "environment_udp_match") : ""]),
      tone: mismatch ? "warning" : "",
    };
  });
  const dnsMismatch = dns.some(({ tone }) => tone === "warning");
  if (!dns.length) dns.push({
    label: t("environment_dns_exit"),
    value: Array.isArray(data?.dns_resolvers) ? t("environment_dns_unobserved") : empty,
  });
  if (!udp.length) udp.push({ label: t("environment_udp_exit"), value: empty });
  const dnsPanel = probePanel("dns", t("environment_dns_check"), dns);
  if (dnsMismatch) dnsPanel.append(element("p", "environment-detail", t("environment_dns_mismatch")));
  return [dnsPanel, probePanel("udp", t("environment_udp_check"), udp)];
}

function findingRows(server, t) {
  return list(server?.signals)
    .filter((signal) => ["strong", "medium", "weak"].includes(signal?.level))
    .map((signal) => {
      const label = Object.hasOwn(findings, signal.key) ? findings[signal.key] : null;
      const localized = label?.startsWith("environment_") ? t(label) : label;
      return {
        label: localized ?? signal.title ?? t("environment_observation"),
        value: t(signal.level === "strong" ? "environment_marked" : "environment_review"),
        note: signal.obs || signal.short || signal.detail,
        lang: "zh-Hans",
      };
    });
}

function reputationRows(server, t) {
  return list(server?.raw?.reputation ?? server?.reputation).map((row) => {
    const status = row?.status;
    const fields = row?.dims;
    const indicators = join([
      fields?.vpn === true ? "VPN" : "", fields?.proxy === true ? "Proxy" : "",
      fields?.tor === true ? "Tor" : "", typeof fields?.type === "string" ? fields.type : "",
    ]);
    const rating = status === "ok" ? (fields?.risk ?? t("environment_info"))
      : t(status === "quota" ? "environment_source_quota" : "environment_source_disabled");
    return { label: row?.label || row?.provider || "netcheck.wenbo.io", value: String(rating), note: indicators };
  });
}

function localDetails(local, t) {
  const route = local?.route;
  const system = Object.entries(local?.system_proxy ?? {}).map(([key, value]) => key.toUpperCase() + " " + value);
  const tunnels = list(local?.tunnels).map((tunnel) => join([tunnel.name, tunnel.mtu ? "MTU " + tunnel.mtu : "", list(tunnel.addresses).join(", ")]));
  return facts([
    [t("environment_os"), local?.os_version],
    [t("environment_arch"), local?.architecture],
    [t("environment_time_zone"), local?.timezone || (Number.isFinite(local?.utc_offset_minutes) ? "UTC " + local.utc_offset_minutes + " min" : "")],
    [t("environment_system_language"), list(local?.languages).join(", ")],
    [t("environment_route"), join([route?.interface, route?.mtu ? "MTU " + route.mtu : ""])],
    [t("environment_gateway"), route?.gateway],
    [t("environment_tunnels"), tunnels.join(", ")],
    [t("environment_vpn_services"), list(local?.vpn_services).join(", ")],
    [t("environment_tailscale"), local?.tailscale_exit],
    [t("environment_proxy_path"), system.join(", ")],
    [t("environment_proxy_env"), list(local?.proxy_environment).join(", ")],
    [t("environment_dns_servers"), list(local?.dns_servers).join(", ")],
  ]);
}

function transportDetails(report, t) {
  const data = report.transport ?? {};
  const rtt = report.server?.rtt ?? {};
  return facts([
    [t("environment_service_ip"), data.peer],
    [t("environment_tcp_connect"), milliseconds(data.connect_ms)],
    [t("environment_tls_handshake"), milliseconds(data.tls_ms) || (data.tls_error ? probeFailure({ error: data.tls_error }, t) : "")],
    [t("environment_tls_version"), data.tls_version],
    [t("environment_tls_issuer"), data.certificate_issuer],
    [t("environment_rtt"), milliseconds(rtt.app_median)],
    [t("environment_samples"), list(data.pings).length],
  ]);
}

function advancedReport(report, t) {
  const body = element("div", "environment-disclosure-body");
  const exits = exitRows(list(report.exits), t);
  const suggested = findingRows(report.server, t);
  const reputation = reputationRows(report.server, t);
  const comparison = list(report.resolutions).map((entry) => ({
    label: entry.host,
    value: list(entry.system).join(", ") || t("environment_not_returned"),
    code: Boolean(list(entry.system).length),
    note: list(entry.public).length ? t("environment_public_dns") + " " + entry.public.join(", ") : "",
  }));
  if (report.server_error) body.append(element("p", "environment-detail", t("environment_partial")));
  if (suggested.length) body.append(details(t("environment_findings"), rowList(suggested), { id: "findings", count: suggested.length }));
  body.append(
    details(t("environment_exits"), rowList(exits), { id: "exits", count: exits.length }),
    details(t("environment_dns"), rowList(networkRows(list(report.dns), t)), { id: "dns" }),
    details(t("environment_udp"), rowList(networkRows(list(report.udp), t)), { id: "udp" }),
  );
  if (reputation.length) body.append(details(t("environment_quality"), rowList(reputation), { id: "reputation" }));
  if (comparison.length) body.append(details(t("environment_resolutions"), rowList(comparison), { id: "resolutions" }));
  body.append(
    details(t("environment_local"), localDetails(report.local, t), { id: "local" }),
    details(t("environment_transport"), transportDetails(report, t), { id: "transport" }),
    details(t("environment_raw"), element("pre", "environment-json", JSON.stringify(report, null, 2)), { id: "raw" }),
  );
  return details(t("environment_technical"), body, { id: "technical" });
}

export function createEnvironmentPage({ invoke, translate, onNavigate }) {
  const $ = (id) => document.getElementById(id);
  const page = $("environment-page");
  const open = $("environment-open");
  const retry = $("environment-run");
  const output = $("environment-results");
  const status = $("environment-status");
  const sections = Array.from($("environment-views").querySelectorAll("button"));
  let active = false;
  let checking = false;
  const exitLocations = createExitLocations();
  let report;
  let geo;
  let error;
  let returnFocus = open;

  function render() {
    retry.disabled = checking;
    output.setAttribute("aria-busy", String(checking));
    const partial = report?.incomplete || report?.claude?.route_changed;
    const leak = hasStunLeak(report);
    status.dataset.tone = error ? "error" : (leak || partial) ? "warning" : "";
    let key;
    if (checking) key = "environment_running";
    else if (error) key = error;
    else if (leak) key = "environment_stun_leak_warning";
    else if (report?.incomplete) key = "environment_incomplete";
    else if (report) key = report.claude?.route_changed ? "environment_route_changed" : "environment_complete";
    status.textContent = key ? translate(key) : "";
    const openSections = new Set(Array.from(output.querySelectorAll("details[open]"), (node) => node.dataset.section));
    const focused = document.activeElement?.closest("#environment-results details")?.dataset.section;
    const empty = translate(checking && !report ? "environment_pending" : "environment_unavailable");
    const [score, properties, security] = claudeRisk(report, translate, empty, geo);
    const panels = [exitSummary(report, translate, empty, geo), score, availability(report, translate, empty),
      properties, security, ...dnsAndUdp(report, translate, empty)];
    if (report) panels.push(advancedReport(report, translate));
    output.replaceChildren(...panels);
    for (const section of output.querySelectorAll("details")) {
      section.open = openSections.has(section.dataset.section);
      if (section.dataset.section === focused) section.querySelector("summary").focus({ preventScroll: true });
    }
  }

  async function check() {
    if (checking) return;
    checking = true;
    error = null;
    render();
    try {
      const result = await invoke("run_environment_check");
      if (!Array.isArray(result?.exits)) throw Error("Invalid environment report");
      geo = exitLocations(result);
      report = result;
    } catch (reason) {
      error = reason === "already_running" ? "environment_already_running" : "environment_failed";
    } finally {
      checking = false;
      render();
    }
  }

  function close() {
    active = false;
    page.hidden = true;
    onNavigate();
    page.closest("main").scrollTop = 0;
    returnFocus.focus({ preventScroll: true });
  }

  function show(event) {
    returnFocus = event.currentTarget;
    active = true;
    page.hidden = false;
    onNavigate();
    page.closest("main").scrollTop = 0;
    $("environment-title").focus({ preventScroll: true });
    if (!checking && !report && !error) void check();
  }
  open.addEventListener("click", show);
  $("route-network").addEventListener("click", show);
  retry.addEventListener("click", check);
  for (const section of sections) {
    section.addEventListener("click", () => {
      output.dataset.view = section.dataset.view;
      for (const option of sections) option.setAttribute("aria-pressed", String(option === section));
    });
  }
  $("environment-back").addEventListener("click", close);
  window.addEventListener("keydown", (event) => {
    if (active && event.key === "Escape" && !event.defaultPrevented) close();
  });
  return { isOpen: () => active, render };
}
