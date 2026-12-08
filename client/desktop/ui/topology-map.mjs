import { countryName, mapLayout } from "./topology-geo.mjs";

const ns = "http://www.w3.org/2000/svg";
function element(tag, attributes = {}, text = "") {
  const node = document.createElementNS(ns, tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value));
  if (text) node.textContent = text;
  return node;
}

function curve(x1, y1, x2, y2) {
  const dx = x2 - x1, dy = y2 - y1, length = Math.hypot(dx, dy);
  const bend = Math.min(length * 0.09, 12) / Math.max(length, 1);
  const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
  return { d: `M${x1} ${y1} Q${mx - dy * bend} ${my + dx * bend} ${x2} ${y2}`,
    x: mx - dy * bend / 2, y: my + dx * bend / 2 };
}

const clamp = (n, min, max) => Math.min(Math.max(n, min), max);
function intersects(a, b) {
  return a.x < b.x + b.w + 3 && a.x + a.w + 3 > b.x && a.y < b.y + b.h + 2 && a.y + a.h + 2 > b.y;
}

function regionLabel(svg, pin, layout, occupied, translate, language) {
  const label = countryName(pin.code, language);
  const roles = pin.roles.map((role) => translate("route_" + role)).join(" · ");
  const group = element("g", { class: "area-label" });
  const name = element("text", { y: 12 }, pin.roles.length === 1 ? roles + " · " + label : label);
  group.append(name);
  if (pin.roles.length > 1) group.append(element("text", { y: 25, class: "area-roles" }, roles));
  svg.append(group);
  let boxWidth = Math.max(...[...group.children].map((el) => el.getComputedTextLength())) + 8;
  if (boxWidth > 116) {
    name.textContent = pin.roles.length === 1 ? roles + " · " + pin.code : pin.code;
    boxWidth = Math.max(...[...group.children].map((el) => el.getComputedTextLength())) + 8;
  }
  const position = (w, h) => [[10,-h/2],[-w-9,-h/2],[-w/2,-h-8],[-w/2,8],[-w,-h-8],[7,7],
    [-w-14,9],[14,9],[14,-h-10],[-w-14,-h-10]].map(([dx,dy]) => ({
    x: clamp(pin.x + dx, 3, layout.width - w - 3),
    y: clamp(pin.y + dy, 3, layout.height - h - 3), w, h
  })).find((rect) => !occupied.some((other) => intersects(rect, other)));
  let spot = position(boxWidth, pin.roles.length > 1 ? 29 : 17);
  if (!spot && group.children.length > 1) {
    group.lastElementChild.remove();
    spot = position(name.getComputedTextLength() + 8, 17);
  }
  if (!spot) { group.remove(); return; } // The full location stays in the ordered route below.
  group.setAttribute("transform", `translate(${spot.x} ${spot.y})`);
  for (const line of group.children) line.setAttribute("x", 4);
  occupied.push(spot);
}

function latencyLabel(svg, arc, layout, occupied) {
  const group = element("g", { "data-leg": arc.index });
  const text = element("text", { class: "map-time" }, arc.value);
  group.append(text);
  svg.append(group);
  const bounds = text.getBBox();
  const w = bounds.width + 8, h = bounds.height + 2;
  const side = w / 2 + 8, rise = h / 2 + 9;
  const offsets = [[side,0], [-side,0], [0,-rise], [0,rise], [0,0],
    [-side,-rise], [side,-rise], [-side,rise], [side,rise]];
  const candidates = offsets.map(([dx, dy]) => ({
    x: clamp(arc.x + dx - w / 2, 3, layout.width - w - 3),
    y: clamp(arc.y + dy - h / 2, 3, layout.height - h - 3), w, h
  }));
  const spot = candidates.find((rect) => !occupied.some((other) => intersects(rect, other)));
  if (!spot) { group.remove(); return; }

  const x2 = clamp(arc.x, spot.x, spot.x + w);
  const y2 = clamp(arc.y, spot.y, spot.y + h);
  if (x2 !== arc.x || y2 !== arc.y) {
    group.insertBefore(element("line", { x1: arc.x, y1: arc.y, x2, y2, class: "map-time-leader edge-" + arc.index }), text);
  }
  group.insertBefore(element("rect", { x: spot.x, y: spot.y, width: w, height: h, rx: 4, class: "map-time-bg" }), text);
  text.setAttribute("x", spot.x - bounds.x + 4);
  text.setAttribute("y", spot.y - bounds.y + 1);
  occupied.push(spot);
}

export function drawRouteMap(stops, readings, translate, language) {
  const frame = document.getElementById("route-map-frame");
  const svg = document.getElementById("route-map");
  if (!frame.dataset.motionBound) {
    frame.dataset.motionBound = "true";
    let intersecting = true;
    const updateMotion = () => { frame.dataset.motion = String(intersecting && !document.hidden); };
    if (typeof IntersectionObserver === "function") {
      const observer = new IntersectionObserver(([entry]) => { intersecting = entry.isIntersecting; updateMotion(); });
      observer.observe(frame);
    }
    document.addEventListener("visibilitychange", updateMotion);
    updateMotion();
  }
  const key = JSON.stringify([stops, readings, language]);
  if (svg.dataset.signature === key) return Boolean(svg.querySelector(".map-time"));
  const layout = mapLayout(stops);
  frame.hidden = !layout;
  svg.replaceChildren();
  if (!layout) { svg.dataset.signature = key; return false; }
  // Hidden parent screens have no measurable text. Recompute when shown.
  const visible = svg.getBoundingClientRect().width > 0;
  svg.dataset.signature = visible ? key : "";
  svg.setAttribute("viewBox", `0 0 ${layout.width} ${layout.height}`);
  const defs = element("defs");
  const gradient = element("linearGradient", { id: "route-gradient", x1: "0", y1: "0", x2: "0", y2: "1" });
  gradient.append(element("stop", { offset: "0", "stop-color": "#73bfff" }), element("stop", { offset: "1", "stop-color": "#77e1b1" }));
  const pattern = element("pattern", { id: "route-map-grid", width: 12, height: 12, patternUnits: "userSpaceOnUse" });
  pattern.append(element("circle", { cx: 6, cy: 6, r: .58, fill: "#819aab" }));
  defs.append(gradient, pattern);
  svg.append(defs);
  const land = element("g", { class: "route-land" });
  for (const tile of layout.tiles) land.append(element("image", { ...tile, href: "./topology-map.svg" }));
  svg.append(land);
  svg.append(element("rect", { class: "route-grid", width: layout.width, height: layout.height, fill: "url(#route-map-grid)" }));
  const curves = [];
  for (const leg of layout.legs) {
    for (const copy of leg.copies) {
      const arc = curve(copy.x1, leg.y1, copy.x2, leg.y2);
      svg.append(element("path", { d: arc.d, class: "map-edge edge-" + leg.index }));
      svg.append(element("path", { d: arc.d, pathLength: 100, class: "map-flow", "aria-hidden": "true" }));
      if (leg.copies.length === 1 && readings[leg.index]) {
        curves.push({ ...arc, index: leg.index, value: readings[leg.index] });
      }
    }
  }
  if (stops.length > 3) {
    for (let index = 0; index + 1 < stops.length; index++) {
      if (stops[index].code !== stops[index + 1].code || !readings[index]) continue;
      const pin = layout.pins.find(({ code }) => code === stops[index].code);
      if (pin) curves.push({ x: pin.x, y: pin.y, index, value: readings[index] });
    }
  }
  const occupied = layout.pins.map((p) => ({ x: p.x-7, y: p.y-7, w: 14, h: 14 }));
  for (const pin of layout.pins) {
    const marker = element("g", { class: "map-pin pin-" + pin.roles[0], "data-region": pin.code,
      "data-roles": pin.roles.join(" "), transform: `translate(${pin.x} ${pin.y})` });
    marker.append(element("title", {}, pin.roles.map((r) => translate("route_" + r)).join(" · ") + " · " + countryName(pin.code, language)));
    marker.append(element("circle", {r: 8, class:"pin-halo"}), element("circle", {r: 4.8, class:"pin-core"}));
    if (pin.roles.length > 1) marker.append(element("circle",{ r:2.3, class:"pin-shared" }));
    svg.append(marker);
  }
  for (const arc of curves) latencyLabel(svg, arc, layout, occupied);
  for (const pin of layout.pins) regionLabel(svg, pin, layout, occupied, translate, language);
  return Boolean(svg.querySelector(".map-time"));
}
