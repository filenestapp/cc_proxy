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
    x: mx - dy * bend / 2, y: my + dx * bend / 2, length };
}

const clamp = (n, min, max) => Math.min(Math.max(n, min), max);
function intersects(a, b) {
  return a.x < b.x + b.w + 3 && a.x + a.w + 3 > b.x && a.y < b.y + b.h + 2 && a.y + a.h + 2 > b.y;
}

function regionLabel(svg, pin, layout, occupied, translate, language) {
  const label = countryName(pin.code, language);
  const roles = pin.roles.map((role) => translate("route_" + role)).join(" · ");
  const group = element("g", { class: "area-label" });
  const name = element("text", { y: 12 }, label);
  group.append(name);
  if (pin.roles.length > 1) group.append(element("text", { y: 25, class: "area-roles" }, roles));
  svg.append(group);
  let boxWidth = Math.max(...[...group.children].map((el) => el.getComputedTextLength())) + 8;
  if (boxWidth > 116) {
    name.textContent = pin.code;
    boxWidth = Math.max(...[...group.children].map((el) => el.getComputedTextLength())) + 8;
  }
  const boxHeight = pin.roles.length > 1 ? 29 : 17;
  const offsets = [[10,-boxHeight / 2],[-boxWidth-9,-boxHeight / 2],
    [-boxWidth/2,-boxHeight-8],[-boxWidth/2,8],[-boxWidth,-boxHeight-8],[7,7]];
  const positions = offsets.map(([dx,dy]) => ({
    x: clamp(pin.x + dx, 3, layout.width - boxWidth - 3),
    y: clamp(pin.y + dy, 3, layout.height - boxHeight - 3), w: boxWidth, h: boxHeight
  }));
  const spot = positions.find((rect) => !occupied.some((other) => intersects(rect, other)));
  if (!spot) { group.remove(); return; } // The full location stays in the ordered route below.
  group.setAttribute("transform", `translate(${spot.x} ${spot.y})`);
  for (const line of group.children) line.setAttribute("x", 4);
  occupied.push(spot);
}

export function drawRouteMap(stops, readings, translate, language) {
  const frame = document.getElementById("route-map-frame");
  const svg = document.getElementById("route-map");
  const key = JSON.stringify([stops, readings, language]);
  if (svg.dataset.signature === key) return;
  const layout = mapLayout(stops);
  frame.hidden = !layout;
  svg.replaceChildren();
  if (!layout) { svg.dataset.signature = key; return; }
  // Hidden parent screens have no measurable text. Recompute when shown.
  const visible = svg.getBoundingClientRect().width > 0;
  svg.dataset.signature = visible ? key : "";
  svg.setAttribute("viewBox", `0 0 ${layout.width} ${layout.height}`);
  const land = element("g", { class: "route-land" });
  for (const tile of layout.tiles) land.append(element("image", { ...tile, href: "./topology-map.svg" }));
  svg.append(land);
  const curves = [];
  for (const leg of layout.legs) {
    for (const copy of leg.copies) {
      const arc = curve(copy.x1, leg.y1, copy.x2, leg.y2);
      svg.append(element("path", { d: arc.d, class: "map-edge edge-" + leg.index }));
      if (leg.copies.length === 1) curves.push({ ...arc, value: readings[leg.index] });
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
  for (const pin of layout.pins) regionLabel(svg, pin, layout, occupied, translate, language);
  for (const arc of curves) {
    if (!arc.value || arc.length < 58) continue;
    const text = element("text", { x: arc.x, y: arc.y + 4, class: "map-time", "text-anchor":"middle" }, arc.value);
    svg.append(text);
    const box = text.getBBox();
    const rect = {x:box.x-4, y:box.y-1, w:box.width+8, h:box.height+2};
    if (occupied.some((other) => intersects(rect,other))) { text.remove(); continue; }
    svg.insertBefore(element("rect", { x:rect.x, y:rect.y, width:rect.w, height:rect.h, rx:4, class:"map-time-bg" }), text);
    occupied.push(rect);
  }
}
