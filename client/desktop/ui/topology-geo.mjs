import { regionPoints } from "./region-points.mjs";

const defaultWidth = 360;
const defaultHeight = 164;
const labels = new Map();
const aliases = new Map();

function names(language, style = "short") {
  const key = language + "/" + style;
  if (!labels.has(key)) {
    const display = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames([language], { type: "region", style }) : null;
    labels.set(key, display);
  }
  return labels.get(key);
}

export function countryName(code, language) {
  return names(language)?.of(code) || regionPoints[code][2];
}

export function knownCode(value) {
  if (typeof value !== "string") return null;
  const code = value.trim().toUpperCase();
  return Object.prototype.hasOwnProperty.call(regionPoints, code) ? code : null;
}

// An operator can enter an ISO code or an exact region name. Device and exit
// names are identifiers and are never passed through this lookup.
export function relayCode(region, language) {
  const iso = knownCode(region);
  if (iso || typeof region !== "string" || !region.trim()) return iso;
  if (!aliases.has(language)) {
    const match = new Map();
    const languages = new Set(["en", "zh-Hans", language]);
    for (const [code, [, , english]] of Object.entries(regionPoints)) {
      const values = [english];
      for (const locale of languages) {
        for (const style of ["short", "long"]) values.push(names(locale, style)?.of(code));
      }
      for (const name of values.filter(Boolean)) {
        const key = name.trim().toLowerCase();
        match.set(key, match.has(key) && match.get(key) !== code ? null : code);
      }
    }
    aliases.set(language, match);
  }
  return aliases.get(language).get(region.trim().toLowerCase()) || null;
}

const wrap = (lon) => ((lon % 360) + 360) % 360;

// Keep the shortest continuous longitude interval containing all known stops.
function longitudeOrigin(points) {
  const sorted = points.map((p) => wrap(p[0])).sort((a, b) => a - b);
  let largestGap = -1;
  let origin = sorted[0];
  for (let i = 0; i < sorted.length; i++) {
    const next = i + 1 < sorted.length ? sorted[i + 1] : sorted[0] + 360;
    if (next - sorted[i] > largestGap) {
      largestGap = next - sorted[i];
      origin = wrap(next);
    }
  }
  return origin;
}

// size lets the map fill a frame of any shape; the default is the original 360 × 164 strip.
export function mapLayout(stops, { width = defaultWidth, height = defaultHeight } = {}) {
  const groups = new Map();
  for (const stop of stops) {
    if (!stop.code || !Object.prototype.hasOwnProperty.call(regionPoints, stop.code)) continue;
    if (!groups.has(stop.code)) groups.set(stop.code, { code: stop.code, roles: [], point: regionPoints[stop.code] });
    const group = groups.get(stop.code);
    if (!group.roles.includes(stop.role)) group.roles.push(stop.role);
  }
  const pins = [...groups.values()];
  if (!pins.length) return null;
  const origin = longitudeOrigin(pins.map((p) => p.point));
  for (const pin of pins) {
    pin.lon = origin + wrap(pin.point[0] - origin);
    pin.lat = pin.point[1];
  }
  const west = Math.min(...pins.map((p) => p.lon)), east = Math.max(...pins.map((p) => p.lon));
  const south = Math.min(...pins.map((p) => p.lat)), north = Math.max(...pins.map((p) => p.lat));
  // A single region retains enough coastline to orient the viewer.
  const single = pins.length === 1;
  const scale = Math.min((width - 100) / Math.max(east - west, single ? 23 : 3),
    (height - 58) / Math.max(north - south, single ? 8 : 2));
  const left = (east + west) / 2 - width / (2 * scale);
  const top = (north + south) / 2 + height / (2 * scale);
  const x = (lon) => (lon - left) * scale;
  const y = (lat) => (top - lat) * scale;
  for (const pin of pins) {
    pin.x = x(pin.lon);
    pin.y = y(pin.lat);
  }
  // The atlas uses x = longitude + 180 and y = 90 - latitude. Repeating
  // the same image at 360° intervals keeps Pacific routes geographically continuous.
  const tiles = [];
  for (let i = Math.floor((left + 180) / 360); i <= Math.floor((left + width / scale + 180) / 360); i++) {
    tiles.push({ x: x(i * 360 - 180), y: y(90), width: 360 * scale, height: 180 * scale });
  }
  const legs = [];
  for (let i = 0; i + 1 < stops.length; i++) {
    const a = groups.get(stops[i].code), b = groups.get(stops[i + 1].code);
    if (!a || !b || a === b) continue;
    const shortest = wrap(b.lon - a.lon + 180) - 180;
    const endX = a.x + shortest * scale;
    const copies = [{ x1: a.x, x2: endX }];
    if (Math.abs(endX - b.x) > 0.01) copies.push({ x1: a.x + b.x - endX, x2: b.x });
    legs.push({ index: i, y1: a.y, y2: b.y, copies });
  }
  return { width, height, pins, tiles, legs };
}
