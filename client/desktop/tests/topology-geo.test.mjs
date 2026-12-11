import assert from "node:assert/strict";
import test from "node:test";
import { countryName, knownCode, mapLayout, relayCode } from "../ui/topology-geo.mjs";
import { routeEndpoints } from "../ui/topology.mjs";
import { regionPoints } from "../ui/region-points.mjs";

const direct = (from, to) => [{role:"local", code:from}, {role:"exit", code:to}];
const close = (a, b) => Math.abs(a - b) < 0.00001;

test("Singapore and Hong Kong use their region label positions on the same land projection", () => {
  const map = mapLayout(direct("HK", "SG"));
  assert.equal(map.pins.length, 2);
  assert.ok(map.pins[1].y > map.pins[0].y);
  assert.ok(map.pins[1].x < map.pins[0].x);
  for (const pin of map.pins) {
    const [lon, lat] = regionPoints[pin.code];
    assert.ok(map.tiles.some(tile => close(tile.x + tile.width * (lon+180)/360, pin.x) &&
      close(tile.y + tile.height * (90-lat)/180, pin.y)));
    assert.ok(pin.x >= 0 && pin.x <= map.width && pin.y >= 0 && pin.y <= map.height);
  }
  assert.deepEqual(regionPoints.SG.slice(0,2), [103.8169, 1.3666]);
});

test("co-located device and exit have one geographical anchor and no imaginary link", () => {
  const map = mapLayout(direct("SG","SG"));
  assert.equal(map.pins.length, 1);
  assert.deepEqual(map.pins[0].roles, ["local","exit"]);
  assert.equal(map.legs.length, 0);
});

test("unlocated nodes never receive substitute map coordinates", () => {
  assert.equal(mapLayout(direct(null,null)), null);
  const partial = mapLayout(direct(null, "SG"));
  assert.deepEqual(partial.pins.map(p=>p.code), ["SG"]);
  assert.equal(partial.legs.length, 0);
  const throughUnknown = mapLayout([{role:"local",code:"CN"},{role:"relay",code:null},{role:"exit",code:"SG"}]);
  assert.equal(throughUnknown.legs.length, 0);
});

test("a route crossing the dateline uses adjacent map copies", () => {
  const map = mapLayout(direct("FJ", "WS"));
  assert.equal(map.tiles.length, 2);
  assert.ok(Math.abs(map.pins[1].lon - map.pins[0].lon) < 15);
  assert.equal(map.legs.length, 1);
  assert.ok(map.pins[0].x < map.pins[1].x);
});

test("relay regions accept exact configured names and reject identifiers or ambiguous free text", () => {
  assert.equal(knownCode(" sg "), "SG");
  assert.equal(knownCode("XX"), null);
  assert.equal(relayCode("Hong Kong","en"), "HK");
  assert.equal(relayCode("香港","zh-Hans"), "HK");
  assert.equal(relayCode("macmini-sg-208","en"), null);
  assert.equal(relayCode("unlocated relay","en"), null);
  assert.equal(countryName("SG","zh-Hans"), "新加坡");
});

test("the map shows only device and exit for a multihop route", () => {
  const view = {
    topology_geo: { local: "TW", exit: "SG" },
    route: {
      effective: "relay_chain",
      requested_id: 2,
      paths: [{ id: 2, hops: [{ name: "HK-1", region: "HK" }, { name: "JP-1", region: "JP" }] }],
    },
  };
  const translate = key => key;
  const active = routeEndpoints(view, true, translate);
  assert.deepEqual(active.map(({role, code}) => [role, code]), [["local", "TW"], ["exit", "SG"]]);
  const switching = routeEndpoints(view, false, translate);
  assert.deepEqual(switching.map(({code}) => code), ["TW", null]);
});
