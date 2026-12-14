import assert from "node:assert/strict";
import test from "node:test";
import { createExitLocations } from "../ui/environment.mjs";

const ip = "8.8.8.8";
const other = "1.1.1.1";
const full = { country_code: "us", country: "United States", city: "Austin", isp: "Example ISP" };
function report(address, row, options = {}) {
  return {
    exits: [{ host: "claude.ai", via: "direct", ip: address }],
    claude: { geo: row ? { [address]: row } : {}, ...options },
  };
}

test("an incomplete refresh only reuses missing fields for the same IP and never renews their age", () => {
  const locations = createExitLocations();
  locations(report(ip, full), 0);
  const partial = report(ip, { country_code: "US", city: "", isp: "New ISP" });
  const view = locations(partial, 300_000);
  assert.equal(view[ip].city, full.city);
  assert.equal(view[ip].isp, "New ISP");
  assert.equal(partial.claude.geo[ip].city, "");
  const expired = locations(report(ip), 420_000);
  assert.equal(expired[ip].city, undefined);
  assert.equal(expired[ip].isp, "New ISP");
});

test("an address, country or route change cannot carry over the previous location", () => {
  for (const changed of [
    report(other),
    report(ip, { country_code: "SG" }),
    report(ip, null, { route_changed: true }),
    report(undefined),
  ]) {
    const locations = createExitLocations();
    locations(report(ip, full), 0);
    for (const row of Object.values(locations(changed, 1000))) {
      assert.equal(row.city, undefined);
      assert.equal(row.isp, undefined);
    }
    assert.equal(locations(report(ip), 2000)[ip].city, undefined);
  }
});

test("the three exit cards stay separate and only use live risk details for the matching IP", () => {
  const locations = createExitLocations();
  const reportData = report(ip, null, {
    risk: { ip, countryCode: "US", city: "Austin", asOrganization: "Example ISP", trust_score: 92 },
    domestic: { ip: "9.9.9.9" },
    geo: { [other]: { city: "Tokyo" }, "9.9.9.9": { city: "Seoul" } },
  });
  reportData.exits.push({ host: "1.1.1.1", via: "direct", ip: other });
  const view = locations(reportData, 0);
  assert.deepEqual(view[ip], { country_code: "US", city: "Austin", isp: "Example ISP" });
  assert.deepEqual(view[other], { city: "Tokyo" });
  assert.deepEqual(view["9.9.9.9"], { city: "Seoul" });
  const next = locations(report(ip, null, { risk: { ip: other, city: "Paris" } }), 500);
  assert.equal(next[ip].city, "Austin");
  assert.equal(next[ip].trust_score, undefined);
});
