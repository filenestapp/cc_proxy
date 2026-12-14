import test from "node:test";
import assert from "node:assert/strict";
import { routeConfirmed, routeSelection } from "../ui/routes.mjs";

function running(route) {
  return { has_assignment: true, want_connected: true, tunnel: "running", route };
}

test("a saved choice needs a confirmed effective path before its error can clear", () => {
  const direct = routeSelection("direct");
  const view = running({ requested: "direct", effective: "relay" });
  assert.equal(routeConfirmed(view, direct), false);
  view.route.effective = null;
  assert.equal(routeConfirmed(view, direct), false);
  view.route.effective = "direct";
  assert.equal(routeConfirmed(view, direct), true);
  view.route.effective = "p2p_direct";
  assert.equal(routeConfirmed(view, direct), true);
  assert.equal(routeConfirmed({ ...view, tunnel: "connecting" }, direct), false);
  assert.equal(routeConfirmed({ ...view, want_connected: false }, direct), false);
  assert.equal(routeConfirmed({ ...view, has_assignment: false }, direct), false);
});

test("a different relay or a different route type cannot confirm the requested switch", () => {
  const view = running({ requested: "relay", requested_id: 2, effective: "relay" });
  assert.equal(routeConfirmed(view, routeSelection("relay:3")), false);
  assert.equal(routeConfirmed(view, routeSelection("relay_chain:2")), false);
  assert.equal(routeConfirmed(view, routeSelection("relay:2")), true);
  assert.equal(routeConfirmed(view, routeSelection("relay")), true);
});
