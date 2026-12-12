import assert from "node:assert/strict";
import { setImmediate as flush } from "node:timers/promises";
import test from "node:test";
import { createNativePeerControl } from "../ui/native-peers.mjs";

function panel(t) {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) {
      const events = new EventTarget();
      Object.assign(events, { value: "", checked: false, hidden: true });
      elements.set(id, events);
    }
    return elements.get(id);
  }
  const previous = globalThis.document;
  globalThis.document = { getElementById: element };
  t.after(() => {
    if (previous) globalThis.document = previous;
    else delete globalThis.document;
  });
  const state = { uu: false, addresses: ["1.2.3.4"], writes: [] };
  async function invoke(action, args) {
    if (action === "native_uu") {
      if (args.enabled !== null) {
        if (state.fail) throw state.fail;
        state.writes.push("uu");
        state.uu = args.enabled;
      }
      return state.uu;
    }
    assert.equal(action, "native_peers");
    if (args.addresses !== null) {
      state.writes.push("hosts");
      state.addresses = args.addresses.split(/\s+/).filter(Boolean);
    }
    return state.addresses;
  }
  const control = createNativePeerControl({ invoke, translate: key => key });
  return {
    ...control, state, uu: element("native-uu"), count: element("native-peer-count"),
    message: element("native-uu-status"), field: element("native-peer-addresses"),
    save: element("native-peer-save"),
  };
}

test("UU is independent of static routes, preserves unsaved edits and survives reopening", async t => {
  const ui = panel(t);
  ui.render({ visible: true, locked: false });
  await flush();
  assert.equal(ui.uu.checked, false);
  assert.equal(ui.field.value, "1.2.3.4");
  ui.field.value = "";
  ui.field.dispatchEvent(new Event("input"));
  ui.uu.checked = true;
  ui.uu.dispatchEvent(new Event("change"));
  assert.ok(ui.uu.disabled);
  await flush();
  assert.equal(ui.field.value, "");
  assert.deepEqual(ui.state.writes, ["uu"]);
  assert.deepEqual(ui.state.addresses, ["1.2.3.4"]);
  ui.save.dispatchEvent(new Event("click"));
  await flush();
  assert.deepEqual(ui.state.addresses, []);
  ui.render({ visible: false, locked: true });
  ui.render({ visible: true, locked: true });
  await flush();
  assert.equal(ui.count.textContent, "UU");
  assert.ok(ui.uu.checked && ui.uu.disabled && ui.field.disabled);
  assert.deepEqual(ui.state.writes, ["uu", "hosts"]);
});

test("a failed or competing UU save restores the stored preference", async t => {
  const ui = panel(t);
  ui.render({ visible: true, locked: false });
  await flush();
  for (const [failure, message] of [["busy", "native_peer_locked"], ["save_failed", "native_uu_failed"]]) {
    ui.state.fail = failure;
    ui.uu.checked = true;
    ui.uu.dispatchEvent(new Event("change"));
    await flush();
    assert.equal(ui.uu.checked, false);
    assert.equal(ui.message.textContent, message);
    assert.equal(ui.uu.disabled, false);
  }
  assert.deepEqual(ui.state.writes, []);
});
