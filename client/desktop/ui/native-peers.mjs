export function createNativePeerControl({ invoke, translate }) {
  const panel = document.getElementById("native-peer-setting");
  const field = document.getElementById("native-peer-addresses");
  const save = document.getElementById("native-peer-save");
  const count = document.getElementById("native-peer-count");
  const status = document.getElementById("native-peer-status");
  let saved = [];
  let message = "";
  let busy = false;
  let locked = true;

  function update() {
    const unreadable = message === "native_peer_unreadable";
    count.textContent = unreadable ? "" : saved.length
      ? translate("native_peer_count").replace("{count}", saved.length)
      : translate("native_peer_off");
    field.disabled = busy || locked;
    save.disabled = field.disabled || (!unreadable && field.value.trim() === saved.join("\n"));
    status.textContent = locked ? translate("native_peer_locked") : message ? translate(message) : "";
  }

  async function sync(addresses) {
    busy = true;
    update();
    try {
      saved = await invoke("native_peers", { addresses });
      field.value = saved.join("\n");
      message = addresses === null ? "" : "native_peer_saved";
    } catch (error) {
      const errors = {
        read_failed: "native_peer_unreadable",
        invalid: "native_peer_invalid",
        exit_conflict: "native_peer_exit_conflict",
        busy: "native_peer_locked",
      };
      message = errors[error] || "native_peer_failed";
    } finally {
      busy = false;
      update();
    }
  }

  field.addEventListener("input", () => {
    message = "";
    update();
  });
  save.addEventListener("click", () => {
    if (!save.disabled) void sync(field.value);
  });

  function render(state) {
    const opening = panel.hidden && state.visible;
    panel.hidden = !state.visible;
    locked = state.locked;
    if (opening && !busy) void sync(null);
    else update();
  }

  return { render };
}
