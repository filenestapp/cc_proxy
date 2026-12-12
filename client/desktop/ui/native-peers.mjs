export function createNativePeerControl({ invoke, translate }) {
  const panel = document.getElementById("native-peer-setting");
  const field = document.getElementById("native-peer-addresses");
  const save = document.getElementById("native-peer-save");
  const count = document.getElementById("native-peer-count");
  const status = document.getElementById("native-peer-status");
  const uu = document.getElementById("native-uu");
  const uuStatus = document.getElementById("native-uu-status");
  let uuSaved = false;
  let uuBusy = false;
  let uuMessage = "";
  let saved = [];
  let message = "";
  let busy = false;
  let locked = true;

  function update() {
    const unreadable = message === "native_peer_unreadable";
    const labels = [];
    if (uuSaved) labels.push("UU");
    if (!unreadable && saved.length) labels.push(translate("native_peer_count").replace("{count}", saved.length));
    count.textContent = labels.join(" · ") || (unreadable || uuMessage === "native_uu_unreadable" ? "" : translate("native_peer_off"));
    uu.disabled = locked || uuBusy;
    uuStatus.textContent = uuMessage ? translate(uuMessage) : "";
    field.disabled = busy || locked;
    save.disabled = field.disabled || (!unreadable && field.value.trim() === saved.join("\n"));
    status.textContent = locked ? translate("native_peer_locked") : message ? translate(message) : "";
  }

  async function syncUU(enabled) {
    uuBusy = true;
    update();
    try {
      uuSaved = await invoke("native_uu", { enabled });
      uuMessage = enabled === null ? "" : "native_peer_saved";
    } catch (error) {
      uuMessage = error === "busy" ? "native_peer_locked"
        : enabled === null ? "native_uu_unreadable" : "native_uu_failed";
    } finally {
      uu.checked = uuSaved;
      uuBusy = false;
      update();
    }
  }

  uu.addEventListener("change", () => {
    if (!uu.disabled) void syncUU(uu.checked);
  });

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
    if (opening && !uuBusy) void syncUU(null);
    if (opening && !busy) void sync(null);
    update();
  }

  return { render };
}
