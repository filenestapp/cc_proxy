const errors = {
  unavailable: "system_time_zone_unavailable",
  invalid_zone: "system_time_zone_invalid",
  apply_failed: "system_time_zone_failed",
  unconfirmed: "system_time_zone_unconfirmed",
  busy: "system_time_zone_busy",
};

export function createSystemTimeZoneControl({ invoke, translate }) {
  const field = document.getElementById("system-time-zone");
  const apply = document.getElementById("system-time-zone-apply");
  const status = document.getElementById("system-time-zone-status");
  const currentLabel = document.getElementById("system-time-zone-current");
  let current = "";
  let busy = false;
  let message = "";

  function render() {
    const label = [...field.options].find(({value}) => value === current)?.text || current;
    currentLabel.textContent = current
      ? translate("system_time_zone_current").replace("{zone}", label) : "";
    field.disabled = busy || !field.options.length;
    apply.disabled = field.disabled || !field.value || field.value === current;
    status.textContent = message ? translate(message) : "";
  }

  async function read(preferred) {
    const settings = await invoke("get_system_time_zone");
    current = settings.current;
    const choices = settings.choices.map(({id, label}) => new Option(label, id));
    if (!settings.choices.some(({id}) => id === current)) {
      choices.unshift(new Option(current, current));
      choices[0].disabled = true;
    }
    field.replaceChildren(...choices);
    field.value = settings.choices.some(({id}) => id === preferred) ? preferred : current;
  }

  function clear() {
    current = "";
    field.replaceChildren();
  }

  async function refresh() {
    if (busy) return;
    busy = true;
    message = "system_time_zone_loading";
    render();
    try {
      await read();
      message = "";
    } catch {
      clear();
      message = "system_time_zone_unavailable";
    } finally {
      busy = false;
      render();
    }
  }

  field.addEventListener("change", () => {
    message = "";
    render();
  });
  apply.addEventListener("click", async () => {
    if (apply.disabled) return;
    const id = field.value;
    busy = true;
    message = "system_time_zone_applying";
    render();
    try {
      current = await invoke("apply_system_time_zone", { id });
      field.value = current;
      message = "system_time_zone_applied";
    } catch (error) {
      message = errors[error] || "system_time_zone_failed";
      try { await read(id); } catch { clear(); }
    } finally {
      busy = false;
      render();
    }
  });

  return { refresh, render };
}
