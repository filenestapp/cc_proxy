// A row of radio buttons drawn as a segmented control. Arrow keys move and select,
// as in a native radio group; only the selected option is in the tab order.
export function createSegmented(group, onSelect) {
  const choices = [...group.querySelectorAll("button[data-value]")];

  group.addEventListener("click", (event) => {
    const choice = event.target.closest("button[data-value]");
    if (choice) onSelect(choice.dataset.value);
  });

  group.addEventListener("keydown", (event) => {
    const keys = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
    if (!(event.key in keys)) return;
    event.preventDefault();
    const index = choices.indexOf(document.activeElement);
    const next = choices[(Math.max(index, 0) + keys[event.key] + choices.length) % choices.length];
    next.focus();
    onSelect(next.dataset.value);
  });

  return {
    update(value) {
      const selected = choices.find((choice) => choice.dataset.value === value) ?? choices[0];
      for (const choice of choices) {
        const checked = choice === selected;
        choice.setAttribute("aria-checked", String(checked));
        choice.tabIndex = checked ? 0 : -1;
      }
    },
  };
}
