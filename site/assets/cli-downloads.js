const cliCopy = document.querySelector("[data-cli-copy]");

if (cliCopy) {
  const command = document.getElementById(cliCopy.getAttribute("aria-controls"));
  const result = document.getElementById(cliCopy.getAttribute("aria-describedby"));

  cliCopy.hidden = false;
  cliCopy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(command.textContent.trim());
      result.textContent = result.dataset.copied;
    } catch {
      const range = document.createRange();
      range.selectNodeContents(command);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      result.textContent = result.dataset.copyFailed;
    }
  });
}
