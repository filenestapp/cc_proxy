(() => {
  const demo = document.querySelector(".hero-demo");
  if (!demo) return;

  const button = demo.querySelector(".demo-control");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let visible = true;
  let playing = false;

  function syncPlayback() {
    demo.toggleAttribute("data-running", playing && visible && !document.hidden);
  }

  function setPlaying(value) {
    playing = value;
    if (playing) demo.setAttribute("data-animated", "");
    button.setAttribute("aria-label", playing ? button.dataset.pause : button.dataset.play);
    button.toggleAttribute("data-playing", playing);
    syncPlayback();
  }

  function syncPreference() {
    if (reducedMotion.matches) demo.removeAttribute("data-animated");
    setPlaying(!reducedMotion.matches);
  }

  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      syncPlayback();
    });
    observer.observe(demo);
  }
  document.addEventListener("visibilitychange", syncPlayback);
  reducedMotion.addEventListener("change", syncPreference);
  button.addEventListener("click", () => setPlaying(!playing));
  syncPreference();
  button.hidden = false;
})();
