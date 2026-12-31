/* Spectral NetGuard — 5-Step Guided Walkthrough Spotlight Overlay */

(function (global) {
  "use strict";

  const STEPS = [
    {
      view: "overview",
      selector: "#view-overview",
      title: "Overview",
      body: "Live CCN/DSP telemetry, flagged threats, active countermeasures, and engine posture at a glance — every metric is driven by real traffic.",
    },
    {
      view: "overview",
      selector: "#ovThreatsCard",
      title: "Active Threats & 1-Click Containment",
      body: "Drop confirmed C2 beacons or Shape volumetric SYN floods with one click. Click any threat row to jump directly into its spectrum analysis.",
    },
    {
      view: "overview",
      selector: "#ovLogCard",
      title: "Active Defense Log",
      body: "Chronological record of every DROP, SHAPE, UNBLOCK, AUTO, DRY_RUN, and ALERT action with packet-interception counts and inline Rollback.",
    },
    {
      view: "lab",
      selector: ".charts-row",
      title: "DSP Filter Lab",
      body: "Full-width Time-Domain Waveform, Frequency Spectrum with harmonic comb pins, Butterworth passband preview, STFT waterfall, and ACF | Cepstrum.",
    },
    {
      view: "containment",
      selector: "#rulesCard",
      title: "Active Containment & Rollback",
      body: "Manage Monitor / Semi-Auto / Armed Auto modes, TTL auto-expiry, protected allowlist guardrails, and instant rollback or Release All.",
    },
  ];

  function init({ switchView }) {
    const overlay = document.getElementById("tourOverlay");
    const spot = document.getElementById("tourSpot");
    const card = document.getElementById("tourCard");
    const stepEl = document.getElementById("tourStep");
    const titleEl = document.getElementById("tourTitle");
    const bodyEl = document.getElementById("tourBody");
    const skipBtn = document.getElementById("tourSkip");
    const backBtn = document.getElementById("tourBack");
    const nextBtn = document.getElementById("tourNext");
    const triggerBtn = document.getElementById("walkthroughBtn");

    if (!overlay || !spot || !card) {
      return { start: () => {} };
    }

    let idx = 0;
    let active = false;

    function positionSpotlight() {
      if (!active) return;
      const step = STEPS[idx];
      const target = document.querySelector(step.selector);
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      if (!target) return;

      const r = target.getBoundingClientRect();
      const pad = 6;
      const sx = Math.max(4, r.left - pad);
      const sy = Math.max(4, r.top - pad);
      const sw = Math.min(vw - sx - 4, r.width + pad * 2);
      const sh = Math.min(vh - sy - 4, r.height + pad * 2);

      spot.style.left = `${sx}px`;
      spot.style.top = `${sy}px`;
      spot.style.width = `${Math.max(40, sw)}px`;
      spot.style.height = `${Math.max(40, sh)}px`;

      const cw = Math.min(360, vw - 24);
      card.style.width = `${cw}px`;
      const ch = card.offsetHeight || 170;

      let left = sx;
      let top = sy + sh + 14;
      if (top + ch > vh - 12) {
        top = sy - ch - 14;
      }
      if (top < 12) {
        top = Math.max(12, Math.min(vh - ch - 12, sy + 18));
        left = Math.max(12, Math.min(vw - cw - 12, sx + (sw - cw) / 2));
      } else {
        left = Math.max(12, Math.min(vw - cw - 12, left));
      }
      card.style.left = `${left}px`;
      card.style.top = `${top}px`;
    }

    function showStep(nextIdx) {
      idx = Math.max(0, Math.min(STEPS.length - 1, nextIdx));
      const step = STEPS[idx];
      stepEl.textContent = `${idx + 1} / ${STEPS.length}`;
      titleEl.textContent = step.title;
      bodyEl.textContent = step.body;
      backBtn.disabled = idx === 0;
      nextBtn.textContent = idx === STEPS.length - 1 ? "Finish" : "Next";

      switchView(step.view);
      window.requestAnimationFrame(() => {
        window.requestAnimationFrame(() => {
          positionSpotlight();
          nextBtn.focus();
        });
      });
    }

    function close() {
      if (!active) return;
      active = false;
      overlay.classList.add("hidden");
      if (triggerBtn) triggerBtn.focus();
    }

    function start() {
      active = true;
      overlay.classList.remove("hidden");
      showStep(0);
    }

    skipBtn.addEventListener("click", close);
    backBtn.addEventListener("click", () => showStep(idx - 1));
    nextBtn.addEventListener("click", () => {
      if (idx >= STEPS.length - 1) close();
      else showStep(idx + 1);
    });

    window.addEventListener("resize", () => {
      if (active) window.requestAnimationFrame(positionSpotlight);
    });

    document.addEventListener("keydown", (e) => {
      if (!active) return;
      if (e.key === "Escape") {
        e.preventDefault();
        close();
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        if (idx < STEPS.length - 1) showStep(idx + 1);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        if (idx > 0) showStep(idx - 1);
      }
    });

    return { start, close };
  }

  global.SpectralTour = { init };
})(window);
