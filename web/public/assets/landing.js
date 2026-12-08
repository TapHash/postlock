// Hero background: a slowly shearing 2D lattice. The amber ring drifts through
// it and is joined to its closest lattice point, the kind of "closest vector"
// puzzle that lattice cryptography (ML-KEM) builds on. Purely decorative.
(() => {
  "use strict";
  const canvas = document.getElementById("lattice");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  const start = performance.now();
  let w = 0, h = 0, raf = 0, visible = true;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = canvas.clientWidth;
    h = canvas.clientHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function draw(now) {
    const t = (now - start) / 1000;
    ctx.clearRect(0, 0, w, h);
    const narrow = w < 760;
    const s = Math.max(30, Math.min(54, w / 26));
    const shear = 0.34 + Math.sin(t * 0.05) * 0.07;
    const rot = -0.2 + Math.sin(t * 0.031) * 0.05;
    const b1x = s * Math.cos(rot), b1y = s * Math.sin(rot);
    const b2x = s * (-Math.sin(rot) + shear * Math.cos(rot));
    const b2y = s * (Math.cos(rot) + shear * Math.sin(rot));
    const ox = w * 0.7, oy = h * 0.5;
    const range = Math.ceil(Math.hypot(w, h) / (s * 0.8)) + 2;

    const tx = w * (narrow ? 0.7 : 0.81) + Math.cos(t * 0.11) * w * 0.075;
    const ty = h * 0.5 + Math.sin(t * 0.073) * h * 0.24;
    let bx = 0, by = 0, best = Infinity;

    // Faint basis lines make the structure readable as a lattice.
    const grad = ctx.createLinearGradient(0, 0, w, 0);
    grad.addColorStop(0, "rgba(255,255,255,0)");
    grad.addColorStop(0.45, "rgba(255,255,255," + (narrow ? 0.05 : 0.07) + ")");
    grad.addColorStop(1, "rgba(255,255,255," + (narrow ? 0.08 : 0.13) + ")");
    ctx.strokeStyle = grad;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let k = -range; k <= range; k++) {
      ctx.moveTo(ox - range * b1x + k * b2x, oy - range * b1y + k * b2y);
      ctx.lineTo(ox + range * b1x + k * b2x, oy + range * b1y + k * b2y);
      ctx.moveTo(ox + k * b1x - range * b2x, oy + k * b1y - range * b2y);
      ctx.lineTo(ox + k * b1x + range * b2x, oy + k * b1y + range * b2y);
    }
    ctx.stroke();

    ctx.fillStyle = "#ffffff";
    for (let i = -range; i <= range; i++) {
      for (let j = -range; j <= range; j++) {
        const x = ox + i * b1x + j * b2x;
        const y = oy + i * b1y + j * b2y;
        if (x < -8 || x > w + 8 || y < -8 || y > h + 8) continue;
        // Quieter behind the headline on the left.
        const fade = Math.min(1, Math.max(narrow ? 0.18 : 0.1, (x / w - 0.18) * 1.7));
        ctx.globalAlpha = (narrow ? 0.32 : 0.5) * fade;
        ctx.beginPath();
        ctx.arc(x, y, 2, 0, Math.PI * 2);
        ctx.fill();
        const d = (x - tx) ** 2 + (y - ty) ** 2;
        if (d < best) { best = d; bx = x; by = y; }
      }
    }

    ctx.globalAlpha = 1;
    if (narrow) {
      // On small screens the text covers the canvas; skip the marker.
      if (visible && !reduce.matches && !document.hidden) raf = requestAnimationFrame(draw);
      return;
    }
    ctx.strokeStyle = "#ffb020";
    ctx.lineWidth = 1.5;
    ctx.setLineDash([3, 4]);
    ctx.beginPath();
    ctx.moveTo(tx, ty);
    ctx.lineTo(bx, by);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.beginPath();
    ctx.arc(tx, ty, 10, 0, Math.PI * 2);
    ctx.stroke();
    ctx.fillStyle = "#ffb020";
    ctx.beginPath();
    ctx.arc(bx, by, 5, 0, Math.PI * 2);
    ctx.fill();
    ctx.globalAlpha = 1;

    if (visible && !reduce.matches && !document.hidden) raf = requestAnimationFrame(draw);
  }

  function restart() {
    cancelAnimationFrame(raf);
    raf = requestAnimationFrame(draw);
  }

  resize();
  restart();
  window.addEventListener("resize", () => { resize(); restart(); });
  document.addEventListener("visibilitychange", restart);
  reduce.addEventListener?.("change", restart);
  if ("IntersectionObserver" in window) {
    new IntersectionObserver((entries) => {
      visible = entries[0].isIntersecting;
      if (visible) restart();
    }).observe(canvas);
  }
})();
