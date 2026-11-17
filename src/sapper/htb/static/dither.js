/* Sapper HTB page: a small ordered-dither painter (Bayer 4x4) on plain canvas.
   Written for this page; no library. One colour per canvas, pixels are on or off. */
const Dither = (() => {
  'use strict';
  const hasWindow = typeof window !== 'undefined';
  const raf = hasWindow && window.requestAnimationFrame ? cb => window.requestAnimationFrame(cb) : () => 0;
  const B4 = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]].map(r => r.map(v => (v + 0.5) / 16));
  const hex = h => { const n = parseInt(String(h).slice(1), 16) || 0; return [n >> 16 & 255, n >> 8 & 255, n & 255]; };
  const reg = new Set();
  // Repaint an element's canvases whenever its own size changes (panels settle, the strip appears, a cell shrinks).
  const owners = new Map();
  const ro = typeof ResizeObserver !== 'undefined'
    ? new ResizeObserver(entries => { for (const e of entries) for (const h of owners.get(e.target) || []) h.paint(); })
    : null;
  const cfg = { cell: 2, motion: true };
  const clockNow = () => (typeof performance !== 'undefined' ? performance.now() : Date.now()) / 1000;

  // CSS px per dither cell, snapped to whole device pixels so cells stay square and crisp.
  const cellPx = mult => {
    const dpr = (hasWindow && window.devicePixelRatio) || 1;
    return Math.max(1, Math.round(cfg.cell * (mult || 1) * dpr)) / dpr;
  };

  function paint(cv, o, t) {
    const host = cv.parentElement; if (!host) return;
    const W = o.size ? o.size.width : host.clientWidth, H = o.size ? o.size.height : host.clientHeight;
    if (!W || !H) return;
    const cell = cellPx(o.cell), w = Math.max(1, Math.ceil(W / cell)), h = Math.max(1, Math.ceil(H / cell));
    if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; }
    cv.style.width = (w * cell) + 'px'; cv.style.height = (h * cell) + 'px';
    const g = cv.getContext('2d'); if (!g) return;
    const im = g.createImageData(w, h), d = im.data, [R, G, B] = hex(o.color), f = o.fn;
    for (let y = 0; y < h; y++) {
      const row = B4[y & 3];
      for (let x = 0; x < w; x++) {
        if (!(f(x / w, y / h, x, y, w, h, t) > row[x & 3])) continue;
        const i = (y * w + x) * 4; d[i] = R; d[i + 1] = G; d[i + 2] = B; d[i + 3] = 255;
      }
    }
    g.putImageData(im, 0, 0);
  }

  /* mount(el, {color, fn(u,v,x,y,w,h,t) -> density, cell?, bloom?, animate?, fps?})
     el must be positioned and should hide overflow. Returns a handle: set(patch), paint(), destroy(). */
  function mount(el, o) {
    const mk = cls => { const c = document.createElement('canvas'); c.className = cls; el.prepend(c); return c; };
    const h = { el, o: Object.assign({ cell: 1, fps: 12 }, o), last: 0, cvs: [] };
    if (h.o.bloom) h.cvs.push(mk('d bloom'));
    h.cvs.push(mk('d'));
    h.paint = t => { const tt = t == null ? clockNow() : t; for (const c of h.cvs) paint(c, h.o, tt); h.last = tt; };
    h.set = patch => { Object.assign(h.o, patch); h.paint(); return h; };
    h.destroy = () => {
      reg.delete(h); h.cvs.forEach(c => c.remove());
      const set = owners.get(el);
      if (set) { set.delete(h); if (!set.size) { owners.delete(el); if (ro) ro.unobserve(el); } }
    };
    reg.add(h);
    if (ro) { if (!owners.has(el)) { owners.set(el, new Set()); ro.observe(el); } owners.get(el).add(h); }
    h.paint();
    return h;
  }

  function repaintAll() { for (const h of reg) { if (!h.el.isConnected) { reg.delete(h); continue; } h.paint(); } }

  function tick(ms) {
    raf(tick);
    if (!cfg.motion || (typeof document !== 'undefined' && document.hidden)) return;
    const t = ms / 1000;
    for (const h of reg) {
      if (!h.o.animate) continue;
      if (!h.el.isConnected) { reg.delete(h); continue; }
      if (t - h.last >= 1 / h.o.fps) h.paint(t);
    }
  }
  raf(tick);

  if (hasWindow && window.addEventListener) {
    let rz;
    window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(repaintAll, 120); });
  }

  // Shapes
  const fall = (u, p) => Math.pow(Math.max(0, 1 - u), p);
  /* A filled area chart. vals: numbers, max: value at full height. Solid top line, fill denser toward the floor. */
  const area = (vals, max) => {
    const n = vals.length, m = max || Math.max(1, ...vals);
    return (u, v, x, y, w, h) => {
      if (!n) return 0;
      const p = u * (n - 1), i = Math.floor(p), a = (vals[i] || 0) / m, b = (vals[Math.min(i + 1, n - 1)] || 0) / m;
      const val = Math.min(1, a + (b - a) * (p - i)), top = 1 - val * 0.94;
      if (val <= 0.001) return y === h - 1 && (x & 3) === 0 ? 2 : 0;
      if (v < top) return 0;
      if (v - top < 1.01 / h) return 2;
      return 0.2 + 0.78 * (v - top) / (1 - top + 1e-6);
    };
  };

  const stats = () => ({ handles: reg.size, observed: owners.size });   // for leak checks
  return { mount, paint, repaintAll, area, fall, stats, config(p) { Object.assign(cfg, p); repaintAll(); }, cfg };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = Dither;
