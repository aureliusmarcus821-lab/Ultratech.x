'use strict';
// Retro theme: blue and yellow, ASCII spiral gallery, magnetic buttons, curved sidebar, hover feedback.
(() => {
  const css = `
:root{--bg:#0a1a52;--card:#12277a;--field:#08143f;--text:#fff6d5;--muted:#b9c6ff;--line:#ffd23f;--acc:#ffd23f;--accT:#ffd23f;--btn:#ffd23f;--btnT:#0a1a52}
:root.light{--bg:#fff6d5;--card:#fffdf2;--field:#fff;--text:#0a1a52;--muted:#3c4a8c;--line:#1d3fbf;--acc:#1d3fbf;--accT:#1d3fbf;--btn:#1d3fbf;--btnT:#ffe680}
html{background:var(--bg)}body{background:transparent;font-family:ui-monospace,monospace}
h1,h2,h3,.brand,.stat b{font-family:ui-monospace,monospace!important}h1{text-shadow:3px 3px 0 rgba(255,210,63,.35)}
#spiral{position:fixed;inset:0;width:100%;height:100%;z-index:-1;pointer-events:none}
.card,.item{border:2px solid var(--line);border-radius:8px;box-shadow:5px 5px 0 rgba(0,0,0,.35);transition:transform .18s,box-shadow .18s}
.grid .card:hover,.grid .card:active{transform:translate(-3px,-3px) rotate(-1deg);box-shadow:9px 9px 0 var(--acc)}
.stack>.card:hover,.item:hover{box-shadow:7px 7px 0 var(--acc)}
.side{background:var(--card);border:0;border-right:3px solid var(--line);border-radius:0 56px 56px 0;margin:8px 8px 8px 0;padding:26px 16px}
.side button{border-radius:99px;border:2px solid transparent}
.side button:hover{border-color:var(--line);padding-left:24px}
.side button.on{background:var(--btn);color:var(--btnT)}
button{transition:translate .15s ease-out,transform .12s,box-shadow .15s,padding .15s;touch-action:manipulation}
button:hover{box-shadow:0 0 0 2px var(--bg),0 0 14px 2px var(--acc)}
button:active{transform:scale(.94)}
input,select,textarea{border:2px solid var(--line);border-radius:6px}
input:hover,select:hover,textarea:hover{box-shadow:0 0 10px var(--acc)}
input[name=otp],input[name=code]{display:block;width:276px;max-width:100%;min-height:56px;margin:0 auto;border:0;border-radius:0;font:24px ui-monospace,monospace;letter-spacing:calc(42px - 1ch);padding:0 0 0 calc(21px - .5ch);
 background:repeating-linear-gradient(90deg,transparent 0 3px,var(--card) 3px 39px,transparent 39px 42px) left/252px 100% no-repeat;filter:drop-shadow(0 0 5px var(--acc))}
@media(max-width:800px){.side{width:100%;margin:0;border-right:0;border-bottom:3px solid var(--line);border-radius:0 0 40px 40px}}
`;
  document.head.appendChild(Object.assign(document.createElement('style'), { textContent: css }));

  // ---------- ASCII spiral gallery ----------
  const cv = Object.assign(document.createElement('canvas'), { id: 'spiral' });
  cv.setAttribute('aria-hidden', 'true');
  document.body.prepend(cv);
  const g = cv.getContext('2d');
  const art = ['[^_^]', '<(o)>', '{ :: }', '|=#=|', '(*.*)', '/_\\', '[>_ ]', '~(~)~'];
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let w, h, last = 0;
  function size() {
    const d = Math.min(devicePixelRatio || 1, 2);
    w = innerWidth; h = innerHeight;
    cv.width = w * d; cv.height = h * d; g.setTransform(d, 0, 0, d, 0, 0);
    if (still) draw(0);
  }
  function draw(t) {
    g.clearRect(0, 0, w, h);
    const style = getComputedStyle(document.documentElement);
    g.fillStyle = style.getPropertyValue('--acc');
    g.textAlign = 'center';
    const reach = Math.hypot(w, h) / 2;
    for (let i = 0; i < 150; i++) {
      const p = (i / 150 + t / 30000) % 1; // 0 = centre, 1 = edge
      const a = p * Math.PI * 9 + t / 6000;
      const x = w / 2 + Math.cos(a) * p * reach, y = h / 2 + Math.sin(a) * p * reach;
      const tile = i % 10 === 0;
      g.globalAlpha = (tile ? 0.55 : 0.25) * Math.min(1, p * 4);
      g.font = `${Math.round((tile ? 12 : 8) + p * 12)}px monospace`;
      g.fillText(tile ? art[(i / 10) % art.length] : '.+*#'[i % 4], x, y);
    }
  }
  function loop(t) {
    if (t - last > 50) { last = t; draw(t); }
    requestAnimationFrame(loop);
  }
  addEventListener('resize', size);
  size();
  if (!still) requestAnimationFrame(loop);

  // ---------- magnetic buttons ----------
  let held = null;
  const release = () => { if (held) held.style.translate = ''; held = null; };
  const pull = (e) => {
    if (still) return;
    const b = e.target.closest('button');
    if (b !== held) release();
    if (!b) return;
    held = b;
    const r = b.getBoundingClientRect();
    const clamp = (n) => Math.max(-8, Math.min(8, n * 0.25));
    b.style.translate = `${clamp(e.clientX - r.left - r.width / 2)}px ${clamp(e.clientY - r.top - r.height / 2)}px`;
  };
  document.addEventListener('pointermove', pull);
  document.addEventListener('pointerdown', pull);
  for (const n of ['pointerup', 'pointercancel']) document.addEventListener(n, () => setTimeout(release, 150));
  document.documentElement.addEventListener('pointerleave', release);
})();
