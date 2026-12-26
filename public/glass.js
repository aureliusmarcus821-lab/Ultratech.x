'use strict';
// Glass theme: liquid background, glass panels and tabs, six-cell OTP box.
(() => {
  const css = `
:root{--glass:rgba(255,255,255,.07);--edge:rgba(255,255,255,.18)}
:root.light{--glass:rgba(255,255,255,.5);--edge:rgba(255,255,255,.85)}
html{background:var(--bg)}body{background:transparent}
#liquid{position:fixed;inset:0;z-index:-1;overflow:hidden;pointer-events:none}
#liquid div{position:absolute;inset:-12%;filter:url(#liq);opacity:.6;background:
 radial-gradient(circle at 18% 22%,#22d3ee 0 12%,transparent 34%),
 radial-gradient(circle at 82% 30%,#7c3aed 0 14%,transparent 38%),
 radial-gradient(circle at 40% 82%,#2563eb 0 14%,transparent 40%),
 radial-gradient(circle at 90% 90%,#db2777 0 8%,transparent 30%)}
.card,.side,.item,#toast{background:var(--glass);border:1px solid var(--edge);-webkit-backdrop-filter:blur(18px) saturate(160%);backdrop-filter:blur(18px) saturate(160%);box-shadow:0 8px 32px rgba(0,0,0,.28),inset 0 1px 0 var(--edge)}
.side{margin:10px;border-radius:22px}
.side button{border:1px solid transparent;border-radius:14px;transition:background .2s,transform .2s}
.side button:active{transform:scale(.96)}
.side button.on{background:linear-gradient(135deg,rgba(34,211,238,.28),rgba(124,58,237,.22));border-color:var(--edge);box-shadow:inset 0 1px 0 var(--edge),0 4px 18px rgba(34,211,238,.22)}
.card{border-radius:20px}
input,select,textarea{background:var(--glass);border-color:var(--edge)}
select option{background:var(--card)}
input[name=otp],input[name=code]{display:block;width:276px;max-width:100%;min-height:56px;margin:0 auto;border:0;border-radius:0;font:24px ui-monospace,monospace;letter-spacing:calc(42px - 1ch);padding:0 0 0 calc(21px - .5ch);
 background:repeating-linear-gradient(90deg,transparent 0 3px,var(--glass) 3px 39px,transparent 39px 42px) left/252px 100% no-repeat;filter:drop-shadow(0 0 6px rgba(34,211,238,.45))}
@media(max-width:800px){.side{width:calc(100% - 20px);border-bottom:1px solid var(--edge)}}
`;
  document.head.appendChild(Object.assign(document.createElement('style'), { textContent: css }));
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  document.body.insertAdjacentHTML('afterbegin', `<div id="liquid" aria-hidden="true"><div></div></div>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><filter id="liq" x="-20%" y="-20%" width="140%" height="140%">
<feTurbulence type="fractalNoise" baseFrequency="0.006 0.009" numOctaves="2" seed="4">${still ? '' : '<animate attributeName="baseFrequency" dur="18s" values="0.006 0.009;0.01 0.006;0.006 0.009" repeatCount="indefinite"/>'}</feTurbulence>
<feDisplacementMap in="SourceGraphic" scale="140" xChannelSelector="R" yChannelSelector="G"/></filter></svg>`);
})();
