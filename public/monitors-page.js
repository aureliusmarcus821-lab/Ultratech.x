'use strict';
// Monitors page. Loaded after the main script, so it can use NAV, VIEWS, A, FORMS, api and esc.
NAV.splice(1, 0, ['monitors', 'Monitors']);

VIEWS.monitors = async () => {
  const [{ monitors }, { incidents }] = await Promise.all([api('/api/monitors'), api('/api/incidents')]);
  const when = (s) => new Date(s * 1000).toLocaleString();
  const count = (s) => monitors.filter((m) => m.status === s).length;
  const stat = (n, l) => `<div class="card stat"><b>${n}</b><span class="muted">${l}</span></div>`;
  const label = { up: '<b class="good">UP</b>', down: '<b class="err">DOWN</b>', pending: '<b class="muted">CHECKING</b>' };
  return `<div class="row sp"><h1>Monitors</h1><button class="sm" data-act="nav" data-to="monitors">Refresh</button></div>
  <div class="grid">${stat(monitors.length, 'Monitors')}${stat(count('up'), 'Up')}${stat(count('down'), 'Down')}</div>
  <form class="card row" data-form="newMonitor"><input name="name" placeholder="Name" aria-label="Name" required style="flex:1 1 160px"><input name="url" type="url" placeholder="https://example.com" aria-label="URL" required style="flex:2 1 220px"><select name="intervalMin" aria-label="Check every" style="flex:1 1 130px"><option value="1">Every 1 min</option><option value="5" selected>Every 5 min</option><option value="15">Every 15 min</option><option value="30">Every 30 min</option></select><button class="pri">Add monitor</button></form>
  <div class="stack">${monitors.map((m) => `<div class="card row sp"><div><h3>${esc(m.name)}</h3><p class="k muted">${esc(m.url)}</p>
    <p class="small muted">${label[m.status] || esc(m.status)} · ${m.lastMs ?? '–'} ms · HTTP ${m.lastCode ?? '–'} · 24h uptime ${m.uptime24h ?? '–'}%</p></div>
    <button class="sm danger" data-act="delMonitor" data-id="${m.id}">Delete</button></div>`).join('') || '<p class="muted">No monitors yet. Add one above.</p>'}</div>
  <section class="card stack"><h2>Incidents</h2>${incidents.map((i) => `<div class="item"><p><b>${esc(i.name)}</b> <span class="${i.endedAt ? 'good' : 'err'}">${i.endedAt ? 'Resolved' : 'Ongoing'}</span></p>
    <p class="small muted">${esc(when(i.startedAt))}${i.endedAt ? ' to ' + esc(when(i.endedAt)) : ''} · ${esc(i.reason)}</p></div>`).join('') || '<p class="muted small">No incidents.</p>'}</section>`;
};

FORMS.newMonitor = async (f, v) => {
  await api('/api/monitors', 'POST', { name: v.name, url: v.url, intervalMin: Number(v.intervalMin) });
  toast('Monitor added. Tap Refresh in a few seconds.');
  render();
};
A.delMonitor = async (e) => {
  if (!confirm('Delete this monitor and its history?')) return;
  await api('/api/monitors/' + e.dataset.id, 'DELETE');
  render();
};

if (S.user) render();
