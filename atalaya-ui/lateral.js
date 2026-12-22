function render(D, h) {
  const todo = [...(D.todo || [])].sort((a, b) => b.v - a.v);
  const cpu = h.first(D, 'cpur') || {}, mem = h.first(D, 'memr') || {};
  const flow = h.first(D, 'inr') || {};
  const last = v => (v.vs || [])[(v.vs || []).length - 1];
  const events = h.events(D).filter(e => e.tipo !== 'codigo').slice(0, 2);
  const tile = (label, value, series, color) =>
    `<div class="tile"><span>${label}</span><b>${value}</b>${h.spark(series.vs, color, 0)}</div>`;
  return `<div class="at column">
    <section class="card"><header>${h.icon('pulse')}<span>Rendimiento del nodo</span></header>
      <div class="pair">${tile('CPU', h.num(last(cpu), 0) + ' %', cpu, '#4c8dff')}${tile('RAM', h.num(last(mem), 0) + ' %', mem, '#9b8cff')}</div></section>
    <section class="card"><header>${h.icon('globe')}<span>${(D.nodo || []).length ? 'Tráfico del nodo' : 'Tráfico por el cortafuegos'}</span><small>últimas 24 h</small></header>
      ${tile('', h.rate(h.value(D, 'net')), flow, '#2fd0c4')}</section>
    <section class="card grow"><header>${h.icon('alert')}<span>Qué atender</span>${todo.length ? `<em class="count">${todo.length}</em>` : ''}</header>
      ${todo.length ? `<ul class="list">${todo.slice(0, 2).map(t => `<li class="${t.v === 2 ? 'bad' : 'warn'}"><i></i><div><b>${h.esc(t.l.que)}</b><span>${h.esc(t.l.donde)}${t.l.detalle ? ' · ' + h.esc(t.l.detalle) : ''}</span></div></li>`).join('')}</ul>
        ${todo.length > 2 ? `<a class="more" href="/d/infra-inicio?dtab=Detalle">y ${todo.length - 2} más</a>` : ''}`
      : (cpu.vs || []).length ? `<div class="calm">${h.icon('check')}<b>Nada que atender</b><span>Sin avisos operativos.</span></div>`
      : h.empty('Sin datos', 'El colector no contesta.')}</section>
    <section class="card agents"><header>${h.icon('spark')}<span>Agentes IA</span></header>
      ${events.length ? `<ul class="list">${events.map(e => { const x = h.event(e); return `<li class="${x.tone}"><i></i><div><b>${h.esc(x.title)}</b><span>${h.esc(x.text)} · ${h.ago(Date.now() / 1000 - e.hora)}</span></div></li>`; }).join('')}</ul>`
      : '<p class="muted">Sin actividad registrada.</p>'}</section>
  </div>`;
}
