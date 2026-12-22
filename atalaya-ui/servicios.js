function render(D, h) {
  const hist = D.hist || [];
  if (!hist.length) return `<div class="at"><div class="card fill">${h.empty('Sin webs vigiladas', 'Publica una web en el proxy para verla aquí.')}</div></div>`;
  const by = ref => new Map((D[ref] || []).map(s => [s.l.web, s.v]));
  const lat = by('lat'), up24 = by('up24'), cert = by('cert');
  const rows = hist.map(s => {
    const size = Math.max(1, Math.ceil(s.vs.length / 90)), segments = [];
    for (let i = 0; i < s.vs.length; i += size) segments.push(Math.min(...s.vs.slice(i, i + size)));
    let lastDown = -1;
    s.vs.forEach((v, i) => { if (v < 1) lastDown = i; });
    const now = s.vs[s.vs.length - 1];
    return {web: s.l.web, segments, now,
      down: lastDown < 0 ? null : now < 1 ? 'Caída ahora' : 'Última caída ' + h.ago((s.ts[s.ts.length - 1] - s.ts[lastDown]) / 1000)};
  }).sort((a, b) => (a.now - b.now) || String(a.web).localeCompare(String(b.web)));
  return `<div class="at"><div class="card fill services">
    <header>${h.icon('globe')}<span>Disponibilidad de servicios</span><small>últimas 24 h</small></header>
    ${rows.map(r => `<a class="row" href="/d/infra-npm">
      <span class="name ${r.now < 1 ? 'bad' : 'good'}"><i></i><b>${h.esc(r.web)}</b></span>
      <span class="segs">${r.segments.map(v => `<i class="seg ${v < 1 ? 'bad' : ''}"></i>`).join('')}</span>
      <span class="num">${Number.isFinite(lat.get(r.web)) ? h.num(lat.get(r.web) * 1000) + ' ms' : '—'}</span>
      <span class="num strong">${h.num(up24.get(r.web), 2)} %</span>
      <span class="num">${Number.isFinite(cert.get(r.web)) ? 'TLS ' + h.num(cert.get(r.web)) + ' d' : 'TLS —'}</span>
      <span class="last ${r.down ? 'warn' : ''}">${r.down || 'Sin caídas'}</span></a>`).join('')}
  </div></div>`;
}
