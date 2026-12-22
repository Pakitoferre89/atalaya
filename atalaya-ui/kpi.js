function render(D, h) {
  const webs = D.h_web || [], hosts = D.h_host || [], docker = D.h_doc || [], gw = D.h_gw || [];
  const dockerOk = docker.filter(c => c.l.estado === 'running' && c.l.salud !== 'unhealthy').length;
  const count = list => list.filter(s => s.v === 1).length;
  const parts = [['Webs', count(webs), webs.length], ['Equipos', count(hosts), hosts.length],
    ['Contenedores', dockerOk, docker.length], ['Salidas WAN', count(gw), gw.length]];
  const ok = parts.reduce((a, p) => a + p[1], 0), total = parts.reduce((a, p) => a + p[2], 0);
  const health = total ? Math.floor(ok * 100 / total) : NaN;
  const tone = !total ? 'idle' : health === 100 ? 'good' : health >= 90 ? 'warn' : 'bad';
  const color = {good: '#2fd08a', warn: '#f5a524', bad: '#f0555d', idle: '#53628a'}[tone];
  const signed = (x, d) => (x > 0 ? '+' : x < 0 ? '−' : '±') + h.num(Math.abs(x), d);

  const up = h.value(D, 'up'), prev = h.value(D, 'prev'), cve = h.value(D, 'cve'), cve7 = h.value(D, 'cve7');
  const ip = h.first(D, 'ip');
  const card = (cls, href, icon, title, body) =>
    `<a class="card kpi ${cls}" href="${href}"><header>${h.icon(icon)}<span>${title}</span></header>${body}</a>`;
  const ring = 2 * Math.PI * 42;

  return `<div class="at bento">
  <a class="card kpi salud" href="/d/infra-inicio?dtab=Detalle" data-salud="${total ? health : ''}"
     title="Comprobaciones en verde entre webs, equipos, contenedores y salidas WAN">
    <svg viewBox="0 0 100 100" class="ring"><circle cx="50" cy="50" r="42"/>
      <circle cx="50" cy="50" r="42" class="arc" style="stroke:${color}" stroke-dasharray="${(total ? health / 100 * ring : 0).toFixed(1)} ${ring.toFixed(1)}"/>
      <text x="50" y="55">${total ? health : '—'}</text><text x="50" y="70" class="unit">de 100</text></svg>
    <div class="side"><header><span>Salud global</span></header>
      <b>${ok} de ${total} comprobaciones</b>
      <ul>${parts.map(([name, a, b]) => `<li class="${a === b ? '' : 'bad'}"><span>${name}</span><em>${a}/${b}</em></li>`).join('')}</ul></div>
  </a>
  ${card('', '/d/infra-npm', 'pulse', 'Disponibilidad · 24 h',
    `<p><b>${h.num(up, 2)}</b><small>%</small></p>
     <span class="delta ${up < prev - 0.1 ? 'bad' : up < prev ? 'idle' : 'good'}">${Number.isFinite(prev) ? signed(up - prev, 2) + ' pts frente al día anterior' : 'sin día anterior'}</span>
     ${h.spark((h.first(D, 'upr') || {}).vs, '#2fd08a')}`)}
  ${card('', '/d/infra-servicios', 'server', 'Equipos y contenedores',
    `<p><b>${count(hosts)}</b><small>/ ${hosts.length} equipos</small></p>
     <span class="delta ${dockerOk === docker.length ? 'good' : 'warn'}">${dockerOk} de ${docker.length} contenedores sanos</span>
     <div class="pips">${hosts.map(s => `<i class="${s.v === 1 ? '' : 'bad'}"></i>`).join('')}</div>`)}
  ${card('', '/d/infra-npm', 'globe', 'Servicios web',
    `<p><b>${count(webs)}</b><small>/ ${webs.length} operativas</small></p>
     <span class="delta ${count(webs) === webs.length ? 'good' : 'bad'}">${count(webs) === webs.length ? 'Todos los trayectos responden' : 'Hay webs sin respuesta'}</span>
     <div class="pips">${webs.map(s => `<i class="${s.v === 1 ? '' : 'bad'}"></i>`).join('')}</div>`)}
  ${card('', '/d/infra-seguridad', 'shield', 'CVE críticos',
    `<p><b>${h.num(cve)}</b></p>
     <span class="delta ${cve > cve7 ? 'warn' : 'good'}">${Number.isFinite(cve7) ? signed(cve - cve7, 0) + ' en 7 días' : 'sin histórico de 7 días'}</span>
     ${h.spark((h.first(D, 'cvr') || {}).vs, '#f5a524')}`)}
  ${card('ip', '/d/infra-pve', 'link', 'IP pública y conectividad',
    `<p><b class="addr">${ip ? h.esc(ip.l.ip) : 'Sin configurar'}</b></p>
     <span class="delta idle">${ip ? 'Selecciona el texto para copiarla' : 'El colector aún no la publica'}</span>
     <div class="wans">${gw.map(g => `<span class="pill ${g.v === 1 ? 'good' : 'bad'}">${h.esc(g.l.nombre)} ${g.v === 1 ? 'activa' : 'caída'}</span>`).join('')}</div>`)}
  </div>`;
}
