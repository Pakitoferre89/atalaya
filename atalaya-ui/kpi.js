function render(D, h) {
  const webs = D.h_web || [], hosts = D.h_host || [], docker = D.h_doc || [], gw = D.h_gw || [];
  const count = list => list.filter(s => s.v === 1).length;
  const {parts, ok, total, health, tone, sanos: dockerOk} = h.salud(D);
  const color = {good: '#2fd08a', warn: '#f5a524', bad: '#f0555d', idle: '#53628a'}[tone];
  const signed = (x, d) => (x > 0 ? '+' : x < 0 ? '−' : '±') + h.num(Math.abs(x), d);

  const up = h.value(D, 'up'), prev = h.value(D, 'prev'), cve = h.value(D, 'cve'), cve7 = h.value(D, 'cve7');
  const ip = h.first(D, 'ip');
  const card = (cls, href, icon, title, body) =>
    `<a class="card kpi ${cls}" href="${href}"><header>${h.icon(icon)}<span>${title}</span></header>${body}</a>`;
  const ring = 2 * Math.PI * 42;
  // Sin datos no es lo mismo que bien: cada nota sale en gris hasta que llega algo.
  const note = (known, tone, text, none) => `<span class="delta ${known ? tone : 'idle'}">${known ? text : none}</span>`;

  return `<div class="at bento${CASA.npm ? '' : ' sin-webs'}">
  <a class="card kpi salud" href="/d/infra-inicio?dtab=Detalle" data-salud="${total ? health : ''}"
     title="Comprobaciones en verde entre ${CASA.npm ? 'webs, ' : ''}equipos, contenedores y salidas WAN">
    <svg viewBox="0 0 100 100" class="ring"><circle cx="50" cy="50" r="42"/>
      <circle cx="50" cy="50" r="42" class="arc" style="stroke:${color}" stroke-dasharray="${(total ? health / 100 * ring : 0).toFixed(1)} ${ring.toFixed(1)}"/>
      <text x="50" y="55">${total ? health : '—'}</text><text x="50" y="70" class="unit">de 100</text></svg>
    <div class="side"><header><span>Salud global</span></header>
      <b>${ok} de ${total} comprobaciones</b>
      <ul>${parts.map(([name, a, b]) => `<li class="${a === b ? '' : 'bad'}"><span>${name}</span><em>${a}/${b}</em></li>`).join('')}</ul></div>
  </a>
  ${!CASA.npm ? '' : card('', '/d/infra-npm', 'pulse', 'Disponibilidad · 24 h',
    `<p><b>${h.num(up, 2)}</b><small>%</small></p>
     ${note(Number.isFinite(up), up < prev - 0.1 ? 'bad' : up < prev ? 'idle' : 'good',
    Number.isFinite(prev) ? signed(up - prev, 2) + ' pts frente al día anterior' : 'sin día anterior', 'Sin datos de webs')}
     ${h.spark((h.first(D, 'upr') || {}).vs, '#2fd08a')}`)}
  ${card('', '/d/infra-servicios', 'server', 'Equipos y contenedores',
    `<p><b>${count(hosts)}</b><small>/ ${hosts.length} equipos</small></p>
     ${note(docker.length, dockerOk === docker.length ? 'good' : 'warn', `${dockerOk} de ${docker.length} contenedores sanos`, 'Sin datos de contenedores')}
     <div class="pips">${hosts.map(s => `<i class="${s.v === 1 ? '' : 'bad'}"></i>`).join('')}</div>`)}
  ${!CASA.npm ? '' : card('', '/d/infra-npm', 'globe', 'Servicios web',
    `<p><b>${count(webs)}</b><small>/ ${webs.length} operativas</small></p>
     ${count(webs) === webs.length ? note(webs.length, 'good', 'Todos los trayectos responden', 'Sin datos de webs') : note(true, 'bad', 'Hay webs sin respuesta')}
     <div class="pips">${webs.map(s => `<i class="${s.v === 1 ? '' : 'bad'}"></i>`).join('')}</div>`)}
  ${card('', '/d/infra-seguridad', 'shield', 'CVE críticos',
    `<p><b>${h.num(cve)}</b></p>
     ${note(Number.isFinite(cve), cve > cve7 ? 'warn' : 'good',
    Number.isFinite(cve7) ? signed(cve - cve7, 0) + ' en 7 días' : 'sin histórico de 7 días', 'Sin datos del análisis')}
     ${h.spark((h.first(D, 'cvr') || {}).vs, '#f5a524')}`)}
  ${card('ip', '/d/infra-pve', 'link', 'IP pública y conectividad',
    `<p><b class="addr">${ip ? h.esc(ip.l.ip) : 'Sin configurar'}</b></p>
     <span class="delta idle">${ip ? 'Selecciona el texto para copiarla' : 'El colector aún no la publica'}</span>
     <div class="wans">${gw.map(g => `<span class="pill ${g.v === 1 ? 'good' : 'bad'}">${h.esc(g.l.nombre)} ${h.salida(g)}</span>`).join('')}</div>`)}
  </div>`;
}
