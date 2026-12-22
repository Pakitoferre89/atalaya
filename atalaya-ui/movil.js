// Vista de móvil: todo en una columna, con desplazamiento normal.
function render(D, h) {
  const todo = [...(D.todo || [])].sort((a, b) => b.v - a.v), hosts = D.ficha || [];
  const state = h.estado(todo, hosts), salud = h.salud(D);
  const by = (ref, key) => new Map((D[ref] || []).map(s => [s.l[key], s.v]));
  const cpu = by('pcpu', 'nombre'), mem = by('pmem', 'nombre');
  const up24 = by('up24', 'web'), lat = by('lat', 'web');
  const last = ref => { const v = (h.first(D, ref) || {}).vs || []; return v[v.length - 1]; };
  const pct = (x, d = 0) => Number.isFinite(x) ? h.num(x, d) + ' %' : '—';
  const up = list => list.filter(s => s.v === 1).length;
  const tile = (href, label, value, tone = '') =>
    `<a class="card dato ${tone}" href="${href}"><span>${label}</span><b>${value}</b></a>`;
  const block = (icon, title, href, body) => `<section class="card"><header>${h.icon(icon)}<span>${title}</span>
    <a href="${href}">Ver ›</a></header>${body}</section>`;
  const row = (href, tone, name, detail) => `<li class="${tone}"><a href="${h.esc(href)}"><i></i>
    <div><b>${h.esc(name)}</b><span>${h.esc(detail)}</span></div></a></li>`;
  const tones = {'En línea': 'good', 'Retraso': 'warn', 'Con retraso': 'warn', 'Sin señal': 'bad'};
  const events = h.events(D).filter(e => e.tipo !== 'codigo').slice(0, 3);
  const webs = D.h_web || [], pings = D.h_host || [], ip = h.first(D, 'ip');
  const head = `<${state.n ? `a href="${h.esc(state.url)}"` : 'div'} class="card aviso ${state.tone}">
    ${h.logo()}<div><b>${state.text}${state.n ? ' ›' : ''}</b><span>Actualizado ${new Date().toLocaleTimeString('es-ES')}</span></div></${state.n ? 'a' : 'div'}>`;

  return `<div class="at movil">${head}
  <div class="datos">
    ${tile('/d/infra-inicio?dtab=Detalle', 'Salud global', Number.isFinite(salud.health) ? salud.health + ' / 100' : '—', salud.tone)}
    ${tile('/d/infra-npm', 'Disponibilidad 24 h', pct(h.value(D, 'up'), 2))}
    ${tile('/d/infra-servicios', 'Equipos', pings.length ? `${up(pings)} / ${pings.length}` : '—', up(pings) < pings.length ? 'bad' : '')}
    ${tile('/d/infra-npm', 'Webs', webs.length ? `${up(webs)} / ${webs.length}` : '—', up(webs) < webs.length ? 'bad' : '')}
    ${tile('/d/infra-seguridad', 'CVE críticos', h.num(h.value(D, 'cve')))}
    ${tile('/d/infra-pve', 'IP pública', ip ? h.esc(ip.l.ip) : '—')}
  </div>
  ${todo.length ? block('alert', 'Qué atender', '/d/infra-inicio?dtab=Detalle', `<ul>${todo.map(t =>
    row(h.destino(t, hosts), t.v === 2 ? 'bad' : 'warn', t.l.que, [t.l.donde, t.l.detalle].filter(Boolean).join(' · '))).join('')}</ul>`) : ''}
  ${block('server', 'Equipos', '/d/infra-servicios', `<ul>${[...hosts].sort((a, b) =>
    (a.l.estado === 'En línea') - (b.l.estado === 'En línea') || String(a.l.maquina).localeCompare(String(b.l.maquina), 'es')).map(s => {
      const name = s.l.maquina;
      const use = mem.has(name) ? ` · CPU ${pct(cpu.get(name))} · RAM ${pct(mem.get(name))}` : '';
      return row('/d/infra-servicios?var-equipo=' + encodeURIComponent(s.l.equipo), tones[s.l.estado] || 'info', name, s.l.estado + use);
    }).join('')}</ul>`)}
  ${block('globe', 'Webs', '/d/infra-npm', `<ul>${[...webs].sort((a, b) => a.v - b.v).map(s => row('/d/infra-npm', s.v === 1 ? 'good' : 'bad', s.l.web,
    `${s.v === 1 ? 'Responde' : 'Sin respuesta'} · ${pct(up24.get(s.l.web), 2)} en 24 h${Number.isFinite(lat.get(s.l.web)) ? ' · ' + h.num(lat.get(s.l.web) * 1000) + ' ms' : ''}`)).join('')}</ul>`)}
  ${block('pulse', 'Proxmox y red', '/d/infra-pve', `<div class="datos tres">
    <div class="dato"><span>CPU</span><b>${pct(last('cpur'))}</b></div>
    <div class="dato"><span>RAM</span><b>${pct(last('memr'))}</b></div>
    <div class="dato"><span>Tráfico</span><b>${h.rate(h.value(D, 'net'))}</b></div></div>`)}
  ${block('shield', 'Seguridad', '/d/infra-seguridad', `<div class="datos tres">
    <div class="dato"><span>Críticos</span><b>${h.num(h.value(D, 'cve'))}</b></div>
    <div class="dato"><span>Altos</span><b>${h.num(h.value(D, 'altos'))}</b></div>
    <a class="dato" href="/d/infra-cloudflare"><span>Bloqueos 24 h</span><b>${h.num(h.value(D, 'cf'))}</b></a></div>`)}
  ${block('spark', 'Agentes IA', '/d/infra-agentes', `<p>${h.value(D, 'esperan') > 0 ? `<b class="espera">Te esperan: ${h.num(h.value(D, 'esperan'))}</b>` : 'Nada pendiente de ti'}</p>
    <ul>${events.map(e => { const x = h.event(e); return row('/d/infra-agentes', x.tone, x.title, `${x.text} · ${h.ago(Date.now() / 1000 - e.hora)}`); }).join('')}</ul>`)}
  <a class="escritorio" href="/d/infra-inicio?escritorio=1" target="_self">Ver versión de escritorio</a>
  </div>`;
}
