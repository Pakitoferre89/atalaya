// Topología con lo que dicen los datos: Internet, puerta de enlace, Proxmox y sus redes (por subred de la IP).
function render(D, h) {
  const ficha = D.ficha || [], pve = D.pve || [];
  if (!ficha.length) return `<div class="at"><div class="card fill">${h.empty('Sin fichas de equipos', 'El mapa se dibuja cuando los agentes informan.')}</div></div>`;
  const guests = pve.filter(s => /^(lxc|qemu)\//.test(s.l.recurso || ''));
  const gateway = guests.find(s => /opnsense|pfsense/i.test(s.l.nombre));
  const node = pve.find(s => (s.l.recurso || '').startsWith('node/'));
  const metric = (ref, name) => (D[ref] || []).find(s => s.l.nombre === name);
  const known = new Set(ficha.map(f => f.l.maquina));
  const ipOf = address => String(address || '').split(':')[0];
  const netOf = ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.split('.').slice(0, 3).join('.') + '.x' : 'Otras redes';
  const up = new Map((D.up || []).map(s => [s.l.web, s.v]));
  const webs = (D.web || []).map(s => ({name: s.l.web, ip: ipOf(s.l.destino), ok: up.get(s.l.web) !== 0}));
  const chip = w => `<em class="chip ${w.ok ? '' : 'bad'}" title="${h.esc(w.name)}">${h.icon('globe')}${h.esc(w.name.split('.')[0])}</em>`;
  const bar = (label, value) => !Number.isFinite(value) ? '' :
    `<span class="meter"><s>${label}</s><u><i class="${value > 90 ? 'bad' : value > 75 ? 'warn' : ''}" style="width:${Math.min(100, Math.max(2, value))}%"></i></u><s>${h.num(value)}%</s></span>`;

  const nets = new Map();
  const at = ip => { const key = netOf(ip); if (!nets.has(key)) nets.set(key, []); return nets.get(key); };
  for (const f of ficha) {
    const {equipo, maquina, ip, estado} = f.l;
    const cpu = metric('pcpu', maquina), mem = metric('pmem', maquina);
    const containers = (D.docker || []).filter(c => c.l.equipo === equipo);
    const sick = containers.filter(c => c.l.estado !== 'running' || c.l.salud === 'unhealthy').length;
    const mine = webs.filter(w => w.ip === ip);
    const tone = estado !== 'En línea' ? 'bad' : sick || mine.some(w => !w.ok) ? 'warn' : '';
    at(ip).push({ip, html: `<a class="host ${tone}" data-host="${h.esc(equipo)}" href="/d/infra-servicios?var-equipo=${h.esc(equipo)}">
      <header>${h.icon(containers.length ? 'box' : 'server')}<b title="${h.esc(maquina)}">${h.esc(maquina)}</b><i></i></header>
      <span class="meta"><span class="ip">.${h.esc(String(ip).split('.')[3] || ip)}${!containers.length ? '' : sick ? ` · <em title="${sick} de ${containers.length} contenedores con problemas">${containers.length - sick}/${containers.length} cont.</em>` : ` · ${containers.length} cont.`}</span>${mine.map(chip).join('')}</span>
      ${estado !== 'En línea' ? `<span class="warning">${h.esc(estado)}</span>` : bar('CPU', cpu ? cpu.v : NaN) + bar('RAM', mem ? mem.v : NaN)}</a>`});
  }
  const ips = new Set(ficha.map(f => f.l.ip));
  for (const ip of new Set(webs.filter(w => !ips.has(w.ip)).map(w => w.ip))) {
    at(ip).push({ip, html: `<a class="host ghost" href="/d/infra-npm">
      <header>${h.icon('globe')}<b>.${h.esc(ip.split('.')[3] || ip)}</b></header><span class="ip">${h.esc(ip)} · sin ficha</span>
      <span class="chips">${webs.filter(w => w.ip === ip).map(chip).join('')}</span></a>`});
  }
  const octets = ip => String(ip).split('.').reduce((a, b) => a * 256 + Number(b || 0), 0);
  const columns = [...nets].sort((a, b) => octets(a[0].replace('.x', '.0')) - octets(b[0].replace('.x', '.0')));
  const others = guests.filter(s => s !== gateway && !known.has(s.l.nombre));
  const todas = D.gw || [], router = todas.find(g => g.l.nombre === 'Router'), gws = todas.filter(g => g !== router);
  const online = gws.some(g => g.v === 1) || !gws.length, sola = h.sola(todas);
  // El cortafuegos si está en Proxmox; si no, el router que dice Proxmox, con su IP.
  const rows = Math.max(2, Math.min(3, Math.max(...columns.map(c => c[1].length))));

  return `<div class="at"><div class="card fill map">
    <div class="edge"><div class="up">
      <a class="core ${online ? '' : 'bad'}" href="/d/infra-pve">${h.icon('globe')}<b>Internet</b>
        <span>${gws.map(g => `${h.esc(g.l.nombre)} · ${h.salida(g)}`).join('<br>') || 'sin datos de WAN'}</span></a>
      <div class="wire ${online ? 'live' : 'cut'}"><s>${(D.nodo || []).length ? '' : h.rate(h.value(D, 'net'))}</s></div></div>
      <a class="core ${(gateway || router || {v: 1}).v !== 1 ? 'bad' : ''}" href="/d/infra-pve">${h.icon('shield')}<b>${h.esc(gateway ? gateway.l.nombre : sola ? 'Router' : 'Cortafuegos')}</b>
        <span>${!gateway && router ? h.esc(router.l.ip) : 'puerta de enlace'}</span></a>
    </div>
    <div class="wire short ${online ? 'live' : 'cut'}"></div>
    <section class="pve">
      <header><a href="/d/infra-pve">${h.icon('server')}<b>Proxmox ${h.esc(node ? node.l.recurso.split('/')[1] : '')}</b></a></header>
      <div class="nets">${columns.map(([name, list]) => `<div class="net" style="flex:${Math.ceil(list.length / rows)} 1 0;--cols:${Math.ceil(list.length / rows)};--rows:${Math.ceil(list.length / Math.ceil(list.length / rows))}">
        <h4>Red ${h.esc(name)}<small>${list.length}</small></h4>
        <div class="hosts">${list.sort((a, b) => octets(a.ip) - octets(b.ip)).map(c => c.html).join('')}</div></div>`).join('')}</div>
      ${others.length ? `<footer><span>Sin agente</span>${others.map(s => `<em class="chip ${s.v === 1 ? '' : 'off'}">${h.esc(s.l.nombre)}${s.v === 1 ? '' : ' · apagado'}</em>`).join('')}</footer>` : ''}
    </section>
  </div></div>`;
}
