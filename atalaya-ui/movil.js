// Resumen › Ahora en el teléfono: cómo va todo, qué atender y lo demás en una línea cada cosa.
function render(D, h) {
  const hosts = D.ficha || [], webs = D.h_web || [], docker = D.h_doc || [], gw = D.h_gw || [];
  if (!hosts.length && !webs.length && !docker.length) return `<section class="card">${h.empty('Sin datos', 'El colector no contesta. Revisa el contenedor de monitorización.')}</section>`;
  const todo = [...(D.todo || [])].sort((a, b) => b.v - a.v), salud = h.salud(D), conexion = red(D);
  const by = (ref, key) => new Map((D[ref] || []).map(s => [s.l[key], s.v]));
  const up24 = by('up24', 'web'), lat = by('lat', 'web'), cert = by('cert', 'web'), hist = new Map((D.hist || []).map(s => [s.l.web, s]));
  const serie = ref => (h.first(D, ref) || {}).vs || [], ultimo = ref => serie(ref)[serie(ref).length - 1];
  const cve = h.value(D, 'cve'), cve7 = h.value(D, 'cve7'), up = h.value(D, 'up'), prev = h.value(D, 'prev'), esperan = h.value(D, 'esperan'), ip = h.first(D, 'ip');
  const fila = (href, icono, tono, titulo, detalle, derecha = flecha) => `<li class="${tono}" data-fila="">${ancla(href, '', cara(icono, tono, titulo, detalle, derecha))}</li>`;

  const frase = {good: 'Todo en orden', warn: 'Casi todo en orden', bad: 'Hay problemas', idle: 'Sin datos'}[salud.tone];
  const cortos = {Contenedores: 'Docker', 'Salidas WAN': 'Internet'}, destinos = {'Conexión': '/d/infra-pve?dtab=Red%20y%20disco', Webs: '/d/infra-npm', Equipos: '/d/infra-servicios', Contenedores: '/d/infra-servicios?dtab=Docker', 'Salidas WAN': '/d/infra-pve?dtab=Red%20y%20disco'};
  const heroe = `<section class="card salud" data-salud="${salud.total ? salud.health : ''}">${anillo(salud)}
    <div class="frase"><b>${frase}</b><span>${salud.ok} de ${salud.total} comprobaciones</span></div>
    <div class="cuatro">${salud.parts.map(([name, a, b]) => `<a class="${a === b ? '' : 'warn'}" href="${destinos[name]}"><b>${b ? `${a}/${b}` : '—'}</b><span>${cortos[name] || name}</span></a>`).join('')}</div></section>`;

  const dibujo = que => /inaccesible|responde/i.test(que) ? 'globo' : /informa|señal/i.test(que) ? 'senal' : /parche/i.test(que) ? 'baja' : 'aviso';
  const atender = `<section class="card" data-lista="Qué atender">${cabeza('Qué atender', '', todo.length > PRIMERAS ? VER_TODOS : '')}${todo.length ? `<ul class="filas">${todo.map(t =>
    fila(h.destino(t, hosts), dibujo(t.l.que), t.v === 2 ? 'bad' : 'warn', t.l.que, h.esc([t.l.donde, t.l.detalle].filter(Boolean).join(' · ')))).join('')}</ul>${todo.length > PRIMERAS ? VER_MAS : ''}`
    : `<p class="tranquilo">${ico('bien')}Nada que atender</p>`}</section>`;

  const caidas = webs.filter(s => s.v !== 1).length;
  const sitios = [...webs].sort((a, b) => a.v - b.v || String(a.l.web).localeCompare(String(b.l.web), 'es')).map(s => {
    const web = s.l.web, x = hist.get(web) || {vs: [], ts: []}, size = Math.max(1, Math.ceil(x.vs.length / 40)), trozos = [];
    for (let i = 0; i < x.vs.length; i += size) trozos.push(Math.min(...x.vs.slice(i, i + size)));
    const caida = x.vs.map((v, i) => v < 1 ? i : -1).filter(i => i >= 0).pop();
    const ultima = s.v !== 1 ? 'Caída ahora' : caida === undefined ? 'Sin caídas' : h.ago((x.ts[x.ts.length - 1] - x.ts[caida]) / 1000);
    return `<li data-fila=""><details data-k="web ${h.esc(web)}"><summary>${cara('globo', s.v === 1 ? '' : 'bad', web, s.v === 1 ? `Responde${Number.isFinite(lat.get(web)) ? ` en ${h.num(lat.get(web) * 1000)} ms` : ''}` : '<em class="bad">Sin respuesta</em>', `<b class="v">${porcentaje(up24.get(web), 2)}</b>`)}</summary>
      <div class="dentro">${trozos.length ? `<span class="segs">${trozos.map(v => `<i class="${v < 1 ? 'bad' : 'good'}"></i>`).join('')}</span>` : ''}
      <dl><dt>Certificado</dt><dd>${Number.isFinite(cert.get(web)) ? h.num(cert.get(web)) + ' días' : '—'}</dd><dt>Última caída</dt><dd>${ultima}</dd></dl>
      ${ancla('/d/infra-npm', 'abrir', 'Ver su tráfico')}</div></details></li>`;
  });
  const dia = serie('upr'), paso = Math.max(1, Math.ceil(dia.length / 40)), tramos = [];
  for (let i = 0; i < dia.length; i += paso) tramos.push(Math.min(...dia.slice(i, i + paso)));
  const cambio = up - prev;
  const paginas = !webs.length ? '' : `<section class="card" data-lista="Servicios web" data-primeras="${caidas}">${cabeza('Servicios web', '', VER_TODOS)}
    <p class="ultimo"><b>${porcentaje(up, 2)}</b><span>disponible en 24 h${Number.isFinite(cambio) && Math.abs(cambio) >= .005 ? ` · ${cambio > 0 ? '+' : '−'}${h.num(Math.abs(cambio), 2)} frente a ayer` : ''}</span></p>
    ${tramos.length > 1 ? `<span class="segs altas" role="img" aria-label="Disponibilidad de las últimas 24 horas">${tramos.map(v => `<i class="${v >= 99.99 ? 'good' : v >= 50 ? 'warn' : 'bad'}"></i>`).join('')}</span>` : ''}
    <ul class="filas">${sitios.join('')}</ul>${VER_MAS}</section>`;

  const uso = (label, ref, color) => `<div><span>${label}</span><b>${porcentaje(ultimo(ref))}</b>${curvita(serie(ref), color)}</div>`;
  const nodo = `<section class="card">${cabeza('Proxmox', '', `<a class="ver" href="/d/infra-pve">Ver nodo</a>`)}<div class="dos-curvas">${uso('CPU', 'cpur', TINTAS.info)}${uso('RAM', 'memr', TINTAS.good)}</div></section>`;

  const activas = gw.filter(g => g.v === 1).length, events = h.events(D);
  const plegado = (clave, icono, tono, titulo, detalle, dentro) => `<li><details data-k="${clave}"><summary>${cara(icono, tono, titulo, detalle)}</summary><div class="dentro">${dentro}</div></details></li>`;
  const lapso = Number.isFinite(cve) && Number.isFinite(cve7) && cve !== cve7 ? ` · ${Math.abs(cve - cve7)} ${cve < cve7 ? 'menos' : 'más'} en 7 días` : '';
  const demas = `<section class="card"><ul class="filas">
    ${fila('/d/infra-seguridad', 'escudo', '', 'Seguridad', Number.isFinite(cve) ? `${plural(cve, 'fallo crítico', 'fallos críticos')}${lapso}` : 'Sin datos')}
    ${OCULTAS.includes('infra-cloudflare') ? '' : fila('/d/infra-cloudflare', 'nube', '', ATAQUES, `${cifraCorta(h.value(D, 'cf'))} ${CASA.cloudflare ? 'bloqueos' : 'intentos'} en 24 h`)}
    ${fila('/d/infra-agentes', 'chispa', '', 'Agentes IA', esperan > 0 ? `<em class="warn">${plural(esperan, 'cosa espera', 'cosas esperan')} tu decisión</em>` : 'Nada pendiente de ti')}
    ${plegado('red', 'pulso', gw.length && activas < gw.length ? 'warn' : '', 'Conexión', [ip ? h.esc(ip.l.ip) : '', h.sola(gw) ? gw.filter(g => g.v !== 1).map(g => `${h.esc(g.l.nombre)} ${h.salida(g)}`).join(' · ') || 'Internet funciona'
      : gw.length ? `${activas} de ${plural(gw.length, 'salida activa', 'salidas activas')}` : h.rate(h.value(D, 'net'))].filter(Boolean).join(' · '),
      `${curvita(serie('inr'), TINTAS.info, {min: 0})}<dl><dt>IP pública</dt><dd class="copia">${ip ? h.esc(ip.l.ip) : 'Sin configurar'}</dd>${gw.map(g => `<dt>${h.esc(g.l.nombre)}</dt><dd>${punto(g.v === 1 ? 'good' : 'bad', h.sola(gw) ? h.salida(g) + (g.l.ip ? ' · ' + h.esc(g.l.ip) : '') : g.v === 1 ? 'Activa' : 'Caída')}</dd>`).join('')}${(D.nodo || []).length ? `<dt>Tráfico del nodo</dt><dd>${h.rate(h.value(D, 'net'))}</dd>` : ''}
      ${conexion.cortafuegos ? `<dt>Cortafuegos</dt><dd>${h.esc(conexion.cortafuegos.l.nombre)}${conexion.cortafuegos.v === 1 ? '' : ' · apagado'}</dd>` : ''}</dl>`)}
    ${events.length ? plegado('actividad', 'codigo', '', 'Actividad reciente', h.ago(Date.now() / 1000 - events[0].hora), `<ul class="lineas">${events.slice(0, 6).map(e => {
      const x = h.event(e);
      return `<li><b>${h.esc(x.title)}</b><span>${h.esc(x.text)} · ${h.ago(Date.now() / 1000 - e.hora)}</span></li>`;
    }).join('')}</ul>`) : ''}</ul></section>`;
  return heroe + atender + paginas + nodo + demas;
}
