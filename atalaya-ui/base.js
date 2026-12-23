// Piezas comunes de los paneles de Atalaya. Corre en el navegador y en las pruebas (node).
// Lo que hay en esta instalación. grafana-atalaya.py escribe aquí lo que encuentra; lo que no se usa no sale.
const CASA = {"cloudflare": true, "npm": true};
const OCULTAS = CASA.npm ? [] : CASA.cloudflare ? ['infra-npm'] : ['infra-npm', 'infra-cloudflare'];
const ATAQUES = CASA.cloudflare ? 'Cloudflare' : 'Ataques';
const h = {
  // Sin OPNsense, el colector prueba router, Internet y DNS por separado.
  sola: gw => gw.some(g => g.l.nombre === 'DNS'),
  salida: g => ({Router: ['contesta', 'no contesta'], Internet: ['con conexión', 'sin conexión'], DNS: ['responde', 'no responde']}[g.l.nombre]
    || ['activa', 'caída'])[g.v === 1 ? 0 : 1],
  esc: v => String(v ?? '').replace(/[&<>"']/g,
    c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])),
  num: (x, d = 0) => Number.isFinite(x) ? x.toFixed(d).replace('.', ',') : '—',
  first: (D, ref) => (D[ref] || [])[0],
  value: (D, ref) => { const s = (D[ref] || [])[0]; return s ? s.v : NaN; },
  rate: bytes => !Number.isFinite(bytes) ? '—' : bytes >= 125000
    ? h.num(bytes * 8 / 1e6, 1) + ' Mb/s' : h.num(bytes * 8 / 1e3, 0) + ' kb/s',
  ago: seconds => seconds < 90 ? 'ahora mismo' : seconds < 5400 ? `hace ${Math.round(seconds / 60)} min`
    : seconds < 172800 ? `hace ${Math.round(seconds / 3600)} h` : `hace ${Math.round(seconds / 86400)} días`,
  icon: (name, cls = '') => `<svg class="ic ${cls}" viewBox="0 0 24 24" aria-hidden="true">${({
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
    shield: '<path d="M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6z"/>',
    server: '<rect x="4" y="4" width="16" height="7" rx="2"/><rect x="4" y="13" width="16" height="7" rx="2"/><path d="M8 7.500h.01M8 16.500h.01"/>',
    box: '<path d="M12 3l8 4.500v9L12 21l-8-4.500v-9zM4 7.500l8 4.500 8-4.500M12 12v9"/>',
    pulse: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    bolt: '<path d="M13 3L5 14h6l-1 7 8-11h-6z"/>',
    spark: '<path d="M12 3l2 6 6 3-6 2-2 7-2-7-6-2 6-3z"/>',
    link: '<path d="M10 14a4 4 0 006 0l3-3a4 4 0 00-6-6l-1 1M14 10a4 4 0 00-6 0l-3 3a4 4 0 006 6l1-1"/>',
    check: '<path d="M5 12.500l4.500 4.500L19 7"/>',
    alert: '<path d="M12 4l9 16H3zM12 10v4M12 17h.01"/>',
    code: '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4"/>'
  })[name] || ''}</svg>`,
  logo: () => `<svg class="logo" viewBox="0 0 40 40" aria-hidden="true">
    <rect width="40" height="40" rx="11" fill="#16244a"/>
    <path d="M22 12L40 5v17z" fill="#ffb454" opacity=".35"/>
    <path d="M14 35l2.500-19h7L26 35z" fill="#dbe6ff"/><rect x="16.500" y="10" width="7" height="6" rx="1" fill="#ffb454"/>
    <path d="M15 10l5-4.500 5 4.500z" fill="#dbe6ff"/><path d="M16 23h8M15.500 29h9" stroke="#16244a" stroke-width="1.600"/></svg>`,
  spark: (values, color = '#4c8dff', low = null) => {
    const v = (values || []).filter(Number.isFinite);
    if (v.length < 2) return '<svg class="spark"></svg>';
    const min = low ?? Math.min(...v), span = (Math.max(...v) - min) || 1;
    const line = v.map((y, i) => `${(i * 100 / (v.length - 1)).toFixed(1)},${(28 - (y - min) / span * 25).toFixed(1)}`);
    return `<svg class="spark" viewBox="0 0 100 30" preserveAspectRatio="none">
      <polygon points="0,30 ${line.join(' ')} 100,30" fill="${color}" opacity=".13"/>
      <polyline points="${line.join(' ')}" fill="none" stroke="${color}" stroke-width="1.600" vector-effect="non-scaling-stroke"/></svg>`;
  },
  // Dónde se ve una fila de «Qué atender»: la ficha del equipo, o el panel que la explica.
  destino: (t, hosts) => {
    const page = {'Parches sin aplicar': '/d/infra-seguridad', 'Nginx no responde': '/d/infra-npm'}[t.l.que];
    const host = (hosts || []).find(x => x.l.maquina === t.l.donde);
    return page || (host ? `/d/infra-servicios?var-equipo=${encodeURIComponent(host.l.equipo)}`
      : '/d/infra-inicio?dtab=Detalle');
  },
  // Estado general para la cabecera y el móvil: color, frase y adónde lleva.
  estado: (todo, hosts) => {
    const n = todo.length;
    const [tone, text] = n ? [todo.some(t => t.v === 2) ? 'bad' : 'warn', `${n} incidencia${n > 1 ? 's' : ''} activa${n > 1 ? 's' : ''}`]
      : hosts.length ? ['good', 'Todo operativo'] : ['idle', 'Sin datos del colector'];
    return {n, tone, text, url: !n ? '' : n === 1 ? h.destino(todo[0], hosts) : '/d/infra-inicio?dtab=Detalle'};
  },
  // Comprobaciones en verde entre webs, equipos, contenedores y salidas a Internet.
  salud: D => {
    const webs = D.h_web || [], hosts = D.h_host || [], docker = D.h_doc || [], gw = D.h_gw || [];
    const count = list => list.filter(s => s.v === 1).length;
    const sanos = docker.filter(c => c.l.estado === 'running' && c.l.salud !== 'unhealthy').length;
    const parts = [['Webs', count(webs), webs.length], ['Equipos', count(hosts), hosts.length],
      ['Contenedores', sanos, docker.length], [h.sola(gw) ? 'Conexión' : 'Salidas WAN', count(gw), gw.length]].filter(p => CASA.npm || p[0] !== 'Webs');
    const ok = parts.reduce((a, p) => a + p[1], 0), total = parts.reduce((a, p) => a + p[2], 0);
    const health = total ? Math.floor(ok * 100 / total) : NaN;
    const tone = !total ? 'idle' : health === 100 ? 'good' : health >= 90 ? 'warn' : 'bad';
    return {parts, ok, total, health, tone, sanos};
  },
  empty: (title, text) => `<div class="empty">${h.icon('link')}<b>${title}</b><span>${text}</span></div>`,
  // Grafana redondea el final de una gráfica a su paso: con 30 días, el último punto puede tener seis horas.
  // Cada gráfica trae aparte su valor de ahora («a_ya»); aquí pasa a ser el último punto de su serie.
  frescas: series => {
    const son = [...series || []], ya = new Map(), clave = (ref, l) => ref + JSON.stringify(Object.entries(l || {}).sort());
    for (const s of son.filter(s => /_ya$/.test(s.refId))) {
      const numero = s.fields.find(f => f.type === 'number'), hora = s.fields.find(f => f.type === 'time');
      const nombres = s.fields.filter(f => f.type === 'string');
      if (numero && hora) Array.from(numero.values).forEach((v, i) => ya.set(clave(s.refId.slice(0, -3),
        {...numero.labels, ...Object.fromEntries(nombres.filter(f => f.values[i]).map(f => [f.name, f.values[i]]))}), {v, t: hora.values[i]}));
    }
    return son.filter(s => !/_ya$/.test(s.refId)).map(s => {
      const numero = s.fields.find(f => f.type === 'number'), hora = s.fields.find(f => f.type === 'time');
      const nuevo = numero && hora && ya.get(clave(s.refId, numero.labels));
      if (!nuevo || !(nuevo.t > hora.values[hora.values.length - 1])) return s;
      return {...s, fields: s.fields.map(f => f === numero ? {...f, values: [...f.values, nuevo.v]} : f === hora ? {...f, values: [...f.values, nuevo.t]} : f)};
    });
  },
  // Series de Grafana -> {refId: [{l, v, vs, ts, lines}]}
  read: series => {
    const out = {};
    for (const s of series || []) {
      const fields = s.fields || [];
      const number = fields.find(f => f.type === 'number' && f.name !== 'tsNs');
      const time = fields.find(f => f.type === 'time');
      const line = fields.find(f => f.name === 'Line' || f.name === 'line');
      const vs = number && !line ? Array.from(number.values) : [];
      if (!vs.length && !(line && line.values.length)) continue;
      // Loki en «instant» manda una tabla: los nombres en columnas y un número por fila.
      const names = fields.filter(f => f.type === 'string' && f !== line);
      if (number && !number.labels && names.length && !line) {
        vs.forEach((v, i) => (out[s.refId] = out[s.refId] || []).push({
          l: Object.fromEntries(names.map(f => [f.name, f.values[i]])), v, vs: [v],
          ts: time ? [time.values[i]] : [], lines: []}));
        continue;
      }
      (out[s.refId] = out[s.refId] || []).push({
        l: (number && number.labels) || {}, v: vs.length ? vs[vs.length - 1] : NaN, vs,
        ts: time ? Array.from(time.values) : [], lines: line ? Array.from(line.values) : []});
    }
    return out;
  },
  // Los eventos de los agentes: el último de cada asunto, de más nuevo a más viejo.
  events: D => {
    const last = new Map();
    for (const s of D.log || []) for (const text of s.lines) {
      let e;
      try { e = JSON.parse(text); } catch { continue; }
      if (!['codigo', 'ejecucion', 'ciclo', 'propuesta'].includes(e.tipo)) continue;
      // La propuesta y su ciclo son el mismo cambio: se queda lo último que se sabe.
      const cambio = e.tipo === 'ciclo' || e.tipo === 'propuesta';
      const key = [cambio ? 'cambio' : e.tipo, e.repo || e.agente, cambio ? e.url : ''].join('|');
      if (!last.has(key) || last.get(key).hora < e.hora) last.set(key, e);
    }
    return [...last.values()].sort((a, b) => b.hora - a.hora);
  },
  event: e => {
    if (e.tipo === 'codigo') return {icon: 'code', tone: e.sin_desplegar ? 'warn' : 'good', title: e.repo,
      text: e.sin_desplegar ? `${e.sin_desplegar} cambio${e.sin_desplegar > 1 ? 's' : ''} sin desplegar` : 'Desplegado al día'};
    if (e.tipo === 'ejecucion') return {icon: 'spark', tone: e.fallos ? 'bad' : 'good', title: `Agente ${e.agente}`,
      text: e.fallos ? `${e.fallos} fallo${e.fallos > 1 ? 's' : ''}` : `Terminó sin fallos en ${e.duracion} s`};
    const step = {1: 'abierta', 2: 'integrada', 3: 'desplegada', 4: 'descartada'}[e.paso];
    return {icon: 'bolt', tone: e.estado === 'fallo' ? 'bad' : 'info', title: e.repo,
      text: e.tipo === 'ciclo' ? `Propuesta ${step || e.paso}` : e.estado === 'nada' ? 'Revisado, nada que proponer' : e.estado === 'desplegado' ? 'Propuesta desplegada' : `Propuesta: ${e.estado}`};
  }
};
