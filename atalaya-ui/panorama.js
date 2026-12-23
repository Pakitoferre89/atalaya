// Bloques de las páginas 02–08: cifras, barras, curva y lista. CFG dice qué dibuja cada panel.
const COLORES = ['#4c8dff', '#2fb8a6', '#a78bfa', '#e0932f', '#e56fa8'];
const corto = v => !Number.isFinite(v) ? '—' : Math.abs(v) >= 1e6 ? h.num(v / 1e6, 1) + ' M'
  : Math.abs(v) >= 1e4 ? h.num(v / 1e3, 1) + ' k' : h.num(v, Number.isInteger(v) || Math.abs(v) >= 100 ? 0 : 1);
const nombre = (s, labels) => (labels || []).map(k => s.l[k]).filter(Boolean).join(' · ')
  || Object.values(s.l).filter(Boolean).join(' · ');
const grupo = (cfg, cuerpo, extra = '') => `<div class="at"><div class="card fill bloque">
  <header>${h.icon(cfg.icon || 'pulse')}<span>${h.esc(cfg.titulo)}</span>${extra}</header>${cuerpo}</div></div>`;
const hueco = cfg => h.empty(cfg.vacio || 'Sin datos en este periodo', '');

function cifras(D, cfg) {
  return `<div class="at kpis">${cfg.cards.map(c => {
    const serie = h.first(D, c.ref), v = serie ? serie.v : NaN;
    let tone = '';
    if (Number.isFinite(v)) {
      if (c.estado) tone = v === 1 ? 'good' : 'bad';
      else if (c.alert && v > 0) tone = c.alert;
      else if (c.falta && v === 0) tone = 'bad';
    }
    const valor = c.estado && Number.isFinite(v) ? c.estado[v === 1 ? 0 : 1]
      : (c.signo && v > 0 ? '+' : '') + corto(v);
    return `<div class="card kpi ${tone}"><header>${h.icon(c.icon || 'pulse')}<span>${h.esc(c.label)}</span></header>
      <p><b class="${c.estado ? 'word' : ''}">${h.esc(valor)}</b><small>${h.esc(c.unit || '')}</small></p>
      <span class="delta">${h.esc(c.nota || '')}</span>
      ${serie && serie.vs.length > 1 ? h.spark(serie.vs, tone === 'bad' ? '#f0555d' : tone === 'warn' ? '#f5a524' : '#4c8dff') : ''}</div>`;
  }).join('')}</div>`;
}

function barras(D, cfg) {
  const rows = (cfg.items
    ? cfg.items.map(([ref, label]) => ({label, v: h.value(D, ref)}))
    : (D[cfg.ref] || []).map(s => ({label: (cfg.traduce || {})[nombre(s, cfg.nombre)] || nombre(s, cfg.nombre),
      v: s.v, extra: cfg.enlace && s.l[cfg.enlace[1]]}))
  ).filter(r => Number.isFinite(r.v)).sort((a, b) => b.v - a.v).slice(0, cfg.top || 8);
  if (!rows.length) return grupo(cfg, hueco(cfg));
  const max = cfg.unit === '%' ? 100 : Math.max(...rows.map(r => r.v), 1);
  const tono = v => cfg.bad !== undefined && v >= cfg.bad ? 'bad' : cfg.warn !== undefined && v >= cfg.warn ? 'warn' : '';
  return grupo(cfg, `<ol class="barras">${rows.map(r => {
    const tag = r.extra ? 'a' : 'div';
    const href = r.extra ? ` href="${h.esc(cfg.enlace[0] + encodeURIComponent(r.extra))}"` : '';
    return `<li><${tag}${href}><span title="${h.esc(r.label)}">${h.esc(r.label)}</span>
      <u><i class="${tono(r.v)}" style="width:${Math.max(r.v ? 1.5 : 0, r.v * 100 / max).toFixed(1)}%"></i></u>
      <b>${corto(r.v)}${h.esc(cfg.unit ? ' ' + cfg.unit : '')}</b></${tag}></li>`;
  }).join('')}</ol>`);
}

// Los cambios aplicados, en su hora: así se ve de un vistazo qué cambió la curva. Los escribe bot/actividad.py.
const MARCAS = 'marcas-do-not-chunk', HITOS = {deshecho: ['viejo', 'vuelta atrás'], fallo: ['bad', 'falló'], revisar: ['bad', 'para revisar']};
function hitos(D, from, span) {
  const vistos = new Map();
  for (const s of D[MARCAS] || []) for (const linea of s.lines) {
    let v;
    try { v = JSON.parse(linea); } catch { continue; }
    const x = (v.hora * 1000 - from) * 100 / span;
    if (v.tipo !== 'cambio' || !(x >= 0 && x <= 100)) continue;
    const [tono, dicho] = HITOS[v.resultado] || ['good', ''];
    vistos.set([v.hora, v.equipo, v.que].join(), `<i class="hito ${tono}" style="left:${x.toFixed(2)}%" title="${h.esc(new Date(v.hora * 1000).toLocaleString('es-ES', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit'})
      + ' · ' + v.equipo + ' · ' + v.que + (dicho ? ' · ' + dicho : ''))}"></i>`);
  }
  return [...vistos.values()].join('');
}

function curva(D, cfg) {
  let lines = [];
  for (const [ref, label] of cfg.series)
    for (const s of D[ref] || []) lines.push({label: label || (cfg.traduce || {})[nombre(s, cfg.nombre)] || nombre(s, cfg.nombre), vs: s.vs, ts: s.ts});
  lines = lines.filter(l => l.vs.length > 1);
  if (!lines.length) return grupo(cfg, hueco(cfg));
  const total = l => l.vs.reduce((a, b) => a + (b || 0), 0);
  lines = lines.sort((a, b) => total(b) - total(a)).slice(0, COLORES.length);
  const max = Math.max(...lines.flatMap(l => l.vs.filter(Number.isFinite)), 1);
  // El eje es el tiempo: cada serie cae en su hora aunque tenga menos puntos que otra.
  const times = lines.flatMap(l => l.ts), from = Math.min(...times), span = (Math.max(...times) - from) || 1;
  const hora = t => (span > 72e6 ? new Date(t).toLocaleDateString('es-ES', {day: 'numeric', month: 'numeric'}) + ' ' : '')
    + new Date(t).toLocaleTimeString('es-ES', {hour: '2-digit', minute: '2-digit'});
  const dibujo = lines.map((l, i) => {
    const points = l.vs.map((v, j) => Number.isFinite(v)
      ? `${((l.ts[j] - from) * 100 / span).toFixed(2)},${(98 - v * 94 / max).toFixed(2)}` : '').filter(Boolean).join(' ');
    return `<polyline points="${points}" fill="none" stroke="${COLORES[i]}" stroke-width="2" vector-effect="non-scaling-stroke"/>`;
  }).join('');
  const unit = cfg.unit ? ' ' + cfg.unit : '', marcas = cfg.marcas ? hitos(D, from, span) : '';
  return grupo(cfg, `<div class="grafica"><s>${corto(max)}${h.esc(unit)}</s>
    <svg viewBox="0 0 100 100" preserveAspectRatio="none"><path d="M0 4H100M0 51H100M0 98H100"/>${dibujo}</svg>${marcas}</div>
    <div class="eje"><span>${hora(from)}</span><span>${hora(from + span)}</span></div>
    <ul class="leyenda">${lines.map((l, i) => `<li><i style="background:${COLORES[i]}"></i>${h.esc(l.label)}
      <b>${corto(l.vs[l.vs.length - 1])}${h.esc(unit)}</b></li>`).join('')}${marcas ? '<li><i class="clave-hito"></i>Cambios aplicados</li>' : ''}</ul>`);
}

function lista(D, cfg) {
  const rows = cfg.refs.flatMap(ref => D[ref] || []);
  if (cfg.orden) rows.sort((a, b) => String(a.l[cfg.orden]).localeCompare(String(b.l[cfg.orden]), 'es', {numeric: true}));
  if (!rows.length) return grupo(cfg, hueco(cfg));
  const tono = s => (cfg.tonos || {})[s.l[cfg.tono]] || 'info';
  return grupo(cfg, `<ul class="list">${rows.slice(0, cfg.top || 40).map(s => {
    const url = cfg.url && /^https:\/\//.test(s.l[cfg.url] || '') ? s.l[cfg.url] : '';
    const href = url || (cfg.enlace && s.l[cfg.enlace[1]] ? cfg.enlace[0] + encodeURIComponent(s.l[cfg.enlace[1]]) : '');
    const texto = `<b>${h.esc(nombre(s, cfg.nombre))}</b><span>${h.esc((cfg.detalle || []).map(k => s.l[k]).filter(Boolean).join(' · '))}</span>`;
    return `<li class="${tono(s)}"><i></i>${href ? `<a href="${h.esc(href)}"${url ? ' target="_blank" rel="noopener"' : ''}>${texto}</a>` : `<div>${texto}</div>`}</li>`;
  }).join('')}</ul>`, `<small>${rows.length}</small>`);
}

function render(D) {
  return {cifras, barras, curva, lista}[CFG.tipo](D, CFG);
}
