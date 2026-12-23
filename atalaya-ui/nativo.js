// Los paneles nativos del PC, en formato de móvil. BLOQUES lo escribe grafana-atalaya.py a partir de
// esos mismos paneles (consultas, transformaciones y formatos): lo que cambie allí cambia aquí.
const TONOS = {'#dc3c3d': 'bad', '#f18a59': 'warn', '#fbb315': 'warn', '#0aac23': 'good', '#3987e5': 'info', '#9085e9': 'info', cyan: 'info'};
const HEX = {cyan: '#0A84FF', gray: '#64748B', text: '#94A3B8', green: '#30D158', red: '#FF453A', orange: '#FF9F0A', 'dark-orange': '#E07B00',
  yellow: '#FFD60A', blue: '#0A84FF', purple: '#9A7BFF', '#dc3c3d': '#FF453A', '#f18a59': '#FF9F0A', '#fbb315': '#FFD60A', '#0aac23': '#30D158', '#3987e5': '#0A84FF', '#9085e9': '#9A7BFF'};
const vacio = v => v === null || v === undefined || v === '' || Number.isNaN(v);

// --- Datos: las tablas de Grafana y sus transformaciones
function propias(b, series) {
  const letra = new Map(b.refs);
  // En un registro, «labels», «tsNs» e «id» son cosas internas de Loki.
  const interno = (f, s) => f.type === 'other' || (/^(tsNs|id)$/.test(f.name) && s.fields.some(x => /^line$/i.test(x.name)));
  return (series || []).filter(s => letra.has(s.refId)).map(s => ({ref: letra.get(s.refId), cols: (s.fields || []).filter(f => !interno(f, s)).map(f => {
    const titulo = (f.config || {}).displayNameFromDS;
    // En un panel con varias consultas Grafana llama «Value #ref» a cada número.
    const name = f.name.startsWith('Value #') || (f.name === 'Value' && b.cambios.some(c => c[0] === 'merge')) ? b.refs.length > 1 ? 'Value #' + letra.get(s.refId) : 'Value' : f.name;
    return {name, titulo, type: f.type, labels: f.labels || {}, values: Array.from(f.values || [])};
  })})).filter(m => m.cols.length && m.cols[0].values.length);
}
const largo = m => m.cols.length ? m.cols[0].values.length : 0;
const rotulo = c => c.titulo || Object.values(c.labels).filter(Boolean).join(' · ') || c.name;
const reordenar = (m, orden) => ({...m, cols: m.cols.map(c => ({...c, values: orden.map(i => c.values[i])}))});
const comparar = (a, b) => (typeof a === 'number' && typeof b === 'number' ? a - b
  : String(a).localeCompare(String(b), 'es', {numeric: true}));
const porCampo = (m, campo, desc) => {
  const c = m.cols.find(x => x.name === campo);
  return c ? reordenar(m, c.values.map((_, i) => i).sort((i, j) => vacio(c.values[i]) - vacio(c.values[j]) || (desc ? -1 : 1) * comparar(c.values[i], c.values[j]))) : m;
};
const CAMBIOS = {
  organize: (ms, o) => ms.map(m => {
    const sitio = c => Number.isInteger((o.indexByName || {})[c.name]) ? o.indexByName[c.name] : 1e6;
    return {...m, cols: m.cols.filter(c => !(o.excludeByName || {})[c.name]).sort((a, b) => sitio(a) - sitio(b))
      .map(c => ({...c, name: (o.renameByName || {})[c.name] || c.name}))};
  }),
  filterFieldsByName: (ms, o) => ms.map(m => ({...m, cols: m.cols.filter(c =>
    (!o.include || !o.include.names || o.include.names.includes(c.name)) && !((o.exclude || {}).names || []).includes(c.name))})),
  convertFieldType: (ms, o) => ms.map(m => ({...m, cols: m.cols.map(c => {
    const a = (o.conversions || []).find(x => x.targetField === c.name);
    if (!a) return c;
    const pasa = {string: v => vacio(v) ? v : String(v), number: v => vacio(v) ? null : Number(v),
      time: v => vacio(v) ? null : typeof v === 'number' || /^\d+$/.test(v) ? Number(v) : Date.parse(v)}[a.destinationType];
    return pasa ? {...c, type: a.destinationType, values: c.values.map(pasa)} : c;
  })})),
  sortBy: (ms, o) => ms.map(m => (o.sort || []).reduceRight((x, s) => porCampo(x, s.field, s.desc), m)),
  seriesToRows: ms => {
    const filas = ms.flatMap(m => {
      const n = m.cols.find(c => c.type === 'number'), t = m.cols.find(c => c.type === 'time');
      return n ? n.values.map((v, i) => [t ? t.values[i] : null, rotulo(n), v, n.labels]) : [];
    });
    if (!filas.length) return [];
    // Las etiquetas no se ven, pero los enlaces las usan.
    const extra = [...new Set(filas.flatMap(f => Object.keys(f[3])))].map(name => (
      {name, type: 'string', labels: {}, oculta: true, values: filas.map(f => f[3][name])}));
    return [{ref: ms[0].ref, cols: ['Time', 'Metric', 'Value'].map((name, i) => (
      {name, type: ['time', 'string', 'number'][i], labels: {}, values: filas.map(f => f[i])})).concat(extra)}];
  },
  // Las etiquetas de cada serie, a columnas. Loki en «instant» ya las manda así.
  labelsToFields: ms => ms.map(m => {
    const n = m.cols.find(c => c.type === 'number' && Object.keys(c.labels).length);
    if (!n) return m;
    const extra = Object.entries(n.labels).map(([name, v]) => ({name, type: 'string', labels: {}, values: n.values.map(() => v)}));
    const rest = m.cols.map(c => c === n ? {...c, labels: {}, titulo: undefined} : c), at = rest.findIndex(c => c.name === n.name);
    return {...m, cols: [...rest.slice(0, at), ...extra, ...rest.slice(at)]};
  }),
  // Junta las filas que coinciden en lo que todas las tablas tienen, como hace Grafana.
  merge: ms => {
    if (!ms.length) return ms;
    const clave = ms[0].cols.map(c => c.name).filter(n => !/^(Time|Value)( |$)/.test(n) && ms.every(m => m.cols.some(c => c.name === n)));
    const cols = new Map(), filas = [], por = new Map();
    for (const m of ms) {
      for (const c of m.cols) if (!cols.has(c.name)) cols.set(c.name, c);
      for (let i = 0; i < largo(m); i++) {
        const fila = Object.fromEntries(m.cols.map(c => [c.name, c.values[i]])), k = JSON.stringify(clave.map(n => fila[n]));
        const cabe = (por.get(k) || []).find(f => Object.keys(fila).every(n => n === 'Time' || !(n in f) || f[n] === fila[n]));
        if (cabe) { Object.assign(cabe, fila); continue; }
        filas.push(fila);
        por.set(k, [...(por.get(k) || []), fila]);
      }
    }
    return [{ref: ms[0].ref, cols: [...cols.values()].map(c => ({...c, values: filas.map(f => f[c.name] ?? null)}))}];
  },
  // Cada línea del registro es un JSON: sus campos pasan a columnas.
  extractFields: (ms, o) => ms.map(m => {
    const origen = m.cols.find(c => c.name.toLowerCase() === String(o.source).toLowerCase());
    if (!origen) return m;
    const filas = origen.values.map(v => { try { return typeof v === 'object' ? v || {} : JSON.parse(v) || {}; } catch { return {}; } });
    const nuevas = [...new Set(filas.flatMap(Object.keys))].map(name => {
      const values = filas.map(f => typeof f[name] === 'object' && f[name] ? JSON.stringify(f[name]) : f[name] ?? null);
      return {name, type: values.every(v => v === null || typeof v === 'number') ? 'number' : 'string', labels: {}, values};
    });
    return {...m, cols: [...(o.replace ? m.cols.filter(c => o.keepTime && c.type === 'time') : m.cols), ...nuevas]};
  })
};
const marcos = (b, series) => b.cambios.reduce((ms, [id, o]) => CAMBIOS[id](ms, o), propias(b, series)).filter(largo);

// --- Formatos: unidades, asignaciones de texto y umbrales del panel
const escala = (v, base, pasos, dec) => {
  let i = 0;
  while (Math.abs(v) >= base && i < pasos.length - 1) { v /= base; i++; }
  return h.num(v, dec ?? (i ? 1 : 0)) + ' ' + pasos[i];
};
const tiempo = (s, dec) => Math.abs(s) < 1 ? h.num(s * 1000) + ' ms' : Math.abs(s) < 60 ? h.num(s, dec ?? 1) + ' s'
  : Math.abs(s) < 3600 ? h.num(s / 60, dec ?? 0) + ' min' : Math.abs(s) < 86400 ? h.num(s / 3600, dec ?? 1) + ' h' : h.num(s / 86400, dec ?? 1) + ' días';
const cuando = v => new Date(v).toLocaleString('es-ES', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit'});
const suelto = (v, dec) => {
  const d = dec ?? (Number.isInteger(v) || Math.abs(v) >= 100 ? 0 : 2);
  return Number.isFinite(v) ? v.toLocaleString('es-ES', {minimumFractionDigits: dec ?? 0, maximumFractionDigits: d}) : '—';
};
function unidad(v, unit, dec) {
  if (/^suffix:/.test(unit)) return suelto(v, dec) + ' ' + unit.slice(7).trim();
  if (/^(time:|dateTimeAsIso)/.test(unit)) return cuando(v);
  return ({percent: () => h.num(v, dec ?? 1) + ' %', s: () => tiempo(v, dec), ms: () => tiempo(v / 1000, dec), h: () => tiempo(v * 3600, dec),
    bytes: () => escala(v, 1024, ['B', 'KiB', 'MiB', 'GiB', 'TiB'], dec), decbytes: () => escala(v, 1000, ['B', 'kB', 'MB', 'GB', 'TB'], dec),
    Bps: () => escala(v, 1000, ['B/s', 'kB/s', 'MB/s', 'GB/s'], dec), dateTimeFromNow: () => h.ago((Date.now() - v) / 1000),
    short: () => Math.abs(v) >= 1e4 ? cifraCorta(v) : suelto(v, dec)}[unit] || (() => suelto(v, dec)))();
}
const asignado = (lista, v) => {
  for (const {type, options: o} of lista || []) {
    if (type === 'value' && o[String(v)]) return o[String(v)];
    if (type === 'range' && typeof v === 'number' && v >= (o.from ?? -Infinity) && v <= (o.to ?? Infinity)) return o.result;
    if (type === 'regex' && typeof v === 'string' && new RegExp(o.pattern.replace(/^\/|\/\w*$/g, '')).test(v)) return o.result;
    if (type === 'special' && (o.match === 'null' || o.match === 'null+nan' || o.match === 'empty') && vacio(v)) return o.result;
  }
};
const paso = (umbrales, v) => ((umbrales || {}).steps || []).reduce((color, s) => s.value === null || v >= s.value ? s.color : color, '');
function ajustes(b, col) {
  const todo = {...b.def, ...(b.def.custom || {})};
  for (const {matcher: {id, options}, properties} of b.ov) {
    const suyo = id === 'byName' ? options === col.name || options === col.titulo : id === 'byFrameRefID' ? options === col.ref
      : id === 'byRegexp' && new RegExp(options.replace(/^\/|\/\w*$/g, '')).test(col.titulo || col.name);
    if (suyo) for (const p of properties) todo[p.id.replace(/^custom\./, '')] = p.value;
  }
  return todo;
}
function celda(v, a, type) {
  const fijo = asignado(a.mappings, v), modo = (a.color || {}).mode;
  const color = (fijo && fijo.color) || (modo === 'thresholds' ? vacio(v) || isNaN(v) ? '' : paso(a.thresholds, Number(v)) : modo === 'fixed' ? a.color.fixedColor : '');
  const texto = fijo && fijo.text !== undefined ? fijo.text : vacio(v) ? a.noValue ?? '—'
    : typeof v === 'number' ? type === 'time' && !a.unit ? cuando(v) : unidad(v, a.unit, a.decimals) : String(v);
  return {texto, tono: TONOS[String(color).toLowerCase()] || ''};
}

// El color que el PC da a una serie; sin color fijo, el que le toque por orden.
const tinte = (a, i) => (a.color || {}).mode === 'fixed' ? HEX[a.color.fixedColor] || a.color.fixedColor : COLORES[i % COLORES.length];
// Los enlaces del PC llevan huecos: ${__value.raw}, ${__data.fields.X}. Solo valen los de Atalaya y los https.
function enlazar(plantilla, valor, campo) {
  let falta = false;
  const entera = plantilla === '${__value.raw}', pon = v => { falta = falta || vacio(v); return entera ? String(v) : encodeURIComponent(v ?? ''); };
  const url = plantilla.replace(/\$\{__url_time_range\}/g, '').replace(/\$\{__value\.raw\}/g, () => pon(valor))
    .replace(/\$\{__(?:data\.fields|field\.labels)\.([^:}]+)(?::\w+)?\}/g, (_, n) => pon(campo(n)))
    .replace(/([?&])&+/g, '$1').replace(/[?&]+$/, '');
  return !falta && /^(\/d\/|https:\/\/)/.test(url) ? url : '';
}

// --- Bloques
// «Dominios · Más atacados»: lo primero es el título y el resto, su explicación. Si varios bloques de la página
// empiezan igual («Docker · CPU», «Docker · RAM»), manda lo que los distingue.
const mayuscula = t => t && t[0].toUpperCase() + t.slice(1);
// Si la lista es lo único de la página, se ven más de golpe.
const UNICA = typeof BLOQUES !== 'undefined' && BLOQUES.length === 1;
const primeros = typeof BLOQUES === 'undefined' ? [] : BLOQUES.filter(b => b.tipo !== 'cifra' && b.tipo !== 'medidor').map(b => b.titulo.split(' · ')[0]);
function titular(titulo) {
  const [uno, ...resto] = titulo.split(' · '), sub = mayuscula(resto.join(' · '));
  return sub && primeros.filter(p => p === uno).length > 1 ? [sub, uno] : [uno, sub];
}
const bloque = (b, dentro, derecha = '', atributos = '') => `<section class="card"${atributos}>${cabeza(...titular(b.titulo), derecha)}${dentro}</section>`;
// Con el colector callado, una tabla vacía no significa que todo vaya bien.
let mudo = false, llegando = false;
const sinNada = b => `<p class="nada">${llegando ? 'Cargando…' : mudo ? 'Sin datos: el colector no contesta' : h.esc((b.def || {}).noValue && b.def.noValue !== '—' ? b.def.noValue : 'Sin datos en este periodo')}</p>`;
// Varias filas: las primeras y «Ver todos». Con estados distintos, un selector para quedarse con uno;
// con CPU, RAM o disco, otro para ordenar.
function listado(b, clase, filas, {estados = [], ordenes = [], cuenta = false} = {}) {
  const muchas = filas.length > (UNICA ? 12 : PRIMERAS), filtra = estados.length > 1 && filas.length > 4;
  const derecha = ordenes.length ? elige('data-orden', 'Ordenar por', ordenes, 'ram')
    : filtra ? elige('data-filtro', 'Filtrar por estado', [['', 'Todos'], ...estados.map(x => [x, x])], '') : muchas ? VER_TODOS : cuenta ? `<small class="n">${filas.length}</small>` : '';
  // De una lista enorme solo se montan las filas que se ven; el resto espera en «guardadas».
  const enorme = filas.length > ENORME && !ordenes.length, puestas = enorme ? filas.slice(0, UNICA ? 12 : PRIMERAS) : filas;
  return bloque(b, `<ul class="${clase}">${puestas.join('')}</ul>${muchas || filtra ? VER_MAS : ''}`, derecha, `${enorme ? ` data-guardadas="${guardadas.push(filas) - 1}"` : ''} data-lista="${h.esc(b.titulo)}"${UNICA ? ' data-primeras="12"' : ''}${filas.length > 8 ? ' data-larga' : ''}`);
}

// Los valores de una cifra, un medidor o una tarta, con su nombre y su color.
function valores(b, series) {
  const o = b.op.reduceOptions || {}, plantilla = /^\$\{__data\.fields\.(.+)\}$/;
  const todos = (b.cambios.length ? marcos(b, series) : propias(b, series)).flatMap(m => m.cols.filter(c => c.type === 'number').flatMap(c => {
    const a = ajustes(b, {...c, ref: m.ref}), de = (a.displayName || '').match(plantilla), otra = de && m.cols.find(x => x.name === de[1]);
    const uno = (vs, i) => {
      const v = vs[vs.length - 1], campo = n => (m.cols.find(x => x.name === n) || {values: []}).values[i] ?? c.labels[n], link = (a.links || [])[0];
      return {name: otra ? otra.values[i] : (!de && a.displayName) || rotulo(c), v, vs, a, url: link ? enlazar(link.url, v, campo) : '', ...celda(v, a)};
    };
    return o.values ? c.values.map((v, i) => uno([v], i)) : [uno(c.values.filter(v => !vacio(v)), 0)];
  }));
  return o.limit ? todos.slice(0, o.limit) : todos;
}
const falto = b => llegando ? '…' : b.def.noValue ?? 'Sin datos';
const parte = (v, a, max) => Math.max(0, Math.min(100, (v - (a.min ?? 0)) * 100 / (((a.max ?? max) - (a.min ?? 0)) || 1)));

// Una cifra: {titulo, texto, tono, nota, vs, url, medida}. Varias seguidas van juntas en una sola tarjeta.
function cifra(b, series) {
  const todos = valores(b, series), van = (b.enlaces || []).map(l => ({titulo: l.title, url: enlazar(l.url, '', () => '')})).filter(l => l.url);
  if (todos.length > 1 || (todos.length && /name/.test(b.op.textMode || ''))) return {titulo: b.titulo, varios: todos, van};
  const l = todos[0] || {texto: falto(b), tono: '', vs: []};
  return {titulo: b.titulo, texto: l.texto, tono: l.tono, vs: b.op.graphMode === 'area' ? l.vs : [], url: l.url || (van[0] || {}).url || ''};
}
function medidor(b, series) {
  const l = valores(b, series)[0] || {texto: falto(b), tono: '', v: 0, a: b.def};
  return {titulo: b.titulo, texto: l.texto, tono: l.tono, vs: [], medida: parte(l.v || 0, l.a, 100)};
}
const dato = (c, clase = '') => {
  const larga = String(c.texto).length > 14, dentro = `<span>${h.esc(c.titulo)}</span><b>${h.esc(c.texto)}</b>${c.nota ? `<small>${h.esc(c.nota)}</small>` : ''}${
    c.medida !== undefined ? `<u class="medida"><i style="width:${c.medida.toFixed(1)}%"></i></u>` : ''}${clase ? curvita(c.vs, TINTAS[c.tono === 'good' ? 'info' : c.tono || '']) : ''}`;
  const clases = `dato${clase ? ' ' + clase : ''}${larga ? ' larga' : clase && (!/\d/.test(c.texto) || c.texto.length > 9) ? ' palabra' : ''}${c.tono ? ' ' + c.tono : ''}`;
  return c.url ? ancla(c.url, clases, dentro) : `<div class="${clases}">${dentro}</div>`;
};
// La que va mal, o si no la primera, en grande; las demás, debajo y en pequeño.
function cifras(lista) {
  const sueltas = lista.filter(c => !c.varios), grupos = lista.filter(c => c.varios);
  const jefa = sueltas.find(c => c.tono === 'bad') || sueltas.find(c => /\d/.test(c.texto)) || sueltas[0], resto = sueltas.filter(c => c !== jefa);
  return (jefa ? `<section class="card cifras">${dato(jefa, 'heroe')}${resto.length ? `<div class="rejilla">${resto.map(c => dato(c)).join('')}</div>` : ''}</section>` : '')
    + grupos.map(g => `<section class="card" data-lista="${h.esc(g.titulo)}">${cabeza(...titular(g.titulo), g.varios.length > PRIMERAS ? VER_TODOS : '')}<ul class="pares">${g.varios.map(l => {
      const dentro = `<span>${h.esc(l.name)}</span><b>${h.esc(l.texto)}</b>`;
      return `<li class="${l.tono}" data-fila="">${l.url ? ancla(l.url, 'va', dentro) : `<div class="va">${dentro}</div>`}</li>`;
    }).join('')}</ul>${g.varios.length > PRIMERAS ? VER_MAS : ''}${g.van.map(l => ancla(l.url, 'abrir', h.esc(l.titulo))).join('')}</section>`).join('');
}

function barra(nombre, texto, ancho, tono, url = '', pie = '') {
  const dentro = `<span>${h.esc(nombre)}</span><b>${h.esc(texto)}</b><u>${typeof ancho === 'number' ? `<i class="${tono}" style="width:${ancho.toFixed(1)}%"></i>` : ancho}</u>${pie}`;
  return `<li data-fila="">${url ? ancla(url, 'va', dentro) : `<div>${dentro}</div>`}</li>`;
}

function columnas(b, series) {
  const m = marcos(b, series)[0];
  if (!m) return bloque(b, sinNada(b));
  const eje = m.cols.find(c => c.name === b.op.xField) || m.cols.find(c => c.type === 'string') || m.cols[0];
  const nums = m.cols.filter(c => c.type === 'number' && c !== eje).map((c, i) => { const a = ajustes(b, {...c, ref: m.ref}); return {...c, a, tinta: tinte(a, i)}; });
  const filas = eje.values.map((name, i) => ({name, i, total: nums.reduce((n, c) => n + (c.values[i] || 0), 0)}));
  const max = Math.max(...filas.map(f => f.total), 1), texto = (c, i) => celda(c.values[i], {...c.a, color: undefined}).texto;
  return listado(b, 'barras', filas.map(f => {
    if (nums.length === 1) return barra(f.name, texto(nums[0], f.i), f.total * 100 / max, '');
    const partes = nums.filter(c => c.values[f.i] > 0);
    return barra(f.name, suelto(f.total, 0), partes.map(c => `<i style="width:${(c.values[f.i] * 100 / max).toFixed(1)}%;background:${c.tinta}"></i>`).join(''), '', '',
      `<small>${partes.map(c => `${h.esc(c.name)} ${h.esc(texto(c, f.i))}`).join(' · ') || 'Ninguno'}</small>`);
  }));
}

// Un reparto: una sola barra partida y, debajo, cada parte con su valor.
function reparto(partes, total) {
  return `<div class="reparto" aria-hidden="true">${partes.map(p => `<i style="flex:${Math.max(p.v / total, .02).toFixed(4)};background:${p.color}"></i>`).join('')}</div>
    <ul class="leyenda">${partes.map(p => `<li><i style="background:${p.color}"></i>${h.esc(p.name)}
      <b>${h.esc(p.texto)} <small>${p.v / total < .01 ? '<1' : h.num(p.v * 100 / total)} %</small></b></li>`).join('')}</ul>`;
}
function tarta(b, series) {
  const partes = valores(b, series).filter(l => l.v > 0), total = partes.reduce((n, l) => n + l.v, 0);
  if (!total) return bloque(b, sinNada(b));
  return bloque(b, reparto(partes.map((l, i) => ({name: l.name, v: l.v, texto: l.texto, color: tinte(l.a, i)})), total), `<small class="n">${h.esc(cifraCorta(total))} en total</small>`);
}

const pais = codigo => {
  try { return /^[A-Z]{2}$/.test(codigo) ? new Intl.DisplayNames(['es'], {type: 'region'}).of(codigo) : codigo; } catch { return codigo; }
};
function mapa(b, series) {
  const filas = marcos(b, series).flatMap(m => {
    const n = m.cols.find(c => c.type === 'number'), donde = m.cols.find(c => c.type === 'string');
    return n ? n.values.map((v, i) => ({name: donde ? pais(donde.values[i]) : rotulo(n), v, texto: celda(v, ajustes(b, n)).texto})) : [];
  }).filter(f => f.v > 0).sort((x, y) => y.v - x.v);
  if (!filas.length) return bloque(b, sinNada(b));
  return listado(b, 'barras', filas.map(f => barra(f.name || 'Sin país', f.texto, f.v * 100 / filas[0].v, '')));
}

function tabla(b, series) {
  let m = marcos(b, series)[0];
  if (!m) return bloque(b, sinNada(b));
  for (const s of [...(b.op.sortBy || [])].reverse()) m = porCampo(m, s.displayName, s.desc);
  const todas = m.cols.map(c => ({...c, a: ajustes(b, {...c, ref: m.ref})})), cols = todas.filter(c => !c.a.hidden && !c.oculta);
  const filas = [...Array(largo(m)).keys()], tipo = c => (c.a.cellOptions || {}).type;
  const campo = i => n => (todas.find(c => c.name === n) || {values: []}).values[i];
  // Los enlaces de cada celda. «Abrir» a secas toma el texto de la celda, que ya no se repite en la lista.
  const secas = c => (c.a.links || []).some(l => /^abrir$/i.test(l.title));
  const texto = (c, i) => { const t = celda(c.values[i], c.a).texto; return /^https?:/.test(t) ? `Abrir ${c.name}` : t; };
  const enlaces = i => cols.flatMap(c => (c.a.links || []).map(l => ({titulo: /^abrir$/i.test(l.title) ? texto(c, i) : l.title, url: vacio(c.values[i]) ? '' : enlazar(l.url, c.values[i], campo(i))}))).filter(l => l.url);
  const [uno, dos] = cols;
  if (cols.length === 2 && dos.type === 'number' && tipo(dos) === 'gauge') {
    const max = Math.max(...dos.values.filter(Number.isFinite), 0);
    return listado(b, 'barras', filas.map(i => {
      const c = celda(dos.values[i], dos.a);
      return barra(celda(uno.values[i], uno.a).texto, c.texto, parte(dos.values[i], dos.a, max), c.tono, (enlaces(i)[0] || {}).url);
    }));
  }
  // Una tabla con CPU y RAM es de equipos: se ordena por lo que se elija y enseña ese dato a la derecha.
  const uso = {cpu: cols.find(c => c.name === 'CPU' && c.type === 'number'), ram: cols.find(c => c.name === 'RAM' && c.type === 'number'), disco: cols.find(c => /^Disco/.test(c.name) && c.type === 'number'), estado: cols.find(c => c.name === 'Estado')};
  const ordenes = uso.cpu && uso.ram && filas.length > 1 ? ORDENES.filter(([k]) => uso[k]) : [];
  // A la vista: el nombre, un segundo dato (con su hora si la tabla empieza por ella) y dos estados. El resto, al abrir.
  const reloj = cols[0] && cols[0].type === 'time' ? cols[0] : null;
  const pintada = c => tipo(c) === 'pill' || /^color-/.test(tipo(c)), escrita = c => (c.a.mappings || []).length > 0;
  const numerica = c => c.type === 'number' || (c.type === 'string' && c.values.every(v => vacio(v) || /^-?\d+(\.\d+)?$/.test(v)));
  const placas = cols.filter(c => pintada(c) && (escrita(c) || (!numerica(c) && c.values.some(v => celda(v, c.a).tono)))).slice(0, 2);
  // Un número con color dice lo que cuenta: «Críticos 9».
  const cuentas = cols.filter(c => numerica(c) && pintada(c) && !escrita(c) && !c.a.unit).slice(0, 2);
  const textos = cols.filter(c => !placas.includes(c) && !cuentas.includes(c) && c.type === 'string');
  if (textos.length > 1 && textos[0].values.every(v => /^\w+\/\d+$/.test(v))) textos.splice(0, 2, textos[1], textos[0]);   // «lxc/108» no es un nombre
  const principal = textos[0] || cols.find(c => !placas.includes(c)) || cols[0];
  const primerosNumeros = ordenes.length ? [] : cuentas.length ? cuentas : textos[1] || placas.length ? [] : cols.filter(c => c.type === 'number' && c !== principal).slice(0, 2);
  const cuenta = (c, i) => { const x = celda(c.values[i], c.a, c.type), escrito = `${h.esc(c.name)} ${h.esc(x.texto)}`; return x.tono === 'warn' || x.tono === 'bad' ? `<em class="${x.tono}">${escrito}</em>` : escrito; };
  const segunda = textos[1], resto = cols.filter(c => c !== principal && c !== segunda && c !== reloj && !placas.includes(c) && !secas(c));
  const placa = (c, i) => { const x = celda(c.values[i], c.a, c.type); return vacio(c.values[i]) ? '' : punto(x.tono, x.texto); };
  const valor = (c, i) => h.esc(celda(c.values[i], c.a, c.type).texto);
  const estado = i => placas[0] ? celda(placas[0].values[i], placas[0].a).texto : '';
  const perezosa = filas.length > 40;                 // con cientos de filas, el detalle se dibuja al abrirlo
  const peor = {bad: 3, warn: 2, info: 1, idle: 1, '': 1, good: 0};
  const lados = i => ordenes.length ? ordenes.map(([k]) => k === 'estado' ? `<span class="m" data-m="estado">${placa(uso.estado, i) || '—'}</span>`
    : `<b class="m v ${celda(uso[k].values[i], uso[k].a).tono}" data-m="${k}">${valor(uso[k], i)}</b>`).join('')
    : placas.length > 1 ? `<span class="dos">${placas.map(c => placa(c, i)).join('')}</span>` : placas.map(c => placa(c, i)).join('');
  const datos = i => ordenes.length ? ` data-nombre="${valor(principal, i)}"${ordenes.map(([k]) => ` data-${k}="${k === 'estado' ? peor[celda(uso.estado.values[i], uso.estado.a).tono] : vacio(uso[k].values[i]) ? '' : uso[k].values[i]}"`).join('')}` : '';
  return listado(b, 'fichas', filas.map(i => {
    const bajo = [reloj && reloj !== principal ? valor(reloj, i) : '', segunda ? valor(segunda, i) : '',
      ...primerosNumeros.filter(c => !vacio(c.values[i])).map(c => cuenta(c, i))].filter(Boolean).join(' · ');
    const frente = `<div><b>${valor(principal, i)}</b>${bajo ? `<span>${bajo}</span>` : ''}</div>${lados(i)}`, van = enlaces(i);
    const cuerpo = () => `<div class="dentro">${resto.length ? `<dl>${resto.map(c => { const tono = celda(c.values[i], c.a, c.type).tono; return `<dt>${h.esc(c.name)}</dt><dd${tono ? ` class="${tono}"` : ''}>${valor(c, i)}</dd>`; }).join('')}</dl>` : ''}${
      van.map(l => ancla(l.url, 'abrir', h.esc(l.titulo))).join('')}</div>`;
    const fila = `data-fila="${h.esc(estado(i))}"${datos(i)}`;
    if (!resto.length && !van.length) return `<li ${fila}><div class="ficha">${frente}</div></li>`;
    const clave = `data-k="${h.esc([b.titulo, reloj && reloj.values[i], principal.values[i], segunda && segunda.values[i]].filter(Boolean).join('|'))}"`;
    if (!perezosa) return `<li ${fila}><details ${clave}><summary>${frente}</summary>${cuerpo()}</details></li>`;
    return `<li ${fila} data-texto="${cols.map(c => valor(c, i)).join(' ')}"><details ${clave} data-cuerpo="${cuerpos.push(cuerpo) - 1}"><summary>${frente}</summary></details></li>`;
  }), {ordenes, estados: placas[0] ? [...new Set(filas.map(estado))].filter(Boolean).slice(0, 8) : [], cuenta: true});
}

// Series contra el tiempo. Con una sola se lee su último valor; con varias, la leyenda dice el de cada una.
function grafica(b, lineas, valor) {
  lineas = lineas.filter(l => l.vs.filter(Number.isFinite).length > 1);
  if (!lineas.length) return bloque(b, sinNada(b));
  const suma = l => l.vs.reduce((x, y) => x + (y || 0), 0), ultimo = l => l.vs[l.vs.length - 1];
  lineas = [...lineas].sort((x, y) => suma(y) - suma(x)).slice(0, COLORES.length).map((l, i) => ({...l, color: l.color || COLORES[i]}));
  const max = Math.max(...lineas.flatMap(l => l.vs.filter(Number.isFinite)), 0) || 1;
  // El eje es el tiempo: cada serie cae en su hora aunque tenga menos puntos que otra.
  const horas = lineas.flatMap(l => l.ts), desde = Math.min(...horas), tramo = (Math.max(...horas) - desde) || 1, una = lineas.length === 1;
  const hora = t => tramo > 72e6 ? new Date(t).toLocaleDateString('es-ES', {day: 'numeric', month: 'short'}) : new Date(t).toLocaleTimeString('es-ES', {hour: '2-digit', minute: '2-digit'});
  return bloque(b, `${una ? `<p class="ultimo"><b>${valor(ultimo(lineas[0]))}</b><span>${lineas[0].label ? h.esc(lineas[0].label) + ' ahora' : 'ahora'}</span></p>` : ''}
    <div class="grafica"><s>${valor(max)}</s><svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><path class="guia" d="M0 7H100M0 51H100M0 95H100"/>${
    lineas.map(l => traza(l.vs, l.color, {min: 0, max, ts: l.ts, desde, tramo, sombra: una})).join('')}</svg></div>
    <div class="eje"><span>${hora(desde)}</span><span>${hora(desde + tramo)}</span></div>
    ${una ? '' : `<ul class="leyenda">${lineas.map(l => `<li><i style="background:${l.color}"></i>${h.esc(l.label)}<b>${valor(ultimo(l))}</b></li>`).join('')}</ul>`}`);
}
function lineas(b, series) {
  const todas = marcos(b, series).flatMap(m => {
    const n = m.cols.find(c => c.type === 'number'), t = m.cols.find(c => c.type === 'time');
    if (!n || !t) return [];
    const a = ajustes(b, {...n, ref: m.ref}), fijo = (a.color || {}).mode === 'fixed';
    return [{label: a.displayName || rotulo(n), vs: n.values, ts: t.values, a, fijo: fijo ? tinte(a) : ''}];
  });
  if (!todas.length) return bloque(b, sinNada(b));
  // Un mismo color para todas no distingue ninguna: solo se respeta si es propio de la serie.
  const usos = c => todas.filter(s => s.fijo === c).length;
  for (const s of todas) if (s.fijo && usos(s.fijo) === 1) s.color = s.fijo;
  const valor = v => h.esc(celda(v, {...todas[0].a, color: undefined, mappings: [], decimals: Number.isInteger(v) ? todas[0].a.decimals : todas[0].a.decimals || undefined}).texto);
  const ultimo = s => s.vs[s.vs.length - 1], suma = s => s.vs.reduce((x, y) => x + (y || 0), 0);
  const orden = [...todas].sort((x, y) => suma(y) - suma(x)), max = Math.max(...todas.map(ultimo).filter(Number.isFinite), 0);
  return grafica(b, todas, valor) + (todas.length > COLORES.length ? listado({titulo: `Las ${todas.length} series · ${b.titulo}`}, 'barras',
    orden.map(s => barra(s.label, celda(ultimo(s), {...s.a, color: undefined}).texto, max ? Math.max(0, ultimo(s) * 100 / max) || 0 : 0, ''))) : '');
}

// Continuidad: cada fila es una serie y cada trozo, el peor estado de su tramo.
function estados(b, series) {
  const filas = marcos(b, series).flatMap(m => m.cols.filter(c => c.type === 'number').map(c => ({name: rotulo(c), a: ajustes(b, c), vs: c.values})));
  if (!filas.length) return bloque(b, sinNada(b));
  const orden = {bad: 0, warn: 1, info: 2, good: 3, '': 4};
  return listado(b, 'tramos', filas.map(f => {
    const size = Math.max(1, Math.ceil(f.vs.length / 40)), trozos = [];
    for (let i = 0; i < f.vs.length; i += size) trozos.push(f.vs.slice(i, i + size).map(v => celda(v, f.a)).sort((x, y) => orden[x.tono] - orden[y.tono])[0]);
    const ahora = celda(f.vs[f.vs.length - 1], f.a);
    return `<li data-fila="${h.esc(ahora.texto)}"><div><b>${h.esc(f.name)}</b>${punto(ahora.tono, ahora.texto)}</div>
      <span class="segs">${trozos.map(t => `<i class="${t.tono}"></i>`).join('')}</span></li>`;
  }));
}

function registro(b, series) {
  const renglones = propias(b, series).flatMap(m => {
    const texto = m.cols.find(c => /^line$/i.test(c.name)) || m.cols.find(c => c.type === 'string'), t = m.cols.find(c => c.type === 'time');
    return texto ? texto.values.map((v, i) => ({t: t ? t.values[i] : NaN, v})) : [];
  }).sort((x, y) => y.t - x.t);
  if (!renglones.length) return bloque(b, sinNada(b));
  return listado(b, 'lineas', renglones.map(l => `<li data-fila=""><time>${Number.isFinite(l.t) ? cuando(l.t) : ''}</time><span>${h.esc(String(l.v).replace(/\s+/g, ' '))}</span></li>`));
}

// --- La pestaña «Panorama»: los mismos datos que en el PC, con el mismo cálculo.
const nombrar = (s, claves) => (claves || []).map(k => s.l[k]).filter(Boolean).join(' · ') || Object.values(s.l).filter(Boolean).join(' · ');
function tarjeta(D, c) {
  const serie = h.first(D, c.ref), v = serie ? serie.v : NaN;
  const tono = !Number.isFinite(v) ? '' : c.estado ? v === 1 ? 'good' : 'bad' : c.alert && v > 0 ? c.alert : c.falta && v === 0 ? 'bad' : '';
  const texto = c.estado && Number.isFinite(v) ? c.estado[v === 1 ? 0 : 1] : (c.signo && v > 0 ? '+' : '') + cifraCorta(v) + (c.unit === '%' && Number.isFinite(v) ? ' %' : '');
  return {titulo: c.label, v, tono, texto: llegando && !Number.isFinite(v) ? '…' : texto, nota: c.nota || (c.unit && c.unit !== '%' ? c.unit : ''), vs: serie ? serie.vs : []};
}
function listaPanorama(b, D) {
  const cfg = b.cfg, filas = cfg.refs.flatMap(ref => D[ref] || []);
  if (cfg.orden) filas.sort((x, y) => String(x.l[cfg.orden]).localeCompare(String(y.l[cfg.orden]), 'es', {numeric: true}));
  if (!filas.length) return bloque(b, `<p class="tranquilo">${mudo ? 'Sin datos: el colector no contesta' : ico('bien') + h.esc(cfg.vacio || 'Nada')}</p>`);
  return listado(b, 'filas', filas.map(s => {
    const url = cfg.url && /^https:\/\//.test(s.l[cfg.url] || '') ? s.l[cfg.url] : '', tono = (cfg.tonos || {})[s.l[cfg.tono]] || 'info';
    const va = url || (cfg.enlace && s.l[cfg.enlace[1]] ? cfg.enlace[0] + encodeURIComponent(s.l[cfg.enlace[1]]) : '');
    const dentro = cara({bad: 'aviso', warn: 'baja', good: 'bien'}[tono] || 'chispa', tono, nombrar(s, cfg.nombre), h.esc((cfg.detalle || []).map(k => s.l[k]).filter(Boolean).join(' · ')), va ? flecha : '');
    return `<li class="${tono}" data-fila="">${va ? ancla(va, '', dentro) : `<div class="ficha">${dentro}</div>`}</li>`;
  }), {cuenta: true});
}
function panorama(b, D) {
  const cfg = b.cfg;
  if (cfg.tipo === 'cifras') return cfg.cards.map(c => tarjeta(D, c));
  if (cfg.tipo === 'cuaderno') return cuadernoMovil(b, D);
  if (llegando && !['ref', 'refs', 'series', 'items'].some(k => [cfg[k] || []].flat(2).some(ref => D[ref]))) return bloque(b, sinNada(b));
  if (cfg.tipo === 'lista') return listaPanorama(b, D);
  const llamar = s => (cfg.traduce || {})[nombrar(s, cfg.nombre)] || nombrar(s, cfg.nombre), pon = v => h.esc(cifraCorta(v) + (cfg.unit ? ' ' + cfg.unit : ''));
  if (cfg.tipo === 'curva') return grafica(b, cfg.series.flatMap(([ref, label]) => (D[ref] || []).map(s => ({label: label || llamar(s), vs: s.vs, ts: s.ts}))), pon);
  const filas = (cfg.items ? cfg.items.map(([ref, label]) => ({label, v: h.value(D, ref)}))
    : (D[cfg.ref] || []).map(s => ({label: llamar(s), v: s.v, va: cfg.enlace && s.l[cfg.enlace[1]] ? cfg.enlace[0] + encodeURIComponent(s.l[cfg.enlace[1]]) : ''})))
    .filter(f => Number.isFinite(f.v)).sort((x, y) => y.v - x.v).slice(0, cfg.top || 8);
  if (!filas.length) return bloque(b, sinNada({def: {noValue: cfg.vacio}}));
  const max = cfg.unit === '%' ? 100 : Math.max(...filas.map(f => f.v), 1);
  const tono = v => cfg.bad !== undefined && v >= cfg.bad ? 'bad' : cfg.warn !== undefined && v >= cfg.warn ? 'warn' : '';
  return listado(b, 'barras', filas.map(f => barra(f.label, cifraCorta(f.v) + (cfg.unit ? ' ' + cfg.unit : ''), Math.max(f.v ? 1.5 : 0, f.v * 100 / max), tono(f.v), f.va)));
}

// Seguridad › Panorama: los críticos en grande, lo que hay que hacer primero y el reparto por gravedad.
function seguridad(b, D) {
  const [criticos, altos, arreglo, urgentes, explotados, probables] = b.cfg.cards.map(c => tarjeta(D, c));
  const vs = ((D[b.evolucion] || [])[0] || {vs: []}).vs, cambio = vs.length > 1 ? vs[vs.length - 1] - vs[0] : NaN;
  const heroe = {...criticos, titulo: 'Fallos críticos', vs, nota: !Number.isFinite(cambio) ? '' : cambio ? `${cifraCorta(Math.abs(cambio))} ${cambio < 0 ? 'menos' : 'más'} en el periodo` : 'Sin cambios en el periodo'};
  const fila = (c, icono, tono, titulo, detalle, va) => c.v > 0 ? `<li>${ancla(va, '', cara(icono, tono, titulo, detalle, `<b class="v">${h.esc(c.texto)}</b>${flecha}`))}</li>` : '';
  const hacer = fila(explotados, 'rayo', 'bad', 'Se están explotando', 'En ataques reales', '/d/infra-seguridad?dtab=Prioridad')
    + fila(arreglo, 'baja', 'warn', 'Ya tienen arreglo', 'Críticos con versión corregida', '/d/infra-seguridad?dtab=Prioridad')
    + fila(probables, 'pulso', 'warn', 'Muy probables', 'Se espera que los exploten pronto', '/d/infra-seguridad?dtab=Prioridad')
    + fila(urgentes, 'cubo', '', 'Contenedores urgentes', 'Con algún fallo crítico', '/d/infra-seguridad?dtab=Por%20equipo');
  const de = p => (D[b.gravedad] || []).filter(s => p.includes(s.l.prioridad)).reduce((n, s) => n + s.v, 0), total = (D[b.gravedad] || []).reduce((n, s) => n + s.v, 0);
  const partes = [['Críticos', de(['critica']), TINTAS.bad], ['Altos', de(['alta']), TINTAS.warn], ['Medios', de(['media']), TINTAS.info]];
  partes.push(['Resto', total - partes.reduce((n, p) => n + p[1], 0), TINTAS.idle]);
  return cifras([heroe]) + `<section class="card">${cabeza('Qué hacer primero')}${hacer ? `<ul class="filas">${hacer}</ul>` : `<p class="tranquilo">${Number.isFinite(criticos.v) ? ico('bien') + 'Nada urgente' : llegando ? 'Cargando…' : 'Sin datos'}</p>`}</section>`
    + (total ? `<section class="card">${cabeza('Por gravedad', '', `<small class="n">${cifraCorta(total)} en total</small>`)}<div class="reparto" aria-hidden="true">${partes.filter(p => p[1]).map(p => `<i style="flex:${Math.max(p[1] / total, .03).toFixed(4)};background:${p[2]}"></i>`).join('')}</div>
      <div class="cuatro">${partes.map(p => `<div><span><i style="background:${p[2]}"></i>${p[0]}</span><b>${cifraCorta(p[1])}</b></div>`).join('')}</div></section>` : Number.isFinite(altos.v) ? cifras([altos]) : '');
}

// Equipos › Panorama: primero los que fallan; los demás, por el uso que se elija.
function equipos(b, D, url) {
  const pedidos = new URLSearchParams(url).getAll('var-equipo').filter(v => v && v !== '$__all');
  const hosts = (D.ficha || []).filter(s => !pedidos.length || pedidos.includes(s.l.equipo)), docker = D.h_doc || [], red_ = red(D);
  const por = (ref, clave) => new Map((D[ref] || []).map(s => [s.l[clave], s])), cpu = por('cpue', 'nombre'), ram = por('rame', 'nombre'), disco = por('disco', 'equipo');
  const aviso = new Map((D.todo || []).filter(t => /no informa/.test(t.l.que)).map(t => [t.l.donde, t.l.detalle]));
  const ultimo = s => s ? s.v : NaN, tonos = {'En línea': 'good', 'Retraso': 'warn', 'Con retraso': 'warn'};
  const numero = v => Number.isFinite(v) ? v : '';
  const fichas = hosts.map(s => {
    const {equipo, maquina, estado, ip} = s.l, dentro = docker.filter(c => c.l.equipo === equipo), mias = red_.webs.filter(w => w.ip === ip);
    const malos = dentro.filter(c => c.l.estado !== 'running' || c.l.salud === 'unhealthy'), caidas = mias.filter(w => !w.ok);
    const uso = {cpu: ultimo(cpu.get(maquina)), ram: ultimo(ram.get(maquina)), disco: ultimo(disco.get(equipo))}, vivo = estado === 'En línea';
    const tono = !vivo ? tonos[estado] || 'bad' : malos.length || caidas.length ? 'warn' : 'good';
    const falla = [malos.length ? `${malos.length} con problemas` : '', caidas.length ? plural(caidas.length, 'web caída', 'webs caídas') : ''].filter(Boolean).join(' · ');
    const detalle = !vivo ? `${h.esc(estado)}${aviso.get(maquina) ? ' desde ' + h.esc(aviso.get(maquina)) : ''}` : falla ? `<em class="warn">${falla}</em>` : dentro.length ? plural(dentro.length, 'contenedor', 'contenedores') : h.esc(ip);
    const lado = (k, serie) => `<span class="m" data-m="${k}">${serie && serie.vs.length > 1 ? curvita(serie.vs, uso[k] > 90 ? TINTAS.bad : uso[k] > 75 ? TINTAS.warn : TINTAS.info, {min: 0, max: Math.max(60, ...serie.vs.filter(Number.isFinite))}) : ''}<b class="v ${uso[k] > 90 ? 'bad' : uso[k] > 75 ? 'warn' : ''}">${porcentaje(uso[k])}</b></span>`;
    const puntos = (nombres) => `<dd class="placas">${nombres.map(([t, n]) => punto(t, n)).join('')}</dd>`;
    return {vivo, html: `<li class="${tono}" data-fila="" data-nombre="${h.esc(maquina)}" data-estado="${{good: 0, warn: 1, bad: 2}[tono]}" data-cpu="${numero(uso.cpu)}" data-ram="${numero(uso.ram)}" data-disco="${numero(uso.disco)}"><details data-k="equipo ${h.esc(equipo)}"${pedidos.length === 1 ? ' open' : ''}>
      <summary>${cara(!vivo ? 'senal' : dentro.length ? 'cubo' : 'equipo', !vivo || tono === 'warn' ? tono : '', maquina, detalle, vivo ? `${lado('cpu', cpu.get(maquina))}${lado('ram', ram.get(maquina))}${lado('disco')}<span class="m" data-m="estado">${punto(tono, tono === 'good' ? estado : 'Revisar')}</span>` : '')}</summary>
      <div class="dentro">${vivo ? medida('CPU', uso.cpu) + medida('RAM', uso.ram) + medida('Disco', uso.disco) : ''}
      <dl><dt>Dirección</dt><dd class="copia">${h.esc(ip)}</dd><dt>Equipo</dt><dd>${h.esc(/^ct-\d+$/.test(equipo) ? 'CT ' + equipo.slice(3) : equipo)}</dd>
      ${dentro.length ? `<dt>Contenedores</dt>${puntos(dentro.map(c => [malos.includes(c) ? 'bad' : 'good', c.l.contenedor]))}` : ''}${mias.length ? `<dt>Webs</dt>${puntos(mias.map(w => [w.ok ? 'good' : 'bad', w.name]))}` : ''}</dl>
      ${ancla(`/d/infra-servicios?dtab=Inventario&var-equipo=${encodeURIComponent(equipo)}`, 'abrir', 'Ver su ficha completa')}</div></details></li>`};
  });
  const malos = fichas.filter(f => !f.vivo), vivos = fichas.filter(f => f.vivo), cuentas = b.cfg.cards.map(c => tarjeta(D, c));
  return (malos.length ? `<section class="card alerta" data-lista="Fallan" data-primeras="50"><ul class="filas">${malos.map(f => f.html).join('')}</ul></section>` : '')
    + (vivos.length ? `<section class="card" data-lista="En línea" data-primeras="8" data-tramo="24 h" data-busca>${cabeza('En línea', '', elige('data-orden', 'Ordenar por', ORDENES, 'ram'))}<ul class="filas">${vivos.map(f => f.html).join('')}</ul>${VER_MAS}</section>` : malos.length ? '' : bloque({titulo: 'Equipos'}, sinNada({})))
    + (cuentas.length ? `<section class="card cifras"><div class="rejilla tres">${cuentas.map(c => dato(c)).join('')}</div></section>` : '')
    + (red_.otros.length && !pedidos.length ? `<section class="card" data-lista="Sin agente">${cabeza('Sin agente', 'Solo se sabe si están encendidos')}<ul class="pares">${red_.otros.map(s =>
      `<li data-fila=""><div class="va"><span>${h.esc(s.l.nombre)}</span>${punto(s.v === 1 ? 'good' : 'idle', s.v === 1 ? 'Encendido' : 'Apagado')}</div></li>`).join('')}</ul>${red_.otros.length > PRIMERAS ? VER_MAS : ''}</section>` : '');
}

function render(D, h, series, espera = false, url = '') {
  const dibujar = {cifra, medidor, tabla, lineas, estados, registro, columnas, tarta, mapa};
  mudo = !(D.ficha || []).length;
  llegando = espera;
  let html = '', juntas = [];
  const soltar = () => { if (juntas.length) html += cifras(juntas); juntas = []; };
  for (const b of BLOQUES) {
    if (b.tipo === 'cifra' || b.tipo === 'medidor') { juntas.push(dibujar[b.tipo](b, series)); continue; }
    if (b.tipo === 'panorama' && b.cfg.tipo === 'cifras') { juntas.push(...panorama(b, D)); continue; }
    soltar();
    html += b.tipo === 'equipos' ? equipos(b, D, url) : b.tipo === 'seguridad' ? seguridad(b, D) : b.tipo === 'panorama' ? panorama(b, D) : dibujar[b.tipo](b, series);
  }
  soltar();
  const ayuda = BLOQUES.filter(b => b.desc);
  return html + (ayuda.length ? `<section class="card ayudas"><details data-k="ayuda"><summary>${cara('info', 'idle', 'Qué significa cada dato', '')}</summary>
    <dl class="ayuda">${ayuda.map(b => `<dt>${h.esc(b.titulo)}</dt><dd>${h.esc(b.desc)}</dd>`).join('')}</dl></details></section>` : '');
}
