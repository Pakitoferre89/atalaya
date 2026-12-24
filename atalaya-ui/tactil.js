// Piezas propias de la vista de teléfono. Va detrás de base.js, que comparte con el PC y no cambia;
// nada de lo que hay aquí llega a los paneles de escritorio.
const TRAZOS = {
  casa: '<path d="M4 11l8-7 8 7v8a1.500 1.500 0 0 1-1.500 1.500h-13A1.500 1.500 0 0 1 4 19z"/><path d="M9.500 20.500V14h5v6.500"/>',
  equipo: '<rect x="3.500" y="4" width="17" height="7" rx="2.200"/><rect x="3.500" y="13" width="17" height="7" rx="2.200"/><path d="M7.500 7.500h.01M7.500 16.500h.01M11.500 7.500h5M11.500 16.500h5"/>',
  cubo: '<path d="M12 3l8 4.500v9L12 21l-8-4.500v-9z"/><path d="M4.300 7.700L12 12l7.700-4.300M12 12v8.700"/>',
  escudo: '<path d="M12 3l7.500 2.800v5.700c0 4.600-3 8-7.500 9.500-4.500-1.500-7.500-4.900-7.500-9.500V5.800z"/>',
  papelera: '<path d="M4.500 7h15M9.500 7V4.500h5V7M6.500 7l.8 12.500h9.400L17.500 7M10.500 11v5M13.500 11v5"/>',
  mas: '<path d="M5.500 12h.01M12 12h.01M18.500 12h.01" stroke-width="3.400"/>',
  derecha: '<path d="M9 5l7 7-7 7"/>', abajo: '<path d="M5 9l7 7 7-7"/>',
  lupa: '<circle cx="11" cy="11" r="6.500"/><path d="M16 16l4.500 4.500"/>', cerrar: '<path d="M6 6l12 12M18 6L6 18"/>',
  senal: '<path d="M3 3l18 18M8.500 15.500a5 5 0 0 1 5-1.200M5.500 12a9 9 0 0 1 4.200-2.400M14.500 9.600A9 9 0 0 1 18.500 12M12 19h.01"/>',
  baja: '<path d="M12 4v11M7.500 11l4.500 4.500 4.500-4.500M5 20h14"/>', filtro: '<path d="M4 7h16M7 12h10M10 17h4"/>',
  rayo: '<path d="M13 3L5 13.500h6L10.500 21 19 10.500h-6z"/>', globo: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  pulso: '<path d="M3 12h4l3-8 4 16 3-8h4"/>', nube: '<path d="M7 18.500a4 4 0 0 1-.4-8 5.500 5.500 0 0 1 10.600-1.200A4.600 4.600 0 0 1 17 18.500z"/>',
  chispa: '<path d="M12 3l2 6 6 3-6 2-2 7-2-7-6-2 6-3z"/>', bien: '<path d="M5 12.500l4.500 4.500L19 7"/>',
  aviso: '<path d="M12 4l9 16H3zM12 10v4M12 17h.01"/>', pantalla: '<rect x="3" y="4.500" width="18" height="12" rx="2.200"/><path d="M9 20h6M12 16.500V20"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>', codigo: '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4"/>'
};
const ico = (name, cls = '') => `<svg class="ic${cls ? ' ' + cls : ''}" viewBox="0 0 24 24" aria-hidden="true">${TRAZOS[name] || ''}</svg>`;
const TINTAS = {good: '#30D158', warn: '#FF9F0A', bad: '#FF453A', info: '#0A84FF', idle: '#64748B', '': '#0A84FF'};
// Series de una gráfica: distinguibles también con daltonismo sobre el fondo de las tarjetas.
const COLORES = ['#0A84FF', '#1FA98C', '#9A7BFF', '#C98500', '#D9558C'];

const cifraCorta = v => !Number.isFinite(v) ? '—' : Math.abs(v) >= 1e6 ? h.num(v / 1e6, 1) + ' M'
  : Math.abs(v) >= 1e4 ? h.num(v / 1e3, 1) + ' k' : Number.isInteger(v) || Math.abs(v) >= 100 ? Math.round(v).toLocaleString('es-ES', {useGrouping: 'always'}) : h.num(v, 1);
const porcentaje = (v, d = 0) => Number.isFinite(v) ? h.num(v, d) + ' %' : '—';
const plural = (n, uno, varios) => `${n} ${n === 1 ? uno : varios}`;

// Grafana nombra sus pestañas en la dirección con guiones: con espacios abre siempre la primera.
const pestana = titulo => String(titulo).trim().replace(/\s+/g, '-');
// La misma página en su vista de móvil, con su pestaña y sus filtros.
const enlaceMovil = url => {
  const m = /^\/d\/infra-(\w+)(?:\/[^?]*)?(?:\?(.*))?$/.exec(url);
  if (!m || m[1] === 'movil') return url;
  const resto = (m[2] || '').split('&').filter(p => p && !/^(kiosk|escritorio)(=|$)/.test(p))
    .map(p => /^dtab=/.test(p) ? p.replace(/%20|\+/g, '-') : p).join('&');
  return `/d/infra-movil${m[1] === 'inicio' ? '' : '-' + m[1]}?kiosk${resto ? '&' + resto : ''}`;
};
// Ningún enlace del contenido sale a una página de PC: se cambia aquí, venga de donde venga.
const enMovil = html => html.replace(/href="(\/d\/infra-[^"]*)"/g, (_, url) => `href="${h.esc(enlaceMovil(url.replace(/&amp;/g, '&')))}"`);
const ancla = (url, clase, dentro) => `<a${clase ? ` class="${clase}"` : ''} href="${h.esc(url)}"${/^https/.test(url) ? ' target="_blank" rel="noopener"' : ''}>${dentro}</a>`;

// Lo que se deduce de Proxmox y del proxy: a qué equipo va cada web, el cortafuegos y quién no tiene agente.
const red = D => {
  const guests = (D.pve || []).filter(s => /^(lxc|qemu)\//.test(s.l.recurso || ''));
  const cortafuegos = guests.find(s => /opnsense|pfsense/i.test(s.l.nombre));
  const known = new Set((D.ficha || []).map(f => f.l.maquina)), up = new Map((D.h_web || []).map(s => [s.l.web, s.v]));
  return {cortafuegos, otros: guests.filter(s => s !== cortafuegos && !known.has(s.l.nombre)),
    webs: (D.web || []).map(s => ({name: s.l.web, ip: String(s.l.destino || '').split(':')[0], ok: up.get(s.l.web) !== 0}))};
};

// --- Gráficas
let trazas = 0;
// Una curva suave con su sombra. Los puntos van en un lienzo de 100 × 100 que se estira; ts, si hay, manda en el eje.
const camino = puntos => puntos.reduce((d, p, i) => {
  if (!i) return `M${p[0]},${p[1]}`;
  const a = puntos[i - 1], m = ((a[0] + p[0]) / 2).toFixed(2);
  return `${d}C${m},${a[1]} ${m},${p[1]} ${p[0]},${p[1]}`;
}, '');
function traza(vs, color, {min, max, ts, desde, tramo, sombra = true} = {}) {
  const todos = vs.filter(Number.isFinite);
  if (todos.length < 2) return '';
  const bajo = min ?? Math.min(...todos), alto = (max ?? Math.max(...todos)) - bajo || 1, puntos = [];
  vs.forEach((v, i) => {
    if (Number.isFinite(v)) puntos.push([ts ? (ts[i] - desde) * 100 / tramo : i * 100 / (vs.length - 1), 95 - (v - bajo) * 88 / alto].map(n => Math.round(n * 100) / 100));
  });
  const d = camino(puntos), id = `traza-${PAGE}-${VISTA.replace(/\W/g, '')}-${trazas++}`;
  return (sombra ? `<defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop stop-color="${color}" stop-opacity=".30"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
    <path d="${d}L${puntos[puntos.length - 1][0]},100L${puntos[0][0]},100z" fill="url(#${id})"/>` : '')
    + `<path d="${d}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>`;
}
const curvita = (vs, color = TINTAS.info, limites = {}) => {
  const dentro = traza(vs || [], color, limites);
  return dentro ? `<svg class="curvita" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">${dentro}</svg>` : '';
};
function anillo({total, health, tone}) {
  const vuelta = 2 * Math.PI * 43;
  return `<svg viewBox="0 0 100 100" class="anillo" role="img" aria-label="Salud: ${total ? health + ' de 100' : 'sin datos'}"><circle cx="50" cy="50" r="43"/>
    <circle cx="50" cy="50" r="43" class="arco" style="stroke:${TINTAS[tone]}" stroke-dasharray="${(total ? health / 100 * vuelta : 0).toFixed(1)} ${vuelta.toFixed(1)}"/>
    <text x="50" y="60">${total ? health : '—'}</text></svg>`;
}

// --- Piezas de las tarjetas
const flecha = ico('derecha', 'ch');
const cuadro = (icono, tono = '') => `<span class="q ${tono}">${ico(icono)}</span>`;
// Una fila: icono, nombre, detalle y lo que vaya a la derecha.
const cara = (icono, tono, titulo, detalle, derecha = '') => `${icono ? cuadro(icono, tono) : ''}<div><b>${h.esc(titulo)}</b>${detalle ? `<span>${detalle}</span>` : ''}</div>${derecha}`;
const medida = (label, v, tono) => `<div class="uso"><span>${label}</span><u><i class="${tono ?? (v > 90 ? 'bad' : v > 75 ? 'warn' : '')}" style="width:${Math.min(100, Math.max(0, v || 0)).toFixed(1)}%"></i></u><b>${porcentaje(v)}</b></div>`;
const punto = (tono, texto) => `<em class="placa ${tono}">${h.esc(String(texto).replace(/^[●•○✓⚠]\uFE0F?\s*/, ''))}</em>`;
const cabeza = (titulo, sub = '', derecha = '') => `<header><h2>${h.esc(titulo)}${sub ? `<small>${h.esc(sub)}</small>` : ''}</h2>${derecha}</header>`;
const elige = (atributo, etiqueta, opciones, elegido) => `<label class="mini"><span>${h.esc((opciones.find(o => o[0] === elegido) || opciones[0])[1])}</span>${ico('abajo')}<select ${atributo} aria-label="${h.esc(etiqueta)}">${
  opciones.map(([v, t]) => `<option value="${h.esc(v)}"${v === elegido ? ' selected' : ''}>${h.esc(t)}</option>`).join('')}</select></label>`;
const VER_TODOS = '<button type="button" class="ver" data-todos>Ver todos</button>';
const VER_MAS = '<p class="nada" data-nada hidden>Nada coincide</p><button type="button" class="mas" data-mas hidden>Mostrar más</button>';

// --- Ordenar equipos: por uso (de más a menos) o por estado (primero lo que va mal)
const ORDENES = [['estado', 'Estado'], ['cpu', 'CPU'], ['ram', 'RAM'], ['disco', 'Disco']];
const comparaOrden = (clave, a, b) => {
  const x = a[clave], y = b[clave], hueco = v => v === undefined || v === null || v === '' || Number.isNaN(Number(v));
  return hueco(x) - hueco(y) || (hueco(x) ? 0 : Number(y) - Number(x)) || String(a.nombre).localeCompare(String(b.nombre), 'es', {numeric: true});
};
