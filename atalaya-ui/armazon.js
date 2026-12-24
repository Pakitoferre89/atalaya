// Armazón de la vista de teléfono: cabecera, título, subpestañas, menú de cristal, paneles que suben
// y memoria de lo que se tenía abierto. PAGE, VISTA, VISTAS, PERIODO, FIJO y FILTROS los escribe
// grafana-atalaya.py delante de este código.
const SECCIONES = [['infra-inicio', 'Resumen', 'casa', ''], ['infra-servicios', 'Equipos', 'equipo', ''], ['infra-pve', 'Proxmox', 'cubo', ''],
  ['infra-seguridad', 'Seguridad', 'escudo', ''], ['infra-npm', 'Tráfico', 'pulso', 'Visitas, errores y conexiones'],
  ['infra-cloudflare', ATAQUES, 'nube', CASA.cloudflare ? 'Bloqueos y ataques' : 'Intentos vistos en Nginx'],
  ['infra-agentes', 'Agentes IA', 'chispa', 'Repasos y propuestas']].filter(s => !OCULTAS.includes(s[0]));
const FIJAS = 4;                                        // las que están siempre en la barra; el resto, en «Más»
const PERIODOS = [['now-15m', '15 min'], ['now-1h', '1 h'], ['now-3h', '3 h'], ['now-6h', '6 h'], ['now-24h', '24 h'],
  ['now-26h', '26 h'], ['now-7d', '7 días'], ['now-30d', '30 días']];

// Los detalles que se dibujan al abrirlos (las tablas de cientos de filas).
const cuerpos = [];
// Las filas de las listas enormes, sin montar. La página solo lleva las que se están viendo.
const guardadas = [], ENORME = 150;

// Los filtros de la sección que usa esta subpestaña. Son los del PC y viajan en la dirección.
function filtros(D, url) {
  const puestos = new URLSearchParams(url), activos = [];
  const campos = FILTROS.map(f => {
    const suyos = puestos.getAll('var-' + f.name), elegido = suyos.length === 1 ? suyos[0] : suyos.length ? '' : String(f.def);
    if (f.texto) {
      if (elegido) activos.push([f, elegido]);
      return `<label class="ancho"><span>${h.esc(f.label)}</span><input type="search" data-var="${f.name}" value="${h.esc(elegido)}" autocomplete="off" autocapitalize="off" enterkeyhint="search"></label>`;
    }
    const [ref, valor, texto] = f.de || [], vistos = new Map(f.opciones);
    const suyas = (D[ref] || []).filter(s => s.l[valor]).map(s => [s.l[valor], s.l[texto] || s.l[valor]]).sort((a, b) => a[1].localeCompare(b[1], 'es', {numeric: true}));
    for (const [v, t] of suyas) vistos.set(v, t);
    if (suyos.length > 1) vistos.set('', `Varios (${suyos.length})`);
    else if (!vistos.has(elegido)) vistos.set(elegido, elegido);
    if (elegido !== String(f.def)) activos.push([f, vistos.get(elegido)]);
    return `<label><span>${h.esc(f.label)}</span><i class="caja"><select data-var="${f.name}">${[...vistos].map(([v, t]) =>
      `<option value="${h.esc(v)}"${v === elegido ? ' selected' : ''}>${h.esc(t)}</option>`).join('')}</select>${ico('abajo')}</i></label>`;
  });
  return {campos, activos};
}

const hoja = (id, titulo, dentro) => `<div class="hoja" id="hoja-${id}" role="dialog" aria-label="${titulo}">${dentro}</div>`;
// Lo que se elige en un desplegable, con el diseño de Atalaya en vez de la lista del propio teléfono.
const opciones = (titulo, lista, elegido) => `<header><h2>${h.esc(titulo)}</h2></header><div role="listbox" aria-label="${h.esc(titulo)}">${lista.map(([v, t]) =>
  `<button type="button" role="option" ${v === elegido ? 'class="on" aria-selected="true"' : 'aria-selected="false"'} data-opcion="${h.esc(v)}"><b>${h.esc(t)}</b>${v === elegido ? ico('bien', 'aqui') : ''}</button>`).join('')}</div>`;

// Lo que Atalaya tiene por delante: junto por hora y por tipo de trabajo, no una fila por tarea.
const TRABAJOS = {sobra: ['Quitar lo que sobra', 'papelera', true], parches: ['Parches de seguridad', 'escudo', true],
  desplegar: ['Actualizar la aplicación', 'baja', true], app: ['Versión nueva', 'baja'], imagen: ['Imagen nueva', 'cubo'],
  propias: ['Imágenes propias', 'cubo', true], plataforma: ['Imágenes de Monitoring', 'cubo'], base: ['Versión de la base de datos', 'equipo'],
  sistema: ['Versión de Debian', 'equipo'], retroporte: ['Backport de Debian', 'escudo'], reversion: ['Vuelta atrás', 'pulso']};
const SENAS = {good: 'bien', info: 'baja', viola: 'lupa', warn: 'aviso', viejo: 'aviso', bad: 'aviso', idle: 'senal'};
const enumera = l => l.length < 2 ? l.join('') : `${l.slice(0, -1).join(', ')} y ${l[l.length - 1]}`;
const cuandoToca = (s, ahora) => {
  const dia = t => new Date(t * 1000).toLocaleDateString('es-ES', {day: '2-digit', month: '2-digit'});
  const nombre = dia(s) === dia(ahora) ? 'Hoy' : dia(s) === dia(ahora + 86400) ? 'Mañana' : dia(s);
  return `${nombre}, ${new Date(s * 1000).toLocaleTimeString('es-ES', {hour: '2-digit', minute: '2-digit'})}`;
};
function hojaActividad(p, ahora, visto) {
  const e = p.e || {}, turnos = new Map();
  for (const x of e.espera || []) {
    const cita = x.estado === 'Programada' && x.cuando ? x.cuando : 0, [titulo, icono, equipos] = TRABAJOS[x.tipo] || [x.que, 'pulso'];
    if (!turnos.has(cita)) turnos.set(cita, new Map());
    const filas = turnos.get(cita), limpio = String(x.equipo || '').replace(/_/g, ' '), nombre = limpio.charAt(0).toLocaleUpperCase('es') + limpio.slice(1);
    if (!filas.has(titulo)) filas.set(titulo, {icono, de: []});
    if (TRABAJOS[x.tipo]) filas.get(titulo).de.push(equipos ? (x.tipo === 'desplegar' || x.tipo === 'propias' ? nombre : limpio) : String(x.que).replace(titulo + ' · ', ''));
  }
  const turno = ([cita, filas]) => `<section class="turno ${cita ? 'info' : 'warn'}"><header><h3>${cita ? cuandoToca(cita, ahora) : 'Esperan tu botón'}</h3><small>${cita ? 'Se aplican solas' : 'En Telegram'}</small></header>
    <ul>${[...filas].map(([titulo, f]) => `<li>${cuadro(f.icono)}<div><b>${h.esc(titulo)}</b>${f.de.length ? `<span>${h.esc(enumera(f.de))}</span>` : ''}</div>${f.de.length > 1 ? `<em>${f.de.length}</em>` : ''}</li>`).join('')}</ul></section>`;
  const fechas = [['Último análisis', fecha(e.analisis)], ['Último cambio', e.cambio ? fecha(e.cambio) : 'Sin registrar'], ['Sincronización', fecha(e.sincronizado)], ['Vista refrescada', visto]];
  return `<div class="act ${p.tone}"><div class="tope"><i class="asa"></i><div class="cabeza">${cuadro(SENAS[p.tone] || 'pulso')}<div><h2>${h.esc(p.nombre)}</h2><p>${h.esc(p.texto)}</p></div><button type="button" class="fuera" data-cerrar aria-label="Cerrar">${ico('cerrar')}</button></div></div>
    ${(e.operaciones || []).length ? `<div class="pulso">${e.operaciones.map(o => cambioPulso(o, ahora)).join('')}</div>` : ''}
    ${[...turnos].sort((a, b) => (a[0] || Infinity) - (b[0] || Infinity)).map(turno).join('')}
    ${p.e ? `<dl>${fechas.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''}</div>`;
}

// opciones: periodo elegido, si aún se está cargando, la dirección y la hora de los datos.
function armazon(D, cuerpo, periodo = PERIODO, espera = false, url = '', hora = '') {
  const e = espera ? {n: 0, tone: 'idle', text: 'Cargando…'} : h.estado(D.todo || [], D.ficha || []);
  const ahora = Date.now() / 1000, vivo = pulso(D, ahora);
  const tag = e.n ? 'a' : 'div', dicho = e.n ? plural(e.n, 'aviso', 'avisos') : e.tone === 'idle' && !espera ? 'Sin datos' : e.text;
  const aqui = SECCIONES.findIndex(s => s[0] === PAGE), nombre = (SECCIONES[aqui] || [])[1] || 'Atalaya', pocas = VISTAS.length <= 3;
  const periodos = PERIODOS.some(p => p[0] === periodo) ? PERIODOS : [[periodo, 'Otro'], ...PERIODOS];
  const lista = (atributo, etiqueta, opciones, elegido, clase) => `<label class="sel ${clase}"><span>${h.esc(opciones.find(o => o[0] === elegido)[1])}</span>${ico('abajo')}<select ${atributo} aria-label="${etiqueta}">${
    opciones.map(([v, t]) => `<option value="${h.esc(v)}"${v === elegido ? ' selected' : ''}>${h.esc(t)}</option>`).join('')}</select></label>`;
  const vistas = pocas ? `<div class="seg vistas" role="group" aria-label="Vistas" style="--n:${VISTAS.length};--i:${VISTAS.indexOf(VISTA)}"><i class="dedo"></i>${VISTAS.map(v =>
    `<button type="button" ${v === VISTA ? 'class="on" aria-current="true" ' : ''}data-vista="${h.esc(v)}">${h.esc(v)}</button>`).join('')}</div>`
    : lista('data-vistas', 'Vista', VISTAS.map(v => [v, v]), VISTA, 'vistas');
  const {campos, activos} = filtros(D, url), propio = /data-busca/.test(cuerpo);
  const cuando = periodo ? lista('data-periodo', 'Periodo', periodos, periodo, 'cuando') : !pocas && !propio && FIJO && FIJO !== 'ahora' ? `<small class="fijo">${h.esc(FIJO[0].toUpperCase() + FIJO.slice(1))}</small>` : '';
  const boton = campos.length && !propio ? `<button type="button" class="sel boton${activos.length ? ' puesto' : ''}" data-hoja="filtros" aria-expanded="false" aria-label="Filtros${activos.length ? ': ' + activos.length : ''}">${ico('filtro')}</button>` : '';
  const buscador = `<label class="bus" data-busca>${ico('lupa')}<input type="search" placeholder="Buscar" aria-label="Buscar en esta página" autocomplete="off" autocapitalize="off" enterkeyhint="search"></label>`;
  // El buscador es uno para toda la página, y solo si hay alguna lista larga que lo merezca.
  const largas = propio || (cuerpo.match(/data-larga/g) || []).length > 0;
  const enlace = ([uid, name, icon]) => `<a ${uid === PAGE ? 'class="on" aria-current="page" ' : ''}href="${enlaceMovil('/d/' + uid)}">${ico(icon)}<b>${name}</b></a>`;
  const enMas = aqui >= FIJAS;
  return `<div class="at movil" data-sitio="${h.esc(PAGE + '|' + VISTA)}" data-lugar="${aqui}">
  <div class="rollo">
    <div class="cima"><div class="marca">${h.logo()}<span><b>Atalaya</b><b aria-hidden="true">${nombre}</b></span></div>
      <${tag} class="veredicto ${e.tone}"${e.n ? ` href="${h.esc(enlaceMovil(e.url))}" aria-label="${h.esc(e.text)}"` : ''}><i></i><span>${dicho}</span></${tag}></div>
    <div class="titulo"><h1>${nombre}</h1>${espera ? '<small class="hora">Cargando…</small>' : `<button type="button" class="hora sinc ${vivo.tone}" data-hoja="pulso" aria-expanded="false" aria-label="Atalaya: ${h.esc(vivo.nombre)}. ${h.esc(vivo.texto)}"><i></i>${h.esc(vivo.nombre)}${ico('abajo', 'ch')}</button>`}</div>
    <div class="ctl">${vistas}${propio ? buscador : ''}${cuando || boton ? `<div class="lado">${cuando}${boton}</div>` : ''}</div>
    ${largas && !propio ? `<div class="ctl">${buscador}</div>` : ''}
    ${activos.length ? `<div class="ctl fichas-puestas">${activos.map(([f, t]) => `<button type="button" class="ficha-puesta" data-quitar="${f.name}" data-def="${h.esc(f.def)}" aria-label="Quitar el filtro ${h.esc(f.label)}"><span>${h.esc(t)}</span>${ico('cerrar')}</button>`).join('')}</div>` : ''}
    <main>${enMovil(cuerpo)}</main>
    <p class="nada nadie" hidden>Nada coincide con tu búsqueda</p>
  </div>
  <div class="velo"></div>
  <nav class="barra" aria-label="Secciones" style="--i:${Math.min(aqui, FIJAS)}"><i class="luz"></i>${SECCIONES.slice(0, FIJAS).map(enlace).join('')}
    <button type="button" ${enMas ? 'class="on" ' : ''}data-hoja="mas" aria-expanded="false" aria-controls="hoja-mas">${ico('mas')}<b>Más</b></button></nav>
  <div class="tapa"></div>
  ${hoja('mas', 'Más secciones', SECCIONES.slice(FIJAS).map(([uid, name, icon, que]) =>
    `<a ${uid === PAGE ? 'class="on" aria-current="page" ' : ''}href="${enlaceMovil('/d/' + uid)}">${cara(icon, '', name, que, uid === PAGE ? ico('bien', 'aqui') : flecha)}</a>`).join('')
    + `<a class="escritorio" href="/d/${PAGE}?escritorio=1&amp;dtab=${h.esc(encodeURIComponent(pestana(VISTA)))}" target="_self">${cara('pantalla', 'idle', 'Versión de escritorio', '', flecha)}</a>`
    + (typeof navigator !== 'undefined' && /AtalayaApp/.test(navigator.userAgent) ? `<a href="atalaya:servidor">${cara('escudo', 'idle', 'Servidor vinculado', '', flecha)}</a>` : ''))}
  ${boton ? hoja('filtros', 'Filtros', `<header><h2>Filtros</h2><button type="button" class="ver" data-cerrar>Listo</button></header><div class="campos">${campos.join('')}</div>`) : ''}
  ${espera ? '' : hoja('pulso', 'Qué está haciendo Atalaya', hojaActividad(vivo, ahora, hora || '—'))}
  ${hoja('elegir', 'Elegir', '')}</div>`;
}

// Una lista larga enseña las primeras; buscar o filtrar mira en todas.
const PRIMERAS = 5, SIGUIENTES = 25;
const LETRAS = {amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'"};
const alPie = texto => texto.replace(/&(amp|lt|gt|quot|#39);/g, (_, k) => LETRAS[k]).toLocaleLowerCase('es');
// Las filas guardadas que tienen ese estado y ese texto.
function coinciden(filas, filtro, texto) {
  if (!filtro && !texto) return filas;
  filas.claves = filas.claves || filas.map(f => [alPie((f.match(/ data-fila="([^"]*)"/) || ['', ''])[1]), alPie((f.match(/ data-texto="([^"]*)"/) || ['', f.replace(/<[^>]*>/g, ' ')])[1])]);
  const estado = (filtro || '').toLocaleLowerCase('es');
  return filas.filter((_, i) => (!estado || filas.claves[i][0] === estado) && (!texto || filas.claves[i][1].includes(texto)));
}
const montadas = new WeakMap();                          // qué filas tiene puestas cada lista enorme
// Los datos nuevos traen el desplegable de cero; la lista sigue filtrada, así que se vuelve a decir por qué.
function recordar(lista, yo) {
  const campo = lista.querySelector('[data-filtro]'), {filtro} = yo.listas[lista.dataset.lista] || {};
  if (!campo || !filtro) return;
  if (![...campo.options].some(o => o.value === filtro)) campo.add(Object.assign(lista.ownerDocument.createElement('option'), {value: filtro, textContent: filtro}));
  campo.value = filtro;
  campo.closest('label').querySelector('span').textContent = filtro;
}

function filtrar(lista, yo) {
  const mio = yo.listas[lista.dataset.lista] || {}, texto = (yo.busca || '').trim().toLocaleLowerCase('es');
  const todas = guardadas[lista.dataset.guardadas], filas = todas ? [] : [...lista.querySelectorAll('[data-fila]')], primeras = Number(lista.dataset.primeras ?? PRIMERAS), tope = texto ? SIGUIENTES + (mio.tope || 0) : mio.tope || primeras;
  let vistas = 0, posibles = 0;
  if (todas) {
    const valen = coinciden(todas, mio.filtro, texto), ahora = valen.slice(0, tope), antes = montadas.get(lista) || [], ul = lista.querySelector('ul');
    const sigue = antes.length <= ahora.length && antes.every((f, i) => f === ahora[i]);      // «Mostrar más» solo añade
    if (!sigue || !antes.length) ul.replaceChildren();
    const nuevas = lista.ownerDocument.createElement('ul');
    nuevas.innerHTML = enMovil(ahora.slice(sigue ? antes.length : 0).join(''));
    yo.enganchar(nuevas);
    ul.append(...nuevas.childNodes);
    montadas.set(lista, ahora);
    posibles = valen.length;
    vistas = ahora.length;
  }
  for (const fila of filas) {
    const vale = (!mio.filtro || fila.dataset.fila === mio.filtro) && (!texto || (fila.dataset.texto || fila.textContent).toLocaleLowerCase('es').includes(texto));
    posibles += vale;
    fila.hidden = !vale || vistas >= tope;
    vistas += !fila.hidden;
  }
  const mas = lista.querySelector('[data-mas]'), nada = lista.querySelector('[data-nada]'), todos = lista.querySelector('[data-todos]');
  const abierta = tope > primeras;
  if (mas) { mas.hidden = posibles <= vistas || (!!todos && !abierta && !texto); mas.textContent = abierta || texto ? `Mostrar ${Math.min(SIGUIENTES, posibles - vistas)} más` : `Ver todos (${posibles})`; }
  if (todos) { todos.hidden = !!texto || posibles <= primeras; todos.textContent = abierta ? 'Ver menos' : 'Ver todos'; }
  if (nada) nada.hidden = posibles > 0;
  lista.classList.toggle('vacia', !posibles);
  lista.classList.toggle('plegada', !vistas);
}

// Ordena las fichas de un equipo a otro sitio, deslizándolas como en iOS.
function ordenar(lista, clave, win, suave) {
  const ul = lista.querySelector('ul'), filas = [...ul.children], antes = new Map(filas.map(f => [f, f.hidden ? null : f.getBoundingClientRect().top]));
  ul.dataset.ver = clave;
  const datos = new Map(filas.map(f => [f, {nombre: f.dataset.nombre, estado: f.dataset.estado, cpu: f.dataset.cpu, ram: f.dataset.ram, disco: f.dataset.disco}]));
  ul.append(...filas.sort((a, b) => comparaOrden(clave, datos.get(a), datos.get(b))));
  const rotulo = lista.querySelector('[data-orden]').closest('label').querySelector('span');
  rotulo.textContent = ORDENES.find(o => o[0] === clave)[1] + (lista.dataset.tramo && /cpu|ram/.test(clave) ? ' · ' + lista.dataset.tramo : '');
  return () => {
    if (!suave || win.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    for (const f of filas) {
      if (f.hidden) continue;
      const de = antes.get(f), va = f.getBoundingClientRect().top;
      if (de !== null && Math.abs(de - va) > 1) f.animate([{transform: `translateY(${de - va}px)`}, {transform: 'none'}], {duration: 420, easing: 'cubic-bezier(.32,.72,0,1)'});
      else if (de === null) f.animate([{opacity: 0}, {opacity: 1}], {duration: 260});
    }
  };
}

// En tableta, dos columnas: cada tarjeta va a la más corta y ya no se mueve al desplegar otra.
function repartir(main) {
  const sueltas = [...main.querySelectorAll(':scope>.columna')].flatMap(c => [...c.children]);
  const tarjetas = (sueltas.length ? sueltas : [...main.children]).sort((a, b) => a.dataset.sitio - b.dataset.sitio);
  tarjetas.forEach((t, i) => { t.dataset.sitio = i; });
  if (main.closest('.movil').clientWidth < 700) { main.replaceChildren(...tarjetas); return; }
  const columnas = [0, 1].map(() => Object.assign(main.ownerDocument.createElement('div'), {className: 'columna'}));
  main.replaceChildren(...columnas);
  for (const t of tarjetas) columnas[columnas[1].offsetHeight < columnas[0].offsetHeight ? 1 : 0].append(t);
}

// --- El puente. Al cambiar de sitio, Grafana quita la vista entera, menú incluido, y no pinta la siguiente hasta tener
// sus datos. Mientras tanto se enseña, fuera de su panel, lo último que se vio de ese sitio o su hueco con el menú puesto.
const FOTO = 15 * 60e3, FOTOS = 12, PUENTE = 15e3;      // cuánto vale una foto, cuántas se guardan y cuánto aguanta el puente

// Con qué filtros y periodo se está viendo, sin la subpestaña ni lo que pone Grafana.
const condiciones = search => [...new URLSearchParams(search)].filter(([k]) => /^(var-|from$|to$)/.test(k)).map(p => p.join('=')).sort().join('&');

// A qué sección y subpestaña del móvil lleva un enlace; nada si sale de aquí o si ya se está en ella.
function destino(href, base) {
  const va = new URL(href, base), aqui = new URL(base), uid = (va.pathname.match(/^\/d\/(infra-movil[\w-]*)/) || [])[1];
  if (!uid || va.origin !== aqui.origin) return null;
  const vista = va.searchParams.get('dtab') || '';
  if (aqui.pathname.split('/')[2] === uid && (!vista || vista === pestana(VISTA))) return null;
  return {uid, vista, suelto: ![...va.searchParams.keys()].some(k => !/^(kiosk|dtab)$/.test(k))};
}

// La foto vale si es reciente y se tomó con los mismos filtros con los que se va a abrir.
function fotoDe(fotos, va, uid, con, ahora) {
  const foto = fotos[va.uid + '|' + va.vista];
  if (!foto || ahora - foto.cuando > FOTO) return null;
  return (va.uid === uid ? foto.con === con : va.suelto && foto.limpio) ? foto : null;
}

function tender(raiz, va, win) {
  const sitio = win.atalayaMovil, doc = win.document, uidDe = s => enlaceMovil('/d/' + s[0]).split(/[/?]/)[2];
  const lugar = SECCIONES.findIndex(s => uidDe(s) === va.uid), antes = Number(raiz.dataset.lugar);
  if (lugar < 0) return;
  const foto = fotoDe(sitio.fotos || {}, va, win.location.pathname.split('/')[2], condiciones(win.location.search), Date.now());
  const vista = (foto ? foto.nodo : raiz).cloneNode(true), $ = q => vista.querySelector(q), main = $('main'), barra = $('.barra');
  const marcar = (nodos, cual) => nodos.forEach((n, i) => { n.classList.toggle('on', i === cual); i === cual ? n.setAttribute('aria-current', 'page') : n.removeAttribute('aria-current'); });
  vista.classList.remove('con-hoja', 'buscando');
  for (const n of vista.querySelectorAll('.hoja')) n.classList.remove('arriba');
  main.className = '';
  let baja = 0;
  if (foto) baja = foto.yo.y;
  else {
    vista.classList.remove('movido', 'bajado');
    main.innerHTML = '<section class="card hueso"></section><section class="card hueso"></section>';
    $('.hora').textContent = 'Actualizando…';
    const [ctl, ...otros] = vista.querySelectorAll('.ctl');
    otros.forEach(n => n.remove());
    if (lugar !== antes) {
      $('h1').textContent = $('.marca b[aria-hidden]').textContent = SECCIONES[lugar][1];
      ctl.replaceChildren();
      ctl.classList.add('hueco');
    } else {
      const cual = VISTAS.findIndex(v => pestana(v) === va.vista), lista = ctl.querySelector('.sel.vistas span'), seg = [...ctl.querySelectorAll('[data-vista]')];
      if (lista && VISTAS[cual]) lista.textContent = VISTAS[cual];
      if (seg.length) marcar(seg, cual);
    }
  }
  vista.dataset.lugar = lugar;
  marcar([...barra.querySelectorAll('a,button')], Math.min(lugar, FIJAS));

  // La luz del menú y el segmentado se deslizan; el contenido entra desde su lado.
  const orden = lugar * 100 + (lugar === antes ? Math.max(0, VISTAS.findIndex(v => pestana(v) === va.vista)) : 0);
  const viejo = sitio.puente ? sitio.puente.orden : sitio.orden;
  main.classList.add(orden >= viejo ? 'entra' : 'vuelve');
  const seg = lugar === antes && $('.seg');
  barra.style.setProperty('--i', Math.min(antes, FIJAS));
  if (seg) seg.style.setProperty('--i', viejo % 100);

  // Lleva los estilos de su panel: las clases de quienes lo envuelven.
  const caja = doc.createElement('div'), clases = new Set();
  for (let n = raiz.parentElement, i = 0; n && i < 3 && n !== doc.body; n = n.parentElement, i++) n.classList.forEach(c => /^css-/.test(c) && clases.add(c));
  const hueco = raiz.getBoundingClientRect();
  caja.id = 'atalaya-puente';
  caja.className = [...clases].join(' ');
  Object.assign(caja.style, {zIndex: 2}, raiz.classList.contains('pleno') ? {position: 'fixed', inset: '0'}
    : {position: 'fixed', left: hueco.left + 'px', top: hueco.top + 'px', width: hueco.width + 'px', height: hueco.height + 'px'});
  caja.append(vista);
  quitarPuente(win);
  doc.body.append(caja);
  const rollo = $('.rollo');
  rollo.scrollTop = baja;
  if (foto) rollo.onscroll = () => { foto.yo.y = rollo.scrollTop; asomar(vista, rollo.scrollTop); };
  barra.getBoundingClientRect();
  win.requestAnimationFrame(() => { barra.style.setProperty('--i', Math.min(lugar, FIJAS)); if (seg) seg.style.setProperty('--i', orden % 100); });

  // Desde el puente se puede seguir navegando; lo demás espera a la vista de verdad.
  vista.onclick = ev => {
    const nodo = ev.target.closest('a,button,.tapa');
    if (!nodo) return;
    const mas = nodo.dataset.hoja === 'mas' && !vista.classList.contains('con-hoja');
    if (nodo.matches('a')) {
      const sigue = destino(nodo.href, win.location.href);
      if (nodo.matches('.on')) { ev.preventDefault(); ev.stopPropagation(); }
      else if (sigue) { tender(vista, sigue, win); return; }
      else if (!nodo.matches('.escritorio')) return;
    }
    vista.classList.toggle('con-hoja', mas);
    $('#hoja-mas').classList.toggle('arriba', mas);
  };
  const quitar = () => quitarPuente(win);
  sitio.puente = {caja, va, orden, foto: !!foto, quitar, reloj: win.setTimeout(quitar, PUENTE)};
  win.addEventListener('popstate', quitar, {once: true});
}

function quitarPuente(win) {
  const puente = (win.atalayaMovil || {}).puente;
  if (!puente) return;
  win.clearTimeout(puente.reloj);
  win.removeEventListener('popstate', puente.quitar);
  puente.caja.remove();
  win.atalayaMovil.puente = null;
}

// Al bajar, la cabecera toma fondo enseguida y, cuando el título ya no se ve, lo enseña ella.
const asomar = (raiz, y) => { raiz.classList.toggle('movido', y > 4); raiz.classList.toggle('bajado', y > 46); };

// Una hoja se cierra arrastrándola hacia abajo: desde su cabecera siempre; desde la lista, solo si ya está arriba del todo.
function arrastre(raiz, cerrar) {
  let toque = null;
  raiz.ontouchstart = ev => {
    const hoja = ev.touches.length === 1 && ev.target.closest('.hoja.arriba'), dedo = ev.touches[0];
    toque = hoja && (hoja.scrollTop <= 0 || ev.target.closest('.tope')) ? {hoja, x: dedo.clientX, y: dedo.clientY, hora: ev.timeStamp, baja: 0} : null;
  };
  raiz.ontouchmove = ev => {
    if (!toque) return;
    const baja = ev.touches[0].clientY - toque.y;
    if (!toque.baja && (baja < 0 || Math.abs(ev.touches[0].clientX - toque.x) > baja)) { toque = null; return; }
    if (ev.cancelable) ev.preventDefault();
    toque.baja = Math.max(1, baja);
    Object.assign(toque.hoja.style, {transition: 'none', transform: `translateY(${toque.baja}px)`});
  };
  raiz.ontouchend = raiz.ontouchcancel = ev => {
    if (!toque) return;
    const {hoja, baja, hora} = toque;
    toque = null;
    Object.assign(hoja.style, {transition: '', transform: ''});
    if (ev.type === 'touchend' && (baja > 90 || baja > 24 && baja / (ev.timeStamp - hora) > .5)) cerrar();
  };
}

// Pinta sin perder el sitio: cada minuto llegan datos y solo cambia el contenido; el menú no se toca.
function montar(context, html, win = window) {
  const caja = context.element, sitio = win.atalayaMovil = win.atalayaMovil || {}, doc = win.document;
  const puente = sitio.puente, uid = win.location.pathname.split('/')[2];
  const cruzado = !!puente && puente.va.uid === uid && (!puente.va.vista || puente.va.vista === pestana(VISTA));
  const yo = sitio[PAGE + VISTA] = sitio[PAGE + VISTA] || {y: 0, abiertos: {}, listas: {}, busca: ''};
  const activo = doc.activeElement;
  if (activo && caja.contains(activo) && /^(INPUT|SELECT)$/.test(activo.tagName)) return;   // se está escribiendo
  win.sessionStorage.removeItem('atalaya-escritorio');
  const molde = doc.createElement('div');
  molde.innerHTML = html;
  const nueva = molde.firstElementChild, previa = caja.querySelector('.at.movil');
  const igual = previa && previa.dataset.sitio === nueva.dataset.sitio;
  if (igual && sitio.hoja === 'elegir') {   // se está eligiendo: se pinta al cerrar la hoja
    let fin;
    sitio.pendiente = () => { sitio.pendiente = null; fin = montar(context, html, win); };
    return () => { sitio.pendiente = null; if (fin) fin(); };
  }
  sitio.pendiente = null;
  if (igual) {
    previa.querySelector('.rollo').replaceChildren(...nueva.querySelector('.rollo').childNodes);
    for (const cual of ['#hoja-filtros', '#hoja-pulso']) {
      const viejos = previa.querySelector(cual), otros = nueva.querySelector(cual);
      if (viejos && otros) viejos.replaceChildren(...otros.childNodes);
      else if (otros) previa.querySelector('#hoja-elegir').before(otros);
    }
  } else caja.replaceChildren(nueva);
  caja.style.height = '100%';
  const raiz = igual ? previa : nueva, rollo = raiz.querySelector('.rollo'), main = raiz.querySelector('main');
  // En pantalla completa («kiosk») la vista ocupa toda la ventana; dentro de Grafana, su panel.
  raiz.classList.toggle('pleno', /[?&]kiosk/.test(win.location.search));
  const ir = cambio => context.grafana.locationService.partial(cambio);
  const listas = () => [...raiz.querySelectorAll('[data-lista]')], suya = nodo => nodo.closest('[data-lista]');
  const cambiar = (nodo, cambio) => { const l = suya(nodo), k = l.dataset.lista; yo.listas[k] = {...yo.listas[k], ...cambio}; filtrar(l, yo); };

  // Llegar a una sección: el contenido entra desde su lado y la luz del menú se desliza hasta ella.
  const lugar = Number(raiz.dataset.lugar), orden = lugar * 100 + VISTAS.indexOf(VISTA), barra = raiz.querySelector('.barra'), dedo = raiz.querySelector('.seg');
  if (!igual && !cruzado && sitio.orden !== undefined && sitio.orden !== orden) {
    main.classList.add(orden > sitio.orden ? 'entra' : 'vuelve');
    const antes = Math.min(Math.floor(sitio.orden / 100), FIJAS), aqui = Math.min(lugar, FIJAS);
    const desliza = (nodo, de, a) => { nodo.style.setProperty('--i', de); nodo.getBoundingClientRect(); win.requestAnimationFrame(() => nodo.style.setProperty('--i', a)); };
    if (antes !== aqui) desliza(barra, antes, aqui);
    else if (dedo && Math.floor(sitio.orden / 100) === lugar) desliza(dedo, sitio.orden % 100, VISTAS.indexOf(VISTA));
  }
  sitio.orden = orden;
  const viajar = href => { const va = destino(href, win.location.href); if (va) tender(raiz, va, win); };
  const verVista = v => { viajar(`${win.location.pathname}?dtab=${encodeURIComponent(pestana(v))}`); ir({dtab: pestana(v)}); };

  // Los filtros viajan también a la versión de escritorio.
  const fuera = raiz.querySelector('.escritorio'), base = fuera.dataset.base = fuera.dataset.base || fuera.getAttribute('href');
  fuera.setAttribute('href', base + [...new URLSearchParams(win.location.search)].filter(([k]) => /^(var-|from$|to$)/.test(k)).map(([k, v]) => `&${k}=${encodeURIComponent(v)}`).join(''));
  // Un enlace a esta misma sección (filtrar por un dominio, por ejemplo) no cambia de subpestaña ni de periodo.
  const quieto = nodo => {
    for (const a of nodo.querySelectorAll('a[href*="/d/infra-movil"]')) {
      const va = new URL(a.href, win.location.href), sigue = [];
      if (va.pathname !== win.location.pathname.replace(/(\/d\/[^/]+).*/, '$1')) continue;
      if (!va.searchParams.has('dtab')) sigue.push(['dtab', pestana(VISTA)]);
      for (const [k, v] of new URLSearchParams(win.location.search)) if (/^(from|to)$/.test(k) && !va.searchParams.has(k)) sigue.push([k, v]);
      // Se añade al final: reescribir la dirección entera dejaría «kiosk=», que Grafana no entiende.
      a.setAttribute('href', a.getAttribute('href') + sigue.map(([k, v]) => `&${k}=${encodeURIComponent(v)}`).join(''));
    }
  };
  const abrir = d => {
    if (!d.open || d.dataset.cuerpo === undefined || d.children.length > 1) return;
    d.insertAdjacentHTML('beforeend', enMovil(cuerpos[d.dataset.cuerpo]()));
    quieto(d);
  };
  yo.enganchar = nodo => {
    for (const d of nodo.querySelectorAll('details[data-k]')) {
      if (yo.abiertos[d.dataset.k] ?? d.open) { d.open = true; abrir(d); } else d.open = false;
      d.ontoggle = () => { yo.abiertos[d.dataset.k] = d.open; abrir(d); };
    }
    quieto(nodo);
  };
  yo.enganchar(main);
  // El orden elegido vale para todas las listas de equipos y se recuerda.
  const guardado = () => { try { return win.localStorage.getItem('atalaya-orden'); } catch { return null; } };
  const colocar = (l, clave, suave) => {
    const campo = l.querySelector('[data-orden]'), hay = [...campo.options].map(o => o.value), cual = hay.includes(clave) ? clave : hay.includes('ram') ? 'ram' : hay[0];
    campo.value = cual;
    const mover = ordenar(l, cual, win, suave);
    filtrar(l, yo);
    mover();
  };
  for (const l of listas()) recordar(l, yo);
  for (const l of listas()) l.querySelector('[data-orden]') ? colocar(l, sitio.ordenar || guardado() || 'ram') : filtrar(l, yo);
  const buscar = () => {
    const activa = !!(yo.busca || '').trim();
    raiz.classList.toggle('buscando', activa);
    listas().forEach(l => filtrar(l, yo));
    raiz.querySelector('.nadie').hidden = !activa || listas().some(l => !l.classList.contains('vacia'));
  };
  const caza = raiz.querySelector('.bus input');
  if (caza) { caza.value = yo.busca || ''; buscar(); } else { yo.busca = ''; raiz.classList.remove('buscando'); }

  const mira = new win.ResizeObserver(() => {
    if ((raiz.clientWidth >= 700) !== !!main.querySelector(':scope>.columna')) repartir(main);   // al girar el teléfono
  });
  repartir(main);
  mira.observe(raiz);
  if (Math.abs(rollo.scrollTop - yo.y) > 1) rollo.scrollTop = yo.y;
  const cima = () => asomar(raiz, rollo.scrollTop);
  cima();
  rollo.onscroll = () => { yo.y = rollo.scrollTop; cima(); };

  // Los paneles que suben: «Más» y los filtros. Siguen abiertos si entre tanto llegan datos.
  const subir = (cual, enfocar = true) => {
    sitio.hoja = cual;
    raiz.classList.toggle('con-hoja', !!cual);
    for (const n of raiz.querySelectorAll('.hoja')) n.classList.toggle('arriba', n.id === 'hoja-' + cual);
    for (const b of raiz.querySelectorAll('[data-hoja]')) b.setAttribute('aria-expanded', String(b.dataset.hoja === cual));
    const abierta = cual && raiz.querySelector('#hoja-' + cual);
    if (abierta && enfocar && cual === 'pulso') abierta.scrollTop = 0;
    if (abierta && enfocar && cual === 'mas') abierta.querySelector('a').focus({preventScroll: true, focusVisible: false});
    if (cual !== 'elegir' && sitio.pendiente) sitio.pendiente();
  };
  // Un desplegable abre su hoja. Si estaba dentro de los filtros, al terminar se vuelve a ellos.
  let campo = null;
  const elegir = select => {
    const caja = raiz.querySelector('#hoja-elegir'), titulo = select.getAttribute('aria-label') || select.closest('label').querySelector('span').textContent;
    campo = select;
    caja.innerHTML = opciones(titulo, [...select.options].map(o => [o.value, o.textContent]), select.value);
    caja.setAttribute('aria-label', titulo);
    subir('elegir');
    const puesta = caja.querySelector('.on') || caja.querySelector('button');
    caja.scrollTop = Math.max(0, puesta.offsetTop - caja.clientHeight / 2);
    puesta.focus({preventScroll: true, focusVisible: false});
  };
  const cerrar = () => subir(sitio.hoja === 'elegir' && campo.closest('#hoja-filtros') ? 'filtros' : '');
  for (const n of raiz.querySelectorAll('.hoja')) Object.assign(n.style, {transition: '', transform: ''});
  arrastre(raiz, cerrar);
  const elegida = valor => {
    const suyo = campo, cambia = suyo.value !== valor;
    // Primero el cambio: al cerrar puede repintarse la página con los datos que esperaban.
    if (cambia) { suyo.value = valor; raiz.onchange({target: suyo}); }
    cerrar();
  };
  if (!igual && /^(mas|elegir)$/.test(sitio.hoja)) sitio.hoja = '';
  subir(raiz.querySelector('#hoja-' + sitio.hoja) ? sitio.hoja : '', false);

  raiz.oninput = ev => { if (ev.target === caza) { for (const k in yo.listas) yo.listas[k].tope = 0; yo.busca = ev.target.value; buscar(); } };
  raiz.onchange = ev => {
    const campo = ev.target;
    if (campo.matches('[data-periodo]')) { campo.blur(); ir({from: campo.value, to: 'now'}); }
    else if (campo.matches('[data-vistas]')) { campo.blur(); if (campo.value !== VISTA) verVista(campo.value); }
    else if (campo.matches('[data-var]')) { campo.blur(); ir({['var-' + campo.dataset.var]: campo.value}); }
    else if (campo.matches('[data-filtro]')) { campo.blur(); campo.closest('label').querySelector('span').textContent = campo.selectedOptions[0].textContent; cambiar(campo, {filtro: campo.value, tope: 0}); }
    else if (campo.matches('[data-orden]')) {
      campo.blur();
      sitio.ordenar = campo.value;
      try { win.localStorage.setItem('atalaya-orden', campo.value); } catch { /* sin memoria, vale para esta visita */ }
      for (const l of listas()) if (l.querySelector('[data-orden]')) colocar(l, campo.value, true);
    }
  };
  raiz.onkeydown = ev => {
    if (ev.key === 'Escape' && sitio.hoja) cerrar();
    else if (ev.target.matches('select') && /^(Enter| |ArrowDown|ArrowUp)$/.test(ev.key)) { ev.preventDefault(); elegir(ev.target); }
  };
  raiz.onclick = ev => {
    const rotulo = ev.target.closest('label'), select = rotulo && rotulo.querySelector('select');
    if (select) { ev.preventDefault(); elegir(select); return; }
    const nodo = ev.target.closest('a,button,summary,.tapa,.cima');
    if (!nodo) return;
    if (nodo.matches('.tapa,[data-cerrar]')) cerrar();
    else if (nodo.dataset.opcion !== undefined) elegida(nodo.dataset.opcion);
    else if (nodo.matches('.cima')) rollo.scrollTo({top: 0, behavior: 'smooth'});
    else if (nodo.matches('summary')) nodo.parentElement.classList.add('recien');
    else if (nodo.matches('.barra a,.hoja a:not(.escritorio)')) {
      if (nodo.matches('.on')) { ev.preventDefault(); ev.stopPropagation(); subir(''); rollo.scrollTo({top: 0, behavior: 'smooth'}); return; }
      subir('');
      viajar(nodo.href);
    }
    else if (nodo.matches('a')) viajar(nodo.href);
    else if (nodo.dataset.hoja) subir(sitio.hoja === nodo.dataset.hoja ? '' : nodo.dataset.hoja);
    else if (nodo.dataset.vista) { if (nodo.dataset.vista !== VISTA) verVista(nodo.dataset.vista); }
    else if (nodo.dataset.quitar) ir({['var-' + nodo.dataset.quitar]: nodo.dataset.def});
    else if (nodo.dataset.todos !== undefined) {
      const mio = yo.listas[suya(nodo).dataset.lista] || {};
      cambiar(nodo, {tope: mio.tope ? 0 : SIGUIENTES});
    }
    else if (nodo.dataset.mas !== undefined) {
      const mio = yo.listas[suya(nodo).dataset.lista] || {};
      cambiar(nodo, {tope: (mio.tope || 0) + SIGUIENTES});
    }
  };
  // Lo que se acaba de pintar es la foto para la próxima vez, y ya no hace falta el puente.
  if (sitio.llega === 'datos') {
    const elegido = raiz.querySelector('[data-periodo]'), fotos = sitio.fotos = sitio.fotos || {};
    const foto = {nodo: raiz, yo, cuando: Date.now(), con: condiciones(win.location.search), limpio: !raiz.querySelector('.ficha-puesta') && (!elegido || elegido.value === PERIODO)};
    const claves = [uid + '|' + pestana(VISTA), ...(VISTA === VISTAS[0] ? [uid + '|'] : [])];
    for (const k of claves) { delete fotos[k]; fotos[k] = foto; }
    for (const k of Object.keys(fotos).slice(0, -FOTOS)) delete fotos[k];
  }
  // Con una foto puesta se espera a tenerlo todo; sobre un hueco, vale lo primero que llegue.
  if (cruzado && sitio.llega !== 'espera' && !(puente.foto && sitio.llega === 'parte')) {
    quitarPuente(win);
    if (!puente.foto && !win.matchMedia('(prefers-reduced-motion: reduce)').matches) main.animate([{opacity: 0}, {opacity: 1}], {duration: 220});
  }
  return () => mira.disconnect();
}
