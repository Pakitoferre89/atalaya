// Armazón de la vista de teléfono: cabecera, título, subpestañas, menú de cristal, paneles que suben
// y memoria de lo que se tenía abierto. PAGE, VISTA, VISTAS, PERIODO, FIJO y FILTROS los escribe
// grafana-atalaya.py delante de este código.
const SECCIONES = [['infra-inicio', 'Resumen', 'casa', ''], ['infra-servicios', 'Equipos', 'equipo', ''], ['infra-pve', 'Proxmox', 'cubo', ''],
  ['infra-seguridad', 'Seguridad', 'escudo', ''], ['infra-npm', 'Tráfico', 'pulso', 'Visitas, errores y conexiones'],
  ['infra-cloudflare', 'Cloudflare', 'nube', 'Bloqueos y ataques'], ['infra-agentes', 'Agentes IA', 'chispa', 'Repasos y propuestas']];
const FIJAS = 4;                                        // las que están siempre en la barra; el resto, en «Más»
const PERIODOS = [['now-15m', '15 min'], ['now-1h', '1 h'], ['now-3h', '3 h'], ['now-6h', '6 h'], ['now-24h', '24 h'],
  ['now-26h', '26 h'], ['now-7d', '7 días'], ['now-30d', '30 días']];

// Los detalles que se dibujan al abrirlos (las tablas de cientos de filas).
const cuerpos = [];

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

// opciones: periodo elegido, si aún se está cargando, la dirección y la hora de los datos.
function armazon(D, cuerpo, periodo = PERIODO, espera = false, url = '', hora = '') {
  const e = espera ? {n: 0, tone: 'idle', text: 'Cargando…'} : h.estado(D.todo || [], D.ficha || []);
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
    <div class="titulo"><h1>${nombre}</h1><small class="hora">${hora ? 'Actualizado ' + h.esc(hora) : espera ? 'Actualizando…' : ''}</small></div>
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
    + `<a class="escritorio" href="/d/${PAGE}?escritorio=1&amp;dtab=${h.esc(encodeURIComponent(pestana(VISTA)))}" target="_self">${cara('pantalla', 'idle', 'Versión de escritorio', '', flecha)}</a>`)}
  ${boton ? hoja('filtros', 'Filtros', `<header><h2>Filtros</h2><button type="button" class="ver" data-cerrar>Listo</button></header><div class="campos">${campos.join('')}</div>`) : ''}</div>`;
}

// Una lista larga enseña las primeras; buscar o filtrar mira en todas.
const PRIMERAS = 5, SIGUIENTES = 25;
function filtrar(lista, yo) {
  const mio = yo.listas[lista.dataset.lista] || {}, texto = (yo.busca || '').trim().toLocaleLowerCase('es');
  const filas = [...lista.querySelectorAll('[data-fila]')], primeras = Number(lista.dataset.primeras ?? PRIMERAS), tope = texto ? SIGUIENTES + (mio.tope || 0) : mio.tope || primeras;
  let vistas = 0, posibles = 0;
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

// Pinta sin perder el sitio: cada minuto llegan datos y solo cambia el contenido; el menú no se toca.
function montar(context, html, win = window) {
  const caja = context.element, sitio = win.atalayaMovil = win.atalayaMovil || {}, doc = win.document;
  const yo = sitio[PAGE + VISTA] = sitio[PAGE + VISTA] || {y: 0, abiertos: {}, listas: {}, busca: ''};
  const activo = doc.activeElement;
  if (activo && caja.contains(activo) && /^(INPUT|SELECT)$/.test(activo.tagName)) return;   // se está escribiendo
  win.sessionStorage.removeItem('atalaya-escritorio');
  const molde = doc.createElement('div');
  molde.innerHTML = html;
  const nueva = molde.firstElementChild, previa = caja.querySelector('.at.movil');
  const igual = previa && previa.dataset.sitio === nueva.dataset.sitio;
  if (igual) {
    previa.querySelector('.rollo').replaceChildren(...nueva.querySelector('.rollo').childNodes);
    const viejos = previa.querySelector('#hoja-filtros'), otros = nueva.querySelector('#hoja-filtros');
    if (viejos && otros) viejos.replaceChildren(...otros.childNodes);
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
  if (!igual && sitio.orden !== undefined && sitio.orden !== orden) {
    main.classList.add(orden > sitio.orden ? 'entra' : 'vuelve');
    const antes = Math.min(Math.floor(sitio.orden / 100), FIJAS), aqui = Math.min(lugar, FIJAS);
    const desliza = (nodo, de, a) => { nodo.style.setProperty('--i', de); nodo.getBoundingClientRect(); win.requestAnimationFrame(() => nodo.style.setProperty('--i', a)); };
    if (antes !== aqui) desliza(barra, antes, aqui);
    else if (dedo && Math.floor(sitio.orden / 100) === lugar) desliza(dedo, sitio.orden % 100, VISTAS.indexOf(VISTA));
  }
  sitio.orden = orden;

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
  for (const d of raiz.querySelectorAll('details[data-k]')) {
    if (yo.abiertos[d.dataset.k] ?? d.open) { d.open = true; abrir(d); } else d.open = false;
    d.ontoggle = () => { yo.abiertos[d.dataset.k] = d.open; abrir(d); };
  }
  quieto(main);
  // El orden elegido vale para todas las listas de equipos y se recuerda.
  const guardado = () => { try { return win.localStorage.getItem('atalaya-orden'); } catch { return null; } };
  const colocar = (l, clave, suave) => {
    const campo = l.querySelector('[data-orden]'), hay = [...campo.options].map(o => o.value), cual = hay.includes(clave) ? clave : hay.includes('ram') ? 'ram' : hay[0];
    campo.value = cual;
    const mover = ordenar(l, cual, win, suave);
    filtrar(l, yo);
    mover();
  };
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
  const cima = () => raiz.classList.toggle('bajado', rollo.scrollTop > 46);
  cima();
  rollo.onscroll = () => { yo.y = rollo.scrollTop; cima(); };

  // Los paneles que suben: «Más» y los filtros. Siguen abiertos si entre tanto llegan datos.
  const subir = (cual, enfocar = true) => {
    sitio.hoja = cual;
    raiz.classList.toggle('con-hoja', !!cual);
    for (const n of raiz.querySelectorAll('.hoja')) n.classList.toggle('arriba', n.id === 'hoja-' + cual);
    for (const b of raiz.querySelectorAll('[data-hoja]')) b.setAttribute('aria-expanded', String(b.dataset.hoja === cual));
    const abierta = cual && raiz.querySelector('#hoja-' + cual);
    if (abierta && enfocar && cual === 'mas') abierta.querySelector('a').focus({preventScroll: true, focusVisible: false});
  };
  if (!igual && sitio.hoja === 'mas') sitio.hoja = '';
  subir(raiz.querySelector('#hoja-' + sitio.hoja) ? sitio.hoja : '', false);

  raiz.oninput = ev => { if (ev.target === caza) { for (const k in yo.listas) yo.listas[k].tope = 0; yo.busca = ev.target.value; buscar(); } };
  raiz.onchange = ev => {
    const campo = ev.target;
    if (campo.matches('[data-periodo]')) { campo.blur(); ir({from: campo.value, to: 'now'}); }
    else if (campo.matches('[data-vistas]')) { campo.blur(); if (campo.value !== VISTA) { main.classList.add('sale'); ir({dtab: pestana(campo.value)}); } }
    else if (campo.matches('[data-var]')) { campo.blur(); ir({['var-' + campo.dataset.var]: campo.value}); }
    else if (campo.matches('[data-filtro]')) { campo.blur(); campo.closest('label').querySelector('span').textContent = campo.selectedOptions[0].textContent; cambiar(campo, {filtro: campo.value, tope: 0}); }
    else if (campo.matches('[data-orden]')) {
      campo.blur();
      sitio.ordenar = campo.value;
      try { win.localStorage.setItem('atalaya-orden', campo.value); } catch { /* sin memoria, vale para esta visita */ }
      for (const l of listas()) if (l.querySelector('[data-orden]')) colocar(l, campo.value, true);
    }
  };
  raiz.onkeydown = ev => { if (ev.key === 'Escape' && sitio.hoja) subir(''); };
  raiz.onclick = ev => {
    const nodo = ev.target.closest('a,button,summary,.tapa,.cima');
    if (!nodo) return;
    if (nodo.matches('.tapa,[data-cerrar]')) subir('');
    else if (nodo.matches('.cima')) rollo.scrollTo({top: 0, behavior: 'smooth'});
    else if (nodo.matches('summary')) nodo.parentElement.classList.add('recien');
    else if (nodo.matches('.barra a,.hoja a:not(.escritorio)')) {
      if (nodo.matches('.on')) { ev.preventDefault(); ev.stopPropagation(); subir(''); rollo.scrollTo({top: 0, behavior: 'smooth'}); return; }
      if (nodo.matches('.barra a')) barra.style.setProperty('--i', [...barra.querySelectorAll('a')].indexOf(nodo));
      subir('');
      main.classList.add('sale');
    }
    else if (nodo.dataset.hoja) subir(sitio.hoja === nodo.dataset.hoja ? '' : nodo.dataset.hoja);
    else if (nodo.dataset.vista) { if (nodo.dataset.vista !== VISTA) { dedo.style.setProperty('--i', VISTAS.indexOf(nodo.dataset.vista)); main.classList.add('sale'); ir({dtab: pestana(nodo.dataset.vista)}); } }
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
  return () => mira.disconnect();
}
