// El cuaderno en el PC. CFG.parte dice qué hoja dibuja este panel.
const cifraPc = c => `<${c.va ? `a href="/d/infra-agentes?dtab=${encodeURIComponent(c.va)}"` : 'div'} class="card kpi ${c.tono || ''}"><header>${h.icon(c.icon || 'pulse')}<span>${h.esc(c.label)}</span></header>
  <p><b>${h.esc(c.v ?? '—')}</b></p><span class="delta">${h.esc(c.nota || '')}</span></${c.va ? 'a' : 'div'}>`;
const tira = cs => `<ul class="tira">${cs.map(c => `<li class="${c.tono || ''}"><span>${h.esc(c.label)}</span><b>${h.esc(c.texto ?? c.v ?? '—')}</b></li>`).join('')}</ul>`;
const ficheta = xs => xs.map(([t, d]) => `<dt>${h.esc(t)}</dt><dd>${d}</dd>`).join('');
const renglon = f => `<li class="${f.tono}" data-grupo="${h.esc(f.grupo)}"><details data-k="${h.esc(f.k)}"><summary><i></i><div><b>${h.esc(f.titulo)}</b><span>${h.esc(f.sub)}</span></div>
  <em>${h.esc(f.nota)}</em><time>${h.esc(f.cuando)}</time><strong>${h.esc(f.estado)}</strong><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7"/></svg></summary>
  <div class="abierto"><dl>${ficheta(f.detalle)}</dl>${f.lados.length ? `<dl>${ficheta(f.lados)}</dl>` : ''}${f.url ? `<a class="boton" href="${h.esc(f.url)}"${/^https/.test(f.url) ? ' target="_blank" rel="noopener"' : ''}>${h.esc(f.boton)}</a>` : ''}</div></details></li>`;

// La página enseña las primeras; buscar y filtrar miran todas.
const PAGINA = 50, LISTAS = {};
function listaPc(parte, v, titulo) {
  const filas = LISTAS[parte] = PREPARA[parte](v), de = g => filas.filter(f => f.grupo === g).length;
  const cuerpo = filas.length ? `<ol class="cuaderno">${filas.slice(0, PAGINA).map(renglon).join('')}</ol><p class="ninguna" hidden>Nada coincide con ese filtro.</p>${
    filas.length > PAGINA ? `<button type="button" class="boton mas">Ver ${PAGINA} más (quedan ${filas.length - PAGINA})</button>` : ''}` : v.sinLista ? '<p class="muted">La lista no está disponible ahora.</p>' : `<div class="calm">${h.icon('check')}<b>${NADA[parte]}</b>${v.activa === false ? `<span>${DIBUJOS.apagada}</span>` : ''}</div>`;
  return `<section class="card bloque hojas"><header>${h.icon('code')}<span>${titulo}</span>${filas.length ? `<div class="grupos" role="group" aria-label="Filtrar">${[['', 'Todas', filas.length], ...GRUPOS[parte].map(g => [g, g, de(g)])].filter(g => g[2]).map(([g, t, n]) =>
    `<button type="button" data-filtro="${h.esc(g)}" aria-pressed="${!g}">${h.esc(t)} <s>${n}</s></button>`).join('')}</div><input type="search" placeholder="Buscar" aria-label="Buscar en la lista">` : ''}</header>${cuerpo}${filas.length && cortada(v) ? `<p class="muted">${cortada(v)}</p>` : ''}</section>`;
}

const coberturaPc = c => !c || !c.total ? '' : `<section class="card bloque cobertura"><header>${h.icon('shield')}<span>Cuánto se ha investigado</span><small>${fecha(c.hora)}</small></header>
  <ul class="tira">${cifrasCobertura(c).map(x => `<li class="${x.tono || ''}"><span>${h.esc(x.label)}</span><b>${h.esc(x.texto)}</b><small>${h.esc(x.nota)}</small></li>`).join('')}</ul>
  <details><summary>Qué falta y desde cuándo</summary><dl>${ficheta(detalleCobertura(c))}</dl></details></section>`;

const autonomiaPc = v => `<section class="card bloque cobertura"><header>${h.icon('spark')}<span>Cómo ha llegado a la solución, 30 días</span></header>${tira(cifrasAutonomia(v))}</section>`;
const distintosPc = v => !distintosDe(v).length ? '' : `<section class="card bloque cobertura"><header>${h.icon('pulse')}<span>GitHub va por delante de lo que está en marcha</span></header>
  <div class="incidentes">${lineas_(distintosDe(v).map(x => [`<b>${h.esc(x.titulo)}</b> <span>${h.esc(x.texto)}</span>`, x.tono]), x => x[1])}</div></section>`;
const impactoPc = i => !i ? '' : `<section class="card bloque cobertura"><header>${h.icon('pulse')}<span>Impacto de Atalaya${i.version ? ' ' + h.esc(i.version) : ''} en el nodo</span>${i.ahora.hora ? `<small>${fecha(i.ahora.hora)}</small>` : ''}</header>${tira(cifrasImpacto(i))}
  <div class="incidentes">${lineas_(incidentesImpacto(i).map(x => [`<b>${h.esc(x.titulo)}</b> <span>${h.esc(x.texto)}</span>`, x.tono]), x => x[1]) || `<p class="muted">${sinImpacto(i)}</p>`}</div></section>`;
const PARTES = {
  hoy: v => {
    const r = repaso(v);
    return `<div class="kpis">${CUENTAS.hoy(v).map(cifraPc).join('')}</div><section class="card">${tira(CUENTAS.hoy2(v))}</section>
      <div class="dos"><section class="card bloque"><header>${h.icon('shield')}<span>Fallos eliminados y verificados, 14 días</span></header>${columnasDias(v.dias)}</section>
      <section class="card bloque"><header>${h.icon('check')}<span>${r.titulo}</span><small>${r.cuando}</small></header>${r.nada ? `<p class="muted">${r.nada}</p>` : `<p class="frases">${r.frases.map(([t, tono]) => `<span class="pill ${tono}">${h.esc(t)}</span>`).join('')}</p>
        ${r.pendientes.length ? `<ul class="list">${r.pendientes.map(p => `<li class="${TONO_CASO[p.estado] || 'warn'}"><i></i><div title="${h.esc(p.motivo)}"><b>${h.esc(p.que)}</b><span>${h.esc([p.estado, p.cambio].filter(Boolean).join(' · '))}</span></div></li>`).join('')}</ul>` : `<p class="muted">${enEstudio(v)}</p>`}`}</section></div>`;
  },
  investigaciones: v => `<section class="card">${tira(CUENTAS.investigaciones(v))}</section>${coberturaPc(v.cobertura)}${autonomiaPc(v)}${listaPc('investigaciones', v, v.actua ? 'Investigaciones' : 'Investigaciones · solo observa, todavía no actúa')}`,
  reparacion: v => `<div class="tres"><section class="card grande good"><header>${h.icon('shield')}<span>Fallos eliminados y verificados</span></header><p><b>${h.esc(v.eliminadas)}</b></p>
      <span>${varios(v.criticas, 'crítico', 'críticos')} · ${varios(v.altas, 'alto', 'altos')} · en 30 días</span><span>${h.esc(varios(v.solas, 'quitado', 'quitados'))} sin que tocaras nada</span>
      <a class="more" href="/d/infra-seguridad">Ver los que quedan en Seguridad</a></section>
      <section class="card bloque"><header>${h.icon('pulse')}<span>Por día, 30 días</span></header>${columnasDias(v.dias)}</section>
      <section class="card">${tira(CUENTAS.reparacion(v))}</section></div>
    ${v.vueltas.length ? `<section class="card aviso bad"><b>${varios(v.vueltas.length, 'fallo ha vuelto', 'fallos han vuelto')}</b><span>${v.vueltas.map(x => `${h.esc(x.que)} (${h.esc(x.paquete)}), ${fecha(x.hora)}`).join(' · ')}</span></section>` : ''}
    ${distintosPc(v)}${listaPc('reparacion', v, 'Correcciones realizadas')}${impactoPc(v.impacto)}`,
  aprendizaje: v => `<section class="card">${tira(CUENTAS.aprendizaje(v))}</section><div class="mejoras">${Object.entries(TITULO_MEJORA).map(([k, [titulo, nada]]) => {
      const filas = MEJORAS[k](v);
      return `<section class="card bloque"><header>${h.icon('spark')}<span>${titulo}</span>${filas.length ? `<small>${filas.length}</small>` : ''}</header>${lineas_(filas) || `<p class="muted">${nada}</p>`}</section>`;
    }).join('')}</div>${listaPc('aprendizaje', v, 'Lo que recuerda')}`,
  aplicables: v => incompleta(v) + '<div class="aplicables"></div>'
};

function render(D) {
  const v = leerHoja(D, CFG.parte), ahora = Date.now() / 1000;
  if (!v) return `<div class="at"><div class="card fill">${h.empty('Sin datos', DIBUJOS.tira)}</div></div>`;
  const viejo = caduco(v, ahora);
  return `<div class="at cuad ${CFG.parte}">${v.aviso ? `<p class="card aviso warn"><b>Problema de sincronización</b><span>${h.esc(v.aviso)}</span></p>` : ''}${viejo ? `<p class="card aviso viejo"><b>${viejo}</b><span>Atalaya no ha enviado nada más nuevo.</span></p>` : ''}${PARTES[CFG.parte](v)}</div>`;
}

// Cada refresco vuelve a dibujar la hoja: lo abierto, lo escrito y lo elegido se conservan.
function atender(caja, win = window) {
  const sitio = (win.atalayaCuaderno = win.atalayaCuaderno || {})[CFG.parte] = (win.atalayaCuaderno || {})[CFG.parte] || {texto: '', grupo: '', abiertos: new Set(), baja: 0};
  const lista = caja.querySelector('.cuaderno'), busca = caja.querySelector('input[type=search]'), todo = caja.querySelector('.cuad');
  if (!lista || !busca) return;
  const llano = t => String(t).toLocaleLowerCase('es').normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const botones = [...caja.querySelectorAll('[data-filtro]')];
  if (!botones.some(b => b.dataset.filtro === sitio.grupo)) sitio.grupo = '';
  const filas = LISTAS[CFG.parte] || [], mas = caja.querySelector('.mas');
  sitio.tope = sitio.tope || PAGINA;
  const filtra = () => {
    const buscado = llano(sitio.texto);
    const hay = filas.filter(f => (!sitio.grupo || f.grupo === sitio.grupo) && (!buscado || (f.llano = f.llano || llano(textoFila(f))).includes(buscado)));
    lista.innerHTML = hay.slice(0, sitio.tope).map(renglon).join('');
    for (const d of lista.querySelectorAll('details')) {
      d.open = sitio.abiertos.has(d.dataset.k);
      d.ontoggle = () => { sitio.abiertos[d.open ? 'add' : 'delete'](d.dataset.k); };
    }
    botones.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.filtro === sitio.grupo)));
    caja.querySelector('.ninguna').hidden = hay.length > 0;
    if (mas) {
      mas.hidden = hay.length <= sitio.tope;
      mas.textContent = `Ver ${PAGINA} más (quedan ${hay.length - sitio.tope})`;
    }
  };
  if (mas) mas.onclick = () => { sitio.tope += PAGINA; filtra(); };
  busca.value = sitio.texto;
  busca.oninput = () => { sitio.texto = busca.value; sitio.tope = PAGINA; filtra(); };
  busca.onfocus = () => { sitio.dentro = true; };
  busca.onblur = () => { if (busca.isConnected) sitio.dentro = false; };
  botones.forEach(b => { b.onclick = () => { sitio.grupo = b.dataset.filtro; sitio.tope = PAGINA; filtra(); }; });
  filtra();
  todo.scrollTop = sitio.baja;
  todo.onscroll = () => { sitio.baja = todo.scrollTop; };
  if (sitio.dentro) { busca.focus(); busca.setSelectionRange(busca.value.length, busca.value.length); }
}
