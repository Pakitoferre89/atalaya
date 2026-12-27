// El cuaderno en el teléfono: los mismos datos que en el PC (cuaderno.js) con las piezas de esta vista.
const tonoMovil = t => ({viola: 'info', viejo: 'warn'}[t] || t);
const cifraMovil = c => ({titulo: c.label, texto: String(c.texto ?? c.v ?? '—'), tono: tonoMovil(c.tono || ''), nota: c.nota || '', vs: [], url: c.va ? `/d/infra-agentes?dtab=${encodeURIComponent(c.va)}` : ''});
const icoCaso = {good: 'bien', bad: 'aviso', warn: 'aviso', viejo: 'aviso', viola: 'lupa', info: 'chispa', idle: 'info'};
const listaCuaderno = (b, parte, v) => {
  const filas = PREPARA[parte](v), muchas = filas.length > 40;        // con muchas, cada detalle se escribe al abrirlo
  if (!filas.length) return bloque(b, v.sinLista ? '<p class="nada">La lista no está disponible ahora.</p>' : `<p class="tranquilo">${ico('bien')}${NADA[parte]}</p>${v.activa === false ? `<p class="nada">${DIBUJOS.apagada}</p>` : ''}`);
  const dentro = f => `<div class="dentro"><dl class="ayuda">${[...f.detalle, ...f.lados].map(([t, d]) => `<dt>${h.esc(t)}</dt><dd>${d}</dd>`).join('')}</dl>${f.url ? ancla(f.url, 'abrir', h.esc(f.boton)) : ''}</div>`;
  return listado(b, 'filas', filas.map(f => `<li class="${tonoMovil(f.tono)}" data-fila="${h.esc(f.estado)}"${muchas ? ` data-texto="${textoFila(f)}"` : ''}><details data-k="${h.esc(parte + f.k)}"${muchas ? ` data-cuerpo="${cuerpos.push(() => dentro(f)) - 1}"` : ''}><summary>${
    cara(icoCaso[f.tono] || 'chispa', tonoMovil(f.tono), f.titulo, `${h.esc([f.sub, f.estado].filter(Boolean).join(' · '))}${f.nota && parte === 'reparacion' && (f.quitados || f.estado === 'El fallo sigue') ? ` · <em class="${f.quitados ? 'good' : ''}">${h.esc(f.nota)}</em>` : ''}`)}</summary>${muchas ? '' : dentro(f)}</details></li>`),
    {estados: [...new Set(filas.map(f => f.estado))].slice(0, 14), cuenta: true}) + (cortada(v) ? `<p class="nada">${cortada(v)}</p>` : '');
};
// Miles de fallos: cada ficha se escribe al abrirla. El buscador de la página mira CVE, paquete, equipo, contenedor, imagen y proyecto.
const listaAplicables = (b, v) => listado(b, 'filas', gruposAplicables(v).map(filaAplicable).map(f => `<li class="${tonoMovil(f.tono)}" data-fila="${h.esc(f.estado)}" data-texto="${h.esc(f.texto)}"><details data-k="${h.esc(f.k)}" data-cuerpo="${
  cuerpos.push(() => `<div class="dentro"><dl class="ayuda">${[...f.detalle(), ...f.lados()].map(([t, d]) => `<dt>${h.esc(t)}</dt><dd>${d}</dd>`).join('')}</dl></div>`) - 1}"><summary>${
  cara(icoCaso[f.tono] || 'info', tonoMovil(f.tono), f.titulo, h.esc([f.sub, f.cuando, f.nota, f.estado].join(' · ')))}</summary></details></li>`),
  {estados: [...DICTAMEN.map(d => d[1]), 'Se contradicen'], cuenta: true});
const diasMovil = (v, titulo) => bloque({titulo}, columnasDias(v.dias));

const coberturaMovil = c => !c || !c.total ? '' : `<section class="card cifras"><header><b>Cuánto se ha investigado</b></header><div class="rejilla">${cifrasCobertura(c).map(x => dato(cifraMovil(x))).join('')}</div></section>`
  + bloque({titulo: 'Qué falta y desde cuándo'}, `<dl class="ayuda">${detalleCobertura(c).map(([t, d]) => `<dt>${h.esc(t)}</dt><dd>${d}</dd>`).join('')}</dl>`);

const autonomiaMovil = v => `<section class="card cifras"><header><b>Cómo ha llegado a la solución</b></header><div class="rejilla">${cifrasAutonomia(v).map(x => dato(cifraMovil(x))).join('')}</div></section>`;
const distintosMovil = v => !distintosDe(v).length ? '' : bloque({titulo: 'GitHub va por delante'}, `<ul class="filas">${distintosDe(v).map(x => `<li class="${tonoMovil(x.tono)}"><div class="ficha">${cara('aviso', tonoMovil(x.tono), x.titulo, h.esc(x.texto))}</div></li>`).join('')}</ul>`);
const impactoMovil = i => !i ? '' : `<section class="card cifras"><header><b>Impacto de Atalaya${i.version ? ' ' + h.esc(i.version) : ''} en el nodo</b></header><div class="rejilla">${cifrasImpacto(i).map(x => dato(cifraMovil(x))).join('')}</div></section>`
  + bloque({titulo: 'Quién lo ha notado'}, i.incidentes.length ? `<ul class="filas">${incidentesImpacto(i).map(x => `<li class="${tonoMovil(x.tono)}"><div class="ficha">${cara('aviso', tonoMovil(x.tono), x.titulo, h.esc(x.texto))}</div></li>`).join('')}</ul>` : `<p class="nada">${sinImpacto(i)}</p>`);
const CUADERNO = {
  hoy: v => {
    const r = repaso(v);
    return cifras(CUENTAS.hoy(v).map(cifraMovil)) + `<section class="card cifras"><div class="rejilla">${CUENTAS.hoy2(v).map(c => dato({...cifraMovil(c), nota: ''})).join('')}</div></section>` + diasMovil(v, 'Eliminados y verificados · 14 días')
      + bloque({titulo: `${r.titulo}${r.cuando ? ' · ' + r.cuando : ''}`}, (r.nada ? `<p class="nada">${r.nada}</p>` : `<dd class="placas izq">${r.frases.map(([t, tono]) => punto(tono, t)).join('')}</dd>`)
        + (r.pendientes.length ? `<ul class="filas">${r.pendientes.map(p => `<li class="${tonoMovil(TONO_CASO[p.estado] || 'warn')}"><div class="ficha">${cara('aviso', tonoMovil(TONO_CASO[p.estado] || 'warn'), p.que, h.esc([p.estado, p.cambio].filter(Boolean).join(' · ')))}</div></li>`).join('')}</ul>` : r.nada ? '' : `<p class="nada">${enEstudio(v)}</p>`));
  },
  investigaciones: (v, b) => cifras(CUENTAS.investigaciones(v).map(cifraMovil)) + coberturaMovil(v.cobertura) + autonomiaMovil(v) + listaCuaderno({...b, titulo: v.actua ? 'Investigaciones' : 'Investigaciones · solo observa'}, 'investigaciones', v),
  reparacion: (v, b) => cifras([{titulo: 'Fallos eliminados y verificados', texto: String(v.eliminadas), tono: v.eliminadas ? 'good' : '', nota: `${varios(v.criticas, 'crítico', 'críticos')} · ${varios(v.altas, 'alto', 'altos')} · en 30 días`, vs: [], url: ''}])
    + diasMovil(v, 'Por día · 30 días') + `<section class="card cifras"><div class="rejilla">${CUENTAS.reparacion(v).map(c => dato(cifraMovil(c))).join('')}</div>${ancla('/d/infra-seguridad', 'abrir', 'Ver los que quedan en Seguridad')}</section>`
    + (v.vueltas.length ? bloque({titulo: 'Han vuelto'}, `<ul class="filas">${v.vueltas.map(x => `<li class="bad"><div class="ficha">${cara('aviso', 'bad', x.que, h.esc(`${x.paquete} · ${fecha(x.hora)}`))}</div></li>`).join('')}</ul>`) : '')
    + distintosMovil(v) + listaCuaderno({...b, titulo: 'Correcciones realizadas'}, 'reparacion', v) + impactoMovil(v.impacto),
  aprendizaje: (v, b) => cifras(CUENTAS.aprendizaje(v).map(cifraMovil)) + Object.entries(TITULO_MEJORA).map(([k, [titulo, nada]]) => bloque({titulo}, `<dl class="ayuda"><dd>${lineas_(MEJORAS[k](v)) || nada}</dd></dl>`)).join('') + listaCuaderno({...b, titulo: 'Lo que recuerda'}, 'aprendizaje', v),
  aplicables: (v, b) => incompleta(v) + cifras(cifrasAplicables(v.totales).map(cifraMovil)) + `<section class="card cifras"><div class="rejilla">${detalleAplicables(v.totales).map(c => dato(cifraMovil(c))).join('')}</div></section>` + listaAplicables({...b, titulo: 'Fallo a fallo'}, v)
};
function cuadernoMovil(b, D) {
  const v = leerHoja({[HOJA]: D[b.cfg.ref]}, b.cfg.parte);
  if (!v) return bloque({titulo: 'Atalaya'}, `<p class="nada">${llegando ? 'Cargando…' : DIBUJOS.tira}</p>`);
  const viejo = caduco(v, Date.now() / 1000);
  return (v.aviso ? `<p class="card aviso">${ico('aviso')}${h.esc(v.aviso)}</p>` : '') + (viejo ? `<p class="card aviso">${ico('aviso')}${viejo}</p>` : '') + CUADERNO[b.cfg.parte](v, b);
}
