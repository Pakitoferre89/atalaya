// El cuaderno de Atalaya (panel 08): qué investiga, qué ha arreglado y qué ha aprendido. Los datos los escribe
// bot/cuaderno.py; aquí se preparan una vez y los dibujan cuaderno-pc.js y cuaderno-movil.js.
const HOJA = 'hoja-do-not-chunk', CADUCA = 7 * 3600;        // el bot repite cada hoja cada 6 horas aunque nada cambie
const TONO_CASO = {'Investigando': 'viola', 'En marcha': 'info', 'Decidida': 'info', 'Te necesita': 'warn', 'Esperando': 'warn', 'Esperando a la IA': 'warn',
  'En cola': 'idle', 'Ya no aplica': 'idle', 'Sin solución segura': 'viejo', 'No funcionó': 'bad', 'Resuelta y verificada': 'good', 'No nos afecta': 'good'};
const TONO_SABER = {'Solución verificada': 'good', 'Hipótesis': 'info', 'No funcionó': 'bad', 'Ya no vale': 'idle'};
const RESULTADO = {hecho: ['good', 'Aplicado'], revertida: ['viejo', 'Revertido por ti'], deshecho: ['viejo', 'Deshecho solo'], fallo: ['bad', 'Falló'], revisar: ['bad', 'Para revisar']};
const DECIDE = {actualizar: 'Actualizar', reconstruir: 'Reconstruir la imagen', quitar: 'Quitarlo', cambiar_codigo: 'Proponer un cambio de código', esperar_propuesta: 'Esperar a otra propuesta',
  repetir: 'Volver a probar', mitigar: 'Mitigarlo', corregir_atalaya: 'Corregir la propia Atalaya', esperar: 'Esperar: no hay salida segura', persona: 'Pedirte ayuda', documentar: 'Dejar demostrado que no nos afecta'};
const CONFIANZA = {verificado: ['good', 'Verificado'], documentado: ['info', 'Documentado'], probable: ['warn', 'Probable'], contradictorio: ['bad', 'Contradictorio'], indeterminado: ['idle', 'Indeterminado'], confirmada: ['info', 'De antes, sin nivel']};
const confia = (nivel, por) => nivel ? `<b class="nivel ${(CONFIANZA[nivel] || ['idle'])[0]}">${h.esc((CONFIANZA[nivel] || ['', nivel])[1])}</b> ${h.esc(por || '')}` : '';
const leida = ([quien, url, hora, citada, cita]) => [`<b>${enlaceSeguro(url) ? `<a href="${h.esc(url)}" target="_blank" rel="noopener">${h.esc(quien)}</a>` : h.esc(quien)}</b> <em>${citada ? 'en ella se apoya' : 'consultada'} · ${fecha(hora)}</em>${cita ? `<span>«${h.esc(cita)}»</span>` : ''}`, citada];
const respuesta = ([cve, dicho, nivel, motivo, donde, visto]) => [`<b>${h.esc(cve)}: ${h.esc(dicho)}</b> <em>${h.esc((CONFIANZA[nivel] || ['', nivel])[1].toLowerCase())} · ${h.esc(donde)}</em><span>${h.esc(motivo)}${visto ? ` ${h.esc(visto)}.` : ''}</span>`, nivel];
const varios = (n, uno, mas) => `${n} ${n === 1 ? uno : mas}`;
const dura = s => !s ? '—' : s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${h.num(s / 3600, 1).replace(',0', '')} h` : `${Math.round(s / 86400)} días`;
const enlaceSeguro = url => /^(https:\/\/|\/d\/infra-)/.test(url || '') ? url : '';

function leerHoja(D, parte) {
  let v = null, trozos = [];
  for (const s of D[HOJA] || []) for (const linea of s.lines) {
    try {
      const x = JSON.parse(linea);
      if (x.tipo !== parte || v && x.hora < v.hora) continue;
      if (!v || x.hora > v.hora) trozos = [];
      trozos[x.trozo || 0] = v = x;
    } catch { /* una línea rota no dice nada */ }
  }
  if (!v || !v.trozos) return v;
  if (!trozos[0]) return null;                 // la primera trae los nombres: sin ella no se entiende nada
  const hay = trozos.filter(Boolean);
  const pruebas = [];                          // cada trozo numera las suyas desde cero
  const grupos = hay.flatMap(x => {
    const desde = pruebas.length;
    pruebas.push(...(x.pruebas || []));
    return x.grupos.map(g => g[7] < 0 ? g : [...g.slice(0, 7), desde + g[7], ...g.slice(8)]);
  });
  return {...trozos[0], pruebas, grupos, falta: hay.length < v.trozos};
}

// Las investigaciones llegan en dos tiempos: un índice con las cifras y, aparte, los casos en las partes que hagan
// falta. Solo se da por bueno un envío entero; si no lo está, sigue el último que lo estuvo y se dice.
function unirLote(m, lineas) {
  const partes = [];
  for (const linea of lineas) {
    try { const x = JSON.parse(linea); if (x.lote === m.lote) partes[x.trozo] = x.filas; } catch { /* una línea rota no dice nada */ }
  }
  const llegan = partes.filter(Boolean).length;
  if (llegan < m.trozos) throw new Error(`faltan ${m.trozos - llegan} de ${m.trozos} partes`);
  const filas = [...new Map(partes.flat().map(r => [r.id, r])).values()];
  if (filas.length !== m.total) throw new Error(`han llegado ${filas.length} casos de ${m.total}`);
  return filas;
}

async function pedirLote(m) {
  const ms = m.enviado * 1000;
  const r = await fetch('/api/ds/query', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
    from: String(ms - 60000), to: String(ms + 60000), queries: [{refId: 'filas', datasource: {type: 'loki', uid: 'infra-loki'},
      expr: `{job="infra_atalaya", tipo="investigaciones_filas"} |= "${m.lote}"`, queryType: 'range', maxLines: m.trozos * 3}]})});
  if (!r.ok) throw new Error(`Grafana contesta ${r.status}`);
  return ((await r.json()).results.filas.frames || []).flatMap(f => {
    const n = f.schema.fields.findIndex(c => c.name === 'Line');
    return n < 0 ? [] : f.data.values[n];
  });
}

async function juntarFilas(D, pedir, memo, ahora = Date.now() / 1000) {
  const indices = [];
  for (const s of D[HOJA] || []) for (const linea of s.lines) {
    try { const x = JSON.parse(linea); if (x.tipo === 'investigaciones') indices.push(x); } catch { /* una línea rota no dice nada */ }
  }
  indices.sort((a, b) => b.hora - a.hora || (b.fallo || 0) - (a.fallo || 0));
  const ultimo = indices[0];
  if (ultimo && !ultimo.lote) return D;                 // la hoja de una sola línea, de antes
  const listo = (m, filas, aviso) => {
    const {lote, trozos, ...v} = m;
    return {...D, [HOJA]: [{lines: [JSON.stringify({...v, filas, aviso})]}]};
  };
  const edad = m => hace(ahora - m.hora);
  let motivo = '';
  for (const m of indices.filter(x => x.lote)) {
    let filas = memo.lote === m.lote ? memo.filas : null;
    if (!filas) {
      try { filas = unirLote(m, await pedir(m)); } catch (e) { motivo = motivo || e.message; continue; }
    }
    Object.assign(memo, {lote: m.lote, filas, indice: m});
    return listo(m, filas, m !== ultimo ? `No se ha podido cargar la última actualización (${motivo}). Se muestra la completa de hace ${edad(m)}.`
      : m.fallo ? `Atalaya no pudo enviar la última actualización (${fecha(m.fallo)}). Se muestra la anterior, de hace ${edad(m)}.` : '');
  }
  if (memo.filas) return listo(memo.indice, memo.filas, `No se ha podido cargar la última actualización (${motivo || 'sin respuesta'}). Se muestra la completa de hace ${edad(memo.indice)}.`);
  if (!ultimo) return D;
  return listo({...ultimo, sinLista: true}, [], `No se ha podido cargar la lista de casos (${motivo}). Las cifras sí son de la última actualización.`);
}

// Un apartado del detalle: título y texto ya preparado. Los vacíos no salen.
const apartado = (titulo, html) => html ? [[titulo, html]] : [];
const lineas_ = (xs, tono) => xs.length ? `<ul class="renglones">${xs.map(x => `<li${tono ? ` class="${tono(x)}"` : ''}>${Array.isArray(x) ? x[0] : h.esc(x)}</li>`).join('')}</ul>` : '';
const via = ([que, estado, motivo]) => [`<b>${h.esc(que)}</b> <em>${h.esc(estado)}</em>${motivo ? `<span>${h.esc(motivo)}</span>` : ''}`, estado];
const pasoCaso = ([hora, que, nota]) => [`<time>${fecha(hora)}</time> <b>${h.esc(String(que).replace(/_/g, ' '))}</b>${nota ? ` <span>${h.esc(nota)}</span>` : ''}`];

// Cada fila: su tono, lo que se lee cerrada, el grupo por el que se filtra y el detalle que se abre.
const PREPARA = {
  investigaciones: v => v.filas.map(r => ({
    k: r.id || `${r.que}|${r.equipo}`, tono: TONO_CASO[r.estado] || 'info', titulo: r.que, sub: r.equipo, estado: r.estado,
    grupo: r.cerrada ? 'Cerradas' : r.estado === 'Investigando' ? 'En curso' : ['Te necesita', 'Sin solución segura', 'Esperando', 'No funcionó'].includes(r.estado) ? 'Bloqueadas' : 'Abiertas',
    cuando: r.cerrada ? fecha(r.fin) : `desde ${fecha(r.desde)}`, nota: r.siguiente || r.espera,
    url: enlaceSeguro(r.url), boton: 'Abrir la propuesta',
    detalle: [
      ...apartado('Texto acortado', r.recortada ? 'Este caso no cabía entero: parte de sus listas se ha quitado.' : ''),
      ...apartado('Por qué lo investiga', h.esc(r.por)),
      ...apartado(r.cerrada ? 'Causa' : 'Causa, según la investigación', h.esc(r.causa)),
      ...apartado('Confianza, la pone Atalaya', confia(r.nivel, r.justifica)),
      ...apartado('Si nos afecta', lineas_((r.aplica || []).map(respuesta), x => x[1] === 'verificado' ? 'good' : x[1] === 'contradictorio' ? 'bad' : 'idle')),
      ...apartado('Qué ha decidido', r.accion ? `<b>${h.esc(DECIDE[r.accion] || r.accion)}.</b> ${h.esc(r.decision)}` : ''),
      ...apartado('Qué espera', h.esc(r.espera)),
      ...apartado('Siguiente paso', h.esc(r.siguiente)),
      ...apartado('Cómo se verifica', h.esc(r.verificar)), ...apartado('Cómo se vuelve atrás', h.esc(r.volver)),
      ...apartado('Lo que falta por confirmar', h.esc([r.confirmar, r.quedan ? `${varios(r.quedan, 'CVE', 'CVE')} de este caso por mirar.` : ''].filter(Boolean).join(' '))),
      ...apartado('Qué le ha faltado', h.esc(r.falto)),
      ...apartado('Cuánto ha llevado', h.esc([r.fin ? dura(r.fin - r.inicio) : r.inicio ? `empezó el ${fecha(r.inicio)}` : '', r.consultas ? varios(r.consultas, 'consulta', 'consultas') : '',
        r.veces > 1 ? `${r.veces} veces investigado` : '', r.fallos > 1 ? `${r.fallos} fallos con la misma causa` : ''].filter(Boolean).join(' · ')))],
    lados: [
      ...apartado('Fuentes', lineas_((r.fuentes || []).map(leida), x => x[1] ? 'good' : 'idle') + (r.leidas > (r.fuentes || []).length ? `<span class="muted">y ${r.leidas - r.fuentes.length} más</span>` : '')),
      ...apartado('Alternativas comprobadas', lineas_(r.vias.map(via), x => x[1] === 'sirve' ? 'good' : x[1] === 'no sirve' ? 'bad' : 'idle')),
      ...apartado('Pruebas en las que se apoya', lineas_(r.pruebas)),
      ...apartado('Conclusiones anteriores', lineas_((r.antes || []).map(([hora, nivel, accion, causa]) => [`<time>${fecha(hora)}</time> <b>${h.esc(DECIDE[accion] || accion)}</b> <em>${h.esc((CONFIANZA[nivel] || ['', nivel])[1])}</em><span>${h.esc(causa)}</span>`]))),
      ...apartado('Cronología', lineas_(r.historia.map(pasoCaso)))]})),
  reparacion: v => v.filas.map(r => {
    const [tono, dicho] = RESULTADO[r.resultado] || ['idle', r.resultado], sinCumplir = r.comprobado === 'no';
    return {
      k: `${r.hora}|${r.equipo}|${r.que}`, tono: sinCumplir ? 'warn' : r.comprobado === 'pendiente' ? 'viola' : tono, titulo: `${r.que} · ${r.equipo}`,
      sub: `${fecha(r.hora)} · ${dura(r.dura)}`, estado: r.comprobado === 'pendiente' ? 'Pendiente de verificación' : sinCumplir ? 'El fallo sigue' : tono === 'good' && r.comprobado === 'si' ? 'Aplicado y verificado' : dicho,
      grupo: tono !== 'good' ? 'Fallidas o deshechas' : r.comprobado === 'pendiente' || sinCumplir ? 'Sin verificar' : 'Correctas',
      cuando: '', quitados: r.quitados, nota: r.quitados ? `${varios(r.quitados, 'fallo eliminado', 'fallos eliminados')}${r.criticos ? `, ${varios(r.criticos, 'crítico', 'críticos')}` : ''}` : sinCumplir && r.faltan.length ? `Sigue: ${r.faltan.join(', ')}` : r.texto || r.versiones.join(', '), url: '',
      detalle: [
        ...apartado('Por qué se hizo', h.esc(r.motivo)), ...apartado('Resultado', h.esc(r.texto || dicho)),
        ...apartado('Análisis posterior', h.esc({si: r.quitados ? `Demostrado: ${varios(r.quitados, 'fallo ya no está', 'fallos ya no están')}.` : 'Hecho, sin sorpresas.', no: 'Lo que tenía que desaparecer sigue ahí.', pendiente: 'Todavía no ha terminado.'}[r.comprobado] || 'Sin análisis posterior asociado.'))],
      lados: [...apartado('Versiones', lineas_(r.versiones)), ...apartado('Lo que sigue pendiente', lineas_(r.faltan, () => 'bad'))]};
  }),
  aprendizaje: v => v.filas.map(r => ({
    k: `${r.problema}|${r.hora}`, tono: TONO_SABER[r.estado] || 'info', titulo: r.problema, sub: r.objetivo, estado: r.estado,
    grupo: r.estado === 'Solución verificada' ? 'Verificadas' : r.estado === 'Hipótesis' ? 'Hipótesis' : 'Descartadas', cuando: fecha(r.hora), nota: r.usos ? `ha dado una pista ${varios(r.usos, 'vez', 'veces')}` : '', url: '',
    detalle: [...apartado('Causa', h.esc(r.causa)), ...apartado('Confianza', confia(r.confianza)), ...apartado('Solución', h.esc(r.solucion)), ...apartado('Cómo se comprobó', h.esc(r.resultado))],
    lados: [...apartado('Solo vale si', lineas_(r.vale)), ...apartado('Fuentes que sirvieron', lineas_((r.fuentes || []).map(([quien, url]) => [enlaceSeguro(url) ? `<a href="${h.esc(url)}" target="_blank" rel="noopener">${h.esc(quien)}</a>` : h.esc(quien)]))),
      ...apartado('Historial', h.esc([r.verificada ? `verificada el ${fecha(r.verificada)}` : 'sin verificar', r.intentos ? varios(r.intentos, 'intento', 'intentos') : ''].filter(Boolean).join(' · ')))]}))
};

// Todo lo que se puede buscar de una fila: lo que se lee cerrada y su detalle, sin etiquetas.
const textoFila = f => [h.esc([f.titulo, f.sub, f.nota, f.cuando, f.estado].join(' ')), ...[...f.detalle, ...f.lados].map(([, d]) => String(d).replace(/<[^>]*>/g, ' '))].join(' ');

// Las cifras de cada hoja. La primera es la que importa.
const GUARDIAN = {vigilando: ['info', 'Vigilando'], tranquilo: ['good', 'Tranquilo'], recuperado: ['viejo', 'Recuperó'], bloqueado: ['bad', 'Te necesita'], apagado: ['idle', 'Apagado']};
// Con pocas terminadas, un porcentaje engaña: se dice cuántas de cuántas.
const porSiSola = v => !v.contrastadas ? 'Ninguna contrastada' : v.contrastadas < 10 ? `${v.sola} de ${v.contrastadas}` : `${h.num(v.sola * 100 / v.contrastadas)} %`;
// Los grupos los pone bot/autonomia.py. Solo cuentan como correctas las que ha confirmado algo ajeno a la IA.
const AUTONOMIA = {sola: ['Correctas por sí misma', 'good'], pistas: ['Correctas con pistas del historial', 'info'], persona: ['Correctas con tu ayuda', 'info'], incorrecta: ['Incorrectas', 'bad'],
  incompleta: ['Incompletas', 'warn'], error: ['Error del proveedor', 'idle'], sin_contrastar: ['Sin contrastar todavía', 'idle']};
const cifrasAutonomia = v => Object.entries(AUTONOMIA).map(([k, [label, tono]]) => ({label, texto: String(v[k] ?? 0), tono: v[k] ? tono : ''}));
// Código integrado en GitHub que en el equipo no está. Los datos son de bot/ciclo.py.
const distintosDe = v => (v.distintos ?? []).map(x => ({titulo: `${x.app} · ${x.equipo}`, tono: 'warn', texto: `${x.pull ? `La propuesta ${x.pull}` : `El código ${x.hasta.slice(0, 7)}`} ${x.cortada ? 'se integró y se cortó sin terminar de desplegarla' : 'se desplegó y se deshizo'} el ${fecha(x.cuando)}. ${x.porque} En marcha está ${x.codigo.slice(0, 7)}. No se vuelve a desplegar sola.`}));
// Lo que pesa Atalaya en el nodo. Los datos son de bot/impacto.py.
const HIZO = {parado: ['bad', 'Se paró la prueba'], frenado: ['warn', 'Se bajó la velocidad'], observado: ['idle', 'Se dejó terminar']};
const DE_QUE = {disco: 'el disco', memoria: 'la memoria', procesador: 'el procesador'};
const proveedor = ia => ia.no_antes || ia.vuelve ? ['warn', `En pausa hasta ${fecha(ia.no_antes || ia.vuelve)}`] : ia.queda == null ? ['', 'Disponible, cuota sin leer'] : [ia.queda < 25 ? 'warn' : 'good', `Queda un ${ia.queda} % (${ia.como})`];
const cifrasImpacto = i => {
  const [tono, ia] = proveedor(i.ia || {}), a = i.ahora || {}, espera = v => v == null ? 'Sin medir' : `${h.num(v)} %`;
  return [
    {label: 'Esperando al disco', texto: espera(a.disco), tono: a.disco >= 40 ? 'warn' : ''}, {label: 'Esperando memoria', texto: espera(a.memoria), tono: a.memoria >= 15 ? 'warn' : ''}, {label: 'Esperando procesador', texto: espera(a.procesador), tono: a.procesador >= 70 ? 'warn' : ''},
    {label: 'Clones activos', texto: String(i.clones)}, {label: 'Ensayo medio', texto: i.ensayo ? dura(i.ensayo) : '—'}, {label: 'Investigación media', texto: i.investigacion ? dura(i.investigacion) : '—'},
    {label: 'Trabajos aplazados', texto: String(i.aplazados)}, {label: 'Frenados o parados', texto: String(i.frenados + i.parados), tono: i.parados ? 'warn' : ''}, {label: 'Servidor de IA', texto: ia, tono}];
};
const incidentesImpacto = i => i.incidentes.map(x => {
  const [tono, dicho] = HIZO[x.hizo] || HIZO.observado, que = Object.entries(x.pico).sort((p, q) => q[1] - p[1])[0] || ['disco', 0];
  return {tono, titulo: `${x.que} · ${x.equipo}`, texto: `${fecha(x.hora)} · ${x.vecinos} esperaba por ${DE_QUE[que[0]]} el ${h.num(que[1])} % del tiempo · ${dicho}`};
});
const sinImpacto = i => i.medidos ? `Nadie lo ha notado en ${varios(i.medidos, 'trabajo medido', 'trabajos medidos')}.` : 'Todavía no se ha medido ningún trabajo.';
const CUENTAS = {
  hoy: v => [
    {label: 'Fallos eliminados y verificados', v: v.eliminadas, tono: v.eliminadas ? 'good' : '', nota: 'en 30 días', icon: 'shield', va: 'Autorreparación'},
    {label: 'Investigaciones abiertas', v: v.abiertas, tono: '', nota: v.activas ? `${v.activas} en curso ahora` : v.investiga ? 'ninguna en curso ahora' : 'la investigación está apagada', icon: 'spark', va: 'Investigaciones'},
    {label: 'Esperan tu botón', v: v.aprobacion, tono: v.aprobacion ? 'warn' : '', nota: 'en Telegram', icon: 'bolt'},
    {label: 'Bloqueados', v: v.bloqueados, tono: v.bloqueados ? 'warn' : '', nota: 'sin salida por ahora', icon: 'alert', va: 'Investigaciones'}],
  hoy2: v => [
    {label: 'Resueltas sin intervención', texto: porSiSola(v), tono: v.sola ? 'good' : ''}, {label: 'Problemas resueltos', v: v.resueltos}, {label: 'Investigaciones completadas', v: v.completadas}, {label: 'Pendientes de verificar', v: v.verificar, tono: v.verificar ? 'viola' : ''},
    {label: 'Reversiones', v: v.reversiones, tono: v.reversiones ? 'viejo' : ''}, {label: 'Guardián', texto: (GUARDIAN[v.guardian] || [])[1] || 'Sin instalar', tono: (GUARDIAN[v.guardian] || ['idle'])[0]},
    {label: 'Última revisión', texto: v.revision ? fecha(v.revision) : 'Todavía ninguna'}],
  investigaciones: v => [
    {label: 'Abiertas', v: v.abiertas}, {label: 'En curso ahora', v: v.en_curso, tono: v.en_curso ? 'viola' : ''}, {label: 'Bloqueadas', v: v.bloqueados, tono: v.bloqueados ? 'warn' : ''},
    {label: 'Completadas', v: v.completadas}, {label: 'Correctas por sí misma', texto: porSiSola(v), tono: v.sola ? 'good' : ''}, {label: 'Demostrado que no nos afecta', v: v.no_afectan ?? 0}, {label: 'Resueltas y verificadas', v: v.resueltas, tono: v.resueltas ? 'good' : ''}],
  reparacion: v => [
    {label: 'Cambios correctos', v: v.bien, tono: v.bien ? 'good' : ''}, {label: 'Fallidos', v: v.mal, tono: v.mal ? 'bad' : ''}, {label: 'Tiempo medio de resolución', texto: dura(v.tiempo)},
    {label: 'Pendientes de verificar', v: v.verificar, tono: v.verificar ? 'viola' : ''}, {label: 'Reaparecidas', v: v.reaparecidas, tono: v.reaparecidas ? 'bad' : ''}, {label: 'Revertidas', v: v.revertidas, tono: v.revertidas ? 'viejo' : ''},
    {label: 'Mitigadas', v: v.mitigadas}, {label: 'Críticos y altos sin corrección', v: v.sin_correccion}, {label: 'Sin analizar', v: v.sin_analizar, tono: v.sin_analizar ? 'warn' : ''}],
  aprendizaje: v => [
    {label: 'Soluciones verificadas', v: v.verificadas, tono: v.verificadas ? 'good' : ''}, {label: 'Soluciones reutilizadas', v: v.reutilizadas}, {label: 'Problemas que se repiten', v: v.recurrentes, tono: v.recurrentes ? 'warn' : ''},
    {label: 'Sin solución todavía', v: v.sin_solucion, tono: v.sin_solucion ? 'viejo' : ''}, {label: 'Ya no valen', v: v.invalidadas}, {label: 'Por volver a mirar', v: v.revisar}]
};
// Cuánto se ha mirado de todo lo que hay, en hallazgos y en CVE únicas. Los datos son de bot/cobertura.py.
const NOMBRE_GRAVEDAD = {critica: 'Críticos', alta: 'Altos', media: 'Medios', baja: 'Bajos', desconocida: 'Sin gravedad conocida'};
const enMiles = n => String(Math.round(n || 0)).replace(/\B(?=(\d{3})+$)/g, '.');
const parCobertura = ([hallazgos, unicas]) => `${enMiles(unicas)} CVE únicas`;
const cifrasCobertura = c => [
  {label: 'Hallazgos', texto: enMiles(c.total[0]), nota: parCobertura(c.total)},
  {label: 'Determinados por reglas', texto: enMiles(c.reglas[0]), nota: parCobertura(c.reglas), tono: c.reglas[0] ? 'good' : ''},
  {label: 'Determinados por la IA', texto: enMiles(c.ia[0]), nota: parCobertura(c.ia), tono: c.ia[0] ? 'good' : ''},
  {label: 'Investigados sin determinar', texto: enMiles(c.sin_determinar[0]), nota: parCobertura(c.sin_determinar), tono: c.sin_determinar[0] ? 'warn' : ''},
  {label: 'Sin investigar', texto: enMiles(c.sin_investigar[0]), nota: parCobertura(c.sin_investigar)},
  {label: 'Paquetes investigados', texto: `${enMiles(c.grupos[1])} de ${enMiles(c.grupos[0])}`, nota: `${enMiles(c.grupos[2])} pendientes`},
  {label: 'Investigados al día', texto: h.num(c.velocidad, 1), nota: 'media de 7 días'},
  {label: 'Fin de la primera pasada', texto: c.fin ? fecha(c.fin).slice(0, 5) : 'Sin fecha', nota: c.fin ? 'estimación' : ''}];
const detalleCobertura = c => {
  const [dia, quedan, entran, salen] = c.dias[c.dias.length - 1] || ['', 0, 0, 0];
  return [
    ...apartado('Sin investigar, por gravedad', lineas_(c.gravedades.map(([g, n, viejo]) => [`<b>${NOMBRE_GRAVEDAD[g] || h.esc(g)}: ${enMiles(n)}</b> <em>el más antiguo, del ${fecha(viejo)}</em>`]))),
    ...apartado('Qué falta en los investigados sin determinar', lineas_(c.falta.map(([que, n]) => [`<b>${enMiles(n)}</b> <em>${h.esc(que)}</em>`]))),
    ...apartado('Cola de hoy', `Entran ${enMiles(entran)}, salen ${enMiles(salen)} y quedan ${enMiles(quedan)}.${c.dias.length > 1 ? ` Días anteriores: ${c.dias.slice(-7, -1).map(d => `${d[0].slice(8)}/${d[0].slice(5, 7)}, ${enMiles(d[1])}`).join(' · ')}.` : ''}`),
    ...(c.sin_fecha ? apartado('Por qué no hay fecha', h.esc(c.sin_fecha)) : [])];
};
const GRUPOS = {investigaciones: ['En curso', 'Bloqueadas', 'Abiertas', 'Cerradas'], reparacion: ['Correctas', 'Sin verificar', 'Fallidas o deshechas'], aprendizaje: ['Verificadas', 'Hipótesis', 'Descartadas']};
const NADA = {investigaciones: 'No hay nada que investigar', reparacion: 'Sin cambios en los últimos 30 días', aprendizaje: 'Todavía no ha aprendido nada'};
const DIBUJOS = {tira: 'Atalaya no ha enviado esta parte todavía', apagada: 'La investigación con IA está apagada en los ajustes'};
const enEstudio = v => v.abiertas ? `${v.abiertas === 1 ? '1 problema' : v.abiertas + ' problemas'} en estudio: están en Investigaciones.` : 'Nada pendiente de resolver.';
const cortada = v => v.total > v.filas.length ? `Se muestran ${v.filas.length} de ${v.total}` : '';
const caduco = (v, ahora) => ahora - v.hora > CADUCA ? `Datos de hace ${hace(ahora - v.hora)}` : '';

// Arriba, lo eliminado cada día; abajo, lo que volvió o se deshizo. No se suman: son cosas distintas.
function columnasDias(dias) {
  const alto = Math.max(1, ...dias.map(d => d[1])), bajo = Math.max(0, ...dias.map(d => d[2] + d[3])), total = alto + bajo, dia = d => `${d.slice(8)}/${d.slice(5, 7)}`;
  return `<div class="dias" role="img" aria-label="Fallos eliminados por día">${dias.map(([d, bien, vuelven, deshechos]) =>
    `<div title="${dia(d)}: ${varios(bien, 'eliminado', 'eliminados')}${vuelven ? ', ' + varios(vuelven, 'reaparecido', 'reaparecidos') : ''}${deshechos ? ', ' + varios(deshechos, 'cambio deshecho', 'cambios deshechos') : ''}">
      <span style="height:${(alto * 100 / total).toFixed(1)}%"><i class="si" style="height:${(bien * 100 / alto).toFixed(1)}%"></i></span>${
      bajo ? `<span class="pie" style="height:${(bajo * 100 / total).toFixed(1)}%"><i class="ha" style="height:${(vuelven * 100 / bajo).toFixed(1)}%"></i><i class="no" style="height:${(deshechos * 100 / bajo).toFixed(1)}%"></i></span>` : ''}</div>`).join('')}</div>
    <div class="eje"><span>${dia(dias[0][0])}</span><span>máximo ${alto} en un día</span><span>${dia(dias[dias.length - 1][0])}</span></div>
    <ul class="leyenda"><li><i class="si"></i>Eliminados y verificados</li>${bajo ? '<li><i class="ha"></i>Reaparecidos</li><li><i class="no"></i>Cambios deshechos</li>' : ''}</ul>`;
}

// La revisión de las 08:30, en frases.
function repaso(v) {
  const r = v.repaso || {};
  if (!r.hora) return {titulo: 'Revisión diaria', cuando: '', frases: [], pendientes: [], nada: 'La primera se hace a las 08:30.'};
  return {titulo: 'Revisión diaria', cuando: fecha(r.hora), nada: '',
    frases: [[varios(r.cambios, 'cambio correcto', 'cambios correctos'), 'good'], r.fallidos && [varios(r.fallidos, 'fallido', 'fallidos'), 'bad'], r.eliminadas && [varios(r.eliminadas, 'fallo eliminado', 'fallos eliminados'), 'good'],
      r.resueltas && [varios(r.resueltas, 'investigación resuelta', 'investigaciones resueltas'), 'good'], ...(r.sin_ejecutar || []).map(t => [t, 'warn'])].filter(Boolean),
    pendientes: r.pendientes || [], total: r.total || 0};
}

// Lo que falta para resolver más: huecos, fuentes propuestas y lo que tuvo que arreglar una persona.
const punto_ = t => { const x = String(t || '').trim(); return x && !/[.!?…]$/.test(x) ? x + '.' : x; };
const MEJORAS = {
  huecos: v => (v.huecos || []).map(([que, n, casos]) => [`<b>${h.esc(que)}</b> <em>${varios(n, 'investigación', 'investigaciones')}</em><span>${h.esc(casos.join(' · '))}</span>`]),
  propuestas: v => (v.propuestas || []).map(p => [`<b>${h.esc(p.sitio)}</b> <em>espera tu autorización · la pide en ${varios(p.casos.length, 'investigación', 'investigaciones')}</em><span>${h.esc(punto_(p.informacion))}</span><span>Por qué no basta lo que hay: ${h.esc(punto_(p.insuficiente))}</span><span>La mantiene: ${h.esc(punto_(p.mantiene))} Aporta: ${h.esc(punto_(p.beneficio))}</span><span>Cómo validarla: ${h.esc(punto_(p.validar))}</span>`]),
  lecciones: v => (v.lecciones || []).map(l => [`<b>${h.esc(l.que)}</b> <em>${h.esc(l.fecha.split('-').reverse().join('/'))} · ${l.estado === 'cerrada' ? 'mejorado' : 'pendiente'}</em><span>Faltaba: ${h.esc(punto_(l.faltaba))}</span><span>Mejora: ${h.esc(punto_(l.mejora || 'por hacer'))}</span>${l.prueba ? `<span>Prueba: ${h.esc(l.prueba)}</span>` : ''}`])
};
const TITULO_MEJORA = {huecos: ['Qué le falta para resolver más', 'Nada apuntado todavía.'], propuestas: ['Fuentes que propone añadir', 'Ninguna. Añadir una siempre necesita tu autorización.'], lecciones: ['Lo que tuvo que arreglar una persona', 'Ninguna intervención apuntada.']};
