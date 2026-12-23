// El cuaderno de Atalaya (panel 08): qué investiga, qué ha arreglado y qué ha aprendido. Los datos los escribe
// bot/cuaderno.py; aquí se preparan una vez y los dibujan cuaderno-pc.js y cuaderno-movil.js.
const HOJA = 'hoja-do-not-chunk', CADUCA = 7 * 3600;        // el bot repite cada hoja cada 6 horas aunque nada cambie
const TONO_CASO = {'Investigando': 'viola', 'En marcha': 'info', 'Decidida': 'info', 'Te necesita': 'warn', 'Esperando': 'warn', 'Esperando a la IA': 'warn',
  'En cola': 'idle', 'Ya no aplica': 'idle', 'Sin solución segura': 'viejo', 'No funcionó': 'bad', 'Resuelta y verificada': 'good'};
const TONO_SABER = {'Solución verificada': 'good', 'Hipótesis': 'info', 'No funcionó': 'bad', 'Ya no vale': 'idle'};
const RESULTADO = {hecho: ['good', 'Aplicado'], revertida: ['viejo', 'Revertido por ti'], deshecho: ['viejo', 'Deshecho solo'], fallo: ['bad', 'Falló'], revisar: ['bad', 'Para revisar']};
const DECIDE = {actualizar: 'Actualizar', reconstruir: 'Reconstruir la imagen', quitar: 'Quitarlo', cambiar_codigo: 'Proponer un cambio de código', esperar_propuesta: 'Esperar a otra propuesta',
  repetir: 'Volver a probar', mitigar: 'Mitigarlo', corregir_atalaya: 'Corregir la propia Atalaya', esperar: 'Esperar: no hay salida segura', persona: 'Pedirte ayuda'};
const varios = (n, uno, mas) => `${n} ${n === 1 ? uno : mas}`;
const dura = s => !s ? '—' : s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${h.num(s / 3600, 1).replace(',0', '')} h` : `${Math.round(s / 86400)} días`;
const enlaceSeguro = url => /^(https:\/\/|\/d\/infra-)/.test(url || '') ? url : '';

function leerHoja(D, parte) {
  let v = null;
  for (const s of D[HOJA] || []) for (const linea of s.lines) {
    try { const x = JSON.parse(linea); if (x.tipo === parte && (!v || x.hora > v.hora)) v = x; } catch { /* una línea rota no dice nada */ }
  }
  return v;
}

// Un apartado del detalle: título y texto ya preparado. Los vacíos no salen.
const apartado = (titulo, html) => html ? [[titulo, html]] : [];
const lineas_ = (xs, tono) => xs.length ? `<ul class="renglones">${xs.map(x => `<li${tono ? ` class="${tono(x)}"` : ''}>${Array.isArray(x) ? x[0] : h.esc(x)}</li>`).join('')}</ul>` : '';
const via = ([que, estado, motivo]) => [`<b>${h.esc(que)}</b> <em>${h.esc(estado)}</em>${motivo ? `<span>${h.esc(motivo)}</span>` : ''}`, estado];
const pasoCaso = ([hora, que, nota]) => [`<time>${fecha(hora)}</time> <b>${h.esc(String(que).replace(/_/g, ' '))}</b>${nota ? ` <span>${h.esc(nota)}</span>` : ''}`];

// Cada fila: su tono, lo que se lee cerrada, el grupo por el que se filtra y el detalle que se abre.
const PREPARA = {
  investigaciones: v => v.filas.map(r => ({
    k: `${r.que}|${r.equipo}`, tono: TONO_CASO[r.estado] || 'info', titulo: r.que, sub: r.equipo, estado: r.estado,
    grupo: r.cerrada ? 'Cerradas' : r.estado === 'Investigando' ? 'En curso' : ['Te necesita', 'Sin solución segura', 'Esperando', 'No funcionó'].includes(r.estado) ? 'Bloqueadas' : 'Abiertas',
    cuando: r.cerrada ? fecha(r.fin) : `desde ${fecha(r.desde)}`, nota: r.siguiente || r.espera,
    url: enlaceSeguro(r.url), boton: 'Abrir la propuesta',
    detalle: [
      ...apartado('Por qué lo investiga', h.esc(r.por)),
      ...apartado(r.confianza === 'confirmada' ? 'Causa confirmada' : 'Causa probable, sin confirmar', h.esc(r.causa)),
      ...apartado('Qué ha decidido', r.accion ? `<b>${h.esc(DECIDE[r.accion] || r.accion)}.</b> ${h.esc(r.decision)}` : ''),
      ...apartado('Qué espera', h.esc(r.espera)),
      ...apartado('Siguiente paso', h.esc(r.siguiente)),
      ...apartado('Cuánto ha llevado', h.esc([r.fin ? dura(r.fin - r.inicio) : r.inicio ? `empezó el ${fecha(r.inicio)}` : '', r.consultas ? varios(r.consultas, 'consulta', 'consultas') : '',
        r.veces > 1 ? `${r.veces} veces investigado` : '', r.fallos > 1 ? `${r.fallos} fallos con la misma causa` : ''].filter(Boolean).join(' · ')))],
    lados: [
      ...apartado('Alternativas comprobadas', lineas_(r.vias.map(via), x => x[1] === 'sirve' ? 'good' : x[1] === 'no sirve' ? 'bad' : 'idle')),
      ...apartado('Pruebas en las que se apoya', lineas_(r.pruebas)),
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
    grupo: r.estado === 'Solución verificada' ? 'Verificadas' : r.estado === 'Hipótesis' ? 'Hipótesis' : 'Descartadas', cuando: fecha(r.hora), nota: r.usos ? `reutilizada ${varios(r.usos, 'vez', 'veces')}` : '', url: '',
    detalle: [...apartado(r.confianza === 'confirmada' ? 'Causa confirmada' : 'Causa probable, sin confirmar', h.esc(r.causa)), ...apartado('Solución', h.esc(r.solucion)), ...apartado('Cómo se comprobó', h.esc(r.resultado))],
    lados: [...apartado('Solo vale si', lineas_(r.vale)),
      ...apartado('Historial', h.esc([r.verificada ? `verificada el ${fecha(r.verificada)}` : 'sin verificar', r.intentos ? varios(r.intentos, 'intento', 'intentos') : ''].filter(Boolean).join(' · ')))]}))
};

// Las cifras de cada hoja. La primera es la que importa.
const GUARDIAN = {vigilando: ['info', 'Vigilando'], tranquilo: ['good', 'Tranquilo'], recuperado: ['viejo', 'Recuperó'], bloqueado: ['bad', 'Te necesita'], apagado: ['idle', 'Apagado']};
const CUENTAS = {
  hoy: v => [
    {label: 'Fallos eliminados y verificados', v: v.eliminadas, tono: v.eliminadas ? 'good' : '', nota: 'en 30 días', icon: 'shield', va: 'Autorreparación'},
    {label: 'Investigaciones abiertas', v: v.abiertas, tono: '', nota: v.activas ? `${v.activas} en curso ahora` : v.investiga ? 'ninguna en curso ahora' : 'la investigación está apagada', icon: 'spark', va: 'Investigaciones'},
    {label: 'Esperan tu botón', v: v.aprobacion, tono: v.aprobacion ? 'warn' : '', nota: 'en Telegram', icon: 'bolt'},
    {label: 'Bloqueados', v: v.bloqueados, tono: v.bloqueados ? 'warn' : '', nota: 'sin salida por ahora', icon: 'alert', va: 'Investigaciones'}],
  hoy2: v => [
    {label: 'Problemas resueltos', v: v.resueltos}, {label: 'Investigaciones completadas', v: v.completadas}, {label: 'Pendientes de verificar', v: v.verificar, tono: v.verificar ? 'viola' : ''},
    {label: 'Reversiones', v: v.reversiones, tono: v.reversiones ? 'viejo' : ''}, {label: 'Guardián', texto: (GUARDIAN[v.guardian] || [])[1] || 'Sin instalar', tono: (GUARDIAN[v.guardian] || ['idle'])[0]},
    {label: 'Última revisión', texto: v.revision ? fecha(v.revision) : 'Todavía ninguna'}],
  investigaciones: v => [
    {label: 'Abiertas', v: v.abiertas}, {label: 'En curso ahora', v: v.en_curso, tono: v.en_curso ? 'viola' : ''}, {label: 'Bloqueadas', v: v.bloqueados, tono: v.bloqueados ? 'warn' : ''},
    {label: 'Completadas', v: v.completadas}, {label: 'Resueltas y verificadas', v: v.resueltas, tono: v.resueltas ? 'good' : ''}],
  reparacion: v => [
    {label: 'Cambios correctos', v: v.bien, tono: v.bien ? 'good' : ''}, {label: 'Fallidos', v: v.mal, tono: v.mal ? 'bad' : ''}, {label: 'Tiempo medio de resolución', texto: dura(v.tiempo)},
    {label: 'Pendientes de verificar', v: v.verificar, tono: v.verificar ? 'viola' : ''}, {label: 'Reaparecidas', v: v.reaparecidas, tono: v.reaparecidas ? 'bad' : ''}, {label: 'Revertidas', v: v.revertidas, tono: v.revertidas ? 'viejo' : ''},
    {label: 'Mitigadas', v: v.mitigadas}, {label: 'Críticos y altos sin corrección', v: v.sin_correccion}, {label: 'Sin analizar', v: v.sin_analizar, tono: v.sin_analizar ? 'warn' : ''}],
  aprendizaje: v => [
    {label: 'Soluciones verificadas', v: v.verificadas, tono: v.verificadas ? 'good' : ''}, {label: 'Reutilizadas', v: v.reutilizadas}, {label: 'Problemas que se repiten', v: v.recurrentes, tono: v.recurrentes ? 'warn' : ''},
    {label: 'Sin solución todavía', v: v.sin_solucion, tono: v.sin_solucion ? 'viejo' : ''}, {label: 'Ya no valen', v: v.invalidadas}, {label: 'Por volver a mirar', v: v.revisar}]
};
const GRUPOS = {investigaciones: ['En curso', 'Bloqueadas', 'Abiertas', 'Cerradas'], reparacion: ['Correctas', 'Sin verificar', 'Fallidas o deshechas'], aprendizaje: ['Verificadas', 'Hipótesis', 'Descartadas']};
const NADA = {investigaciones: 'No hay nada que investigar', reparacion: 'Sin cambios en los últimos 30 días', aprendizaje: 'Todavía no ha aprendido nada'};
const DIBUJOS = {tira: 'Atalaya no ha enviado esta parte todavía', apagada: 'La investigación con IA está apagada en los ajustes'};
const enEstudio = v => v.abiertas ? `Nada decidido sin resolver. ${v.abiertas === 1 ? '1 problema' : v.abiertas + ' problemas'} en estudio, en Investigaciones.` : 'Nada pendiente de resolver.';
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
