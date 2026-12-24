// El pulso de Atalaya: qué está haciendo y de cuándo son los datos. Lo escribe bot/actividad.py en Loki
// cada vez que algo cambia, y cada minuto aunque no cambie. El color sale siempre de ese dato, nunca de
// que la página se haya refrescado: si deja de llegar, los datos son antiguos y así se dice.
const PULSO = 'pulso-do-not-chunk', CALLADO = 180;
const ESTADOS = {sincronizado: ['good', 'Sincronizado'], actualizando: ['info', 'Actualizando'], analizando: ['viola', 'Analizando'],
  pendiente: ['warn', 'Pendiente'], antiguo: ['viejo', 'Datos antiguos'], error: ['bad', 'Error']};
const TONO_OP = {Actualizando: 'info', Verificando: 'info', Analizando: 'viola', Sincronizando: 'viola', 'Completada y verificada': 'good',
  'Pendiente de verificación': 'warn', Fallida: 'bad', Revirtiendo: 'viejo', Revertida: 'viejo', Programada: 'info', 'Esperando aprobación': 'warn'};
const hace = s => s < 60 ? `${Math.max(0, Math.round(s))} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} días`;

function pulso(D, ahora) {
  let e = null;
  for (const s of D[PULSO] || []) for (const linea of s.lines) {
    try { const v = JSON.parse(linea); if (v.tipo === 'estado' && (!e || v.hora > e.hora)) e = v; } catch { /* una línea rota no dice nada */ }
  }
  if (!e) return {tone: 'idle', nombre: 'Sin señal', texto: 'Atalaya no ha informado', e};
  const edad = ahora - e.hora;
  if (edad > CALLADO) return {tone: 'viejo', nombre: 'Datos antiguos', texto: `Última noticia hace ${hace(edad)}`, e};
  const [tone, nombre] = ESTADOS[e.estado] || ESTADOS.error;
  return {tone, nombre, texto: e.texto || `Comprobado hace ${hace(edad)}`, e};
}

const activas = e => (e.operaciones || []).filter(o => !/^(Completada|Revertida|Fallida)/.test(o.estado));
const fecha = s => s ? new Date(s * 1000).toLocaleString('es-ES', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';

// Una intervención, con sus pasos y su avance.
const MARCA_PASO = {ok: 'check', mal: 'alert', atras: 'bolt'};
const cambioPulso = (o, ahora) => `<section class="${TONO_OP[o.estado] || 'info'}"><h3><b>CT ${h.esc(o.ct)} · ${h.esc(o.nombre)}</b><em>${h.esc(o.estado)}</em></h3>
    <p class="que">${h.esc(o.que)} · empezó hace ${hace(ahora - o.desde)}</p>
    <ul>${(o.pasos || []).map(s => `<li class="${s.e || 'falta'}">${MARCA_PASO[s.e] ? h.icon(MARCA_PASO[s.e]) : '<i></i>'}<span>${h.esc(s.t)}</span></li>`).join('')}</ul>
    <div class="avance"><div role="progressbar" aria-valuenow="${Number(o.pct) || 0}" aria-valuemin="0" aria-valuemax="100"><i style="width:${Number(o.pct) || 0}%"></i></div><b>${Number(o.pct) || 0} %</b></div></section>`;

// La hoja del PC: lo que está en marcha, lo que espera y las cuatro fechas, cada una con su nombre.
function hojaPulso(p, ahora, visto) {
  const {e} = p;
  if (!e) return `<div class="pulso idle"><h2>Atalaya</h2><p class="nota">Todavía no ha llegado ninguna noticia suya. Si acabas de instalarla, tarda un minuto.</p></div>`;
  const viva = activas(e).length > 0 && p.nombre !== 'Datos antiguos';
  const espera = (e.espera || []).length ? `<h4>En espera</h4><ul class="espera">${e.espera.slice(0, 8).map(x => `<li class="${TONO_OP[x.estado] || 'info'}"><span>${h.esc(x.que)}</span>
    <em>${h.esc(x.estado)}${x.cuando ? ' · ' + fecha(x.cuando) : ''}</em></li>`).join('')}</ul>` : '';
  const fechas = [['Último análisis', fecha(e.analisis)], ['Último cambio aplicado', fecha(e.cambio)], ['Última sincronización', fecha(e.sincronizado)], ['Vista refrescada', visto]];
  return `<div class="pulso ${p.tone}"><h2><i></i>ATALAYA · ${viva ? 'ACTIVIDAD EN CURSO' : h.esc(p.nombre.toLocaleUpperCase('es'))}</h2>
    ${viva ? '' : `<p class="nota">${h.esc(p.texto)}</p>`}
    ${(e.operaciones || []).map(o => cambioPulso(o, ahora)).join('')}${espera}
    <dl>${fechas.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl></div>`;
}

const horaYa = () => new Date().toLocaleTimeString('es-ES');
const botonPulso = (D, clase = '') => {
  const p = pulso(D, Date.now() / 1000);
  return `<button type="button" class="sinc ${p.tone} ${clase}" aria-expanded="false" title="Qué está haciendo Atalaya"><i></i><span><b>${h.esc(p.nombre)}</b><small>${h.esc(p.texto)}</small></span></button>`;
};

// En el PC la hoja cuelga de la página: dentro del panel, que es una tira, no cabría.
function pulsar(context, D, win = window) {
  const doc = win.document, boton = context.element.querySelector('.sinc'), visto = horaYa(), sitio = win.atalayaPulso = win.atalayaPulso || {abierta: false};
  if (!boton) return undefined;
  const quitar = () => { const n = doc.getElementById('atalaya-pulso'); if (n) n.remove(); };
  const pintar = () => {
    const ahora = Date.now() / 1000, p = pulso(D, ahora);
    boton.className = `sinc ${p.tone}`;
    boton.querySelector('b').textContent = p.nombre;
    boton.querySelector('small').textContent = p.texto;
    boton.setAttribute('aria-expanded', String(sitio.abierta));
    if (!sitio.abierta) return quitar();
    let caja = doc.getElementById('atalaya-pulso');
    if (!caja) {
      caja = doc.createElement('div');
      caja.id = 'atalaya-pulso';
      doc.body.append(caja);
    }
    // Lleva los estilos de su panel: las clases de quienes lo envuelven.
    const clases = new Set();
    for (let n = context.element, i = 0; n && i < 4 && n !== doc.body; n = n.parentElement, i++) n.classList.forEach(c => /^css-/.test(c) && clases.add(c));
    caja.className = [...clases].join(' ');
    const donde = boton.getBoundingClientRect();
    // Y sin su recorte: el «contain: size» de Grafana la dejaba sin altura.
    Object.assign(caja.style, {contain: 'none', overflow: 'visible', padding: '0', position: 'fixed', zIndex: 1000, width: '400px', height: 'auto', top: donde.bottom + 8 + 'px', left: Math.max(8, Math.min(donde.left, win.innerWidth - 416)) + 'px'});
    const baja = (caja.querySelector('.pulso') || {}).scrollTop || 0;
    caja.innerHTML = `<div class="at suelta">${hojaPulso(p, ahora, visto)}</div>`;
    caja.querySelector('.pulso').scrollTop = baja;
    return undefined;
  };
  const fuera = ev => { if (sitio.abierta && !boton.contains(ev.target) && !(ev.target.closest && ev.target.closest('#atalaya-pulso'))) { sitio.abierta = false; pintar(); } };
  const tecla = ev => { if (ev.key === 'Escape' && sitio.abierta) { sitio.abierta = false; pintar(); boton.focus(); } };
  boton.onclick = () => { sitio.abierta = !sitio.abierta; pintar(); };
  doc.addEventListener('pointerdown', fuera);
  doc.addEventListener('keydown', tecla);
  const cada = win.setInterval(() => boton.isConnected ? pintar() : (win.clearInterval(cada), quitar()), 1000);
  pintar();
  return () => { win.clearInterval(cada); doc.removeEventListener('pointerdown', fuera); doc.removeEventListener('keydown', tecla); };
}
