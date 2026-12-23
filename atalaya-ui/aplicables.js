// Seguridad › Nos afecta: los mismos fallos que cuenta el resto de la página, según lo que se ha demostrado de cada uno.
// Los escribe bot/afectados.py juntos por paquete. Este fichero prepara las filas; las dibujan las dos vistas.
const DICTAMEN = [['bad', 'Nos afecta'], ['good', 'No nos afecta'], ['idle', 'Por determinar']], GRAVEDAD = ['Crítica', 'Alta', 'Media', 'Baja', 'Sin clasificar'];
const NIVEL = {verificado: ['good', 'Verificado'], documentado: ['info', 'Documentado'], probable: ['warn', 'Probable'], contradictorio: ['bad', 'Contradictorio'], indeterminado: ['idle', 'Indeterminado']};
const cveEntero = c => /^\d{4}-/.test(c) ? 'CVE-' + c : c;
const mil = n => h.num(n || 0);

// Cada grupo de la hoja, con sus nombres. Un grupo son los CVE de un paquete de los que se sabe lo mismo.
function gruposAplicables(v) {
  return v.grupos.map(([parte, paquete, estado, grave, arreglo, kev, choca, prueba, cves]) => {
    const [maquina, componente, imagen] = v.partes[parte], [ct, equipo, proyecto] = v.equipos[maquina];
    return {ct, equipo, proyecto, componente, imagen, paquete, estado, grave, arreglo, kev, choca, prueba: v.pruebas[prueba], cves: cves.map(cveEntero)};
  });
}
function cuentaAplicables(grupos) {
  const suma = vale => grupos.reduce((n, g) => n + (vale(g) ? g.cves.length : 0), 0);
  return {total: suma(() => true), si: suma(g => g.estado === 0), no: suma(g => g.estado === 1), pendientes: suma(g => g.estado === 2), si_arreglo: suma(g => g.estado === 0 && g.arreglo),
    si_sin: suma(g => g.estado === 0 && !g.arreglo), si_kev: suma(g => g.estado === 0 && g.kev), kev_pendientes: suma(g => g.estado === 2 && g.kev), contradicen: suma(g => g.choca), documentados: suma(g => g.estado === 2 && g.prueba && g.prueba[1] === 'documentado')};
}
// Las tres primeras suman la de «detectados». Las otras son partes de ellas.
const cifrasAplicables = c => [
  {label: 'Detectados', v: mil(c.total), tono: '', nota: 'todos, sin quitar ninguno', icon: 'shield'},
  {label: 'Nos afectan', v: mil(c.si), tono: c.si ? 'bad' : '', nota: 'verificado en el equipo', icon: 'alert'},
  {label: 'No nos afectan', v: mil(c.no), tono: c.no ? 'good' : '', nota: 'verificado en el equipo', icon: 'check'},
  {label: 'Por determinar', v: mil(c.pendientes), tono: c.pendientes ? 'warn' : '', nota: 'no se da nada por hecho', icon: 'pulse'}];
const detalleAplicables = c => [
  {label: 'Nos afectan y tienen corrección', v: mil(c.si_arreglo)}, {label: 'Nos afectan y no la tienen', v: mil(c.si_sin), tono: c.si_sin ? 'warn' : ''},
  {label: 'Nos afectan y se explotan (CISA)', v: mil(c.si_kev), tono: c.si_kev ? 'bad' : ''}, {label: 'Se explotan y están por determinar', v: mil(c.kev_pendientes), tono: c.kev_pendientes ? 'bad' : ''},
  {label: 'Con documentación, falta comprobar en el equipo', v: mil(c.documentados)}, {label: 'Con pruebas que se contradicen', v: mil(c.contradicen), tono: c.contradicen ? 'viejo' : ''}];

const enlacesCve = cves => cves.map(c => `<a href="https://osv.dev/vulnerability/${encodeURIComponent(c)}" target="_blank" rel="noopener">${h.esc(c)}</a>`).join(' ');
function filaAplicable(g) {
  const [tono, estado] = DICTAMEN[g.estado], p = g.prueba, sitio = [g.equipo, g.componente].join(' · ');
  return {
    k: ['ap', g.ct, g.componente, g.paquete, g.estado, g.grave, g.arreglo, g.kev, g.choca, g.cves[0]].join('|'), tono: g.choca ? 'viejo' : tono, titulo: g.paquete, sub: sitio, estado: g.choca ? 'Se contradicen' : estado, grupo: estado,
    cuando: GRAVEDAD[g.grave], nota: [g.cves.length === 1 ? g.cves[0] : `${g.cves.length} CVE`, g.kev ? 'se está explotando' : '', g.arreglo ? 'con corrección' : 'sin corrección'].filter(Boolean).join(' · '), url: '',
    texto: [g.paquete, g.equipo, g.ct, g.componente, g.imagen, g.proyecto, ...g.cves].join(' '),
    detalle: () => [
      ...(p ? [[`Qué se sabe: ${(NIVEL[p[1]] || ['', p[1]])[1].toLowerCase()}`, h.esc(p[2])]] : [['Qué se sabe', 'Trivy lo detecta por su versión. Todavía no se ha investigado si aquí se dan las condiciones para que afecte.']]),
      ...apartado('Lo que dice la fuente', p && p[3] ? `«${h.esc(p[3])}»` : ''),
      ...apartado('Fuente', p && enlaceSeguro(p[4]) ? `<a href="${h.esc(p[4])}" target="_blank" rel="noopener">${h.esc(p[5])}</a> · consultada el ${fecha(p[6])}` : ''),
      ...apartado('Comprobado en el equipo', p ? lineas_(p[7].map(([que, hay, cumple]) => [`<b>${h.esc(que)}</b> <em>${cumple === null ? 'no se ha podido saber' : `${cumple ? 'se cumple' : 'no se cumple'}: hay ${h.esc(hay)}`}</em>`])) : '')],
    lados: () => [
      [g.cves.length === 1 ? 'Fallo' : `${g.cves.length} fallos`, `<span class="cves">${enlacesCve(g.cves)}</span>`],
      ['Corrección', g.arreglo ? 'Publicada' : 'Todavía no hay'],
      ...apartado('Dónde', h.esc([`${g.equipo} (CT ${g.ct})`, g.componente, g.imagen, g.proyecto && `proyecto ${g.proyecto}`].filter(Boolean).join(' · ')))]
  };
}

// --- PC: filtros propios. Las cifras y la lista responden a lo elegido.
const FILTROS_AP = [['equipo', 'Equipo'], ['componente', 'Contenedor o sistema'], ['imagen', 'Imagen'], ['proyecto', 'Proyecto'], ['paquete', 'Paquete']], TOPE_AP = 120;
const pasaAplicable = (g, f) => FILTROS_AP.every(([campo]) => !f[campo] || g[campo] === f[campo]) && (!f.estado || DICTAMEN[g.estado][1] === f.estado);
function filtraAplicables(grupos, f) {
  const texto = (f.texto || '').trim().toLowerCase(), quedan = grupos.filter(g => pasaAplicable(g, f));
  if (!texto) return quedan;
  // Buscar un CVE deja solo ese CVE; buscar otra cosa, todos los del paquete, equipo, contenedor, imagen o proyecto.
  return quedan.flatMap(g => {
    if ([g.paquete, g.equipo, String(g.ct), g.componente, g.imagen, g.proyecto].some(t => String(t).toLowerCase().includes(texto))) return [g];
    const cves = g.cves.filter(c => c.toLowerCase().includes(texto));
    return cves.length ? [{...g, cves}] : [];
  });
}
function cuerpoAplicables(v, grupos, f) {
  const quedan = filtraAplicables(grupos, f), sinEstado = f.estado ? filtraAplicables(grupos, {...f, estado: ''}) : quedan, c = cuentaAplicables(sinEstado), filas = quedan.slice(0, TOPE_AP).map(filaAplicable);
  const opciones = ([campo, titulo]) => {
    const hay = [...new Set(filtraAplicables(grupos, {...f, [campo]: ''}).map(g => g[campo]).filter(Boolean))].sort((a, b) => String(a).localeCompare(String(b), 'es'));
    return `<label><span>${titulo}</span><select data-ap="${campo}"><option value="">Todos</option>${[...new Set([...(f[campo] ? [f[campo]] : []), ...hay])].map(x => `<option${x === f[campo] ? ' selected' : ''}>${h.esc(x)}</option>`).join('')}</select></label>`;
  };
  return `<div class="kpis">${cifrasAplicables(c).map(cifraPc).join('')}</div><section class="card">${tira(detalleAplicables(c))}</section>
    <section class="card bloque hojas"><header>${h.icon('shield')}<span>Fallo a fallo</span><div class="grupos" role="group" aria-label="Filtrar">${['', ...DICTAMEN.map(d => d[1])].map((g, i) =>
      `<button type="button" data-ap-estado="${g}" aria-pressed="${(f.estado || '') === g}">${g || 'Todos'} <s>${mil([c.total, c.si, c.no, c.pendientes][i])}</s></button>`).join('')}</div>
      <input type="search" data-ap="texto" value="${h.esc(f.texto || '')}" placeholder="CVE, paquete, equipo…" aria-label="Buscar un CVE, un paquete, un equipo, un contenedor, una imagen o un proyecto"></header>
      <div class="elegir">${FILTROS_AP.map(opciones).join('')}${Object.values(f).some(Boolean) ? '<button type="button" data-ap-limpia>Quitar filtros</button>' : ''}</div>
      ${filas.length ? `<ol class="cuaderno">${filas.map(x => renglon({...x, detalle: x.detalle(), lados: x.lados()})).join('')}</ol>` : `<p class="muted">${v.totales.total ? 'Nada coincide con ese filtro.' : 'No hay fallos detectados.'}</p>`}
      ${quedan.length > filas.length ? `<p class="muted">Se muestran ${filas.length} grupos de ${mil(quedan.length)}. Las cifras cuentan todos: filtra para ver el resto.</p>` : ''}</section>`;
}
const incompleta = v => v.falta ? `<p class="card aviso warn"><b>Falta una parte de la lista</b><span>Las cifras de arriba no están completas hasta que llegue.</span></p>` : '';

function atenderAplicables(caja, v, win = window) {
  const sitio = win.atalayaAplicables = win.atalayaAplicables || {f: {}, abiertos: new Set(), baja: 0}, dentro = caja.querySelector('.aplicables'), todo = caja.querySelector('.cuad');
  if (!dentro || !v) return;
  const grupos = gruposAplicables(v);
  const pinta = foco => {
    dentro.innerHTML = cuerpoAplicables(v, grupos, sitio.f);
    for (const d of dentro.querySelectorAll('details')) {
      d.open = sitio.abiertos.has(d.dataset.k);
      d.ontoggle = () => { sitio.abiertos[d.open ? 'add' : 'delete'](d.dataset.k); };
    }
    const busca = dentro.querySelector('input[type=search]');
    busca.onfocus = () => { sitio.dentro = true; };
    busca.onblur = () => { if (busca.isConnected) sitio.dentro = false; };
    if (foco) { busca.focus(); busca.setSelectionRange(busca.value.length, busca.value.length); }
  };
  dentro.oninput = ev => { if (ev.target.dataset.ap === 'texto') { sitio.f.texto = ev.target.value; pinta(true); } };
  dentro.onchange = ev => { const campo = ev.target.dataset.ap; if (campo && campo !== 'texto') { sitio.f[campo] = ev.target.value; pinta(); } };
  dentro.onclick = ev => {
    const b = ev.target.closest('button');
    if (!b) return;
    if (b.dataset.apLimpia !== undefined) sitio.f = {}; else sitio.f.estado = b.dataset.apEstado;
    pinta();
  };
  pinta(sitio.dentro);
  todo.scrollTop = sitio.baja;
  todo.onscroll = () => { sitio.baja = todo.scrollTop; };
}
