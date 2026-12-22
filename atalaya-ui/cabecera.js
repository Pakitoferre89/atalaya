// Desde un móvil, el resumen salta a su vista propia; «Ver versión de escritorio» lo evita.
function saltoMovil(win) {
  if (typeof PAGE !== 'undefined' && PAGE !== 'infra-inicio') return;
  const search = win.location.search;
  if (/[?&]escritorio=1/.test(search)) win.sessionStorage.setItem('atalaya-escritorio', '1');
  if (win.innerWidth >= 760 || /[?&]dtab=Detalle/.test(search) || win.sessionStorage.getItem('atalaya-escritorio')) return;
  win.location.replace('/d/infra-movil?kiosk');
}
if (typeof window !== 'undefined') saltoMovil(window);

function render(D, h) {
  const todo = D.todo || [], hosts = D.ficha || [];
  const {n, tone, text, url} = h.estado(todo, hosts);
  const menu = [['infra-inicio', 'Resumen'], ['infra-servicios', 'Equipos'], ['infra-pve', 'Proxmox'], ['infra-npm', 'Tráfico'],
    ['infra-cloudflare', ATAQUES], ['infra-seguridad', 'Seguridad'], ['infra-agentes', 'Agentes IA']].filter(([uid]) => !OCULTAS.includes(uid));
  // Con incidencias el aviso se pulsa: a la única que hay, o a la lista si son varias.
  const [open, close] = n ? [`a class="verdict ${tone}" href="${url}" title="Ver qué pasa"`, 'a']
    : [`div class="verdict ${tone}"`, 'div'];
  return `<div class="at head">
    <div class="brand">${h.logo()}<div><b>Atalaya</b><span>Vigilancia de la infraestructura</span></div></div>
    <nav>${menu.map(([uid, name]) => `<a href="/d/${uid}" class="${uid === (typeof PAGE === 'undefined' ? 'infra-inicio' : PAGE) ? 'on' : ''}">${name}</a>`).join('')}</nav>
    ${D.demo ? '<span class="demo">DEMOSTRACIÓN · datos inventados</span>' : ''}
    <${open}><i></i><div><b>${text}${n ? ' ›' : ''}</b><span>Actualizado ${new Date().toLocaleTimeString('es-ES')}</span></div></${close}>
  </div>`;
}
