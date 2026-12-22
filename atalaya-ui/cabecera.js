function render(D, h) {
  const todo = D.todo || [], hosts = D.ficha || [];
  const n = todo.length;
  const [tone, text] = n ? [todo.some(t => t.v === 2) ? 'bad' : 'warn', `${n} incidencia${n > 1 ? 's' : ''} activa${n > 1 ? 's' : ''}`]
    : hosts.length ? ['good', 'Todo operativo'] : ['idle', 'Sin datos del colector'];
  const menu = [['infra-inicio', 'Resumen'], ['infra-servicios', 'Equipos'], ['infra-pve', 'Proxmox'], ['infra-npm', 'Tráfico'],
    ['infra-cloudflare', 'Cloudflare'], ['infra-seguridad', 'Seguridad'], ['infra-agentes', 'Agentes IA']];
  return `<div class="at head">
    <div class="brand">${h.logo()}<div><b>Atalaya</b><span>Vigilancia de la infraestructura</span></div></div>
    <nav>${menu.map(([uid, name]) => `<a href="/d/${uid}" class="${uid === (typeof PAGE === 'undefined' ? 'infra-inicio' : PAGE) ? 'on' : ''}">${name}</a>`).join('')}</nav>
    ${D.demo ? '<span class="demo">DEMOSTRACIÓN · datos inventados</span>' : ''}
    <div class="verdict ${tone}"><i></i><div><b>${text}</b><span>Actualizado ${new Date().toLocaleTimeString('es-ES')}</span></div></div>
  </div>`;
}
