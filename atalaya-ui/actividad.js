function render(D, h) {
  const events = h.events(D).slice(0, 8);
  return `<div class="at"><div class="card fill activity">
    <header>${h.icon('bolt')}<span>Actividad reciente</span><small>agentes, propuestas y despliegues</small></header>
    ${events.length ? `<ol>${events.map(e => { const x = h.event(e); return `<li class="${x.tone}"><time>${h.ago(Date.now() / 1000 - e.hora)}</time><i></i>
      <b>${h.icon(x.icon)}${h.esc(x.title)}</b><span>${h.esc(x.text)}</span></li>`; }).join('')}</ol>`
    : h.empty('Sin actividad registrada', 'Aquí aparecen los repasos, propuestas y despliegues de los agentes.')}
  </div></div>`;
}
