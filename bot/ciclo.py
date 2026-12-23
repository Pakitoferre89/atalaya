"""El camino de una propuesta entre GitHub y el equipo: integrarla, retomarla si se corta y no olvidar lo que se deshizo.

GitHub y el equipo pueden no llevar el mismo código: un despliegue que falla vuelve atrás aquí, pero allí sigue
integrado. Todo se deduce del historial y de lo que hay de verdad en los dos sitios; no se apunta en otra parte.
La rama principal nunca se fuerza: deshacer en GitHub es otra propuesta, y espera tu botón.
"""
import contextlib
import html
import secrets

import politicas
from .comun import DEPLOY, REMIND, Untouched
from .telegram import keyboard

BRANCH = 'agente/revertir-'
PRESSED = 3600                  # lo que dura un «sí» pulsado antes de un corte
GONE = 'El código de GitHub ha cambiado desde la prueba; la repito antes.'
MIXED = 'Ha entrado otro código en GitHub a la vez; te lo ofrezco con botón.'


class Ciclo:
    # --- integrar, con la vuelta atrás ya preparada -------------------------------------
    def unchanged(self, spec, offer):
        """La propuesta, si sigue siendo la que se probó. Se mira antes de copiar y otra vez antes de integrar."""
        pull = self.hub('GET', f"/repos/{spec['repo']}/pulls/{offer['pull']}")
        if pull.get('merged'):
            if 'main' in offer and not self.joined(spec, offer, self.heads(spec)[1]):
                raise Untouched(MIXED)
        elif pull['state'] != 'open' or pull['head']['sha'] != offer['sha']:
            raise Untouched('La propuesta ha cambiado desde el aviso.')
        elif 'main' in offer and set(self.heads(spec)) != {offer['main']}:
            raise Untouched(GONE)
        return pull

    def integrate(self, op, spec, offer):
        """Lo último antes de cambiar el equipo. Se apunta primero: si se corta, se sabe qué se estaba integrando."""
        if not offer.get('pull'):
            return
        facts = dict(integra=dict(proyecto=offer['target'], pull=offer['pull'], sha=offer['sha'], main=offer.get('main', '')))
        if self.unchanged(spec, offer).get('merged'):
            return op.step('ya integrada', **facts)
        op.step('integrar', **facts)
        path = f"/repos/{spec['repo']}/pulls"
        try:
            self.hub('PUT', f"{path}/{offer['pull']}/merge", {'sha': offer['sha']})
        except politicas.ERRORS as exc:
            code = getattr(exc, 'code', 0)
            why = 'La propuesta ha cambiado desde el aviso.' if code == 409 else \
                f"GitHub no deja integrarla ({'tiene conflictos o le falta algo' if code == 405 else str(exc)[-120:]})."
            raise Untouched(why) from exc
        if 'main' in offer and not self.joined(spec, offer, self.heads(spec)[1]):
            raise Untouched(MIXED)
        for number, sha in offer.get('con', ()):
            self.hub('PUT', f'{path}/{number}/merge', {'sha': sha})

    # --- si se cortó -------------------------------------------------------------------
    def finish_merged(self, now):
        """Integrada y sin desplegar por un corte: se retoma una vez. Si no se puede asegurar, espera al botón."""
        card = self.state.get('cortada')
        if not card or self.policy.journal.open():
            return
        offer = card['offer']
        if self.resumable(offer, now):
            offer = dict(offer, retomada=True)
            self.state.get('vetoed', {}).pop(f"{offer['kind']}:{offer['target']}", None)
            self.mark('codigo-' + offer['target'], self.heads(DEPLOY[offer['target']])[1], now)     # sin otra tarjeta
            self.state.pop('cortada')
            if 'at' in offer:               # a su hora, con las mismas comprobaciones que la primera vez
                self.state.setdefault('offers', {})[secrets.token_urlsafe(9)] = offer
                return self.save()
            return self.run_offer(offer, card.get('message'), now)
        self.state.pop('cortada')
        self.save()

    def resumable(self, offer, now):
        """No se cree lo apuntado: mira qué hay en GitHub y en el equipo."""
        spec = DEPLOY.get(str(offer.get('target')))
        if not spec or not offer.get('pull') or not offer.get('main') or offer.get('retomada'):
            return False
        mine = [op for op in self.policy.journal.operations(spec['ct'])
                if (op.get('integra') or {}).get('sha') == offer['sha']]
        if not mine or mine[-1].get('resultado') != 'sin cambios' or now - offer['made'] >= REMIND \
                or 'at' not in offer and now - mine[-1]['inicio'] >= PRESSED:
            return False
        have, published = self.heads(spec)
        return bool(self.hub('GET', f"/repos/{spec['repo']}/pulls/{offer['pull']}").get('merged')) \
            and have == offer['main'] and self.joined(spec, offer, published)

    # --- cuando GitHub va por delante ----------------------------------------------------
    def diverged(self, name, spec, have, published):
        """Por qué GitHub lleva algo que aquí se deshizo o no llegó a entrar, o None."""
        if have == published:
            return None
        ahead = self.git(spec, f'git rev-list {have}..{published}').split()
        for op in reversed(self.policy.journal.operations(spec['ct'])):
            put, began = op.get('despliegue') or {}, op.get('integra') or {}
            undone = op.get('resultado') in ('deshecho', 'revisar') or self.undone(op)
            if put.get('proyecto') == name and undone and any(c.startswith(put['hasta']) for c in ahead):
                why = 'Lo deshiciste tú con «Volver atrás».' if self.undone(op) else str(op.get('texto') or 'No funcionó.')
                return dict(put, cuando=op.get('fin', op['inicio']), porque=why, cortada=bool(op.get('cortada')))
            if began.get('proyecto') == name and op.get('resultado') == 'sin cambios' and not put \
                    and any(c.startswith(began['sha']) for c in ahead):
                return dict(codigo=have, hasta=published, pull=began['pull'], cuando=op['inicio'], cortada=True,
                            porque='Se integró y se cortó antes de desplegarla.')
        return None

    def prepare_undo(self, name, spec, gone, pulls, have, published):
        """Deja lista la propuesta que deshace en GitHub lo que aquí ya se deshizo. Solo si no hay nada encima."""
        branch = BRANCH + published[:7]
        if gone['cortada'] or not (published.startswith(gone['hasta']) and have.startswith(gone['codigo'])) \
                or any(p['head']['ref'] == branch for p in pulls):
            return
        path, main = f"/repos/{spec['repo']}", next((p['base']['ref'] for p in pulls if p.get('base')), 'main')
        tree = self.hub('GET', f'{path}/git/commits/{have}')['tree']['sha']
        what = f"Deshacer la propuesta {gone['pull']}" if gone.get('pull') else f'Volver al código {have[:7]}'
        body = (f"{what}: se desplegó, no funcionó y en el equipo se deshizo.\n\n**Motivo:** {gone['porque'][:400]}\n\n"
                'Deja GitHub igual que lo que está en marcha. No borra nada: se puede volver a proponer cuando se resuelva '
                'la causa.\n\nNo se integra sola.')
        commit = self.hub('POST', f'{path}/git/commits', dict(message=what, tree=tree, parents=[published]))['sha']
        self.hub('POST', f'{path}/git/refs', dict(ref='refs/heads/' + branch, sha=commit))
        self.hub('POST', f'{path}/pulls', dict(title=what, head=branch, base=main, body=body))

    def ahead_rows(self):
        """Para el panel 08. Lo calculó la última vuelta por los proyectos."""
        return [dict(app=name, equipo=self.machine(DEPLOY[name]['ct']), **{k: v for k, v in gone.items() if k != 'proyecto'})
                for name, gone in self.state.get('divergencias', {}).items() if name in DEPLOY]

    # --- decir que no --------------------------------------------------------------------
    def reject(self, ident, offer, where):
        """«Rechazar»: se cierra en GitHub y queda apuntado. Si GitHub no contesta, la tarjeta sigue."""
        spec = DEPLOY[offer['target']]
        path = f"/repos/{spec['repo']}"
        try:
            self.hub('PATCH', f"{path}/pulls/{offer['pull']}", {'state': 'closed'})
        except politicas.ERRORS:
            return self.edit(where, offer['text'] + '\n\n🟠 GitHub no contesta: la propuesta sigue abierta.',
                             keyboard((offer.get('boton') or 'Integrar y desplegar', 'a:' + ident), ('Rechazar', 'q:' + ident)))
        with contextlib.suppress(*politicas.ERRORS):
            self.hub('POST', f"{path}/issues/{offer['pull']}/comments", {'body': 'Rechazada desde Telegram.'})
        self.state['offers'].pop(ident, None)
        self.save()
        self.policy.journal.note(spec['ct'], 'propuesta', 'boton', 'rechazada', f"Propuesta {offer['pull']} de {offer['target']}")
        self.edit(where, offer['text'] + '\n\n🚫 Rechazada. La propuesta queda cerrada en GitHub y no se ha tocado nada.')


def ahead_card(name, ct, gone, when):
    """La cabecera de la tarjeta cuando GitHub va por delante por algo que se deshizo o se cortó."""
    number = f"la propuesta {gone['pull']}" if gone.get('pull') else f"el código {gone['hasta'][:7]}"
    if gone['cortada']:
        return (f'🟡 <b>{html.escape(name)}: integrado y sin desplegar</b>\nCT {ct}\n\nEl {when} se integró {number} y se cortó '
                f"sin terminar de desplegarla. En marcha sigue {gone['codigo'][:7]}, como estaba.")
    return (f'🟠 <b>{html.escape(name)}: GitHub va por delante</b>\nCT {ct}\n\nEl {when} se desplegó {number} y se deshizo:\n'
            f"<blockquote>{html.escape(gone['porque'][:400])}</blockquote>\nEn marcha está {gone['codigo'][:7]}. "
            '<b>No se vuelve a desplegar sola</b>, ni dentro de otra, hasta que lo decidas tú.')
