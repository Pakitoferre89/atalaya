"""Propuestas que necesitan que antes entre otra.

Si una no pasa la prueba y en su proyecto hay otras abiertas, no se cierra: espera, y se prueba otra vez
en cuanto entren o se retiren. Si dos se esperan la una a la otra, se prueban juntas. La que ya está
dentro de lo publicado, o choca con ello, se cierra diciendo por qué.
"""
import html

import politicas

from .comun import WAIT
from .textos import short

ROUNDS = 2              # veces que una misma propuesta puede esperar a otras
FIT = ('t=$(git merge-tree --write-tree {main} {sha} 2>/dev/null); r=$?; set -- $t; '
       'echo "$r $1 $(git rev-parse {main}^{{tree}})"')
OBSOLETE = 'Lo que propone ya está en lo publicado.'
CLASH = 'Choca con lo que se ha integrado después de prepararla. El agente hará otra con el código de ahora.'


def names(numbers):
    return ' y '.join(f'la {n}' for n in numbers)


class Dependencias:
    def waits(self):
        return self.state.setdefault('esperas', {})

    def unblock(self, name, pulls, lanes):
        """Lo que esperaba a otra que ya no está abierta vuelve a la cola de pruebas."""
        there = {p['number'] for p in pulls if p['state'] == 'open'}
        for key, item in list(self.waits().items()):
            if item['proyecto'] != name:
                continue
            if item['pull'] not in there:
                del self.waits()[key]
            elif item['espera'] and not set(item['espera']) & there:
                item['espera'] = []
                self.state.get('seen', {}).pop(lanes[item['carril']] + name, None)

    def needed_by(self, name, number):
        return [i['pull'] for i in self.waits().values() if i['proyecto'] == name and number in i['espera']]

    def fits(self, spec, main, sha):
        """Por qué ya no tiene sentido probarla, o ''. Si git no lo sabe decir, se prueba."""
        try:
            code, tree, now = self.git(spec, FIT.format(main=main, sha=sha)).split()
        except (*politicas.ERRORS, TypeError, AttributeError):
            return ''
        return CLASH if code == '1' else OBSOLETE if code == '0' and tree == now else ''

    def discard(self, spec, pull, why):
        """Se cierra sin alarmar: no ha fallado nada."""
        path = f"/repos/{spec['repo']}"
        self.hub('PATCH', f"{path}/pulls/{pull['number']}", {'state': 'closed'})
        self.hub('POST', f"{path}/issues/{pull['number']}/comments", {'body': why})
        self.policy.journal.note(spec['ct'], 'propuesta', 'atalaya', 'retirada', f"Propuesta {pull['number']}: {why}")

    def hold(self, kind, name, spec, pull, others, trial, now):
        """¿Puede que solo le falte otra? Entonces espera en vez de cerrarse."""
        key, number = f"{name}#{pull['number']}", pull['number']
        old = self.waits().get(key, {})
        again = old.get('veces', 0) if old.get('sha') == pull['head']['sha'] else 0
        if not others or again >= ROUNDS:
            self.waits().pop(key, None)
            return False
        circle = [p for p in others if number in self.waits().get(f"{name}#{p['number']}", {}).get('espera', ())]
        why = ' '.join(trial['notes'])[:300]
        self.waits()[key] = dict(proyecto=name, carril=kind, pull=number, sha=pull['head']['sha'], url=pull.get('html_url', ''),
                                 titulo=str(pull.get('title', ''))[:120], espera=[p['number'] for p in others], motivo=why,
                                 desde=old.get('desde', int(now)), veces=again + 1)
        self.save()
        if circle:
            return self.both(kind, name, spec, pull, circle[0], now)
        self.say(f'🟡 <b>{html.escape(short(name))}: una propuesta espera a otra</b>\nLa {number} no pasa la prueba con el código de '
                 f"ahora ({html.escape(why)}). Queda en espera: la vuelvo a probar sola cuando entre {names(self.waits()[key]['espera'])}. "
                 'El CT real no se ha tocado.')
        return True

    def both(self, kind, name, spec, pull, other, now):
        """Cada una espera a la otra: solo queda probarlas juntas."""
        trial = self.rehearse_together(kind, name, spec, pull, other)
        if trial is WAIT:           # el nodo está ocupado: a la próxima
            self.waits().pop(f"{name}#{pull['number']}", None)
            return None
        keys = [f"{name}#{p['number']}" for p in (pull, other)]
        if not trial or self.failed(trial) or not trial['tested']:
            for key in keys:
                self.waits().pop(key, None)
            return False
        for key in keys:
            self.waits()[key].update(espera=[], juntas=True)
        card = (f'🔵 <b>{html.escape(short(name))}: dos propuestas que se necesitan</b>\nNinguna pasa sola, y juntas sí: '
                f"{names([pull['number'], other['number']])}.")
        self.offer(kind, name, card + self.tested(trial), now, 'Integrar las dos', pull.get('html_url', ''),
                   pull=pull['number'], sha=pull['head']['sha'], con=[[other['number'], other['head']['sha']]])
        return True
