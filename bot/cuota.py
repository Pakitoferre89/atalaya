"""Quién usa la IA y cuánto queda: lo urgente primero, y una parte guardada para una avería.

Si el servidor de IA dice cuánto queda, se usa ese dato. Si no, se aprende de los límites a los que ya se ha
llegado y se dice que es una estimación. Sin ninguna de las dos cosas solo se deja libre la franja en la que se
aplican los cambios. No hay presupuestos: aquí se decide quién pasa antes, no cuánto se gasta.
"""
import json
import re
import statistics
import threading
import time

import historial
import politicas

from . import fallos
from .comun import AGENTS, CFG

INCIDENT, SERIOUS, MINOR, EXAM = 1, 2, 3, 4
WINDOW = 5 * 3600           # tramo en que se cuenta lo gastado cuando el proveedor no lo dice
FRESH = 1800                # lo que vale una lectura de la cuota
RESERVE = 25                # % que se guarda para lo de prioridad 1
MARGIN = {SERIOUS: 0, MINOR: .1, EXAM: .2}          # cada una para un poco antes que la anterior
QUIET = {SERIOUS: (240, 510), MINOR: (120, 510), EXAM: (120, 510)}      # minutos del día que se dejan libres sin cuota visible
BACK = re.compile(r'vuelve en (\d+) s')
SILENT = 6 * 3600           # si no la dice, se le vuelve a preguntar de vez en cuando
LOCK = threading.RLock()    # el hilo que investiga y el que aplica cambios apuntan los dos
NAMES = {INCIDENT: 'incidencias', SERIOUS: 'lo grave', MINOR: 'lo menos grave', EXAM: 'exámenes'}


def level(case):
    """La prioridad de una investigación."""
    return EXAM if case.get('a_ciegas') else MINOR if case.get('menor') else SERIOUS


class Cuota:
    def __init__(self):
        self.path = historial.folder() / 'cuota.json'
        self.data = fallos.load(self.path) or {}

    def change(self, **more):
        with LOCK:
            self.data = dict(fallos.load(self.path) or {}, **more)
            historial.write_atomic(self.path, json.dumps(self.data))

    # --- lo que pasa -----------------------------------------------------------------------
    def turn(self, now, count=1):
        with LOCK:
            self.data = fallos.load(self.path) or {}
            rows = [row for row in self.data.get('turnos', []) if now - row[0] < 2 * WINDOW]
            slot = int(now // 600 * 600)
            if rows and rows[-1][0] == slot:
                rows[-1][1] += count
            else:
                rows.append([slot, count])
            self.data['turnos'] = rows
            self.change(turnos=rows, limites=self.limits())

    def limits(self):
        """Los límites que siguen valiendo: si después se ha gastado más sin que nadie frenara, no lo eran."""
        rows = [row for row in self.data.get('turnos', []) if row[0] >= self.data.get('vuelve', 0)]
        most = max((sum(n for at, n in rows if 0 <= end - at < WINDOW) for end, _ in rows), default=0)
        return [row for row in self.data.get('limites', []) if row[1] >= most]

    def used(self, now):
        """Lo gastado en este tramo. Lo de antes de que volviera la última vez ya no cuenta."""
        back = self.data.get('vuelve', 0)
        return sum(n for at, n in self.data.get('turnos', []) if -600 < now - at < WINDOW and (back > now or at >= back))

    def hit(self, now, back):
        """Se ha llegado al límite. Lo gastado hasta aquí enseña cuánto cabe."""
        with LOCK:
            self.data, used = fallos.load(self.path) or {}, 0
            used = self.used(now)
            self.change(vuelve=int(now + back), limites=(self.data.get('limites', []) + ([[int(now), used]] if used else []))[-5:])

    def reading(self, found, now):
        self.change(leida=dict(found, hora=int(now)))

    # --- lo que queda ----------------------------------------------------------------------
    def left(self, now):
        """(parte que queda, «dato» o «estimación»). (None, '') si no se sabe."""
        read = self.data.get('leida') or {}
        if 'queda' in read and now - read['hora'] < FRESH and not 0 < read.get('vuelve', 0) <= now:
            return read['queda'], 'dato'
        limits = [used for _, used in self.limits()]
        if limits:
            return max(0., 1 - self.used(now) / statistics.median(limits)), 'estimación'
        return None, ''

    def may(self, wanted, now):
        """Por qué ahora no, o vacío. Lo urgente lo intenta siempre."""
        if wanted == INCIDENT:
            return ''
        if self.data.get('vuelve', 0) > now:
            return f"La IA ha llegado a su límite de uso: vuelve el {time.strftime('%d/%m a las %H:%M', time.localtime(self.data['vuelve']))}."
        part, how = self.left(now)
        reserve = (CFG.get('investigacion') or {}).get('reserva', RESERVE) / 100
        if part is not None and part <= reserve + MARGIN[wanted]:
            return f'Queda un {part:.0%} de la cuota ({how}) y se guarda para incidencias.'
        here = time.localtime(now)
        start, end = QUIET[wanted]
        if how != 'dato' and start <= here.tm_hour * 60 + here.tm_min < end:
            return 'De madrugada se deja libre para los cambios programados.'
        return ''

    def told(self, now):
        """Cómo está, para el panel."""
        part, how = self.left(now)
        back = self.data.get('vuelve', 0)
        return dict(queda=None if part is None else round(part * 100), como=how, vuelve=back if back > now else 0, turnos=self.used(now),
                    esperan=next((NAMES[wanted] for wanted in (SERIOUS, MINOR, EXAM) if self.may(wanted, now)), ''))


class Cuotas:
    """Toda petición a la IA pasa por aquí: se cuenta, y si llega al límite se apunta hasta cuándo."""

    def ask_agent(self, action, *args, **more):
        agents = next((ct for ct, name in self.machines() if name == AGENTS), None)
        if agents is None:
            raise RuntimeError('No encuentro el equipo de agentes.')
        quota = Cuota()
        try:
            out = self.node.run(agents, 'python3', '/opt/agente/propuesta.py', action, *args, **more)
        except politicas.ERRORS as exc:
            self.limited(quota, str(exc))
            raise
        quota.turn(self.clock())
        self.limited(quota, out[-600:] if action != 'pensar' else '')       # los demás lo cuentan en su respuesta
        return out

    def limited(self, quota, text):
        found = BACK.search(text)
        if found:
            quota.hit(self.clock(), int(found[1]))

    def read_quota(self, now):
        """Pregunta cuánto queda. Si no lo dice, se sigue con la estimación."""
        quota = Cuota()
        read = quota.data.get('leida') or {}
        if now - read.get('hora', 0) < (FRESH // 2 if 'queda' in read else SILENT):
            return
        agents = next((ct for ct, name in self.machines() if name == AGENTS), None)
        try:
            found = json.loads(self.node.run(agents, 'python3', '/opt/agente/propuesta.py', 'cuota', timeout=60).strip().splitlines()[-1])
            found = dict(queda=min(1., max(0., float(found['queda']))), vuelve=int(found.get('vuelve') or 0)) if 'queda' in found else dict(motivo=str(found.get('motivo'))[:200])
        except (*politicas.ERRORS, TypeError, LookupError) as exc:
            found = dict(motivo=str(exc)[-200:])
        quota.reading(found, now)
