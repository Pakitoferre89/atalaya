"""Lo que decide la IA, llevado a cabo por los caminos de siempre.

La IA elige una acción de una lista cerrada y aquí se traduce a algo que Atalaya ya sabía hacer: volver a
probar en un clon, reconstruir, pedir un cambio de código en un PR u ofrecer quitar un paquete. Nada de esto
toca un equipo de verdad: lo que salga pasa por las mismas pruebas, reglas, horas y botones que lo demás.
"""
import html
import json
import re

import historial
import politicas

from . import cerebro, fallos
from .comun import AGENTS, DEPLOY, PANEL
from .investigador import SETTLED, Casos, limits
from .limpieza import KEEP, OWN
from .mecanico import REASONS

TWICE = 2               # veces que se intenta el mismo remedio para el mismo problema
DETAIL = 'Investigaciones'
BY_AI = 'Lo propone la investigación de la IA, no la lista de siempre.'


class Unable(Exception):
    """No se puede hacer solo: hace falta una persona."""


class Acciones:
    """Qué se ha hecho con cada decisión. Solo lo escribe el bot: los casos los escribe quien investiga."""

    def __init__(self):
        self.path = historial.folder() / 'acciones.json'
        self.rows = (fallos.load(self.path) or {}).get('acciones', {})

    def save(self):
        for name in sorted(self.rows, key=lambda n: self.rows[n]['hora'])[:-400]:
            del self.rows[name]
        historial.write_atomic(self.path, json.dumps(dict(acciones=self.rows), ensure_ascii=False))


def because(case):
    """Por qué se te pide y qué se ha descartado antes de pedírtelo."""
    found = case.get('decision') or {}
    ruled = [f"{v['que']}: {v['motivo']}" for v in found.get('vias') or [] if v['estado'] == 'no sirve' and v['motivo']]
    return ([f"<b>Por qué hace falta:</b> {told(REASONS[found['motivo']])}."] if found.get('motivo') in REASONS else []) + (
        [f"<b>Qué se ha descartado:</b> {told('; '.join(ruled[:3])[:500])}"] if ruled else [])


def told(text):
    return html.escape(historial.redact(str(text or ''), names=True))


class Ejecutor:
    def carry_out(self, now):
        """Una decisión por vuelta. Con el nodo ocupado, en pausa o bloqueado, espera."""
        limit = limits()
        if not (limit['activa'] and limit['actua']) or self.policy.paused(now):
            return
        cases, book = Casos().rows, Acciones()
        for name, case in cases.items():
            mine = book.rows.get(name)
            if case['estado'] == 'resuelta' and mine and mine['estado'] == 'hecho' and not mine.get('contada'):
                mine['contada'] = True
                book.save()
                return self.tell_solved(case, mine)
        ready = [c for c in cases.values() if c['estado'] in SETTLED and book.rows.get(c['firma'], {}).get('investigacion') != c['fin']
                 and not any(self.locked(ct) for ct in c['cts'])]
        if not ready or not self.quiet():
            return
        case = max(ready, key=lambda c: c['urgencia'])
        self.obey(case, book, now)

    def obey(self, case, book, now):
        found, before = case['decision'], book.rows.get(case['firma'], {})
        action, remedy = found['accion'], [found['accion'], found['objetivo']]
        tried = before.get('intentos', [])
        row = dict(hora=int(now), accion=action, objetivo=found['objetivo'], url='', intentos=tried, dicho=before.get('dicho', ''))
        try:
            if case['estado'] == 'estancada' or action in ('mitigar', 'persona'):
                raise Unable(found['explicacion'])
            if action in ('esperar', 'esperar_propuesta'):
                row.update(estado='agotada' if action == 'esperar' else 'espera', que=found['condicion'])
            elif tried.count(remedy) >= TWICE:
                raise Unable(f'Ya se ha intentado {TWICE} veces lo mismo y el problema sigue.')
            else:
                row['intentos'] = (tried + [remedy])[-10:]
                row.update({'estado': 'hecho', **self.WAYS[action](self, case, now)})
        except Unable as exc:
            row.update(estado='persona', que=str(exc))
        except politicas.ERRORS as exc:
            row.update(estado='fallo', que=historial.redact(str(exc), names=True)[-300:])
        if row['estado'] == 'fallo':
            with self.lock():               # que no se cruce con un análisis que esté guardando las fichas
                for ct in case['cts']:
                    fallos.attempted(ct, [key for where, key in case.get('claves', []) if where == ct], row['que'], now)
        book.rows[case['firma']] = dict(row, investigacion=case['fin'])
        book.save()
        self.tell_decision(case, book, row)

    # --- cada acción, por su camino -----------------------------------------------------
    def retry(self, case, now):
        """Que la próxima ronda lo vuelva a probar, como si fuera nuevo. Lo que ya está en una tarjeta, no."""
        live = {self.SEEN.get(o['kind'], '') + str(o['target']) for o in self.state.get('offers', {}).values()}
        seen = self.state.setdefault('seen', {})
        for kind, prefix in self.SEEN.items():
            if kind in ('parches', 'desplegar'):            # no pasan por un clon: repetir la tarjeta no aporta nada
                continue
            for key in [k for k in seen if k.startswith(prefix) and k not in live]:
                if self.offer_ct(dict(kind=kind, target=key[len(prefix):])) in case['cts']:
                    del seen[key]
        self.state['scanned'] = 0
        self.save()
        return dict(que='Se vuelve a probar en la próxima ronda.')

    def project_of(self, case):
        """El proyecto tuyo al que se refiere, si solo hay uno."""
        mine = [name for name, spec in DEPLOY.items() if spec['ct'] in case['cts'] and spec.get('repo')]
        if len(mine) != 1:
            raise Unable('No hay un repositorio tuyo claro donde hacerlo.' if not mine else 'Afecta a varios proyectos.')
        return mine[0]

    def rebuild_again(self, case, now):
        name = self.project_of(case)
        self.state.get('rebuilt', {}).pop(name, None)
        self.retry(case, now)
        return dict(que=f'{name}: se reconstruye en un clon en la próxima ronda.')

    def update_it(self, case, now):
        """Lo que se actualiza por su camino, se vuelve a probar; si hay que tocar tu repositorio, es un PR."""
        facts = case.get('hechos', {})
        if case['decision'].get('via') == 'retroporte':
            done, left = self.offer_backport(case, now)
            why = '; '.join(f'CT {ct}: {text}' for ct, text in left.items())
            if not done:
                raise Unable(f'No se propone ningún backport. {why}'[:600])
            return dict(que=f"Backport probado en un clon. Espera tu botón (CT {', '.join(map(str, done))}).{' Sin él: ' + why if why else ''}"[:600])
        if facts.get('sistema') and not facts.get('imagen') and not facts.get('corregida'):
            raise Unable('La versión normal de la distribución todavía no trae la corrección: repetir la actualización no cambiaría nada.')
        return self.change_code(case, now) if facts.get('repo') and not facts.get('sistema') else self.retry(case, now)

    def change_code(self, case, now):
        name, found = self.project_of(case), case['decision']
        text = '\n'.join((f"Problema: {case['que']}", f"Datos: {case['datos'][:1200]}", f"Causa ({found['confianza']}): {found['causa']}",
                          f"Qué hacer, sobre «{found['objetivo']}»: {found['explicacion']}"))
        event = self.ask_fix(name, historial.redact(text, names=True), 'investigacion')
        if event.get('estado') == 'pr':
            return dict(que='Cambio propuesto en un PR' + (', en borrador y sin comprobar.' if event.get('borrador') else '.'), url=event.get('url', ''))
        if event.get('estado') == 'pendiente':
            return dict(estado='espera', que='Ya hay otra propuesta abierta en ese repositorio.', url=event.get('url', ''))
        raise RuntimeError(event.get('motivo') or 'La IA no ha propuesto ningún cambio.')

    def remove_it(self, case, now):
        """Quitar un paquete con fallos, si nada de lo que se usa depende de él. Siempre con tu botón."""
        asked_for, done, why = set(re.findall(r'[a-z0-9][a-z0-9.+_-]+', case['decision']['objetivo'].lower())), [], ''
        waiting = []
        for ct in case['cts']:
            rows = [row for row in self.listed(ct) or [] if row.get('fuente') == OWN or row.get('componente') in self.parts(case, ct)]
            with self.lock():
                flawed = {str(row['paquete']).split(' (')[0] for row in rows}
                asked = sorted(p for p in asked_for & flawed & self.installed_packages(ct) if not KEEP.match(p))
                gone = self.removal(ct, asked, self.with_orphans(asked)) if asked else set()
                kept = {p for p in gone if KEEP.match(p)} | (gone & self.manual_packages(ct) - set(asked)) if gone else set()
            if self.coming_off(ct, asked):
                waiting.append(str(ct))
                continue
            if not gone or kept:
                why = f"Se llevaría por delante {', '.join(sorted(kept))[:150]}." if kept else 'Eso no se puede quitar: no está instalado o hace falta.'
                continue
            self.offer_removal(ct, case, asked, gone, [r for r in rows if str(r['paquete']).split(' (')[0] in gone], now)
            done.append(str(ct))
        if waiting and not done:
            return dict(estado='espera', que=f"Ya hay una limpieza preparada que lo quita (CT {', '.join(waiting)}).")
        if not done:
            raise Unable(why)
        return dict(que=f"Probado en un clon. Espera tu botón (CT {', '.join(done)}).")

    def coming_off(self, ct, asked):
        """¿Lo quita ya otra tarjeta? Entonces no se hace otra."""
        return bool(asked) and any(o['kind'] == 'sobra' and str(o['target']) == str(ct) and set(asked) <= set(str(o.get('pin', '')).partition(' #')[0].split())
                                   for o in self.state.get('offers', {}).values())

    def leave_noted(self, case, now):
        return dict(estado='documentado', que='Está demostrado que no nos afecta. Sigue abierto y se vuelve a mirar si algo cambia.')

    @staticmethod
    def parts(case, ct):
        return {key.split('|')[0] for where, key in case.get('claves', []) if where == ct}

    def offer_removal(self, ct, case, asked, gone, rows, now):
        pin, left = self.sealed(asked, gone), []
        trial = self.rehearse_spare(ct, pin, left)
        if not trial or self.failed(trial) or not trial['ok']:
            raise RuntimeError('; '.join(trial['notes']) if trial else 'No se ha podido probar en un clon.')
        machine = dict(self.machines()).get(ct, f'CT {ct}')
        card = '\n'.join([self.spare_card(ct, machine, asked, gone, rows), *because(case)])
        self.propose('sobra', str(ct), card, trial, now, 'Quitarlos', pin, hand=BY_AI,
                     esperado=[key for where, key in case.get('claves', []) if where == ct and key.split('|')[1] in gone], caso=case['firma'])

    def mend_atalaya(self, case, now):
        if not limits()['corrige']:
            raise Unable(case['decision']['explicacion'])
        return self.correct_itself(case, now)           # bot/autocorreccion.py

    WAYS = dict(repetir=retry, reconstruir=rebuild_again, actualizar=update_it, cambiar_codigo=change_code, quitar=remove_it, corregir_atalaya=mend_atalaya,
                documentar=leave_noted)

    # --- contarlo -----------------------------------------------------------------------
    def detail(self, *more):
        rows = [[{'text': text, 'url': url}] for text, url in more if url]
        if PANEL:
            rows.append([{'text': 'Ver la investigación', 'url': f'{PANEL}?dtab={DETAIL}'}])
        return {'inline_keyboard': rows} if rows else None

    @staticmethod
    def worded(case, row, solved):
        """Lo que explica el cerebro. El título, el equipo, la comprobación y las cifras no son suyos."""
        found = {k: str(case['decision'].get(k) or '') for k in ('causa', 'explicacion', 'objetivo', 'confianza', 'condicion')}
        return [f'<b>{told(label)}:</b> {told(text)}' for label, text in cerebro.think('contar', dict(
            resuelta=solved, que=case['que'], decision=found, accion=dict(estado=row['estado'], que=str(row['que'] or ''))))]

    def tell_decision(self, case, book, row):
        """Solo lo que te interesa: lo que necesita de ti, un cambio propuesto o que no queda salida."""
        title = dict(persona='🟡 <b>Necesito que intervengas</b>', agotada='🟠 <b>Sin solución segura por ahora</b>').get(row['estado'])
        if row['estado'] == 'hecho' and row['url']:
            title = '🟢 <b>Investigado: cambio propuesto</b>'
        same = f"{row['estado']}|{row['accion']}|{row['objetivo']}"
        if not title or same == row['dicho']:
            return
        lines = [title, told(case['que']), '', f"<b>Equipo:</b> {told(case['equipo'])}", *self.worded(case, row, False), *because(case)]
        self.notify('\n'.join(lines), self.detail(('Ver el PR', row['url'])))
        book.rows[case['firma']]['dicho'] = same
        book.save()

    def tell_solved(self, case, row):
        gone = len(case.get('claves', [])) if case['clase'] == 'cve' else 0
        lines = ['🟢 <b>Investigado y solucionado</b>', told(case['que']), '', f"<b>Equipo:</b> {told(case['equipo'])}", *self.worded(case, row, True),
                 f"<b>Comprobado:</b> {told(case.get('resultado', ''))}"]
        if gone:
            lines.append(f"<b>Vulnerabilidades eliminadas:</b> {gone}")
        self.notify('\n'.join(lines), self.detail(('Ver el PR', row['url'])))
