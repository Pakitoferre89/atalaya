"""¿Sigue valiendo lo que se decidió? Se mira justo antes de hacerlo, con los datos de ahora.

Entre una investigación y su remedio pueden pasar horas o semanas. Si ha cambiado algo de lo que la sostenía,
la decisión queda obsoleta y se investiga otra vez. Lo que hoy no se puede leer tampoco se da por bueno:
no se ejecuta, y se vuelve a mirar más tarde. Aquí solo se lee.
"""
import re

import politicas

from . import aplicabilidad, fallos
from .comun import DEPLOY
from .consultas import Consultas
from .memoria import changed
from .sincronia import Cola

GOOD, OLD, BLIND = '', 'obsoleta', 'ilegible'
SYSTEM = 'Paquetes del CT'
NUMBER = re.compile(r'(?:propuesta|pr|#)\s*#?(\d+)', re.I)


class Vigencia:
    def still_good(self, case, now):
        """(cómo está, por qué): vale, ha cambiado o no se puede saber."""
        try:
            why = self.gone_stale(case, now)
            if why:
                return OLD, why
            why = self.in_the_way(case, now) or self.cannot_tell(case, now)
            return (BLIND, why) if why else (GOOD, '')
        except (*politicas.ERRORS, TypeError, LookupError, AttributeError) as exc:
            return BLIND, f'No se ha podido comprobar: {str(exc)[-200:]}'

    def in_the_way(self, case, now):
        """Lo que hoy lo impide y se arregla solo o con tu ayuda: bloqueos, algo a medias, sitio o una pausa."""
        for ct in case['cts']:
            no = self.policy.decide(ct, 'prueba', 'prueba', now=now)
            if no:
                return f'CT {ct}: {no.text}'
            if Cola().get(ct):
                return f'CT {ct}: falta analizarlo después de su último cambio.'
        return ''

    def gone_stale(self, case, now):
        """Lo que ya no es como cuando se decidió."""
        rows = [(ct, fallos.records(ct).get(key)) for ct, key in case.get('claves', [])]
        if rows and all(row is None or row['estado'] in fallos.CLOSED for _, row in rows):
            return 'Ya no queda ninguno de esos fallos.'
        if not case.get('circunstancias') and case['fin'] < self.state.get('actua_desde', 0):
            return 'Es de antes de activarlo y no guarda con qué compararla.'
        gone = changed(case.get('circunstancias'), self.circumstances(case))
        if gone:
            return 'Ha cambiado: ' + ', '.join(gone)[:200]
        return self.proposal_gone(case) or self.versions_moved(rows)

    def versions_moved(self, rows):
        """Lo instalado ahora mismo, no lo que decía el último análisis."""
        for ct in {ct for ct, row in rows if row and row['componente'] == SYSTEM and row['estado'] not in fallos.CLOSED}:
            have = self.package_versions(ct)
            for where, row in rows:
                if where == ct and row and row['componente'] == SYSTEM and row['estado'] not in fallos.CLOSED and have.get(row['paquete']) not in row['versiones']:
                    return f"{row['paquete']} en {ct} ya no es {'/'.join(row['versiones'])}: hay {have.get(row['paquete']) or 'ninguna'}"
        return ''

    def cannot_tell(self, case, now):
        """Lo que hace falta y no se deja leer."""
        for ct in {ct for ct, _ in case.get('claves', [])}:
            fallos.listed(ct, now)                      # lanza si el análisis es viejo
        return ''

    # --- lo que lo demostraba -----------------------------------------------------------
    def evidence_moved(self, case, now):
        """Las condiciones se miran otra vez en el equipo y la página oficial se vuelve a leer. (cómo está, por qué)."""
        menu, attacked, said = Consultas(self), set(self.exploited()), {}
        for ct, key in case.get('claves', []):
            row = fallos.records(ct).get(key)
            if not row or not row.get('aplica') or row['estado'] in fallos.CLOSED or (ct, row['componente'], row['cve']) in said:
                continue
            site = dict(ct=ct, componente=row['componente'], tipo=row['tipo'])
            how, why = aplicabilidad.standing(row, site, menu.sources, menu.checks, attacked, now)
            if how != GOOD:
                return how, f"{row['cve']} en {ct}: {why}"
            said[ct, row['componente'], row['cve']] = True
        return GOOD, ''

    # --- propuestas ---------------------------------------------------------------------
    def proposal_of(self, case):
        """(proyecto, número) de la propuesta de la que habla la decisión, o None."""
        found = case['decision']
        if found['accion'] != 'esperar_propuesta' and found.get('via') != 'propuestas':
            return None
        number = NUMBER.search(found['objetivo']) or NUMBER.search(found['explicacion'])
        mine = [name for name, spec in DEPLOY.items() if spec['ct'] in case['cts'] and spec.get('repo')]
        return (mine[0], int(number[1])) if number and len(mine) == 1 and self.hub else None

    def pull_now(self, case):
        """La propuesta, como está ahora en GitHub. None si la decisión no habla de ninguna."""
        found = self.proposal_of(case)
        return self.hub('GET', f"/repos/{DEPLOY[found[0]]['repo']}/pulls/{found[1]}") if found else None

    def proposal_gone(self, case):
        pull = self.pull_now(case)
        if pull and pull['state'] != 'open':
            return f"La propuesta {pull['number']} {'ya está integrada' if pull.get('merged') else 'se ha cerrado sin entrar'}"
        return ''
