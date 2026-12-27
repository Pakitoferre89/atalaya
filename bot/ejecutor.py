"""Lo que decide la IA, llevado a cabo por los caminos de siempre.

La IA elige una acción de una lista cerrada y aquí se traduce a algo que Atalaya ya sabía hacer: volver a
probar en un clon, reconstruir, pedir un cambio de código en un PR u ofrecer quitar un paquete. Nada de esto
toca un equipo de verdad: lo que salga pasa por las mismas pruebas, reglas, horas y botones que lo demás.
"""
import dataclasses
import html
import json
import re
import typing

import historial
import politicas

from . import aplicabilidad, cerebro, fallos
from .comun import AGENTS, DEPLOY, PANEL
from .investigador import EXPLOITED, SETTLED, Casos, limits
from .limpieza import COMPILER, KEEP, MAINTENANCE, OWN
from .mecanico import ACTIONS, REASONS
from .vigencia import GOOD, OLD

TWICE = 2               # veces que se intenta el mismo remedio para el mismo problema
DETAIL = 'Investigaciones'
# Lo que «actua» puede hacer se abre por pasos, en «etapas». Sin decir nada, solo se anota.
STAGES = ('documentar', 'ensayos', 'propuestas', 'tarjetas')
STAGE = dict(documentar='documentar', esperar='documentar', esperar_propuesta='documentar', mitigar='documentar', persona='documentar',
             repetir='ensayos', reconstruir='ensayos', actualizar='propuestas', cambiar_codigo='propuestas', corregir_atalaya='propuestas',
             quitar='tarjetas')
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


def opening(text, most=200):
    """La primera frase: lo que se lee de un vistazo."""
    first = re.split(r'(?<=[.!?])\s+', ' '.join(str(text or '').split()), maxsplit=1)[0]
    return first if len(first) <= most else first[:most].rsplit(' ', 1)[0] + '…'


def in_brief(case, row):
    """El aviso que se lee en el móvil: dónde, por qué y lo primero que se ha visto. Lo demás, en el panel."""
    found, cts = case.get('decision') or {}, case.get('cts') or []
    lines = [f"<b>Equipo:</b> {f'{len(cts)} equipos' if len(cts) > 2 else told(case['equipo'])}"]
    if row['estado'] == 'persona' and found.get('motivo') in REASONS:
        lines.append(f"<b>Por qué hace falta:</b> {told(REASONS[found['motivo']])}.")
    lines.append(f"<b>Qué he visto:</b> {told(opening(found.get('explicacion') or found.get('causa')))}")
    if row['que'] and row['que'] != found.get('explicacion'):       # lo que queda pendiente, o qué lo haría cambiar
        lines.append(f"<b>{'Volveré a intentarlo si' if row['estado'] == 'agotada' else 'Qué queda'}:</b> {told(opening(row['que']))}")
    return [*lines, '', 'El detalle, en «Ver la investigación».']


GROUPS = {'sola': 'La ejecutaría sola', 'clon': 'Solo la probaría en un clon', 'programada': 'Ya está en su camino', 'aprobacion': 'Necesita tu aprobación',
          'bloqueada': 'Bloqueada', 'obsoleta': 'Obsoleta', 'investigar': 'Requiere otra investigación', 'no_puede': 'No puede ejecutarla todavía'}
WAIT_BLIND = 1800       # lo que hoy no se deja leer se vuelve a mirar pasado un rato
CLONE = 'Un clon sin red, con las comprobaciones de siempre'
SAFE = 'Ninguno: el equipo real no se toca'
BACK = 'Snapshot y copia antes de tocar nada; si algo no queda igual, vuelve solo'


@dataclasses.dataclass
class Paso:
    """Lo que se haría con una decisión. «hacer» es lo único que cambia algo: simular es no llamarlo."""
    grupo: str
    que: str
    estado: str = 'espera'
    hacer: typing.Callable = None
    cambios: str = 'Ninguno'
    pruebas: str = 'No hacen falta: no cambia nada'
    riesgo: str = 'Ninguno'
    vuelta: str = 'No hace falta'
    falla: str = 'No hay nada que pueda fallar'
    recupera: str = 'No hace falta'
    otros: str = 'Ninguno'
    url: str = ''


class Ejecutor:
    def carry_out(self, now):
        """Una decisión por vuelta. Con el nodo ocupado, en pausa o bloqueado, espera."""
        limit = limits()
        acting = bool(limit['activa'] and limit['actua'])
        if acting != ('actua_desde' in self.state):         # lo decidido antes de activarlo es historia: no sale todo de golpe
            self.state.update(actua_desde=int(now)) if acting else self.state.pop('actua_desde')
            self.state.pop('resumen', None)
            self.save()
        if not acting or self.policy.paused(now) or self.state.get('running'):
            return
        cases, book = Casos().rows, Acciones()
        for name, case in cases.items():
            mine = book.rows.get(name)
            if case['estado'] == 'resuelta' and mine and mine['estado'] == 'hecho' and not mine.get('contada'):
                mine['contada'] = True
                book.save()
                return self.tell_solved(case, mine)
        allowed = limit.get('etapas') or ('documentar',)
        if self.sum_up(cases, book, list(allowed), now):
            return
        ready = [c for c in cases.values() if self.to_carry_out(c, book, now) and STAGE.get(c['decision']['accion']) in allowed
                 and not any(self.locked(ct) for ct in c['cts'])]
        if not ready or not self.quiet():
            return
        self.obey(max(ready, key=lambda c: c['urgencia']), book, now)

    def sum_up(self, cases, book, allowed, now):
        """Una tarjeta con lo decidido antes de encender «actua», cuando ya no queda nada de eso por mirar."""
        summary = self.state.get('resumen')
        if not summary or summary['etapas'] != allowed:         # al abrir otra etapa sale su propio atraso
            summary = self.state['resumen'] = dict(etapas=allowed, filas={}, enviado=False)
            self.save()
        if summary['enviado'] or not summary['filas'] or any(
                c['estado'] in SETTLED and c['fin'] < self.state['actua_desde'] and STAGE.get(c['decision']['accion']) in allowed
                and self.to_carry_out(c, book, now) for c in cases.values()):
            return False
        rows = [(cases[name], state) for name, state in summary['filas'].items() if name in cases]
        need, stuck = (sum(state == which for _, state in rows) for which in ('persona', 'agotada'))
        top = sorted(rows, key=lambda row: -row[0]['urgencia'])[:5]
        self.notify('\n'.join(['🟠 <b>Decisiones anteriores a activar «actua»</b>', '',
                               f'<b>{need}</b> necesitan que intervengas · <b>{stuck}</b> sin solución segura por ahora', '',
                               '<b>Lo más urgente:</b>', *(f"• {told(case['que'])}" for case, _ in top), '',
                               'El detalle de todas está en Grafana.']), self.detail())
        summary['enviado'] = True
        self.save()
        return True

    @staticmethod
    def to_carry_out(case, book, now):
        """¿Está decidida y sin hacer? Lo que no se pudo leer espera un poco para no parar a las demás."""
        mine = book.rows.get(case['firma'], {})
        return case['estado'] in SETTLED and mine.get('investigacion') != case['fin'] and mine.get('no_antes', 0) <= now

    # --- decidir: solo lee --------------------------------------------------------------
    def plan(self, case, book, now):
        """Qué se haría ahora mismo con esa decisión. Lo usan igual quien la ejecuta y quien la simula."""
        found, tried = case['decision'], book.rows.get(case['firma'], {}).get('intentos', [])
        action, remedy = found['accion'], [found['accion'], found['objetivo']]
        how, why = self.still_good(case, now)
        if how != GOOD:
            return self.set_aside(how, why)
        if case['estado'] == 'estancada' or action in ('mitigar', 'persona'):
            return Paso('aprobacion' if found.get('motivo') in ('autorizacion', 'riesgo') else 'no_puede', found['explicacion'], 'persona')
        if action in ('esperar', 'esperar_propuesta'):
            return Paso('no_puede' if action == 'esperar' else 'programada', found['condicion'], 'agotada' if action == 'esperar' else 'espera')
        if tried.count(remedy) >= TWICE:
            return Paso('no_puede', f'Ya se ha intentado {TWICE} veces lo mismo y el problema sigue.', 'persona')
        how, why = self.evidence_moved(case, now)
        if how != GOOD:
            return self.set_aside(how, why)
        try:
            return self.WAYS[action](self, case, now)
        except Unable as exc:
            return Paso('no_puede', str(exc), 'persona')

    @staticmethod
    def set_aside(how, why):
        return Paso('obsoleta', f'{why}. Se investiga otra vez.', 'obsoleta') if how == OLD else Paso('bloqueada', why, 'ilegible')

    # --- hacer --------------------------------------------------------------------------
    def obey(self, case, book, now):
        found, before = case['decision'], book.rows.get(case['firma'], {})
        row = dict(hora=int(now), accion=found['accion'], objetivo=found['objetivo'], url='', intentos=before.get('intentos', []), dicho=before.get('dicho', ''),
                   vueltas=before.get('vueltas', 0), resumida=before.get('resumida', False),
                   **({'historica': True} if case['fin'] < self.state.get('actua_desde', 0)
                      or before.get('historica') and before.get('estado') == 'obsoleta' else {}))       # volver a mirarlo no lo hace nuevo
        mates, grupo = [], ''
        try:
            step = self.plan(case, book, now)
            row.update(estado=step.estado, que=step.que, url=step.url)
            grupo = step.grupo
            if step.hacer:
                row['intentos'] = (row['intentos'] + [[found['accion'], found['objetivo']]])[-10:]
                row.update({'estado': 'hecho', **step.hacer()})
                mates = row.pop('juntas', [])
        except Unable as exc:
            row.update(estado='persona', que=str(exc))
        except politicas.ERRORS as exc:
            row.update(estado='fallo', que=historial.redact(str(exc), names=True)[-300:])
        if row['estado'] == 'fallo':
            with self.lock():               # que no se cruce con un análisis que esté guardando las fichas
                for ct in case['cts']:
                    fallos.attempted(ct, [key for where, key in case.get('claves', []) if where == ct], row['que'], now)
        if row['estado'] == 'obsoleta':
            row['vueltas'] += 1
        if row['estado'] in ('ilegible', 'otra_abierta'):     # no se ha hecho nada: sigue pendiente
            book.rows[case['firma']] = dict(row, estado='espera' if row['estado'] == 'otra_abierta' else row['estado'], no_antes=int(now + WAIT_BLIND))
            return book.save()
        book.rows[case['firma']] = dict(row, investigacion=case['fin'])
        for mate in mates:          # cada fallo conserva su propio rastro
            book.rows[mate['firma']] = dict(row, objetivo=mate['decision']['objetivo'], accion=mate['decision']['accion'], investigacion=mate['fin'],
                                            intentos=(book.rows.get(mate['firma'], {}).get('intentos', []) + [[mate['decision']['accion'], mate['decision']['objetivo']]])[-10:])
        book.save()
        self.tell_decision(case, book, row, grupo)

    # --- simular ------------------------------------------------------------------------
    def simulate(self, now):
        """Qué haría con cada decisión si se activara ahora. No escribe nada ni avisa de nada."""
        book, out = Acciones(), []
        for case in sorted((c for c in Casos().rows.values() if c['estado'] in SETTLED), key=lambda c: -c['urgencia']):
            try:
                step = self.plan(case, book, now)
            except politicas.ERRORS as exc:
                step = Paso('bloqueada', f'No se ha podido decidir: {str(exc)[-200:]}', 'ilegible')
            found = case['decision']
            out.append(dict(
                grupo=step.grupo, equipo=case['equipo'], problema=case['que'], accion=ACTIONS[found['accion']], resultado=step.que, motivo=found['causa'] or found['explicacion'],
                evidencias=f"{found.get('confianza') or 'sin nivel'}: {'; '.join(found['pruebas'][:4]) or 'ninguna'}", cambios=step.cambios, pruebas=step.pruebas, riesgo=step.riesgo,
                vuelta=step.vuelta, aprobacion='Sí' if step.grupo == 'aprobacion' or step.estado == 'persona' else 'No', falla=step.falla, recupera=step.recupera, otros=step.otros,
                historica=True, url=step.url))
        return out

    # --- cada acción, por su camino -----------------------------------------------------
    def to_repeat(self, case):
        """Lo que la próxima ronda volvería a probar de esos equipos. Lo que ya está en una tarjeta, no."""
        live = {self.SEEN.get(o['kind'], '') + str(o['target']) for o in self.state.get('offers', {}).values()}
        return [key for kind, prefix in self.SEEN.items() if kind not in ('parches', 'desplegar')       # no pasan por un clon
                for key in self.state.get('seen', {}) if key.startswith(prefix) and key not in live
                and self.offer_ct(dict(kind=kind, target=key[len(prefix):])) in case['cts']]

    def retry(self, case, now, also=()):
        """Que la próxima ronda lo vuelva a probar, como si fuera nuevo."""
        keys = self.to_repeat(case)
        if not keys and not also:
            return Paso('programada', 'No hay ninguna prueba que repetir: se probará sola en cuanto salga algo nuevo.')

        def do():
            for key in keys:
                self.state['seen'].pop(key, None)
            for name in also:
                self.state.get('rebuilt', {}).pop(name, None)
            self.state['scanned'] = 0
            self.save()
            return dict(que='Se vuelve a probar en la próxima ronda.')
        return Paso('clon', 'Se vuelve a probar en la próxima ronda.', hacer=do, cambios=SAFE, pruebas=CLONE, riesgo='Bajo: ocupa disco y procesador un rato',
                    vuelta='Se borra el clon', falla='No se ofrece nada y queda apuntado para la próxima investigación', recupera='No hace falta: no se ha tocado nada real',
                    otros='Los del mismo disco, solo en velocidad y mientras dura')

    def project_of(self, case):
        """El proyecto tuyo al que se refiere, si solo hay uno."""
        mine = [name for name, spec in DEPLOY.items() if spec['ct'] in case['cts'] and spec.get('repo')]
        if len(mine) != 1:
            raise Unable('No hay un repositorio tuyo claro donde hacerlo.' if not mine else 'Afecta a varios proyectos.')
        return mine[0]

    def rebuild_again(self, case, now):
        return self.retry(case, now, also=[self.project_of(case)])

    def update_it(self, case, now):
        """Lo que se actualiza por su camino, se vuelve a probar; si hay que tocar tu repositorio, es un PR."""
        facts, found = case.get('hechos', {}), case['decision']
        if found.get('via') == 'retroporte':
            return self.backport_step(case, now)
        pull = self.pull_now(case)
        if pull:
            return self.follow(pull)
        if facts.get('sistema') and not facts.get('imagen'):
            if not facts.get('corregida'):
                raise Unable('La versión normal de la distribución todavía no trae la corrección: repetir la actualización no cambiaría nada.')
            return Paso('programada', 'El parche se instala solo esta noche, con copia y snapshot.', cambios='Los parches de seguridad de la distribución', pruebas='Que todo siga en marcha después',
                        riesgo='Bajo', vuelta=BACK, falla='El equipo vuelve a su snapshot y te avisa', recupera='Con el snapshot de antes')
        return self.change_code(case, now) if facts.get('repo') and not facts.get('sistema') else self.retry(case, now)

    @staticmethod
    def follow(pull):
        """Una propuesta ya abierta tiene su camino: se prueba, se programa o espera tu botón. Aquí no se toca."""
        return Paso('programada', f"Lo resuelve la propuesta {pull['number']}, que ya sigue su camino: se prueba en un clon y entra a su hora, o espera tu botón.", url=pull.get('html_url', ''),
                    cambios='Los de esa propuesta', pruebas=CLONE, riesgo='El de cualquier despliegue', vuelta=BACK, falla='El equipo vuelve a su snapshot', recupera='Con el snapshot de antes')

    def backport_step(self, case, now):
        """Solo si en algún equipo está verificado que nos afecta, con las etiquetas de ahora."""
        if not any(self.reasons_for(case, ct) for ct in case['cts']):
            raise Unable('No se propone ningún backport: en ningún equipo está verificado que esos fallos nos afecten.')

        def do():
            done, left = self.offer_backport(case, now)
            why = '; '.join(f'CT {ct}: {text}' for ct, text in left.items())
            if not done:
                raise Unable(f'No se propone ningún backport. {why}'[:600])
            return dict(que=f"Backport probado en un clon. Espera tu botón (CT {', '.join(map(str, done))}).{' Sin él: ' + why if why else ''}"[:600])
        return Paso('aprobacion', 'Lo probaría en un clon y te daría el botón.', hacer=do, cambios='Una versión más nueva de ese paquete, de los backports oficiales', pruebas=CLONE + ' y un reinicio',
                    riesgo='Medio: menos cobertura de seguridad que la versión normal', vuelta='Repone las versiones y quita el repositorio', falla='No se ofrece', recupera='Con el snapshot de antes')

    @staticmethod
    def proven_parts(case):
        """Componentes del caso en los que está verificado en el equipo que el fallo les afecta."""
        out = set()
        for ct, key in case.get('claves', []):
            row = fallos.records(ct).get(key)
            if row and row['estado'] not in fallos.CLOSED and aplicabilidad.proven(row.get('aplica')) == 'afecta':
                out.add(row['componente'])
        return out

    def unfounded(self, case):
        """Por qué no basta lo que se sabe para tocar tu código, o vacío. La convicción de la IA no cuenta."""
        parts, target = self.proven_parts(case), case['decision']['objetivo'].lower()
        if not parts:
            return 'en ningún componente está verificado en el equipo que el fallo le afecte'
        services = {re.sub(r'-\d+$', '', part).lower() for part in parts} | {part.lower() for part in parts}
        named = [s for s in services if any(re.search(rf'(?<![\w-]){re.escape(n)}(?![\w-])', target) for n in (s, s.split('-', 1)[-1]))]
        if not named:
            return f"lo verificado es de {', '.join(sorted(services))}, que no es lo que se pretende cambiar"
        easier = [v['que'] for v in case['decision'].get('vias') or [] if v.get('via') in ('actualizar', 'reconstruir', 'repetir') and v['estado'] == 'sirve']
        return f"hay un camino más sencillo que sirve: {', '.join(easier)}" if easier else ''

    def change_code(self, case, now):
        name, found = self.project_of(case), case['decision']
        why = self.unfounded(case)
        if why:
            again = Acciones().rows.get(case['firma'], {}).get('vueltas', 0) < 1
            return Paso('investigar' if again else 'no_puede', f'No se propone código: {why}.' + (' Se investiga otra vez.' if again else ''),
                        'obsoleta' if again else 'persona')
        parts, mates = self.proven_parts(case), []
        for other in Casos().rows.values():
            if other['firma'] == case['firma'] or other['estado'] not in SETTLED or other['decision']['accion'] != 'cambiar_codigo':
                continue
            if (self.to_carry_out(other, Acciones(), now) and other['cts'] == case['cts'] and not self.unfounded(other)
                    and self.proven_parts(other) == parts and self.still_good(other, now)[0] == GOOD):
                mates.append(other)

        def do():
            text = '\n\n'.join('\n'.join((f"Problema: {c['que']}", f"Datos: {c['datos'][:1200]}",
                                           f"Causa ({c['decision']['confianza']}): {c['decision']['causa']}",
                                           f"Qué hacer, sobre «{c['decision']['objetivo']}»: {c['decision']['explicacion']}"))
                                for c in [case, *mates][:6])
            event = self.ask_fix(name, historial.redact(text, names=True), 'investigacion')
            if event.get('estado') == 'pr':
                return dict(que='Cambio propuesto en un PR' + (', en borrador y sin comprobar.' if event.get('borrador') else '.'), url=event.get('url', ''),
                            juntas=mates[:5])
            if event.get('estado') == 'pendiente':
                return dict(estado='otra_abierta', que='Ya hay otra propuesta abierta en ese repositorio.', url=event.get('url', ''),
                            no_antes=int(now + WAIT_BLIND))
            raise RuntimeError(event.get('motivo') or 'La IA no ha propuesto ningún cambio.')
        return Paso('sola', f'Abriría una propuesta en {name}{f", junto con {len(mates)} casos del mismo cambio" if mates else ""}. Integrarla sigue necesitando tu botón.',
                    hacer=do, cambios='Una propuesta en tu repositorio, sin integrar',
                    pruebas='Las de tu repositorio y, antes de ofrecerla, un clon', riesgo='Ninguno hasta que la integres', vuelta='Cerrar la propuesta',
                    falla='No se abre ninguna propuesta', recupera='No hace falta: no se ha desplegado nada')

    def flawed_asked(self, case, ct, installed=None):
        """Lo que la decisión pide quitar de ese equipo y tiene fallos allí: (paquetes, filas)."""
        named = set(re.findall(r'[a-z0-9][a-z0-9.+_-]+', case['decision']['objetivo'].lower()))
        rows = [row for row in self.listed(ct) or [] if row.get('fuente') == OWN or row.get('componente') in self.parts(case, ct)]
        flawed = {str(row['paquete']).split(' (')[0] for row in rows}
        return {p for p in named & flawed & (self.installed_packages(ct) if installed is None else installed) if not KEEP.match(p)}, rows

    def dispensable(self, ct, asked):
        """De lo pedido, lo que se puede quitar y por qué se conserva el resto. Ante la duda, se queda."""
        gone, kept = {}, {}
        for name in sorted(asked):
            if MAINTENANCE.match(name) or COMPILER.match(name):       # se conserva de todos modos: no se simula
                kept[name] = 'es de firma, copia, diagnóstico o construcción'
                continue
            try:
                gone[name] = self.removal(ct, [name], self.with_orphans([name]))
            except RuntimeError as exc:
                if 'selected for' not in str(exc):
                    raise
                kept[name] = 'apt no sabe quitarlo sin instalar otra cosa a cambio'
        try:
            used = self.references(ct, set().union(*gone.values()) if gone else set())
        except RuntimeError:        # sin poder mirar quién lo usa, se queda; el error puede traer nombres y no se repite
            kept.update(dict.fromkeys(gone, 'no se ha podido comprobar quién lo usa'))
            gone, used = {}, {}
        manual = self.manual_packages(ct)
        for name, all_ in gone.items():
            needed = {p for p in all_ if KEEP.match(p)} | (all_ & manual - set(asked))
            tools = {p for p in all_ if MAINTENANCE.match(p) or COMPILER.match(p)}
            if not all_:
                kept[name] = 'no está instalado o hace falta'
            elif needed:
                kept[name] = f"se llevaría por delante {', '.join(sorted(needed))[:100]}"
            elif tools:
                kept[name] = f"{', '.join(sorted(tools))[:100]} es de firma, copia, diagnóstico o construcción"
            elif used.keys() & all_:
                who = sorted(used.keys() & all_)[0]
                kept[name] = f'{who} lo usa {used[who]}'
        return sorted(set(gone) - set(kept)), kept

    def removal_plan(self, case, mates, installed):
        """(qué se ensayaría en cada equipo, los que esperan a otra tarjeta, por qué se conserva, de qué casos es)."""
        ready, waiting, why, served = [], [], [], set()
        for ct in case['cts']:
            with self.lock():
                if ct not in installed:
                    installed[ct] = self.installed_packages(ct)
                wanted, rows = self.flawed_asked(case, ct, installed[ct])
                if not wanted:
                    continue
                if self.coming_off(ct, sorted(wanted)):
                    waiting.append(str(ct))
                    continue
                shares = {case['firma']: wanted}
                for mate in mates:
                    if ct in mate['cts']:
                        shares[mate['firma']], more = self.flawed_asked(mate, ct, installed[ct])
                        rows = rows + [row for row in more if row not in rows]
                held = [o for o in self.state.get('offers', {}).values() if o['kind'] == 'sobra' and str(o['target']) == str(ct) and o.get('caso')]
                before = {p for o in held for p in str(o.get('pin', '')).partition(' #')[0].split()}       # la tarjeta nueva no las pierde
                reverted = set(str(self.state.get('vetoed', {}).get(f'sobra:{ct}', '')).partition(' #')[0].split())
                asked, kept = self.dispensable(ct, (set().union(*shares.values()) | before) - reverted)
                if not set(asked) & wanted:     # de lo suyo no sale nada: los vecinos ya tendrán su turno
                    why += [f'{name}: {reason}' for name, reason in kept.items() if name in wanted]
                    why += [f'{name}: lo revertiste' for name in wanted & reverted]
                    continue
                gone = self.removal(ct, asked, self.with_orphans(asked))
            served |= {name for name, wants in shares.items() if wants & set(asked)}
            ready.append((ct, asked, gone, [r for r in rows if str(r['paquete']).split(' (')[0] in gone]))
        return ready, waiting, why, served

    def remove_it(self, case, now):
        """Quitar un paquete con fallos, si nada de lo que se usa depende de él. Siempre con tu botón.

        Lo que piden otros casos ya decididos para esos mismos equipos se prueba a la vez: un ensayo y una tarjeta."""
        book = Acciones()
        mates = [c for c in Casos().rows.values()
                 if c['firma'] != case['firma'] and c['estado'] in SETTLED and c['decision']['accion'] == 'quitar'
                 and set(c['cts']) <= set(case['cts']) and self.to_carry_out(c, book, now)]
        installed, checked = {}, {}
        while True:     # comprobar un caso cuesta: solo los que de verdad van en el ensayo
            ready, waiting, why, served = self.removal_plan(case, mates, installed)
            stale = []
            for mate in mates:
                if mate['firma'] in served:
                    if mate['firma'] not in checked:
                        checked[mate['firma']] = self.still_good(mate, now)[0] == GOOD
                    if not checked[mate['firma']]:
                        stale.append(mate)
            if not stale:
                break
            mates = [c for c in mates if c not in stale]
        if waiting and not ready:
            return Paso('programada', f"Ya hay una limpieza preparada que lo quita (CT {', '.join(waiting)}).", cambios='Los de esa limpieza', pruebas='Ya superadas en un clon',
                        riesgo='Bajo', vuelta=BACK, falla='El equipo vuelve a su snapshot', recupera='Con el snapshot de antes')
        if not ready:
            raise Unable(f"Se conserva: {'; '.join(dict.fromkeys(why))}."[:500] if why else 'Eso no se puede quitar: no está instalado o hace falta.')
        together = [c for c in mates if c['firma'] in served]

        def do():
            for ct, asked, gone, rows in ready:
                self.offer_removal(ct, [case, *together], asked, gone, rows, now)
            return dict(que=f"Probado en un clon. Espera tu botón (CT {', '.join(str(ct) for ct, *_ in ready)}).", juntas=together)
        return Paso('aprobacion', 'Lo probaría en un clon y te daría el botón.', hacer=do,
                    cambios='Quitar ' + '; '.join(f"{', '.join(sorted(gone))[:150]} (CT {ct})" for ct, _, gone, _ in ready),
                    pruebas=CLONE, riesgo='Bajo: nada de lo que se ha encontrado los usa', vuelta=BACK, falla='No se ofrece', recupera='Con el snapshot de antes')

    def coming_off(self, ct, asked):
        """¿Lo quita ya otra tarjeta, porque se pide o porque se va detrás? Entonces no se hace otra."""
        leaving = [set(str(o.get('pin', '')).partition(' #')[0].split()) for o in self.state.get('offers', {}).values() if o['kind'] == 'sobra' and str(o['target']) == str(ct)]
        return bool(asked and leaving) and set(asked) <= set().union(*leaving, self.state.get('spares', {}).get(str(ct), ()))

    def leave_noted(self, case, now):
        return Paso('sola', 'Está demostrado que no nos afecta. Sigue abierto y se vuelve a mirar si algo cambia.', 'documentado', cambios='Solo una anotación: el fallo sigue contando como detectado')

    @staticmethod
    def parts(case, ct):
        return {key.split('|')[0] for where, key in case.get('claves', []) if where == ct}

    def offer_removal(self, ct, cases, asked, gone, rows, now):
        case = cases[0]
        pin, left = self.sealed(asked, gone), []
        trial = self.rehearse_spare(ct, pin, left)
        if not trial or self.failed(trial) or not trial['ok']:
            raise RuntimeError('; '.join(trial['notes']) if trial else 'No se ha podido probar en un clon.')
        machine = dict(self.machines()).get(ct, f'CT {ct}')
        card = '\n'.join([self.spare_card(ct, machine, asked, gone, rows), *because(case)])
        self.propose('sobra', str(ct), card, trial, now, 'Quitarlos', pin, hand=BY_AI,
                     esperado=[key for case in cases for where, key in case.get('claves', []) if where == ct and key.split('|')[1] in gone],
                     caso=cases[0]['firma'])

    def mend_atalaya(self, case, now):
        if not limits()['corrige']:
            raise Unable(case['decision']['explicacion'])
        return Paso('sola', 'Prepararía una corrección y la probaría entera antes de ponerla.', hacer=lambda: self.correct_itself(case, now),       # bot/autocorreccion.py
                    cambios='El código de Atalaya, menos lo protegido', pruebas='Todas las de Atalaya, en una jaula sin red', riesgo='Medio', vuelta='La versión anterior, sola si algo va mal',
                    falla='No se pone', recupera='Vuelve a la versión anterior')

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

    def tell_decision(self, case, book, row, grupo=''):
        """Solo lo que te interesa: lo que necesita de ti, un cambio propuesto o que no queda salida."""
        title = dict(persona='🟡 <b>Necesito que intervengas</b>', agotada='🟠 <b>Sin solución segura por ahora</b>').get(row['estado'])
        if row['estado'] == 'hecho' and row['url']:
            title = '🟢 <b>Investigado: cambio propuesto</b>'
        same = f"{row['estado']}|{row['accion']}|{row['objetivo']}"
        if not title or same == row['dicho']:
            return
        said = row['dicho'].split('|')[:2] == [row['estado'], row['accion']]
        # Lo atrasado va junto. Suelto, solo lo que se está atacando, una operación que falló o lo que pide tu permiso.
        urgent = case['urgencia'] >= EXPLOITED or case['clase'] != 'cve' and case['urgencia'] >= 60
        if row['estado'] in ('persona', 'agotada') and not urgent and grupo != 'aprobacion':
            summary = self.state.get('resumen') or {}
            if row.get('historica') or said and row.get('resumida'):
                if row.get('historica') and not summary.get('enviado'):
                    summary['filas'][case['firma']] = row['estado']
                    self.save()
                book.rows[case['firma']].update(dicho=same, resumida=True)
                return book.save()
        lines = [title, told(case['que']), '', *(in_brief(case, row) if PANEL else
                 [f"<b>Equipo:</b> {told(case['equipo'])}", *self.worded(case, row, False), *because(case)])]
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
