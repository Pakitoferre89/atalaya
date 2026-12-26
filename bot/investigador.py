"""Qué se investiga, cuándo y con qué resultado.

Va en su propio hilo y solo lee: aunque el bot esté ocupado, esto sigue. De momento no actúa: lo que la
IA decide se guarda, se compara con lo que pasa después y enseña a la siguiente. Un problema deja de
investigarse cuando se demuestra que está resuelto, y se vuelve a mirar si cambian sus circunstancias.
"""
import json
import re
import sys
import time

import historial
import politicas

from . import aplicabilidad, cerebro, cobertura, conversacion, fallos
from .comun import CFG, DEPLOY
from .consultas import Consultas
from .cuota import BACK, EXAM, MINOR, SERIOUS, Cuota, level
from .mecanico import METHOD, PROOF, Freno, Investigacion
from .memoria import Memoria, changed

DEFAULTS = dict(activa=False, actua=False, corrige=False, al_dia=60, a_ciegas=40, turnos=30, maximo=120, atascada=4, repaso=3)
EVERY, LOOK = 60, 900                       # segundos entre vueltas y entre búsquedas de problemas
WEEK, AGAIN = 7 * 86400, 14 * 86400
NIGHTS = 2 * 86400                          # lo que tiene parche se deja dos noches antes de preguntarse nada
WAITS = (900, 3600, 6 * 3600)               # si la IA no contesta
LONGEST = 12 * 3600                         # si dice cuándo vuelve, se espera hasta entonces
MINOR_TURN = 4                              # una de cada tantas es para lo menos grave que más lleva esperando
BAD = ('no la supera', 'sin pasar', 'sin probar', 'deshecho', 'revisar', 'fallo')
GOOD = ('hecho', 'probado')
BUILD = re.compile(r'failed to solve|exit code|npm (?:ci|install|err)|\bbuild\b|dockerfile|compil', re.I)
EXPLOITED = 100                             # la urgencia de lo que CISA da por explotado
TRIED = '\nYa se intentó: '
DAY = 86400
REPEATED = 5                                # veces que se repite un error de Atalaya en un día antes de investigarlo
OPEN = ('pendiente', 'investigando', 'aplazada')
SETTLED = ('decidida', 'estancada')
CLOSED = ('resuelta', 'sin objeto')         # lo segundo no es mérito de nadie


def fresh_look(case, now):
    """Vuelve a empezar desde cero: lo que se concluyó se guarda para comparar y no se le enseña a quien investiga."""
    case['antes'] = (case.get('antes', []) + [dict(case.pop('decision'), fin=case['fin'])])[-3:]
    case.update(a_ciegas=True, veces=0, vias=[])
    Casos.move(case, 'pendiente', now, 'Se investiga de otra manera: se vuelve a mirar sin contarle lo que se concluyó')


def limits():
    return dict(DEFAULTS, **(CFG.get('investigacion') or {}))


def plain(text):
    """El mismo error con otra hora u otro número es el mismo error."""
    return re.sub(r'\s+', ' ', re.sub(r'[0-9a-f]{7,}|\d+', '#', str(text))).strip()[:90]


def kind_of(op):
    text = f"{op.get('texto', '')} {op.get('motivo', '')}"
    if op.get('tipo') == 'verificar' or op.get('resultado') == 'sin probar' and 'clon' in text:
        return 'copia'
    if BUILD.search(text):
        return 'construccion'
    return 'atalaya' if op.get('resultado') == 'sin probar' else 'actualizacion' if op.get('tipo') != 'prueba' else 'servicio'


class Casos:
    """Los problemas abiertos y cerrados, en disco."""

    def __init__(self):
        self.path = historial.folder() / 'investigaciones.json'
        self.data = fallos.load(self.path) or {}
        self.rows = self.data.setdefault('casos', {})

    def save(self):
        for name in sorted((n for n, c in self.rows.items() if c['estado'] in CLOSED), key=lambda n: self.rows[n]['fin'])[:-200]:
            del self.rows[name]
        historial.write_atomic(self.path, json.dumps(self.data, ensure_ascii=False))

    @staticmethod
    def move(case, state, now, note=''):
        case.update(estado=state)
        case['historia'] = (case.get('historia', []) + [[int(now), state, note[:200]]])[-20:]

    def spent(self, now):
        """Las que se han hecho hoy."""
        today = time.strftime('%Y-%m-%d', time.localtime(now))
        if self.data.get('dia') != today:
            self.data.update(dia=today, hechas=0, ciegas=0)
        return self.data['hechas']


class Investigador:
    looked, unread = 0, ()

    # --- encontrar problemas ------------------------------------------------------------
    def problems(self, now):
        """{firma: caso} con todo lo que hoy está mal y nadie está arreglando."""
        found, failed = {}, []
        for source in (self.bad_operations, self.standing_flaws, self.minor_flaws, self.own_errors, self.missed_tasks):
            try:
                for case in source(now):
                    found.setdefault(case['firma'], case)
            except (*politicas.ERRORS, TypeError, AttributeError, LookupError) as exc:
                print(f'investigador: {source.__name__}: {str(exc)[-150:]}', file=sys.stderr, flush=True)
                failed.append(source.__name__)
        self.unread = failed
        return found

    def bad_operations(self, now):
        """Pruebas y cambios que acabaron mal y que después no han salido bien."""
        names, last = dict(self.machines()), {}
        for op in self.policy.journal.operations():
            if isinstance(op.get('ct'), int) and op.get('fin') and op.get('tipo'):
                last.setdefault((op['ct'], op['tipo'], op.get('objetivo', '')), []).append(op)
        for (ct, kind, aim), ops in last.items():
            op = ops[-1]
            if op.get('resultado') not in BAD or now - op['fin'] > WEEK or op.get('cortada'):
                continue
            text = op.get('texto') or op.get('resultado')
            same = [o for o in ops if o.get('resultado') in BAD and plain(o.get('texto') or o['resultado']) == plain(text)]
            spec = next((s for s in DEPLOY.values() if s['ct'] == ct and s.get('repo')), None)
            yield dict(firma=f'op|{ct}|{kind}|{aim}|{plain(text)}', clase=kind_of(op), cts=[ct], equipo=f"{ct} ({names.get(ct, '')})",
                       que=f"«{kind}{' de ' + aim if aim else ''}» en {names.get(ct, f'CT {ct}')} acabó «{op['resultado']}»" + (f', {len(same)} veces' if len(same) > 1 else ''),
                       datos=f"Intervención {op['id']}. Motivo: {op.get('motivo') or '—'}. Lo que dijo: {str(text)[:500]}",
                       hechos=dict(imagen=bool(spec), propia=bool(spec), repo=bool(spec)), operacion=op['id'],
                       urgencia=60 if op['resultado'] == 'revisar' else 35 + 5 * min(len(same), 3), desde=op['fin'])

    def standing_flaws(self, now):
        """Los fallos graves que siguen, juntos los que tienen el mismo origen, estén en los equipos que estén."""
        groups, kev = {}, set(self.exploited())
        for ct, name in self.machines():
            sources = self.origins(ct)
            coming = any('at' in o and str(self.offer_ct(o)) == str(ct) for o in list(self.state.get('offers', {}).values()))
            for key, row in fallos.records(ct).items():
                attacked = row['cve'] in kev                # Debian llama «baja» a algunos que se están explotando
                if row['estado'] in fallos.CLOSED or not attacked and row['prioridad'] not in cobertura.SERIOUS or cobertura.by_rules(row):
                    continue
                part, origin = row['componente'], sources.get((row['componente'], row['paquete']), row['paquete'])
                own, fixed = part == 'Paquetes del CT', row['corregida'] != '—'
                if fixed and not attacked and (coming or own and now - row['desde'] < NIGHTS):
                    continue                    # ya tiene quien lo quite
                ident = f'cve|equipos|{origin}' if own else f"cve|{ct}|{part}|{'sistema' if row['sistema'] else row['tipo']}"
                group = groups.setdefault(ident, dict(rows=[], cts={}, own=own, part=part, origin=origin, system=row['sistema']))
                group['rows'].append(row)
                group['cts'].setdefault(ct, name)
                group.setdefault('keys', []).append([ct, key])
        for ident, group in groups.items():
            rows = fallos.once(group['rows'])
            critical, listed = sum(r['prioridad'] == 'critica' for r in rows), sorted({r['cve'] for r in rows if r['cve'] in kev})
            fixed = any(r['corregida'] != '—' for r in rows)
            spec = next((s for s in DEPLOY.values() if s['ct'] in group['cts'] and s.get('repo')), None)
            where = ', '.join(f'{ct} ({name})' for ct, name in group['cts'].items())
            packages = sorted({f"{r['paquete']} {'/'.join(r['versiones'])}" + (f" (corregido en {r['corregida']})" if r['corregida'] != '—' else '') for r in rows})
            tried = list(dict.fromkeys(text for r in rows for _, text in r.get('intentos', [])))[-5:]
            yield dict(firma=ident, clase='cve', cts=list(group['cts']), equipo=where, claves=group['keys'],
                       que=f"{len(rows)} {'fallo grave' if len(rows) == 1 else 'fallos graves'} de {group['origin'] if group['own'] else 'paquetes del sistema' if group['system'] else 'dependencias'} en "
                           + (f"{len(group['cts'])} equipo{'s' * (len(group['cts']) > 1)}" if group['own'] else group['part']),
                       datos=f"Componente: {group['part']}. {critical} críticos. {'Explotados ahora: ' + ', '.join(listed) + '. ' if listed else ''}"
                             f"{'Hay corrección publicada para alguno.' if fixed else 'Sin corrección publicada por su distribución.'}\n"
                             f"Paquetes: {'; '.join(packages[:12])}\nCVE: {', '.join(sorted({r['cve'] for r in rows})[:25])}"
                             + ''.join(f'{TRIED}{text}' for text in tried),
                       hechos=dict(imagen=not group['own'], propia=bool(spec) and not group['own'] and not group['system'], repo=bool(spec) and not group['own'],
                                   sistema=group['system'], corregida=fixed),
                       urgencia=EXPLOITED * bool(listed) + (35 if fixed else 5) + (20 if fixed else 5) * bool(critical) + min(len(group['cts']), 8) + min(len(rows), 20) // 4,
                       desde=min(r['desde'] for r in rows))

    def exploited(self):
        """Los CVE de los equipos que CISA da por explotados."""
        return {str(name).split('|')[0] for name in self.state.get('kev2', [])} | {str(name) for name in self.state.get('kev', [])}

    def own_errors(self, now):
        """Los errores que Atalaya repite: nadie los ve si no se miran. Solo los de la versión en uso."""
        since = max(int(now) - DAY, self.state.get('version_desde', 0))
        out = self.node.host('journalctl', '-u', 'aprobaciones', '--since', f'@{since}', '-o', 'cat', '--no-pager', '-n', '4000')
        count = {}
        for line in out.splitlines():
            if re.match(r'[\w .-]+: \S', line) and re.search(r'error|exception|fail|falló', line, re.I):
                count.setdefault(plain(line), []).append(line)
        for text, lines in count.items():
            if len(lines) >= REPEATED:
                yield dict(firma=f'atalaya|{text}', clase='atalaya', cts=[], equipo='el nodo', que=f'Atalaya repite un error: {lines[-1][:120]}',
                           datos=f'{len(lines)} veces en 24 horas. Línea: {lines[-1][:300]}', hechos={}, texto=text, urgencia=30, desde=int(now))

    # --- circunstancias y pruebas -------------------------------------------------------
    def circumstances(self, case):
        """Lo que, si cambia, hace que valga la pena volver a mirarlo."""
        facts = {}
        for ct, key in case.get('claves', [])[:60]:
            row = fallos.records(ct).get(key)
            if row:
                facts[f"{row['paquete']} en {ct}"] = f"{'/'.join(row['versiones'])} > {row['corregida']}"
        if case['clase'] == 'cve':
            attacked, books = self.exploited(), {ct: fallos.records(ct) for ct in case['cts']}
            rows = [books.get(ct, {}).get(key) or {} for ct, key in case.get('claves', [])]
            facts['CISA KEV'] = ', '.join(sorted({r['cve'] for r in rows if r.get('cve') in attacked})) or 'ninguno'
            facts['lo demostrado'] = str(sum('aplica' in r for r in rows))
        else:
            facts['Atalaya'] = str(self.state.get('version', ''))
            for ct in case['cts']:
                facts[f'última propuesta del {ct}'] = str(self.state.get('refused', {}).get(str(ct), ''))[:80]
        return facts

    def proven(self, case, now):
        """La prueba que se fijó al empezar, si ya se ha dado. No depende de lo que diga la IA."""
        if case['clase'] == 'cve':
            rows = [fallos.records(ct).get(key) for ct, key in case.get('claves', [])]
            if rows and all(row and row['estado'] in fallos.SOLVED for row in rows):
                return f'Un análisis completo ya no encuentra ninguno ({len(rows)}).'
        elif case.get('operacion'):
            ops = self.policy.journal.operations()
            at = next((n for n, op in enumerate(ops) if op['id'] == case['operacion']), len(ops))
            alike = lambda op: [op.get(k, '') for k in ('ct', 'tipo', 'objetivo')]
            good = next((op for op in ops[at + 1:] if op.get('resultado') in GOOD and alike(op) == alike(ops[at])), None)
            return f"Repetido el {time.strftime('%d/%m a las %H:%M', time.localtime(good['fin']))}: {good['resultado']}." if good else ''
        elif case.get('tarea'):
            return 'La tarea ha vuelto a ejecutarse.' if case.get('visto', now) < now and 'missed_tasks' not in self.unread else ''
        elif case.get('texto') and now - case.get('visto', now) > 2 * 86400:
            return 'Lleva dos días sin repetirse.'
        return ''

    @staticmethod
    def pointless(case):
        rows = [fallos.records(ct).get(key) for ct, key in case.get('claves', [])]
        if rows and all(row is None or row['estado'] in fallos.CLOSED for row in rows):
            return 'La base de Trivy ya no lo da por vulnerable'
        return 'Demostrado sin la IA que no nos afecta' if rows and all(row is None or row['estado'] in fallos.CLOSED or cobertura.by_rules(row) for row in rows) else ''

    def review(self, now):
        """Pone al día los casos: lo resuelto se cierra, lo nuevo entra y lo que ha cambiado se vuelve a mirar."""
        with fallos.reading():
            return self._review(now)

    def _review(self, now):
        cases, memory, found = Casos(), Memoria(), self.problems(now)
        acted = (fallos.load(historial.folder() / 'acciones.json') or {}).get('acciones', {})
        for name, fresh in found.items():
            case = cases.rows.get(name)
            if case is None or case['estado'] in CLOSED:
                cases.rows[name] = case = dict(fresh, prueba=PROOF[fresh['clase']], visto=int(now), veces=(case or {}).get('veces', 0))
                Casos.move(case, 'pendiente', now, 'Ha vuelto a aparecer' if case['veces'] else 'Detectado')
            else:
                case.update({k: v for k, v in fresh.items() if k != 'desde'}, visto=int(now))
        for name, case in cases.rows.items():
            if case['estado'] in CLOSED:
                if case.pop('a_medias', None):
                    conversacion.drop(case)
                continue
            how = self.proven(case, now)
            why = '' if how or name in found else self.pointless(case)
            if why:
                Casos.move(case, 'sin objeto', now, why)
                case.update(fin=int(now), resultado=why)
                continue
            if how:
                Casos.move(case, 'resuelta', now, how)
                case.update(fin=int(now), resultado=how)
                memory.result(name, True, how, now)
            elif case['estado'] in SETTLED and case['decision'].get('metodo', 1) != METHOD:
                fresh_look(case, now)
            elif case['estado'] in SETTLED and (acted.get(name, {}).get('estado'), acted.get(name, {}).get('investigacion')) == ('obsoleta', case['fin']):
                Casos.move(case, 'pendiente', now, acted[name]['que'])
            elif case['estado'] in SETTLED and case['decision'].get('quedan') and now - case['fin'] > DAY:
                Casos.move(case, 'pendiente', now, f"Quedan {case['decision']['quedan']} CVE por mirar")
            elif case['estado'] in SETTLED and (name in found or not case.get('texto')):     # un error que ya no sale no se vuelve a mirar
                gone = changed(case.get('circunstancias'), self.circumstances(case))
                if gone or now - case['fin'] > AGAIN * (6 if case.get('menor') else 1):
                    memory.review(name, self.circumstances(case))
                    Casos.move(case, 'pendiente', now, 'Ha cambiado: ' + ', '.join(gone)[:150] if gone else 'Toca revisarlo')
            elif case['estado'] == 'investigando':
                Casos.move(case, 'pendiente', now, 'Se cortó a medias')
        cases.save()
        return cases

    # --- investigar ---------------------------------------------------------------------
    def ask_ai(self, system, messages, tools):
        """Un turno del modelo. La clave está en el equipo de agentes y no sale de él."""
        out = self.ask_agent('pensar', timeout=660, input=json.dumps(dict(system=system, messages=messages, tools=tools), ensure_ascii=False))
        return json.loads(out.strip().splitlines()[-1])['content']

    def next_case(self, cases, now, room=lambda case: True):
        """Primero lo que se cortó a medias; después lo grave, y una de cada cuatro, lo menos grave que más lleva esperando.

        Los exámenes, siempre los últimos. El orden dentro de lo grave lo pone el cerebro, menos lo que se está
        explotando y nadie ha mirado: eso va siempre delante."""
        quota = Cuota()
        stopped = lambda c: c.get('texto') and c.get('visto', 0) < self.looked       # un error propio que ha dejado de salir
        open_ = {name: c for name, c in cases.rows.items() if c['estado'] in OPEN and c.get('no_antes', 0) <= now and not stopped(c) and room(c) and not quota.may(level(c), now)}
        half = next((c for c in open_.values() if c.get('a_medias')), None)
        if half:
            return half
        by = {wanted: {name: c for name, c in open_.items() if level(c) == wanted} for wanted in (SERIOUS, MINOR, EXAM)}
        if by[MINOR] and (not by[SERIOUS] or cases.data.get('turno', 0) % MINOR_TURN == MINOR_TURN - 1):
            return min(by[MINOR].values(), key=lambda c: (c['desde'] // DAY, -c.get('expuesto', 0), -c['urgencia'], c['desde']))
        ready = by[SERIOUS] or by[EXAM]
        first = {name: c for name, c in ready.items() if c['urgencia'] >= EXPLOITED and not c.get('veces')} or ready
        if len(first) < 2:
            return next(iter(first.values()), None)
        return first[cerebro.think('ordenar', dict(casos=[dict(firma=name, que=c['que'], clase=c['clase'], urgencia=c['urgencia'],
                                                              veces=c.get('veces', 0), desde=c['desde']) for name, c in first.items()]))[0]]

    def investigate(self, cases, case, now):
        limit, memory = limits(), Memoria()
        blind, before = case.get('a_ciegas'), self.circumstances(case)
        saved = conversacion.take(case, before, now)
        case.update(inicio=int(now), consultas=0, ultima='', vias=[], al_empezar=before, a_medias=True)
        Casos.move(case, 'investigando', now)
        cases.save()
        told = dict(case, sitios=aplicabilidad.sites(case), explotados=sorted(self.exploited()))
        if blind:
            told['datos'] = case['datos'].split(TRIED)[0]
        # Lo que va contando se guarda en el caso; lo que solo hace falta para investigar, no.
        progress = lambda told: (case.update({k: told[k] for k in ('consultas', 'ultima', 'vias') if k in told}), cases.save(), conversacion.keep(case, work.state(), self.clock()))
        hints, menu = [] if blind else memory.hints(case), Consultas(self, case=told)
        help_ = case.get('ayuda', {}) if saved else {}
        case['ayuda'] = dict(pistas=max(len(hints), help_.get('pistas', 0)), vio=help_.get('vio', []))
        work = Investigacion(told, menu, self.ask_ai, Freno(limit['turnos'], limit['maximo'], limit['atascada']), hints, progress)
        if saved:
            work.resume(saved)
        try:
            try:
                found = work.run()
            finally:
                case['ayuda']['vio'] = sorted({*case['ayuda']['vio'], *menu.by_hand})
        except (*politicas.ERRORS, TypeError, AttributeError, LookupError) as exc:
            back = BACK.search(str(exc))
            tries = case.get('fallos_ia', 0) + (not back)               # un límite de uso no es un fallo
            if tries:
                case['fallos_ia'] = tries
            Casos.move(case, 'aplazada', self.clock(), 'Límite de uso de la IA: sigue donde estaba cuando vuelva.' if back else 'La IA no contesta: ' + str(exc)[-120:])
            case['no_antes'] = int(self.clock() + (min(int(back[1]) + 60, LONGEST) if back else WAITS[min(tries, len(WAITS)) - 1]))
            cases.data['ia_no_antes'] = case['no_antes']        # no es cosa de este caso: que esperen todos
            cases.save()
            return
        end = self.clock()
        cases.spent(end)
        cases.data['ciegas' if blind else 'hechas'] = cases.data.get('ciegas' if blind else 'hechas', 0) + 1
        cases.data['turno'] = cases.data.get('turno', 0) + 1
        cases.data.pop('ia_no_antes', None)
        for name in ('fallos_ia', 'a_ciegas', 'a_medias', 'al_empezar'):
            case.pop(name, None)
        conversacion.drop(case)
        if found['aplica']:
            with self.lock():
                aplicabilidad.put(found['aplica'], set(self.exploited()), end)
        case.update(decision=found, vias=found['vias'], fin=int(end), veces=case.get('veces', 0) + 1, circunstancias=self.circumstances(case))
        Casos.move(case, found['estado'], end, found['causa'] or found['explicacion'])
        cases.save()
        if found['estado'] == 'decidida' and found['opinion'] != 'sin pistas':
            memory.learn(case, end)

    def recheck_labels(self, now):
        """Una vez al día: si lo que sostenía un «nos afecta» o un «no nos afecta» ha cambiado, la etiqueta se quita y se vuelve a mirar."""
        cases = Casos()
        if now - cases.data.get('etiquetas', 0) < DAY:
            return
        menu, cts = Consultas(self), [ct for ct, _ in self.machines()]
        try:
            gone = aplicabilidad.recheck(cts, menu.sources, menu.checks, set(self.exploited()), now)
        except politicas.ERRORS as exc:
            print(f'investigador: etiquetas: {str(exc)[-150:]}', file=sys.stderr, flush=True)
            return
        with self.lock():
            for ct in {ct for ct, _ in gone}:
                fallos.labelled(ct, {name: None for where, name in gone if where == ct}, now)
        cases.data['etiquetas'] = int(now)
        for case in cases.rows.values():
            why = next((gone[ct, key] for ct, key in case.get('claves', []) if (ct, key) in gone), '')
            if why and case['estado'] in SETTLED:
                Casos.move(case, 'pendiente', now, f'{why}: se vuelve a mirar si nos afecta')
        cases.save()

    def think(self, now):
        """Una vuelta: mira qué problemas hay y, si toca, investiga uno."""
        limit = limits()
        if not limit['activa']:
            return False
        if now - self.looked >= LOOK:
            self.looked = now
            self.recheck_labels(now)
            self.read_quota(now)
            self.first_pass(now)
            self.review(now)
            self.coverage(now)
        elif self.pending_pages:
            self.first_pass(now)
        cases = Casos()
        self.review_day(cases, now)
        extra = cases.data.get('repaso', ['', 0])
        full = cases.spent(now) >= limit['al_dia'] + (extra[1] if extra[0] == cases.data['dia'] else 0)
        if cases.data.get('ia_no_antes', 0) > now:
            return False
        blind = cases.data.get('ciegas', 0) < limit['a_ciegas']         # repetir lo de antes tiene su propio límite
        case = self.next_case(cases, now, lambda c: blind if c.get('a_ciegas') else not full)
        if case and case.get('a_medias'):       # mientras esperaba ha podido arreglarse
            cases = self.review(now)
            case = cases.rows[case['firma']] if cases.rows[case['firma']]['estado'] in OPEN else None
        if case:
            self.investigate(cases, case, now)
        return bool(case)

    def ponder(self):
        """El hilo que investiga."""
        while True:
            try:
                self.think(time.time())
                self.mend(time.time())
            except Exception as exc:        # que falle una vuelta no apaga las demás
                print(f'investigador: {type(exc).__name__}: {str(exc)[-150:]}', file=sys.stderr, flush=True)
            time.sleep(EVERY)
