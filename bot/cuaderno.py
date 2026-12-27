"""El cuaderno de Atalaya: qué investiga, qué ha arreglado y qué ha aprendido, para el panel 08 y el resumen diario.

Todo sale de lo que ya consta en disco (fichas de fallos, historial, casos y memoria): aquí solo se resume.
Cada parte se vuelve a calcular cuando cambia alguno de sus ficheros. Un número de «eliminadas» solo cuenta
lo que un análisis posterior ha demostrado; lo deshecho y lo que ha vuelto se dicen aparte.
"""
import json
import hashlib
import contextlib
import time
from pathlib import Path

import historial

from . import afectados, autonomia, cobertura, fallos, impacto, sincronia, vinculo
from .actividad import OWN, title
from .comun import AGENTS, DEPLOY
from .cuota import Cuota
from .autocorreccion import Correcciones
from .ejecutor import Acciones
from .investigador import CLOSED, SETTLED, Casos, limits
from .mecanico import GAPS
from .memoria import STATES, Memoria

DAY, MONTH = 86400, 30 * 86400
PULSE = 900                             # cada cuánto se apunta cómo va el nodo
OFTEN, REFRESH = 15, 6 * 3600           # como mucho cada tantos segundos; y otra vez aunque nada cambie
LONG = 4000                             # ningún texto suelto de un caso pasa de aquí
PACE = 10_000                           # octetos por segundo: una lista grande que cambia no se reenvía cada 15 s
SHOWN, SHOWN_OPS = 60, 40
REVIEW_AT = (8, 30)
LATE = dict(analisis=30 * 3600, agentes=30 * 3600)
TIMERS = ('analisis-cve.timer', 'analisis-cve-parches.timer', 'analisis-cve-nuevos.timer')
WAITING = {'persona': 'Te necesita', 'espera': 'Esperando', 'agotada': 'Sin solución segura', 'fallo': 'No funcionó', 'hecho': 'En marcha', 'documentado': 'No nos afecta',
           'obsoleta': 'Ha cambiado', 'ilegible': 'Esperando'}
LESSONS = Path(__file__).resolve().parent.parent / 'inventory/lecciones.json'       # lo que hizo falta que arreglara una persona
STOPPED = ('Te necesita', 'Sin solución segura', 'Esperando', 'No funcionó')


def short(text, most):
    return ' '.join(str(text or '').split())[:most]


def line(part, most=200_000):
    """Una línea que Loki acepta: si no cabe, se quitan las últimas filas. Los totales no cambian."""
    rows = list(part.get('filas', ()))
    while rows and len(json.dumps(dict(part, filas=rows), ensure_ascii=False).encode()) > most:
        del rows[-max(1, len(rows) // 10):]
    return dict(part, filas=rows) if 'filas' in part else part


def size(value):
    return len(json.dumps(value, ensure_ascii=False).encode())


def fitted(row, most):
    """Un caso que no cabe ni él solo se acorta y lo dice: desaparecer no es una opción."""
    while size(row) > most:
        lists = [k for k, v in row.items() if isinstance(v, list) and len(v) > 1]
        if lists:
            key = max(lists, key=lambda k: size(row[k]))
            row = dict(row, recortada=True, **{key: row[key][:len(row[key]) // 2]})
        else:
            key = max(row, key=lambda k: size(row[k]))
            row = dict(row, recortada=True, **{key: row[key][:len(row[key]) // 2]})
    return row


def batches(rows, most=afectados.PIECE):
    """Los casos en partes que Loki acepta. Ninguno se queda fuera."""
    out, used = [[]], 0
    for row in rows:
        row = fitted(row, most - 2000)
        long = size(row) + 2
        if out[-1] and used + long > most - 1000:
            out.append([])
            used = 0
        out[-1].append(row)
        used += long
    return out


def clock(at):
    return time.strftime('%d/%m a las %H:%M', time.localtime(at))


def situation(case, act, acting):
    """(estado, qué espera, siguiente paso) en palabras."""
    state = case['estado']
    if state == 'resuelta':
        return 'Resuelta y verificada', '', short(case.get('resultado'), 200)
    if state == 'sin objeto':
        return 'Ya no aplica', '', short(case.get('resultado') or 'La base de Trivy ya no lo da por vulnerable', 200) + '.'
    if state == 'pendiente':
        return 'En cola', 'Su turno', 'Buscar la causa'
    if state == 'investigando':
        return 'Investigando', '', short(f"Ahora mira: {case.get('ultima')}" if case.get('ultima') else 'Primera consulta', 160)
    if state == 'aplazada':
        return 'Esperando a la IA', 'Que la IA responda', f"Reintentar el {clock(case.get('no_antes', 0))}"
    found = case['decision']
    if act and act.get('investigacion') == case.get('fin'):
        name, what = WAITING.get(act['estado'], 'Decidida'), short(act.get('que'), 300)
        if act['estado'] == 'hecho':
            return name, case.get('prueba', ''), what
        if act['estado'] in ('espera', 'agotada'):
            return name, short(found.get('condicion'), 300), 'Volver a investigar cuando cambie'
        return name, 'Tu intervención' if act['estado'] == 'persona' else '', what
    return 'Decidida', '' if acting else 'Solo observa: todavía no actúa', short(found.get('explicacion'), 300)


def answers(found, names):
    """Lo concluido de cada CVE, junto donde es lo mismo: [cve, dictamen, nivel, motivo, dónde, comprobado]."""
    groups = {}
    for row in found.get('aplica') or []:
        checks = '; '.join(f"{c['que']}: hay {c['hallado']}" for c in row['condiciones'] if c['hallado'] is not None)
        place = names(row['ct']) + ('' if row['componente'] in ('Paquetes del CT', 'Programas a mano') else f" / {row['componente']}")
        groups.setdefault((row['cve'], row['dictamen'], row['nivel'], short(row['motivo'], LONG), short(checks, LONG)), []).append(place)
    return [[*key[:4], short(', '.join(places), LONG), key[4]] for key, places in groups.items()]


def evidence(found, names):
    """Lo que sostiene una conclusión: qué se leyó, la frase citada, qué se ha comprobado y qué falta."""
    quotes = {row['fuente']: row['cita'] for row in found.get('aplica') or [] if row.get('cita') and row.get('fuente')}
    read = [[d['quien'], d['url'], d['hora'], bool(d['citada']), short(quotes.get(d['url']), LONG)] for d in found.get('fuentes') or []]
    gap = found.get('falto') or []
    return dict(nivel=found.get('confianza', ''), justifica=short(found.get('justifica'), LONG), cita=short(found.get('cita'), LONG), fuentes=read, leidas=len(read),
                aplica=answers(found, names), confirmar=short(found.get('por_confirmar'), LONG), verificar=short(found.get('verificar'), LONG), volver=short(found.get('volver'), LONG),
                quedan=found.get('quedan', 0), falto=f"{GAPS[gap[0]]}. {short(gap[1], LONG)}" if gap and gap[0] in GAPS else '')


def investigations(cases, actions, now, acting=False, names=str):
    """Todas: las abiertas, primero lo que se está mirando, y después las cerradas. Cómo viajan es cosa de `batches`."""
    out = []
    for name, case in cases.items():
        act = actions.get(name) or {}
        state, waits, after = situation(case, act, acting)
        found = case.get('decision') or {}
        begun, ended = case.get('inicio', 0), case.get('fin', 0)
        out.append(dict(
            id=name, que=short(case['que'], LONG), equipo=short(case['equipo'], LONG), clase=case['clase'], estado=state, espera=waits, siguiente=after,
            desde=case['desde'], inicio=begun, fin=ended if ended >= begun else 0, urgencia=case.get('urgencia', 0), veces=case.get('veces', 0),
            por=short(case.get('datos'), LONG), causa=short(found.get('causa'), LONG),
            decision=short(found.get('explicacion'), LONG), accion=found.get('accion', ''), pruebas=[short(p, LONG) for p in found.get('pruebas', [])],
            vias=[[v['que'], v['estado'], short(v['motivo'], LONG)] for v in case.get('vias') or [] if v['estado'] != 'sin estudiar'],
            antes=[[a.get('fin', 0), a.get('confianza', ''), a.get('accion', ''), short(a.get('causa') or a.get('explicacion'), LONG)] for a in case.get('antes', [])],
            **evidence(found, names), fallos=len(case.get('claves', [])), consultas=case.get('consultas', 0), url=act.get('url', ''),
            historia=[[at, what, short(note, LONG)] for at, what, note in case.get('historia', [])], cerrada=case['estado'] in CLOSED))
    rank = {'Investigando': 0, 'Te necesita': 1, 'En marcha': 2}
    out.sort(key=lambda r: (r['cerrada'], -r['fin'] if r['cerrada'] else rank.get(r['estado'], 3), -r['urgencia']))
    active = [r for r in out if not r['cerrada']]
    return dict(filas=out,
                abiertas=len(active), total=len(out), en_curso=sum(r['estado'] == 'Investigando' for r in out),
                completadas=sum(case['estado'] in SETTLED + CLOSED for case in cases.values()),
                resueltas=sum(case['estado'] == 'resuelta' for case in cases.values()),
                bloqueados=sum(r['estado'] in STOPPED for r in out))


def day(at):
    return time.strftime('%Y-%m-%d', time.localtime(at))


def repairs(operations, books, pending, names, now):
    """Lo que se ha arreglado, contado con el último análisis de cada equipo y no con lo que prometía el cambio."""
    solved = [dict(row, ct=ct) for ct, book in books.items() for row in book.values()
              if row['estado'] in fallos.SOLVED and now - row['verificado'] < MONTH]
    unique = [row for ct in books for row in fallos.once(r for r in solved if r['ct'] == ct)]
    back = [(at, row) for book in books.values() for row in book.values() for at in row.get('reapariciones', []) if now - at < MONTH]
    ops = [op for op in operations if op.get('fin') and isinstance(op.get('ct'), int) and op.get('tipo') and op['tipo'] not in OWN
           and op.get('resultado') not in ('impedida', 'sin cambios') and now - op['fin'] < MONTH]
    undone = [op for op in ops if op.get('resultado') == 'deshecho' or any(step == 'revertida' for step, _ in op['pasos'])]
    days = {day(now - n * DAY): [0, 0, 0] for n in range(29, -1, -1)}
    for column, when in ((0, (r['verificado'] for r in unique)), (1, (at for at, _ in back)), (2, (op['fin'] for op in undone))):
        for at in when:
            if day(at) in days:
                days[day(at)][column] += 1
    known = [row['duracion'] for row in unique if not row.get('desde_antes')]
    left = [row for book in books.values() for row in fallos.once(book.values())]         # la misma unidad que el panel de Seguridad
    states = [row['estado'] for row in left]
    rows = []
    for op in sorted(ops, key=lambda op: -op['fin'])[:SHOWN_OPS]:
        mine = fallos.once(row for row in solved if row.get('operacion') == op['id'])
        reverted, waits = any(step == 'revertida' for step, _ in op['pasos']), pending.get(str(op['ct']), {}).get('op') == op['id']
        changes = [f"{row['paquete']} {'/'.join(row.get('antes', []))} → {'/'.join(row.get('despues', [])) or 'quitado'}" for row in mine]
        rows.append(dict(
            hora=op['fin'], equipo=names(op['ct']), que=title(op['tipo']), quien=op.get('quien', ''), quitados=len(mine),
            criticos=sum(row['prioridad'] == 'critica' for row in mine), dura=op['fin'] - op['inicio'], motivo=short(op.get('motivo'), 160),
            resultado='revertida' if reverted else op.get('resultado', ''), texto=short(op.get('texto'), 240),
            versiones=(list(dict.fromkeys(changes)) or [str(v) for v in op.get('versiones') or []])[:8],
            comprobado='pendiente' if waits else 'no' if op.get('cumple') is False else 'si' if op.get('cumple') or mine else '',
            faltan=op.get('faltan', [])[:6]))
    good = sum(op.get('resultado') == 'hecho' and op not in undone for op in ops)
    return dict(
        filas=rows, dias=[[name, *values] for name, values in days.items()], eliminadas=len(unique),
        criticas=sum(r['prioridad'] == 'critica' for r in unique), altas=sum(r['prioridad'] == 'alta' for r in unique),
        solas=sum(r.get('quien') in ('noche', 'programada') for r in unique), reaparecidas=len(back), revertidas=len(undone),
        bien=good, mal=len(ops) - good, tiempo=round(sum(known) / len(known)) if known else 0,
        verificar=len(pending) + states.count('por_verificar'), sin_analizar=states.count('sin_analizar'), mitigadas=states.count('mitigado'),
        sin_correccion=sum(row['estado'] == 'sin_correccion' and row['prioridad'] in ('critica', 'alta') for row in left),
        vueltas=[dict(hora=at, que=f"{row['cve']} en {row['componente']}", paquete=row['paquete'])
                 for at, row in sorted(back, key=lambda pair: -pair[0])[:10]])


def own_repairs(rows, now):
    """Lo que Atalaya se ha corregido a sí misma, con la forma de las demás filas. No quita fallos de ningún equipo."""
    results = dict(puesta='hecho', revertida='deshecho', descartada='descartada')
    return [dict(hora=row['fin'], equipo='Atalaya', que='Autocorrección', quien='atalaya', quitados=0, criticos=0, dura=row['fin'] - row['hora'],
                 motivo=short(row['causa'], 160), resultado=results[row['estado']], texto=short(row.get('motivo') or row.get('explicacion'), 240),
                 versiones=[], comprobado='', faltan=[])
            for row in rows.values() if row['estado'] in results and row.get('fin') and now - row['fin'] < MONTH]


def missing(cases):
    """Lo que ha faltado para resolver, contado, y las fuentes que la IA propone añadir, juntas las repetidas."""
    gaps, sites = {}, {}
    for case in cases.values():
        gap = (case.get('decision') or {}).get('falto') or []
        if gap and case['estado'] not in CLOSED:
            gaps.setdefault(GAPS.get(gap[0], gap[0]), []).append(short(case['que'], 120))
        for row in case.get('faltan', []):
            mine = sites.setdefault(row['sitio'], dict({k: short(v, 300) for k, v in row.items()}, casos=[]))
            mine['casos'].append(short(case['que'], 120))
    return dict(huecos=[[name, len(where), where[:3]] for name, where in sorted(gaps.items(), key=lambda pair: -len(pair[1]))],
                propuestas=sorted(sites.values(), key=lambda row: -len(row['casos']))[:20])


def learning(entries, cases):
    rows = [dict(estado=STATES[e['estado']], problema=short(e['problema'], 200), causa=short(e['causa'], 400), confianza=e['confianza'],
                 accion=e['accion'], objetivo=short(e['objetivo'], 100), solucion=short(e['solucion'], 400), fuentes=e.get('fuentes', [])[:4], resultado=short(e['resultado'], 240),
                 hora=e['hora'], verificada=e['verificada'], usos=e['usos'], intentos=len(e['intentos']),
                 vale=[short(f'{name}: {value}', 90) for name, value in list(e['condiciones'].items())[:5]])
            for e in sorted(entries.values(), key=lambda e: (e['estado'] != 'verificada', -e['hora']))]
    # La que se está volviendo a mirar tuvo antes una respuesta.
    again = [c for c in cases.values() if c['estado'] not in CLOSED and c['estado'] not in SETTLED and c.get('decision')]
    unsolved = [c for c in cases.values() if c['estado'] == 'estancada' or c['estado'] == 'decidida' and c['decision']['accion'] == 'esperar']
    return dict(filas=rows[:SHOWN], total=len(rows), verificadas=sum(e['estado'] == 'verificada' for e in entries.values()),
                reutilizadas=sum(e['estado'] == 'verificada' and e['usos'] > 0 for e in entries.values()),
                recurrentes=sum(c.get('veces', 0) > 1 for c in cases.values()), sin_solucion=len(unsolved),
                invalidadas=sum(e['estado'] == 'invalidada' for e in entries.values()), revisar=len(again),
                **missing(cases), hipotesis=sum(e['estado'] == 'hipotesis' for e in entries.values()))


def lessons():
    return json.loads(LESSONS.read_text(encoding='utf-8'))      # va con el programa: si falta, que se note


class Cuaderno:
    sheets, marks, worked, weighed = {}, {}, 0, 0
    sent_cases, good_index, cases_after = None, None, 0        # las partes ya mandadas, el último índice que entró y hasta cuándo no reenviar

    # --- para el panel ------------------------------------------------------------------
    def books(self):
        return {ct: fallos.records(ct) for ct, _ in self.machines()}

    def notebook(self, now):
        """Las partes que han cambiado, listas para mandar. Calcular las fichas cuesta: solo si cambian."""
        if now - self.worked < OFTEN:
            return {}
        self.worked, home, fresh = now, historial.folder(), {}
        stamp = lambda *names: [(name, (home / name).stat().st_mtime_ns) for name in names if (home / name).exists()]
        cases, seen = ('investigaciones.json', 'acciones.json'), sorted(f.name for f in (home / 'analisis').glob('*-fichas.json')) \
            if (home / 'analisis').is_dir() else []
        asking = sum('at' not in offer for offer in list(self.state.get('offers', {}).values()))
        for name, mark in (('investigaciones', stamp(*cases, 'cobertura.json', 'cuota.json', 'memoria.json')), ('aprendizaje', stamp('memoria.json', cases[0])),
                           ('reparacion', [day(now), json.dumps(self.state.get('divergencias', {}), sort_keys=True), *stamp('historial.jsonl', 'cola.json', 'autocorreccion.json', 'impacto.json', *(f'analisis/{f}' for f in seen))]),
                           ('aplicables', [stamp(*(f'analisis/{f}' for f in seen)), sorted(self.exploited())]),
                           ('hoy', None)):
            mark = [mark, int(now // REFRESH)]
            if name == 'hoy':
                mark = [asking, stamp('revision.json', 'guardian.json'), mark, [self.marks.get(n) for n in ('investigaciones', 'reparacion', 'aplicables')]]
            if self.marks.get(name) != mark and not (name == 'investigaciones' and now < self.cases_after):
                self.sheets = {**self.sheets, name: getattr(self, 'write_' + name)(now)}
                self.marks = {**self.marks, name: mark}
                fresh[name] = self.sheets[name]
        return fresh

    def write_investigaciones(self, now):
        mode = limits()
        rows = Casos().rows
        return dict(investigations(rows, Acciones().rows, now, mode['actua'], self.machine), 
                    **autonomia.measure(rows, self.told_operations(), lessons(), Memoria().entries, Acciones().rows, now),
                    activa=bool(mode['activa']), actua=bool(mode['actua']), cobertura=cobertura.Libro().data.get('cifras') or {}, cuota=Cuota().told(now))

    def write_aprendizaje(self, now):
        return dict(learning(Memoria().entries, Casos().rows), lecciones=lessons())

    def write_aplicables(self, now):
        projects = {}
        for name, spec in DEPLOY.items():
            projects.setdefault(spec['ct'], []).append(name)
        return afectados.sheet(self.books(), self.machine, {ct: ', '.join(names) for ct, names in projects.items()}, set(self.exploited()))

    def write_reparacion(self, now):
        found, own = repairs(self.told_operations(), self.books(), sincronia.Cola().pending(), self.machine, now), own_repairs(Correcciones().rows, now)
        return dict(found, filas=sorted(found['filas'] + own, key=lambda row: -row['hora'])[:SHOWN_OPS], impacto=self.footprint(now), distintos=self.ahead_rows())

    def footprint(self, now):
        """Lo que pesa Atalaya en el nodo: lo medido, lo que ha durado y cómo está la IA."""
        average = lambda rows: round(sum(rows) / len(rows)) if rows else 0
        trials = [op for op in self.told_operations() if op.get('tipo') == 'prueba' and now - op['inicio'] < MONTH]
        cases, seen = Casos(), impacto.told(now)
        names = lambda cts: ', '.join(self.machine(ct) for ct in cts)
        return dict(seen, version=vinculo.version(), clones=sum('fin' not in op and any(step == 'clon' for step, _ in op['pasos']) for op in trials),
                    ensayos=len(trials), ensayo=average([op['fin'] - op['inicio'] for op in trials if 'fin' in op]),
                    investigacion=average([c['fin'] - c['inicio'] for c in cases.rows.values() if 0 < c.get('inicio', 0) < c.get('fin', 0) and now - c['fin'] < MONTH]),
                    ia=dict(Cuota().told(now), no_antes=max(0, cases.data.get('ia_no_antes', 0)) if cases.data.get('ia_no_antes', 0) > now else 0),
                    incidentes=[dict(row, equipo=self.machine(row['ct']), vecinos=names(row['vecinos'])) for row in seen['incidentes']],
                    peor=[self.machine(seen['ahora']['peor'][0]), *seen['ahora']['peor'][1:]] if (seen['ahora'] or {}).get('peor') else [])

    def write_hoy(self, now):
        cases, fixed = self.sheets['investigaciones'], self.sheets['reparacion']
        review = fallos.load(historial.folder() / 'revision.json') or {}
        return dict(
            activas=cases['en_curso'], abiertas=cases['abiertas'], completadas=cases['completadas'], resueltos=cases['resueltas'],
            eliminadas=fixed['eliminadas'], verificar=fixed['verificar'], bloqueados=cases['bloqueados'],
            aprobacion=sum('at' not in offer for offer in list(self.state.get('offers', {}).values())), reversiones=fixed['revertidas'],
            sola=cases['sola'], contrastadas=cases['contrastadas'], no_afectan=cases['no_afectan'], aplicables=self.sheets['aplicables']['totales'],
            dias=fixed['dias'][-14:], guardian=(fallos.load(historial.folder() / 'guardian.json') or {}).get('estado', ''),
            revision=review.get('hora', 0), repaso=review, investiga=limits()['activa'], actua=limits()['actua'])

    def publish_notebook(self, now):
        if now - self.weighed >= PULSE:
            self.weighed = now
            impacto.measured(now)
        failed = None
        for name, part in self.notebook(now).items():
            try:
                if name == 'investigaciones':
                    self.publish_cases(part, now)
                else:
                    self.publish_sheet(name, afectados.pieces(part) if name == 'aplicables' else [line(part)], now)
            except RuntimeError as exc:         # que una parte no entre no deja sin mandar las demás
                failed = exc
        if failed:
            raise failed

    def publish_sheet(self, name, lines, now):
        self.push([dict(one, tipo=name, hora=int(now)) for one in lines], int(now * 10 ** 9), job='infra_atalaya', tipo=name)

    def publish_cases(self, part, now):
        """Primero las partes y después el índice que las anuncia: el panel nunca ve un envío a medias como bueno."""
        rows = part['filas']
        mark = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()[:16]
        try:
            if not self.sent_cases or self.sent_cases['mark'] != mark or now - self.sent_cases['at'] >= REFRESH:
                pieces, lote = batches(rows), f'{int(now)}-{mark}'
                lines = [dict(lote=lote, trozo=n, trozos=len(pieces), filas=piece) for n, piece in enumerate(pieces)]
                for start in range(0, len(lines), 8):       # de poco en poco: Loki limita lo que entra de golpe
                    self.publish_sheet('investigaciones_filas', lines[start:start + 8], now + start / 10 ** 6)
                self.sent_cases = dict(mark=mark, at=int(now), lote=lote, trozos=len(pieces))
                self.cases_after = now + size(rows) / PACE
            index = dict({k: v for k, v in part.items() if k != 'filas'}, lote=self.sent_cases['lote'], trozos=self.sent_cases['trozos'], enviado=self.sent_cases['at'])
            self.publish_sheet('investigaciones', [index], now)
            self.good_index = dict(index, hora=int(now))
        except RuntimeError:
            self.marks = {k: v for k, v in self.marks.items() if k != 'investigaciones'}        # se reintenta
            if self.good_index:                       # se dice, sin cambiar lo que se enseña
                with contextlib.suppress(RuntimeError):
                    self.push([dict(self.good_index, tipo='investigaciones', fallo=int(now))], int(now * 10 ** 9), job='infra_atalaya', tipo='investigaciones')
            raise

    # --- la revisión de cada mañana -----------------------------------------------------
    def missed_tasks(self, now):
        """Lo que debía haberse ejecutado y no consta: nadie lo echa en falta si no se mira."""
        found = {}
        listed = json.loads(self.node.host('systemctl', 'list-timers', '--all', '-o', 'json', *TIMERS) or '[]')
        for row in listed:
            last, every = (row.get('last') or 0) / 1e6, 2 * 3600 + 600 if 'nuevos' in row['unit'] else LATE['analisis']
            if last and now - last > every:
                found[row['unit']] = f"{row['unit'].removesuffix('.timer')} no se ejecuta desde el {clock(last)}"
        for ct, seen in sincronia.Cola().machines().items():
            if seen.get('analisis') and now - seen['analisis'] > LATE['analisis'] and int(ct) in dict(self.machines()):
                found['analisis ' + ct] = f"{self.machine(int(ct))} no se analiza desde el {clock(seen['analisis'])}"
        checked = self.state.get('reviewed', 0)
        if checked and now - checked > LATE['agentes'] and AGENTS in dict(self.machines()).values():
            found['agentes'] = f'El agente de dependencias no repasa desde el {clock(checked)}'
        for name, text in found.items():
            yield dict(firma=f'tarea|{name}', clase='atalaya', cts=[], equipo='el nodo', que=f'Tarea sin ejecutar: {name}', datos=text, hechos={},
                       tarea=name, urgencia=45, desde=int(now))

    def review_day(self, cases, now):
        """A las 08:30: qué se hizo, qué falló y qué sigue pendiente, con su porqué. Devuelve si tocaba."""
        path, here = historial.folder() / 'revision.json', time.localtime(now)
        before = fallos.load(path) or {}
        if (here.tm_hour, here.tm_min) < REVIEW_AT or before.get('hora') and day(before['hora']) == day(now):
            return False
        since = max(before.get('hora', 0), now - 2 * DAY)
        ops = [op for op in self.told_operations() if op.get('fin', 0) > since and op.get('tipo')
               and op.get('resultado') not in ('impedida', 'sin cambios')]
        bad = [op for op in ops if op.get('resultado') not in ('hecho', 'probado')]
        solved = [r for book in self.books().values() for r in fallos.once(r for r in book.values() if r['estado'] in fallos.SOLVED and r['verificado'] > since)]
        actions, pending = Acciones().rows, []
        for name, case in cases.rows.items():
            if case['estado'] in SETTLED:
                state, waits, after = situation(case, actions.get(name), limits()['actua'])
                pending.append(dict(que=short(case['que'], 160), equipo=short(case['equipo'], 80), estado=state, motivo=short(case['decision']['causa'] or case['decision']['explicacion'], 260),
                                    estudiadas=sum(v['estado'] in ('sirve', 'no sirve') for v in case.get('vias') or []), cambio=waits or after))
        found = dict(hora=int(now), cambios=len(ops) - len(bad), fallidos=len(bad), eliminadas=len(solved),
                     investigadas=sum(c.get('fin', 0) > since for c in cases.rows.values()),
                     resueltas=sum(c['estado'] == 'resuelta' and c['fin'] > since for c in cases.rows.values()),
                     sin_ejecutar=[c['datos'] for c in cases.rows.values() if c.get('tarea') and c['estado'] not in CLOSED][:6],
                     pendientes=pending[:20], total=len(pending))
        historial.write_atomic(path, json.dumps(found, ensure_ascii=False))
        cases.data['repaso'] = [day(now), limits()['repaso']]            # unas pocas más, aunque hoy ya se haya llegado al límite
        cases.save()
        return True
