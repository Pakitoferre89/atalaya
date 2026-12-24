"""Que todo se mire, no solo lo grave, y cuánto falta.

Antes de gastar una pregunta de la IA se lee lo que publica quien mantiene cada paquete. Solo se cierra algo sin ella
si se cumple lo de siempre: la cita está en su página y la condición se ha comprobado en ese equipo. Lo demás
se junta por paquete y espera su turno, también lo de menor gravedad. Las cifras salen de las mismas fichas que las
de Seguridad: ningún fallo desaparece de los totales por estar demostrado que no nos afecta.
"""
import json
import re
import time

import historial

from . import afectados, aplicabilidad, fallos, fuentes
from .aplicabilidad import proven
from .comun import DEPLOY, WEBS
from .consultas import Consultas
from .lector import Fallo

DAY = 86400
SERIOUS = ('critica', 'alta')
QUEUED = 4                                  # casos menores esperando a la vez: el resto entra según acaban
PAGES, SECONDS = 40, 60                     # lo que se lee en cada vuelta, como mucho
KNOWN, ABSENT, SILENT = 30 * DAY, DAY, 3600       # cuánto vale lo leído, lo que no existe y lo que no contesta
RENEW = 5 * DAY                             # antes de que caduque la etiqueta
WEEK = 7
SPEAKS = {'Debian': 'debian', 'Ubuntu': 'ubuntu', 'Alpine': 'alpine', 'Oracle Linux': 'oracle', 'Red Hat': 'redhat', 'OSV': 'osv'}
SOURCE = {kind: next((SPEAKS[name] for name in names if name in SPEAKS), '') for kind, names in fuentes.OWNER.items()}
SUITES = {'12': 'bookworm', '13': 'trixie'}
# Los ficheros de cabecera del núcleo: el fallo está en el núcleo que se ejecuta, y ese es el del nodo.
HEADERS = 'linux-libc-dev'
HEADERS_PAGE = 'https://packages.debian.org/{suite}/' + HEADERS
HEADERS_QUOTE = 'This package provides userspaces headers from the Linux kernel'
KERNEL = re.compile(r'linux(-\d+\.\d+)?')
NEEDS = {'documentado': 'Está documentado, pero falta comprobarlo en el equipo', 'probable': 'Solo lo dice una fuente que no manda sobre ese paquete',
         'contradictorio': 'Las pruebas se contradicen', 'indeterminado': 'Las fuentes no dan datos para decidirlo', 'verificado': 'Falta alguno de sus paquetes'}


def today(at):
    return time.strftime('%Y-%m-%d', time.localtime(at))


def by_rules(row):
    """Demostrado que no nos afecta sin preguntar a la IA: no hay nada que investigar mientras siga valiendo."""
    label = row.get('aplica')
    return bool(label) and label.get('por') == 'reglas' and proven(label) == 'no afecta'


class Libro:
    """Un fichero de la carpeta de datos."""

    def __init__(self, name='cobertura'):
        self.path = historial.folder() / f'{name}.json'
        self.data = fallos.load(self.path) or {}

    def save(self):
        historial.write_atomic(self.path, json.dumps(self.data, ensure_ascii=False))


def note_of(summary):
    """Lo que explica quien lo mantiene, sin la tabla de versiones."""
    found = re.search(r'\nNot(?:es|as):?\n(.+)', summary, re.S)
    return ' '.join(found[1].split())[:300].strip(' —') if found else ''


class Cobertura:
    pending_pages = True

    def open_rows(self):
        for ct, name in self.machines():
            for key, row in fallos.records(ct).items():
                if row['estado'] not in fallos.CLOSED:
                    yield ct, name, key, row

    def origins(self, ct):
        """(componente, paquete) -> paquete de origen."""
        return {(part, package['Name']): package.get('SrcName') or package['Name'] for part, raw in fallos.load_inventory(ct).items()
                for result in raw.get('Results') or [] for package in result.get('Packages') or []}

    # --- primera pasada, sin IA -----------------------------------------------------------
    def first_pass(self, now):
        """Lee unas cuantas fichas oficiales y cierra lo que se demuestra con reglas."""
        book, menu = Libro('evidencias'), Consultas(self)
        read, quiet = book.data.setdefault('leidas', {}), book.data.setdefault('callan', {})
        wanted, rows = {}, list(self.open_rows())
        for _, _, _, row in rows:
            source = SOURCE.get(row['tipo'])
            if source and fuentes.CVE.fullmatch(row['cve']):
                ident, seen = f"{source}|{row['cve']}", read.get(f"{source}|{row['cve']}")
                if not seen or now - seen[0] > (KNOWN if seen[1] is not None else ABSENT):
                    rank = (row['paquete'] != HEADERS, fallos.ORDER.get(row['prioridad'], 4))
                    wanted[ident] = min(wanted.get(ident, rank), rank)
        began, done = time.monotonic(), 0
        for ident in sorted(wanted, key=wanted.get):
            source, cve = ident.split('|')
            if done >= PAGES or time.monotonic() - began > SECONDS:
                break
            if quiet.get(source, 0) > now:
                continue
            _, url, accept, parse = fuentes.CATALOG[source]
            done += 1
            try:
                summary, states, _ = parse(menu.sources.fetch(url.format(id=cve), accept=accept)['texto'])
                read[ident] = [int(now), sorted({s['paquete'] for s in states if s.get('paquete')}), note_of(summary)]
            except Fallo as exc:
                if exc.falta:
                    read[ident] = [int(now), None, '']
                else:
                    quiet[source] = int(now + SILENT)
            except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                read[ident] = [int(now), None, '']
        if done:
            alive = {f"{SOURCE.get(row['tipo'])}|{row['cve']}" for _, _, _, row in rows}
            book.data['leidas'] = {ident: seen for ident, seen in read.items() if ident in alive}
            book.save()
        self.pending_pages = len(wanted) > done
        self.close_headers(rows, book.data['leidas'], menu, now)

    def close_headers(self, rows, read, menu, now):
        """Las cabeceras del núcleo no ejecutan nada. Se exige que lo diga Debian, que el fallo sea solo del núcleo
        y que en ese equipo el paquete no traiga nada que se pueda ejecutar."""
        said, labels, attacked = {}, {}, set(self.exploited())
        for ct, _, key, row in rows:
            old = row.get('aplica')
            if row['paquete'] != HEADERS or row['tipo'] != 'debian' or old and (proven(old) if old.get('por') != 'reglas' else now - old['hora'] < RENEW):
                continue
            sources = (read.get(f"debian|{row['cve']}") or [0, None])[1]
            if not sources or not all(KERNEL.fullmatch(name) for name in sources):
                continue
            site = dict(ct=ct, componente=row['componente'], tipo='debian')
            suite = SUITES.get(menu.checks.system(site).partition(' ')[2].split('.')[0])
            if suite and suite not in said:
                said[suite] = None
                try:
                    ident = menu.sources.docs_of(HEADERS_PAGE.format(suite=suite))
                    said[suite] = menu.sources.docs[ident] if menu.sources.says(ident, HEADERS_QUOTE) else None
                except Fallo:
                    pass
            doc = said.get(suite)
            if not doc or menu.checks.observe(site, 'codigo', HEADERS) != 'no':
                continue
            labels.setdefault(ct, {})[key] = dict(
                dictamen='no afecta', nivel='verificado', por='reglas', cita=HEADERS_QUOTE, fuente=doc['url'], quien=doc['quien'], huella=aplicabilidad.digest(doc), consultado=doc['hora'],
                porque='El fallo es del núcleo de Linux y este paquete solo trae sus ficheros de cabecera.', hora=int(now), kev=row['cve'] in attacked,
                motivo=f'{HEADERS} solo trae ficheros de cabecera: lo dice Debian y en el equipo no hay nada en él que se pueda ejecutar. El núcleo que se usa es el del nodo.',
                condiciones=[dict(que=f'codigo:{HEADERS}=si', hallado='no', cumple=False)])
        for ct, mine in labels.items():
            with self.lock():
                fallos.labelled(ct, mine, now)

    # --- lo de menor gravedad ---------------------------------------------------------------
    def minor_flaws(self, now):
        """Un caso por paquete de origen y distribución, esté en los equipos que esté. Entran de pocos en pocos."""
        from .investigador import CLOSED, NIGHTS, Casos
        attacked, groups, sources = set(self.exploited()), {}, {}
        dated = {str(self.offer_ct(o)) for o in list(self.state.get('offers', {}).values()) if 'at' in o}
        public = {DEPLOY[name]['ct'] for name in WEBS.values() if name in DEPLOY}
        for ct, name, key, row in self.open_rows():
            if row['cve'] in attacked or row['prioridad'] in SERIOUS or by_rules(row):
                continue
            own, fixed = row['componente'] == 'Paquetes del CT', row['corregida'] != '—'
            if fixed and (str(ct) in dated or own and now - row['desde'] < NIGHTS):
                continue
            if ct not in sources:
                sources[ct] = self.origins(ct)
            origin = sources[ct].get((row['componente'], row['paquete']), row['paquete'])
            group = groups.setdefault(f"cve|menor|{row['tipo']}|{origin}", dict(rows=[], cts={}, keys=[], origin=origin, system=row['sistema'], own=True, exposed=0))
            group['rows'].append(row)
            group['cts'][ct] = name
            group['keys'].append([ct, key])
            group['own'] &= own
            # Solo cuenta lo comprobado: si no se sabe, no se supone nada.
            group['exposed'] |= ct in public or any(c['cumple'] and c['que'].startswith(('escucha:', 'en_uso:')) and c['hallado'] in ('red', 'si')
                                                    for c in (row.get('aplica') or {}).get('condiciones', ()))
        cases, read = Casos().rows, Libro('evidencias').data.get('leidas', {})
        known = {name for name, case in cases.items() if case['estado'] not in CLOSED}
        room = QUEUED - sum(bool(case.get('menor')) and case['estado'] in ('pendiente', 'aplazada', 'investigando') for case in cases.values())
        fresh = sorted(groups.keys() - known, key=lambda name: (min(r['desde'] for r in groups[name]['rows']) // DAY, -groups[name]['exposed'], name))[:max(0, room)]
        for name in [*(groups.keys() & known), *fresh]:
            group = groups[name]
            rows = fallos.once(group['rows'])
            count = {level: sum(r['prioridad'] == level for r in rows) for level in ('media', 'baja', 'desconocida')}
            fixed = any(r['corregida'] != '—' for r in rows)
            packages = sorted({f"{r['paquete']} {'/'.join(r['versiones'])}" + (f" (corregido en {r['corregida']})" if r['corregida'] != '—' else '') for r in rows})
            notes = {cve: read[f'{SOURCE.get(tipo)}|{cve}'][2] for cve, tipo in sorted({(r['cve'], r['tipo']) for r in rows}) if (read.get(f'{SOURCE.get(tipo)}|{cve}') or [0, 0, ''])[2]}
            yield dict(firma=name, clase='cve', menor=True, origen=group['origin'], expuesto=int(group['exposed']), cts=sorted(group['cts']), claves=group['keys'],
                       equipo=', '.join(f'{ct} ({where})' for ct, where in sorted(group['cts'].items())),
                       que=f"{len(rows)} {'fallo' if len(rows) == 1 else 'fallos'} de menor gravedad de {group['origin']} en {len(group['cts'])} equipo{'s' * (len(group['cts']) > 1)}",
                       datos=f"Paquete de origen: {group['origin']}. Gravedades: {', '.join(f'{n} {level}' for level, n in count.items() if n)}. "
                             f"{'Hay corrección publicada para alguno.' if fixed else 'Sin corrección publicada por su distribución.'}\nPaquetes: {'; '.join(packages[:12])}\n"
                             f"CVE: {', '.join(sorted({r['cve'] for r in rows})[:25])}"
                             + ('\nLo que anota quien lo mantiene (para citarlo, ábrelo con «fuentes»): ' + ' · '.join(f'{cve}: {text}' for cve, text in list(notes.items())[:10]) if notes else ''),
                       hechos=dict(imagen=not group['own'], propia=False, repo=False, sistema=group['system'], corregida=fixed),
                       urgencia=4 * fixed + 3 * bool(count['media']) + min(len(group['cts']), 8) // 2, desde=min(r['desde'] for r in rows))

    # --- cuánto se ha mirado --------------------------------------------------------------------
    def coverage(self, now):
        """Las cifras, en hallazgos (un CVE en un componente de un equipo) y en CVE únicas: [hallazgos, únicas]."""
        kinds = {name: [] for name in ('total', 'reglas', 'ia', 'sin_determinar', 'sin_investigar')}
        lacks, levels, groups, fresh, looked, start = {}, {}, {}, 0, 0, today(now)
        for ct, _ in self.machines():
            book, sources = fallos.records(ct), self.origins(ct)
            begun = {}
            for row in book.values():
                if row['estado'] not in fallos.CLOSED:
                    place = (row['componente'], row['cve'])
                    begun[place] = min(begun.get(place, row['desde']), row['desde'])
                    name = (row['tipo'], sources.get((row['componente'], row['paquete']), row['paquete']))
                    groups[name] = groups.get(name, True) and bool(row.get('aplica'))
            for row in afectados.census(book):
                label, since = row['prueba'], begun[row['componente'], row['cve']]
                fresh += today(since) == start
                looked += bool(label) and today(label['hora']) == start
                kinds['total'].append(row['cve'])
                if row['estado'] != afectados.OPEN:
                    kinds['reglas' if label.get('por') == 'reglas' else 'ia'].append(row['cve'])
                elif label:
                    kinds['sin_determinar'].append(row['cve'])
                    why = NEEDS['contradictorio' if row['contradice'] else label['nivel']]
                    lacks[why] = lacks.get(why, 0) + 1
                else:
                    kinds['sin_investigar'].append(row['cve'])
                    count, oldest = levels.get(row['prioridad'], (0, since))
                    levels[row['prioridad']] = (count + 1, min(oldest, since))
        out = {name: [len(cves), len(set(cves))] for name, cves in kinds.items()}
        book, left = Libro(), out['sin_investigar'][0]
        days = book.data.setdefault('dias', {})
        before = max((name for name in days if name < start), default='')
        entered = max(fresh, left - days[before][0]) if before else 0
        days[start] = [left, entered, max(0, days[before][0] + entered - left) if before else 0, looked]
        book.data['dias'] = days = dict(sorted(days.items())[-60:])
        out.update(hora=int(now), falta=[[why, n] for why, n in sorted(lacks.items(), key=lambda pair: -pair[1])],
                   gravedades=[[level, *levels[level]] for level in afectados.LEVELS if level in levels],
                   grupos=[len(groups), sum(groups.values()), len(groups) - sum(groups.values())],
                   dias=[[name, *row] for name, row in list(days.items())[-14:]], **forecast(days, now))
        book.data['cifras'] = out
        book.save()
        return out


def forecast(days, now):
    """Cuándo acabaría la primera pasada. Sin una semana de datos o si la cola no baja, se dice por qué no se sabe."""
    last = [row for name, row in days.items() if name > today(now - WEEK * DAY)]
    speed, left = round(sum(row[3] for row in last) / len(last), 1), days[today(now)][0]
    old = [name for name in days if name <= today(now - WEEK * DAY)]
    if not left:
        return dict(velocidad=speed, fin=0, sin_fecha='No queda nada sin investigar.')
    if not old:
        return dict(velocidad=speed, fin=0, sin_fecha='Hacen falta 7 días de datos para calcular cuándo acaba la primera pasada.')
    drop = (days[max(old)][0] - left) / WEEK
    if drop <= 0:
        return dict(velocidad=speed, fin=0, sin_fecha='La cola no baja: entran tantos como se investigan, así que no hay fecha.')
    return dict(velocidad=speed, fin=int(now + left / drop * DAY), sin_fecha='')


def told(count):
    """Lo mismo, en dos frases para Telegram."""
    if not count:
        return ''
    n = lambda value: f'{value:,}'.replace(',', '.')
    total, waiting = count['total'], count['sin_investigar']
    return (f"🔎 Investigados a las {time.strftime('%H:%M', time.localtime(count['hora']))}: {n(total[0] - waiting[0])} de {n(total[0])} hallazgos ({n(total[1])} CVE únicas). Determinados por reglas {n(count['reglas'][0])} y por la IA {n(count['ia'][0])}. "
            + (f"Primera pasada: hacia el {time.strftime('%d/%m', time.localtime(count['fin']))}." if count['fin'] else count['sin_fecha']))
