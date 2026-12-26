"""La ficha de cada fallo de seguridad: dónde está, desde cuándo y si está arreglado de verdad.

De cada análisis se guarda todo lo que da Trivy, antes de agrupar ni recortar nada, en
/var/lib/atalaya/analisis. Las decisiones salen de aquí; lo que se manda a Grafana es un resumen.

Un fallo es el mismo mientras esté en el mismo equipo, componente, paquete y CVE. La versión y la
imagen son datos suyos: cambiarlas no lo hace desaparecer. Solo está resuelto cuando un análisis que
cubre ese componente deja de encontrarlo y se sabe que no es porque Trivy haya cambiado su base.
"""
import contextlib
import gzip
import json
import os
import re
import threading
import time

import historial

SEVERITY = {'CRITICAL': 'critica', 'HIGH': 'alta', 'MEDIUM': 'media', 'LOW': 'baja'}
ORDER = {'critica': 0, 'alta': 1, 'media': 2, 'baja': 3}
STATES = {
    'corregido': 'Corregida y verificada', 'eliminado': 'Componente eliminado y verificado',
    'mitigado': 'Mitigada', 'pendiente': 'Pendiente', 'sin_correccion': 'Sin corrección disponible',
    'por_verificar': 'Pendiente de verificación', 'reaparecido': 'Reaparecida',
    'sin_analizar': 'Componente sin analizar',
    'retirado': 'Retirada de la base de datos'}         # no es mérito de nadie: no cuenta como resuelta
SOLVED = ('corregido', 'eliminado')
CLOSED = SOLVED + ('retirado',)
OLD = 3 * 86400             # un análisis con más días no vale para decir que algo está limpio
CONFIRM = 12 * 3600         # un contenedor que falta puede estar recreándose
FORGET = 400 * 86400
STORY = 20
RECREATED = re.compile(r'^[0-9a-f]{12}_(?=.)')       # Docker Compose antepone esto mientras recrea uno


class Old(RuntimeError):
    """Hay análisis, pero es demasiado viejo para decidir con él."""


def path(ct, what=''):
    return historial.folder() / 'analisis' / f'{ct}{what}.json'


def component(target):
    return RECREATED.sub('', str(target))


def load(where):
    """El contenido, o None si no está o está dañado. Nunca «vacío»."""
    try:
        found = json.loads(where.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def read(ct):
    """El último análisis completo del equipo, o None si no hay ninguno que valga."""
    found = load(path(ct))
    return found if found and isinstance(found.get('fallos'), list) else None


_held = threading.local()


@contextlib.contextmanager
def reading():
    """Mientras dura, este hilo lee cada fichero de fichas una sola vez. Solo para mirar: quien escriba, fuera."""
    before = getattr(_held, 'books', None)
    _held.books = {} if before is None else before
    try:
        yield
    finally:
        _held.books = before


def records(ct):
    books = getattr(_held, 'books', None)
    if books is not None and ct in books:
        return books[ct]
    found = (load(path(ct, '-fichas')) or {}).get('fichas', {})
    if books is not None:
        books[ct] = found
    return found


def key(row):
    return f"{row['componente']}|{row['paquete']}|{row['cve']}"


def full_version(package):
    version = package.get('Version', '—')
    if package.get('Release'):
        version = f"{version}-{package['Release']}"
    return f"{package['Epoch']}:{version}" if package.get('Epoch') else version


class Analisis:
    """Lo que se va encontrando en un equipo. Nada se escribe hasta tenerlo todo."""

    def __init__(self, ct, at, scanner=None):
        self.ct, self.at = ct, at
        self.scanner = scanner or {}
        self.coverage, self.flaws, self.raw = {}, [], {}

    def add(self, target, image, data):
        """El resultado de Trivy de un componente, entero."""
        name, kinds = component(target), {}
        for result in data.get('Results') or []:
            kind = result.get('Type') or result.get('Class') or '—'
            if result.get('Packages'):
                kinds[kind] = kinds.get(kind, 0) + len(result['Packages'])
            for flaw in result.get('Vulnerabilities') or []:
                self.flaws.append(dict(
                    componente=name, fuente=f'Trivy / {target}', paquete=flaw['PkgName'],
                    version=flaw.get('InstalledVersion', '—'), corregida=flaw.get('FixedVersion') or '—',
                    cve=flaw['VulnerabilityID'], prioridad=SEVERITY.get(flaw.get('Severity'), 'desconocida'),
                    tipo=kind, sistema=result.get('Class') == 'os-pkgs', ruta=flaw.get('PkgPath') or '',
                    situacion=flaw.get('Status') or '', titulo=(flaw.get('Title') or '')[:160]))
        system = (data.get('Metadata') or {}).get('OS') or {}
        self.coverage[name] = dict(estado='analizado', imagen=image, paquetes=sum(kinds.values()), tipos=kinds,
                                   sistema=f"{system.get('Family', '')} {system.get('Name', '')}".strip())
        self.raw[name] = dict(data, Results=[{k: v for k, v in result.items() if k != 'Vulnerabilities'}
                                             for result in data.get('Results') or []])

    def missing(self, target, why, stopped=False):
        """Algo que está en el equipo y no se ha podido analizar, o que está parado."""
        self.coverage.setdefault(component(target), dict(estado='sin analizar', motivo=str(why)[:200],
                                                         **({'parado': True} if stopped else {})))

    def packages(self, name):
        """paquete -> versiones que hay ahora en ese componente."""
        found = {}
        for result in self.raw.get(name, {}).get('Results') or []:
            for package in result.get('Packages') or []:
                found.setdefault(package['Name'], set()).add(full_version(package))
        return found

    def blind(self, name, system):
        """¿Por qué no se puede decir nada de ese componente? Vacío si está bien cubierto."""
        seen = self.coverage.get(name)
        if not seen:
            return 'ya no aparece en el equipo'
        if seen['estado'] != 'analizado':
            return seen.get('motivo') or 'no se ha podido analizar'
        if not seen['paquetes']:
            return 'Trivy no ha encontrado ningún paquete'
        if system and not any(result.get('Class') == 'os-pkgs' and result.get('Packages')
                              for result in self.raw[name]['Results']):
            return 'Trivy no ha reconocido los paquetes del sistema'
        return ''


# --- comparar -------------------------------------------------------------------------
def told(record, at, state, note=''):
    """Cambia el estado y lo deja apuntado en su historia."""
    if record.get('estado') != state:
        record['historia'] = (record.get('historia', []) + [[int(at), state, note[:160]]])[-STORY:]
    record['estado'] = state


def present(record, rows, seen, at):
    """El fallo está: se ponen al día sus datos, que no son su identidad."""
    first = rows[0]
    if record.get('estado') in CLOSED or record.get('versiones') != sorted({row['version'] for row in rows}) or record.get('corregida') != first['corregida']:
        record.pop('aplica', None)          # lo que se demostró valía para lo que había entonces
    record.update(prioridad=first['prioridad'], corregida=first['corregida'], situacion=first['situacion'],
                  titulo=first['titulo'], fuente=first['fuente'], tipo=first['tipo'], sistema=first['sistema'],
                  versiones=sorted({row['version'] for row in rows}), imagen=seen['imagen'], visto=int(at))
    record.pop('ausente', None)
    if record.get('estado') in CLOSED:
        if record['estado'] in SOLVED:
            record['reapariciones'] = record.get('reapariciones', []) + [int(at)]
        for name in ('verificado', 'duracion', 'despues'):
            record.pop(name, None)
        told(record, at, 'reaparecido' if record.get('reapariciones') else
             'sin_correccion' if first['corregida'] == '—' else 'pendiente')
    elif record.get('reapariciones'):
        told(record, at, 'reaparecido')
    elif record.get('mitigacion'):
        told(record, at, 'mitigado')
    else:
        told(record, at, 'sin_correccion' if first['corregida'] == '—' else 'pendiente')


def solved(record, at, state, now, by):
    by = by or {}
    record.update(antes=record.get('versiones', []), despues=sorted(now), verificado=int(at),
                  duracion=int(at) - record['desde'], quien=by.get('quien', ''), solucion=by.get('tipo', ''),
                  operacion=by.get('id', ''))
    told(record, at, state, by.get('tipo', ''))


def absent(record, found, before, still, by):
    """No sale en este análisis: por qué, y si se puede dar por resuelto."""
    name, at = record['componente'], found.at
    why = found.blind(name, record.get('sistema'))
    if why:
        if name in found.coverage:
            record.pop('ausente', None)
        elif at - record.setdefault('ausente', int(at)) >= CONFIRM:
            return solved(record, at, 'eliminado', (), by)
        return told(record, at, 'sin_analizar', why)
    now = found.packages(name).get(record['paquete'], set())
    same_base = before and before.get('base') == found.scanner.get('base')
    if now and now == set(record.get('versiones', [])):
        told(record, at, 'retirado', 'La misma versión ya no figura en la base de Trivy')
    elif same_base or not before or (record['cve'], record['paquete']) in still(name):
        solved(record, at, 'corregido' if now else 'eliminado', now, by)
    else:
        told(record, at, 'retirado', 'Tampoco sale al analizar de nuevo lo que había antes')


def moved(book, rows):
    """Un paquete que cambia de nombre con el fallo dentro sigue siendo el mismo fallo."""
    here = {(name.split('|')[0], name.split('|')[2]) for name in rows}
    for name in [name for name in book if name not in rows and book[name]['estado'] not in CLOSED]:
        old = book[name]
        if (old['componente'], old['cve']) not in here:
            continue
        heir = next((new for new in rows if new not in book and rows[new][0]['componente'] == old['componente']
                     and rows[new][0]['cve'] == old['cve']), None)
        if heir and not old['paquete'] in rows[heir][0].get('presentes', ()):
            book[heir] = dict(old, paquete=rows[heir][0]['paquete'])
            del book[name]


def compare(book, before, found, rescan, by=None):
    """Pone al día las fichas con lo que se acaba de encontrar. No escribe nada."""
    rows, cache = {}, {}
    for row in found.flaws:
        rows.setdefault(key(row), []).append(row)
    inventory = load_inventory(found.ct) if before else {}

    def still(name):
        """Lo que la base de hoy dice de lo que había antes en ese componente."""
        if name not in cache:
            old = inventory.get(name)
            cache[name] = set(rescan(name, old)) if old else set()
        return cache[name]

    for name, group in rows.items():
        group[0]['presentes'] = set(found.packages(group[0]['componente']))
    moved(book, rows)
    for name, record in list(book.items()):
        if name not in rows and record['estado'] not in CLOSED:
            absent(record, found, before, still, by)
    changed_base = before and before.get('base') != found.scanner.get('base')
    for name, group in rows.items():
        first, seen = group[0], found.coverage[group[0]['componente']]
        first.pop('presentes')
        if name not in book:
            book[name] = dict(componente=first['componente'], paquete=first['paquete'], cve=first['cve'],
                              desde=int(found.at), estado='')
            covered = before and before.get('cobertura', {}).get(first['componente'], {}).get('estado') == 'analizado'
            if not covered:
                book[name]['desde_antes'] = True        # no se sabe cuándo apareció, solo cuándo se vio
            elif not (changed_base and ((first['cve'], first['paquete']) in still(first['componente'])
                                        or same_version(inventory, first))):
                book[name]['por_cambio'] = (by or {}).get('id') or True
        present(book[name], group, seen, found.at)
    for name in [name for name, record in book.items()
                 if record['estado'] in CLOSED and found.at - record.get('verificado', record.get('visto', 0)) > FORGET]:
        del book[name]
    return book


def same_version(inventory, row):
    old = inventory.get(row['componente']) or {}
    return any(package['Name'] == row['paquete'] and full_version(package) == row['version']
               for result in old.get('Results') or [] for package in result.get('Packages') or [])


# --- guardar --------------------------------------------------------------------------
def load_inventory(ct):
    try:
        return json.loads(gzip.decompress(path(ct, '-inventario').with_suffix('.json.gz').read_bytes()))
    except (OSError, ValueError, EOFError):
        return {}


def save_inventory(ct, raw):
    where = path(ct, '-inventario').with_suffix('.json.gz')
    half = where.with_name(where.name + '.a-medias')
    with os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as out:
        out.write(gzip.compress(json.dumps(raw, ensure_ascii=False).encode(), 6))
        out.flush()
        os.fsync(out.fileno())
    os.replace(half, where)


def store(found, rescan, by=None):
    """Guarda un análisis terminado y pone al día las fichas. Devuelve lo que sigue valiendo del anterior
    porque hoy no se ha podido mirar, o None si ya había uno más nuevo: entonces no se toca nada.

    El inventario va el último: si se corta antes, la próxima vez se compara todavía con el viejo."""
    before = read(found.ct)
    if before and before['hora'] > found.at:
        return None
    book = compare(records(found.ct), before, found, rescan, by)
    blind = {name for name in {row['componente'] for row in (before or {}).get('fallos', [])}
             if not found.coverage.get(name, {}).get('parado')        # lo que no se ejecuta no se cuenta
             and any(record['componente'] == name and record['estado'] == 'sin_analizar' for record in book.values())}
    kept = [row for row in (before or {}).get('fallos', []) if row['componente'] in blind
            and book.get(key(row), {}).get('estado') == 'sin_analizar']
    historial.write_atomic(path(found.ct, '-fichas'), json.dumps(dict(hora=int(found.at), fichas=book), ensure_ascii=False))
    historial.write_atomic(path(found.ct), json.dumps(dict(
        ct=found.ct, hora=found.at, origen='Trivy', trivy=found.scanner.get('version', ''),
        base=found.scanner.get('base', ''), cobertura=found.coverage, fallos=found.flaws + kept), ensure_ascii=False))
    save_inventory(found.ct, {**{name: raw for name, raw in load_inventory(found.ct).items() if name in blind}, **found.raw})
    return kept


def mitigated(ct, name, how, at):
    """Una mitigación reduce el riesgo, pero el fallo sigue: no cuenta como resuelto."""
    book = records(ct)
    book[name]['mitigacion'] = how[:300]
    told(book[name], at, 'mitigado', how)
    historial.write_atomic(path(ct, '-fichas'), json.dumps(dict(hora=int(at), fichas=book), ensure_ascii=False))


def attempted(ct, names, what, at):
    """Algo que se probó para quitarlos y no sirvió: se lo encuentra quien lo investigue después."""
    book = records(ct)
    here = [name for name in names if name in book]
    for name in here:
        book[name]['intentos'] = (book[name].get('intentos', []) + [[int(at), str(what)[:300]]])[-10:]
    if here:
        historial.write_atomic(path(ct, '-fichas'), json.dumps(dict(hora=int(at), fichas=book), ensure_ascii=False))


def labelled(ct, labels, at):
    """{clave: etiqueta o None}. Si nos afecta o no, con su prueba. No cambia el estado, la gravedad ni ningún total."""
    book = records(ct)
    here = {name: label for name, label in labels.items() if name in book and book[name]['estado'] not in CLOSED}
    for name, label in here.items():
        if label:
            book[name]['aplica'] = label
        else:
            book[name].pop('aplica', None)
    if here:
        historial.write_atomic(path(ct, '-fichas'), json.dumps(dict(hora=int(at), fichas=book), ensure_ascii=False))


# --- preguntar ------------------------------------------------------------------------
def active(ct):
    return [record for record in records(ct).values() if record['estado'] not in CLOSED]


def once(rows):
    """Una fila por CVE y componente, la más grave."""
    found = {}
    for row in sorted(rows, key=lambda row: ORDER.get(row['prioridad'], 4)):
        found.setdefault((row['componente'], row['cve']), row)
    return list(found.values())


def outcome(ct, since):
    """Qué ha cambiado desde ese momento, fallo a fallo."""
    book = records(ct).values()
    known = {(record['componente'], record['cve']) for record in book if record['desde'] < since}
    here = {(record['componente'], record['cve']) for record in book if record['estado'] not in CLOSED}
    return dict(
        resueltos=once(r for r in book if r['estado'] in SOLVED and r['verificado'] >= since
                       and (r['componente'], r['cve']) not in here),
        nuevos=once(r for r in book if r.get('por_cambio') and r['desde'] >= since and r['estado'] not in CLOSED
                    and (r['componente'], r['cve']) not in known),
        reaparecidos=once(r for r in book if r['estado'] == 'reaparecido' and r['reapariciones'][-1] >= since),
        sin_analizar=once(r for r in book if r['estado'] == 'sin_analizar'))


def listed(ct, now=None, old=False):
    """Todos los fallos del último análisis, sin recortar. None si no hay; Old si no vale para decidir."""
    found = read(ct)
    if not found:
        return None
    if not old and (now or time.time()) - found['hora'] > OLD:
        raise Old(f'El último análisis completo del CT {ct} es de hace más de {OLD // 86400} días.')
    seen, rows = set(), []
    for row in found['fallos']:
        ident = tuple(row[k] for k in ('fuente', 'paquete', 'cve', 'version'))
        if ident not in seen:           # el mismo paquete puede estar en varias carpetas
            seen.add(ident)
            rows.append(dict(row, equipo=ct))
    return rows
