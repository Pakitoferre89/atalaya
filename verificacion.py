"""¿Sirven las copias de las bases de datos? Se restauran de verdad, en un clon sin red, y se cuentan.

Cada copia trae lo necesario para juzgarla: la versión del motor, la marca de que terminó y todas sus
filas. Se restaura en un motor vacío con la misma imagen que usa la de verdad y se comparan tablas y
filas. La base real nunca se toca; de su CT solo se lee la imagen del motor.
"""
import collections
import contextlib
import datetime as dt
import gzip
import hashlib
import html
import json
import os
import re
import subprocess
import time
import zlib
from pathlib import Path

import historial
import politicas
import sandbox

FRESH = 48 * 3600               # una copia con más horas ya no es la de anoche
TEST = 'atalaya-prueba'         # el contenedor del motor vacío, dentro del clon
RESTORE = 45 * 60               # lo que se espera a que termine una restauración
NAME = re.compile(r'ct(\d+)\.(.+)\.(\d{14})\.(sql|db)\.gz')
DAMAGED = (EOFError, zlib.error, gzip.BadGzipFile)
SYSTEM = {b'mysql', b'sys', b'performance_schema', b'information_schema'}
STRING = re.compile(rb"'[^'\\]*(?:(?:\\.|'')[^'\\]*)*'", re.S)
COPY = re.compile(rb'COPY (.+?)(?: \(.*\))? +FROM stdin;')
INSERT = re.compile(rb'INSERT (?:IGNORE )?INTO `((?:[^`]|``)+)`.*? VALUES ', re.S)
ENDS = (b'-- PostgreSQL database cluster dump complete', b'-- Dump completed')
VERSION = re.compile(rb'-- (?:Dumped from database version|Server version) *\t?([\d.]+)')
Dump = collections.namedtuple('Dump', 'version complete tables')
MARKS = {'bien': '✅', 'mal': '🔴', 'sin probar': '🟠', 'a mano': '⚪'}

# Corre en el clon: recibe el fichero por la entrada y dice si está entero y cuántas filas tiene.
CHECK = r'''
import json, os, shutil, sqlite3, struct, sys, tempfile

def sqlite(path):
    base = sqlite3.connect('file:' + path.replace('\\', '/') + '?mode=ro', uri=True)
    try:
        said = [row[0] for row in base.execute('PRAGMA integrity_check(5)')]
        if said != ['ok']:
            return [str(line)[:120] for line in said], 0, 0
        names = [row[0] for row in base.execute("select name from sqlite_master where type='table'")]
        rows, seen = 0, 0
        for name in names:
            try:
                rows += base.execute('select count(*) from "%s"' % name.replace('"', '""')).fetchone()[0]
                seen += 1
            except sqlite3.OperationalError as exc:
                if 'no such module' not in str(exc) and 'no such tokenizer' not in str(exc):
                    raise
        return ([] if seen else ['no tiene ninguna tabla']), seen, rows
    finally:
        base.close()

def bolt(path):
    with open(path, 'rb') as source:
        data = source.read()
    size, metas = 0, []
    for place in (0, 4096, 8192, 16384, 32768, 65536):
        meta = data[place + 16:place + 80]
        if len(meta) < 64 or struct.unpack_from('<I', meta)[0] != 0xED0CDAED:
            continue
        value = 0xcbf29ce484222325
        for byte in meta[:56]:
            value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
        if value == struct.unpack_from('<Q', meta, 56)[0]:
            size = struct.unpack_from('<I', meta, 8)[0]
            if place in (0, size):
                metas.append(struct.unpack_from('<QQQQQ', meta, 16))     # raíz, sec., libres, páginas, tx
    if not metas:
        return ['ninguna cabecera tiene bien su suma de control'], 0, 0
    root, _, _, pages, _ = max(metas, key=lambda meta: meta[4])
    buckets, keys, visited = 0, 0, set()
    if len(data) < size * 3:
        return ['el fichero está cortado'], 0, 0

    def walk(page, where):
        nonlocal buckets, keys
        flags, count = struct.unpack_from('<HH', page, 8)
        for n in range(count):
            at = 16 + 16 * n
            if flags == 1:
                follow(struct.unpack_from('<Q', page, at + 8)[0])
            elif flags == 2:
                kind, start, key, value = struct.unpack_from('<IIII', page, at)
                start += at
                if start + key + value > len(page):
                    raise ValueError('una página apunta fuera del fichero')
                if not kind & 1:
                    keys += 1
                    continue
                buckets += 1
                inner = page[start + key:start + key + value]
                child = struct.unpack_from('<Q', inner)[0]
                follow(child) if child else walk(inner[16:], where)
            else:
                raise ValueError('hay una página que no es de datos')

    def follow(number):
        if number in visited or not 1 < number < pages:
            raise ValueError('una página apunta a otra que no existe')
        visited.add(number)
        head = data[number * size:number * size + 16]
        if len(head) < 16:
            raise ValueError('el fichero está cortado')
        ident, _, _, more = struct.unpack('<QHHI', head)
        page = data[number * size:(number + 1 + more) * size]
        if ident != number or len(page) < (1 + more) * size:
            raise ValueError('una página está dañada')
        walk(page, number)

    follow(root)
    return [], buckets, keys

handle, spare = tempfile.mkstemp()
try:
    with os.fdopen(handle, 'wb') as out:
        shutil.copyfileobj(sys.stdin.buffer, out)
    try:
        problems, tables, rows = (sqlite if sys.argv[1] == 'sqlite' else bolt)(spare)
    except (sqlite3.DatabaseError, ValueError, struct.error, RecursionError) as exc:
        problems, tables, rows = [str(exc)[:160]], 0, 0
finally:
    os.unlink(spare)
print(json.dumps(dict(problemas=problems, tablas=tables, filas=rows)))
'''


def enabled(cfg):
    """Lo que diga «verificar_copias»; sin decir nada, si está puesto el clon de pruebas."""
    wanted = cfg.get('verificar_copias')
    return sandbox.enabled(cfg) if wanted is None else bool(wanted)


# --- leer una copia ---------------------------------------------------------------
def read_dump(path):
    """Versión del motor, si está terminada y [(base, tabla, filas)] de un volcado comprimido."""
    version, tables, where, last = '', collections.OrderedDict(), b'', []
    copying = None
    with gzip.open(path, 'rb') as lines:
        for line in lines:
            if copying is not None:
                if line.rstrip(b'\r\n') == b'\\.':
                    copying = None
                else:
                    tables[copying] += 1
                continue
            if line.strip():
                last = (last + [line[:80]])[-4:]
            head = line[:12]
            if head.startswith(b'COPY '):
                found = COPY.match(line)
                if found:
                    copying = where, found[1]
                    tables[copying] = 0
            elif head.startswith(b'INSERT '):
                found = INSERT.match(line)
                if found and where not in SYSTEM:
                    bare = STRING.sub(b'', line[found.end():])
                    key = where, found[1]
                    tables[key] = tables.get(key, 0) + bare.count(b'),(') + 1
            elif head.startswith(b'\\connect '):
                where = line.strip()
            elif head.startswith(b'USE `'):
                where = line.strip()[5:-2]
            elif head.startswith(b'CREATE TABLE') and line[13:14] == b'`' and where not in SYSTEM:
                tables.setdefault((where, line[14:].split(b'` (')[0].rstrip(b'\r\n')), 0)
            elif not version and head.startswith(b'-- '):
                found = VERSION.match(line)
                version = found[1].decode() if found else ''
    complete = any(line.startswith(ENDS) for line in last)
    return Dump(version, complete, [(base, table, rows) for (base, table), rows in tables.items()])


def pieces(path):
    with gzip.open(path, 'rb') as source:
        yield from iter(lambda: source.read(1 << 20), b'')


def digest(path):
    found = hashlib.sha256()
    with open(path, 'rb') as source:
        for piece in iter(lambda: source.read(1 << 20), b''):
            found.update(piece)
    return found.digest()


def counting(kind, tables):
    """Las preguntas que van detrás de la restauración: cuántas filas tiene ahora cada tabla."""
    lines, last = [b''], None
    for n, (base, table, _) in enumerate(tables):
        if kind == 'postgres':
            if base != last:
                lines.append(base)
            lines.append(b"select 'ATALAYA', %d, count(*) from only %s;" % (n, table))
        else:
            lines.append(b"select 'ATALAYA', %d, count(*) from `%s`.`%s`;" % (n, base, table))
        last = base
    return b'\n'.join(lines) + b'\n'


def compared(tables, output):
    """Qué falta en lo restaurado respecto a lo que traía la copia."""
    seen = {int(n): int(rows) for n, rows in re.findall(r'^ATALAYA[|\t](\d+)[|\t](\d+)\r?$', output, re.M)}
    lost = [(table, rows, seen.get(n)) for n, (_, table, rows) in enumerate(tables)
            if seen.get(n) is None or seen[n] < rows]
    return [f"{table.decode('utf-8', 'replace')}: tenía {number(rows)} filas y salen "
            f"{'ninguna respuesta' if now is None else number(now)}" for table, rows, now in lost]


def number(value):
    return f'{value:,}'.replace(',', '.')


def complaint(text):
    """La primera queja del motor, sin datos dentro."""
    line = next((line for line in text.splitlines() if 'ERROR' in line), (text.strip().splitlines() or [''])[-1])
    return historial.redact(re.sub(r"'[^']*'|=\([^)]*\)", '…', line))[:160]


# --- la comprobación ----------------------------------------------------------------
class Verifier:
    def __init__(self, central, node, box, policy, sleep=time.sleep, clock=time.time):
        self.central, self.node, self.box, self.policy = central, node, box, policy
        self.sleep, self.clock = sleep, clock
        self.path = historial.folder() / 'verificacion.json'

    def run(self, who):
        """Comprueba la última copia de cada base que hay ahora mismo. Una lista de resultados."""
        results = self.look()
        todo = [r for r in results if r['estado'] is None]
        reason = self.restore_all(todo, who) if todo else ''
        for result in todo:
            if result['estado'] is None:
                result.update(estado='sin probar', porque=reason or 'La prueba no ha llegado a esta base.')
        self.against_last_week(results)
        for r in results:
            with contextlib.suppress(OSError):
                self.policy.journal.note(r['ct'], 'verificar', who, dict(bien='hecho').get(r['estado'], r['estado']),
                                         f"{r['base']}: {r['porque'] or self.facts(r)}")
        return results

    # --- en el nodo: qué hay, de cuándo es y si está entera -------------------------
    def look(self):
        results, saved, second = [], self.saved(), self.second_disk()
        for ct, name in self.central.running(monitor=True):
            try:
                bases = self.central.databases(self.node, ct)
            except politicas.ERRORS as exc:
                results.append(self.result(ct, name, 'sus bases', '', estado='sin probar',
                                           porque=f'No he podido mirar qué bases tiene: {str(exc)[-100:]}'))
                continue
            for base in bases:
                result = self.result(ct, name, base['label'], base['kind'], ext=base['ext'])
                results.append(result)
                self.judge(result, saved.get((ct, base['label'], base['ext'])), second)
        return results

    @staticmethod
    def result(ct, name, base, kind, **more):
        return dict(dict(ct=ct, equipo=name, base=base, motor=kind, ext='', estado=None, porque='', hecha=None,
                         tablas=None, filas=None, version='', segundos=0), **more)

    def saved(self):
        """La última copia de cada base: {(CT, base, tipo): (fecha, fichero)}."""
        found, folder = {}, Path(self.central.COPIES)
        for name in sorted(os.listdir(folder)) if folder.is_dir() else []:
            match = NAME.fullmatch(name)
            if match:
                key = int(match[1]), match[2], match[4]
                found[key] = max(found.get(key, ('', '')), (match[3], str(folder / name)))
        return found

    def second_disk(self):
        """Carpeta del segundo disco, '' si no se usa o None si no está montado."""
        where = self.central.MIRROR
        return where if not where or os.path.ismount(where) else None

    def judge(self, result, copy, second):
        def bad(why):
            result.update(estado='mal', porque=why)

        if not copy:
            return bad('No hay ninguna copia de esta base.')
        result['hecha'] = dt.datetime.strptime(copy[0], '%Y%m%d%H%M%S').timestamp()
        result['fichero'] = copy[1]
        try:
            if result['ext'] == 'sql':
                dump = read_dump(copy[1])
                result.update(version=dump.version, volcado=dump, tablas=len(dump.tables),
                              filas=sum(rows for _, _, rows in dump.tables))
                if not dump.complete:
                    return bad('La copia está cortada: no llega hasta el final.')
                if not dump.tables:
                    return bad('La copia no tiene ninguna tabla.')
            elif not sum(len(piece) for piece in pieces(copy[1])):
                return bad('La copia está vacía.')
        except DAMAGED:
            return bad('El fichero de la copia está dañado o cortado.')
        except OSError as exc:
            result.update(estado='sin probar', porque=f'No se puede leer la copia: {str(exc)[-100:]}')
            return
        if self.clock() - result['hecha'] > FRESH:
            return bad('Es de hace más de dos días: no se están haciendo copias nuevas.')
        if second is None:
            return bad('El segundo disco no está montado: solo hay una copia.')
        if second:
            try:
                same = digest(copy[1]) == digest(Path(second) / Path(copy[1]).name)
            except OSError:
                return bad('No está en el segundo disco.')
            if not same:
                return bad('La del segundo disco es distinta.')
        if result['motor'] in self.central.NATIVE:
            result.update(estado='a mano', porque='Está completa, pero las bases instaladas sin Docker no se '
                                                  'restauran solas.')

    # --- en el clon: restaurar y contar ------------------------------------------------
    def host(self, todo, who):
        """El CT más pequeño que sirve para la prueba: con Docker si hay que arrancar un motor."""
        engine, options, why = any(r['ext'] == 'sql' for r in todo), [], ''
        for ct in sorted({r['ct'] for r in todo if r['ext'] == 'sql' or not engine}):
            no = self.policy.decide(ct, 'prueba', who)
            if no:
                why = why or no.text
                continue
            try:
                used = int(self.node.run(ct, 'df', '-PB1M', '/').splitlines()[-1].split()[2].rstrip('M'))
            except politicas.ERRORS:
                used = 10 ** 9
            options.append((used, ct))
        return (min(options)[1], '') if options else (None, why)

    def resources(self, ct):
        """Memoria para arrancar un motor al lado de lo que ya lleve el clon."""
        now = dict(re.findall(r'^(cores|memory|swap): *(\d+)', self.node.pct('config', str(ct)), re.M))
        wanted = dict(cores=min(2, int(self.node.host('nproc').strip())), memory=4096, swap=1024)
        return [part for key, value in wanted.items() if key in now and int(now[key]) < value
                for part in ('--' + key, str(value))]

    def restore_all(self, todo, who):
        """Devuelve por qué no se ha podido, o ''. Lo de cada base queda en su resultado."""
        ct, why = self.host(todo, who)
        if not ct:
            return why
        try:
            with self.policy.permit(ct, 'prueba', who, 'comprobar que las copias se restauran') as op:
                trial = self.box.probe(ct, dict(resources=self.resources(ct), settle=0,
                                                check=lambda clone: self.inside(clone, todo)), op.step)
                op.finish('probado' if trial['tested'] else 'sin probar', '' if trial['tested'] else
                          '; '.join(trial['notes']))
                self.left = bool(trial.get('left'))
        except politicas.Refused as no:
            return no.text
        except politicas.ERRORS as exc:
            return f'La prueba ha fallado: {str(exc)[-160:]}'
        return '; '.join(trial['notes'])[:300]

    left = False                # ¿ha quedado algo del clon por borrar?

    def inside(self, clone, todo):
        self.node.run(clone, 'sh', '-c', 'command -v docker >/dev/null || exit 0; '
                                         'ids=$(docker ps -q); [ -z "$ids" ] || docker stop $ids', timeout=600)
        for result in todo:
            began = self.clock()
            try:
                (self.restore if result['ext'] == 'sql' else self.open_file)(clone, result)
            except subprocess.TimeoutExpired:
                result.update(estado='sin probar', porque='Ha tardado demasiado en restaurarse.')
            except politicas.ERRORS as exc:
                result.update(estado='sin probar', porque=historial.redact(str(exc)[-200:], names=True))
            result['segundos'] = round(self.clock() - began)
        return []

    def open_file(self, clone, result):
        code, out, err = self.node.feed(clone, ['python3', '-c', CHECK, result['motor']],
                                        pieces(result['fichero']), 900)
        if code:
            raise RuntimeError(f'No se ha podido abrir: {err.strip()[-120:]}')
        said = json.loads(out)
        result.update(tablas=said['tablas'], filas=said['filas'], estado='mal' if said['problemas'] else 'bien',
                      porque='; '.join(said['problemas'])[:200])

    def restore(self, clone, result):
        kind = 'postgres' if result['motor'] == 'postgres' else 'mysql'
        image, _, command = self.node.run(result['ct'], 'docker', 'inspect', '--format',
                                          '{{.Image}} {{json .Config.Cmd}}', result['base']).strip().partition(' ')
        have = self.node.run(clone, 'sh', '-c', 'docker image inspect "$1" >/dev/null 2>&1 && echo si || true',
                             'sh', image)
        if not have.strip():        # del CT de verdad solo se lee la imagen
            self.node.pipe(result['ct'], ['docker', 'image', 'save', image], 'docker image load >/dev/null', '-',
                           into=clone)
        try:
            self.engine(clone, kind, image, json.loads(command or 'null') or [])
            client = ['psql', '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-U', 'atalaya_prueba',
                      '-d', 'postgres'] if kind == 'postgres' else \
                ['sh', '-c', 'exec "$(command -v mysql || command -v mariadb)" -uroot -h127.0.0.1 -N -B']
            tables = result['volcado'].tables

            def script():
                yield from pieces(result['fichero'])
                yield counting(kind, tables)

            code, out, err = self.node.feed(clone, ['docker', 'exec', '-i', TEST, *client], script(), RESTORE)
            if code and not self.alive(clone, kind):
                raise RuntimeError('El motor se ha parado a mitad de la restauración.')
            problems = [f'No se restaura: {complaint(err)}'] if code else compared(tables, out)
            more = f' y {len(problems) - 2} tablas más' if len(problems) > 2 else ''
            result.update(estado='mal' if problems else 'bien', porque='; '.join(problems[:2]) + more)
        finally:
            with contextlib.suppress(*politicas.ERRORS):
                self.node.run(clone, 'docker', 'rm', '-fv', TEST)

    def engine(self, clone, kind, image, command):
        """Un motor vacío, con la imagen y las opciones del de verdad, sin red ni claves."""
        env = ['POSTGRES_USER=atalaya_prueba', 'POSTGRES_HOST_AUTH_METHOD=trust'] if kind == 'postgres' else \
            ['MYSQL_ALLOW_EMPTY_PASSWORD=yes', 'MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=yes']
        self.node.run(clone, 'docker', 'run', '-d', '--name', TEST, '--network', 'none',
                      *[part for value in env for part in ('-e', value)], image, *command, timeout=600)
        for _ in range(60):
            self.sleep(5)
            if self.alive(clone, kind):
                return
            if 'running' not in self.node.run(clone, 'docker', 'inspect', '--format', '{{.State.Status}}', TEST):
                break
        raise RuntimeError('El motor vacío no arranca en el clon.')

    def alive(self, clone, kind):
        """Por TCP: mientras se prepara, el motor solo contesta por el socket."""
        ask = 'pg_isready -q -h 127.0.0.1' if kind == 'postgres' else \
            '"$(command -v mysqladmin || command -v mariadb-admin)" -uroot -h127.0.0.1 ping >/dev/null 2>&1'
        try:
            return self.node.run(clone, 'docker', 'exec', TEST, 'sh', '-c', ask + ' && echo si || true').strip() == 'si'
        except RuntimeError:
            return False

    # --- y respecto a la semana pasada ----------------------------------------------------
    def against_last_week(self, results):
        try:
            before = json.loads(self.path.read_text(encoding='utf-8'))
            before = before if isinstance(before, dict) else {}
        except (OSError, ValueError):
            before = {}
        for r in results:
            key = f"{r['ct']}.{r['base']}"
            old = before.get(key) if isinstance(before.get(key), dict) else {}
            if r['estado'] == 'bien':
                if old.get('filas', 0) >= 20 and r['filas'] < old['filas'] / 2:
                    r.update(estado='mal', porque=f"Se restaura, pero tiene {number(r['filas'])} filas y la semana "
                                                  f"pasada tenía {number(old['filas'])}. Mira si es normal.")
                before[key] = dict(filas=r['filas'], fecha=int(self.clock()))
        with contextlib.suppress(OSError):
            historial.write_atomic(self.path, json.dumps(before, ensure_ascii=False))

    # --- contarlo ---------------------------------------------------------------------------
    def facts(self, r):
        engine = self.central.ENGINES.get(r['motor'], {'sqlite': 'SQLite', 'bolt': 'BoltDB'}.get(r['motor'], ''))
        parts = [f"{engine} {r['version']}".strip()]
        if r['hecha']:
            parts.append('del ' + dt.datetime.fromtimestamp(r['hecha']).strftime('%d/%m %H:%M'))
        if r['estado'] == 'bien':
            parts += [f"{number(r['tablas'])} tablas, {number(r['filas'])} filas", f"{max(1, r['segundos'])} s"]
        return ' · '.join(filter(None, parts))

    def card(self, results, minutes):
        count = collections.Counter(r['estado'] for r in results)
        if not results:
            return '⚪ <b>Copias: no hay ninguna base de datos</b>'
        title = f"🔴 <b>Copias: {count['mal']} no {'sirve' if count['mal'] == 1 else 'sirven'}</b>" if count['mal'] \
            else f"🟠 <b>Copias: {count['sin probar']} sin probar</b>" if count['sin probar'] \
            else '🟢 <b>Las copias se restauran bien</b>'
        lines = [title, f"{count['bien']} de {len(results)} comprobadas en un clon sin red · {minutes} min", '']
        for r in sorted(results, key=lambda r: (list(MARKS)[1:] + ['bien']).index(r['estado'])):
            base = r['base'] if len(r['base']) <= 40 else '…' + r['base'][-38:]
            lines.append(f"{MARKS[r['estado']]} <b>{html.escape(r['equipo'])}</b> · {html.escape(base)}")
            lines.append('    ' + html.escape(' — '.join(filter(None, [r['porque'], self.facts(r)]))))
        if count['mal']:
            lines += ['', '<b>Qué hacer:</b> las copias anteriores siguen guardadas y esta noche se hace otra. '
                          'Para comprobarlas otra vez, en el nodo: python3 /root/aprobaciones.py verificar-copias']
        return '\n'.join(lines)[:3900]
