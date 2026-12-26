#!/usr/bin/env python3
"""Análisis de CVE de todos los CT. Se ejecuta en la Shell del nodo Proxmox.

Trivy solo se instala en el CT de Monitoring. De cada CT se copia la base de
paquetes y, si tiene Docker, sus imágenes en ejecución. Los resultados vuelven
a /etc/infra del CT y los envía el agente que ya tiene.
"""
import argparse
import contextlib
import datetime
import gzip
import importlib.util
import io
import ipaddress
import json
import os
import shutil
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

for folder in Path(__file__).resolve().parents[:2]:    # suelto en /root o dentro del repositorio
    sys.path.append(str(folder))
import ajustes
import historial
import politicas
import recuperacion
import sandbox
from bot import fallos, impacto, sincronia
from recuperacion import settled, worse
try:
    import inteligencia
except ImportError:        # instalación antigua sin el módulo: se analiza igual
    inteligencia = None

CFG = ajustes.load()
MONITOR = CFG['monitoring_ct']
CGROUPS = '/sys/fs/cgroup/lxc'
AGENT_MENU = 'v7/root/opt/monitor-compose/nodo.py'       # de aquí salen las altas de agentes
MARK = 'analisis-central'
SYSTEM = 'Paquetes del CT'
SELECTED = ['nginx', 'nodejs', 'npm', 'openssl', 'openssh-server', 'python3', 'docker-ce']
SEVERITY = {'CRITICAL': 'critica', 'HIGH': 'alta', 'MEDIUM': 'media', 'LOW': 'baja'}
ORDER = {'critica': 0, 'alta': 1, 'media': 2, 'baja': 3, 'desconocida': 4}
MAX_APPS, MAX_FINDINGS = 200, 300
RESERVE = 3 * 1024 ** 3
SYSTEM_FILES = ['/var/lib/dpkg/status', '/etc/os-release', '/usr/lib/os-release',
                '/etc/debian_version', '/etc/lsb-release']
APPS = '/etc/infra/aplicaciones.json'
FINDINGS = '/etc/infra/avisos.json'
MANUAL = 'Programas a mano'
UNWATCHED = 'Sin vigilar'
STATE = '/var/lib/analisis-cve/estado.json'
CHANGE, MAX_CHANGES = 'Cambio', 60
PATCHES = 'Parches'
# Lo que nunca se toca solo sale de la configuración; parches-excluir.txt añade más.
NEVER_PATCH = set(CFG['no_parchear'])
MIN_FREE_MB = 500
WATCH = 60          # segundos entre las dos miradas a los contenedores
# Sin Docker, o con él parado a propósito, no imprime nada; si está en marcha y no contesta, falla.
CONTAINERS = ('command -v docker >/dev/null || exit 0; systemctl is-active -q docker || exit 0; '
              'ids=$(docker ps -q) || exit 1; [ -z "$ids" ] || docker inspect --format '
              "'{{.Name}} {{.State.Status}} {{.RestartCount}} {{.State.StartedAt}} "
              "{{if .State.Health}}{{.State.Health.Status}}{{end}}' $ids 2>/dev/null; exit 0")
KEEP_HOURS = 48
# Solo listas de dependencias y ejecutables ELF: nunca datos ni configuración.
LISTING = (
    "R=; for d in /opt /usr/local /srv /app; do [ -d $d ] && R=\"$R $d\"; done; [ -z \"$R\" ] || {"
    " find $R -xdev -type f \\( -path '*/node_modules/*/package.json' -o -path '*.dist-info/METADATA'"
    " -o -path '*.egg-info/PKG-INFO' -o -name '*.jar' \\) ! -path '*/agh-backup/*' -size -100M 2>/dev/null;"
    " find $R -xdev -type f -perm -u+x -size +100k -size -300M ! -name '*.so*' ! -path '*/agh-backup/*' 2>/dev/null |"
    " while IFS= read -r f; do if [ \"$(head -c4 \"$f\" | tail -c3)\" = ELF ];"
    " then printf '%s\\n' \"$f\"; fi; done; }")


def full_version(pkg):
    version = pkg.get('Version', '—')
    if pkg.get('Release'):
        version = f"{version}-{pkg['Release']}"
    if pkg.get('Epoch'):
        version = f"{pkg['Epoch']}:{version}"
    return version


def parse(data, name):
    rows, findings = [], []
    for result in data.get('Results') or []:
        for pkg in result.get('Packages') or []:
            rows.append(dict(nombre=name, dependencia=pkg['Name'], version=full_version(pkg),
                             declarada='—', origen=MARK))
        for v in result.get('Vulnerabilities') or []:
            findings.append(dict(
                paquete=v['PkgName'], version=v.get('InstalledVersion', '—'),
                corregida=v.get('FixedVersion') or '—', cve=v['VulnerabilityID'],
                prioridad=SEVERITY.get(v.get('Severity'), 'desconocida'),
                fuente=f'Trivy / {name}'))
    return rows, findings


def group(findings):
    """Una sola fila por CVE cuando afecta a varios paquetes hermanos."""
    groups = {}
    for f in findings:
        key = tuple(f.get(k) for k in ('fuente', 'cve', 'version', 'corregida', 'prioridad'))
        groups.setdefault(key, []).append(f)
    return [dict(rows[0], paquete=f"{rows[0].get('paquete')} (+{len(rows) - 1})")
            if len(rows) > 1 else rows[0] for rows in groups.values()]


def spread(findings):
    """Gravedad, después si hay corrección y, a igualdad, por turnos entre orígenes."""
    turns, keyed = {}, []
    for f in findings:
        level = (ORDER.get(f.get('prioridad'), 4), f.get('corregida', '—') == '—')
        slot = (level, f.get('fuente'))
        turns[slot] = turns.get(slot, 0) + 1
        keyed.append((level, turns[slot], f))
    return [f for *_, f in sorted(keyed, key=lambda item: item[:2])]


def distinct(findings):
    """Un fallo es un CVE en un componente, esté en los paquetes o versiones que esté: con su peor gravedad
    y con corrección si la hay para alguno. Así cuentan también las fichas y Telegram (fallos.once)."""
    found = {}
    for f in sorted(findings, key=lambda f: ORDER.get(f.get('prioridad'), 4)):
        first = found.setdefault((f.get('fuente'), f.get('cve')), dict(f))
        if first.get('corregida', '—') == '—' and f.get('corregida', '—') != '—':
            first.update(paquete=f.get('paquete'), version=f.get('version'), corregida=f['corregida'])
    return list(found.values())


def summary(findings, targets):
    """Totales exactos por objetivo: la lista de avisos se recorta, estos no."""
    count = {}
    for f in distinct(findings):
        key = (f.get('fuente', '').removeprefix('Trivy / '), f.get('prioridad'),
               'no' if f.get('corregida', '—') == '—' else 'si')
        count[key] = count.get(key, 0) + 1
    return [dict(nombre='Resumen CVE', resumen=True, objetivo=target, prioridad=level,
                 corregible=fix, total=count.get((target, level, fix), 0), origen=MARK)
            for target in targets for level in ORDER for fix in ('si', 'no')]


SERIOUS = ('critica', 'alta')
LIKELY = 0.10          # EPSS: probabilidad de explotación a partir de la cual se cuenta como probable
DETAIL_MAX = 30        # CVE listados por tipo y equipo (el agente admite 200 filas); los totales son exactos


def intelligence(findings, targets, intel, age):
    """Qué importa primero: explotados (KEV), probables (EPSS) y con arreglo en otra fuente.

    Si una fuente no tiene datos fiables no se pone ninguna fila de ese tipo: no es lo mismo
    «ninguno» que «no lo sé»."""
    unique = distinct(findings)
    kev, scores = intel.kev(), intel.epss()
    other = set()
    if findings:
        wanted = {f['cve'] for f in unique if f.get('prioridad') in SERIOUS
                  and f.get('corregida', '—') == '—'}
        other = intel.other_source(wanted) if wanted else set()

    def count(target, test):
        return sum(1 for f in unique if f.get('fuente', '').removeprefix('Trivy / ') == target
                   and test(f))

    rows = []
    for target in targets:
        if kev is not None:
            rows.append((target, 'explotado', count(target, lambda f: f['cve'] in kev)))
        if scores is not None:
            rows.append((target, 'epss_alto', count(target, lambda f: scores.get(f['cve'], 0) >= LIKELY)))
        rows.append((target, 'otra_fuente', count(target, lambda f: f['cve'] in other)))
    if age is not None:
        rows.append(('Trivy', 'bd_horas', age))
    totals = [dict(nombre='Inteligencia CVE', inteligencia=True, objetivo=target, tipo=kind,
                   total=total, origen=MARK) for target, kind, total in rows]
    return totals + detail(unique, targets, kev, scores, other)


def detail(unique, targets, kev, scores, other):
    """Qué CVE hay detrás de cada total, para poder pinchar en la tarjeta. Los más probables primero."""
    chance = lambda f: (scores or {}).get(f['cve'], 0)
    kinds = (('explotado', lambda f: kev is not None and f['cve'] in kev),
             ('epss_alto', lambda f: scores is not None and chance(f) >= LIKELY),
             ('otra_fuente', lambda f: f['cve'] in other))
    listed = []
    for kind, test in kinds:
        chosen = [f for f in unique if f.get('fuente', '').removeprefix('Trivy / ') in targets and test(f)]
        chosen.sort(key=lambda f: -chance(f))
        listed += [dict(nombre='Inteligencia CVE', inteligencia_cve=True, tipo=kind,
                        objetivo=f.get('fuente', '').removeprefix('Trivy / '), cve=f['cve'],
                        paquete=f.get('paquete', '-'), version=f.get('version', '-'),
                        corregida=f.get('corregida', '—'), epss=round(chance(f) * 100),
                        origen=MARK) for f in chosen[:DETAIL_MAX]]
    return listed


def enrich(node, findings, targets):
    """Nunca hace fallar el análisis: sin esto solo faltan estas filas."""
    try:
        intel, age = node.intelligence()
        return intelligence(findings, targets, intel, age)
    except (AttributeError, RuntimeError, OSError, ValueError, KeyError, TypeError,
            subprocess.TimeoutExpired):
        return []


def limit(rows, findings):
    """El agente corta en 200 componentes y 300 avisos: primero lo más grave."""
    findings = sorted(findings, key=lambda f: ORDER.get(f.get('prioridad'), 4))
    worst = {}
    for f in findings:
        source = f.get('fuente', '').removeprefix('Trivy / ')
        worst.setdefault((source, f.get('paquete')), ORDER.get(f.get('prioridad'), 4))

    def rank(row):
        if row.get('resumen') or row.get('inteligencia'):
            return (-1, 0)
        if row.get('inteligencia_cve'):
            return (-1, 3)
        if row.get('nombre') == UNWATCHED:
            return (-1, 1)
        if row.get('nombre') == CHANGE:
            return (-1, 2)
        if row.get('nombre') == PATCHES:
            return (-1, 1)
        if row.get('origen') != MARK:
            return (0, 0)
        found = worst.get((row.get('nombre'), row.get('dependencia')))
        if found is not None:
            return (1, found)
        return (2, 0) if row.get('declarada', '—') != '—' else (3, 0)

    # Lo que ya se está explotando no se recorta nunca, tenga o no corrección: el aviso lee de aquí.
    exploited = {r['cve'] for r in rows if r.get('inteligencia_cve') and r.get('tipo') == 'explotado'}
    kept = sorted(spread(group(findings)), key=lambda f: f.get('cve') not in exploited)
    return sorted(rows, key=rank)[:MAX_APPS], kept[:MAX_FINDINGS]


def merge_apps(old, new, targets):
    owned = set(targets) | {SYSTEM}
    kept = [r for r in old if r.get('origen') != MARK and r.get('nombre') not in owned]
    return kept + new


def merge_findings(old, new):
    return [f for f in old if not str(f.get('fuente', '')).startswith('Trivy / ')] + new


def versions(rows):
    found = {}
    for r in rows:
        found.setdefault(r['nombre'], {}).setdefault(r['dependencia'], set()).add(r['version'])
    return {target: {name: ', '.join(sorted(v)) for name, v in packages.items()}
            for target, packages in found.items()}


def diff(before, after, day):
    """Solo lo que ya existía y cambió de versión: lo nuevo no es una actualización."""
    return [dict(nombre=CHANGE, dependencia=f'{target} · {name}',
                 version=f'{before[target][name]} → {version}', declarada=day, origen=MARK)
            for target, packages in after.items() if target in before
            for name, version in packages.items()
            if before[target].get(name, version) != version]


def security_details(simulation):
    """De `apt-get -s upgrade`: (paquete, versión actual, versión nueva) de seguridad y de
    revisiones estables de Debian, nada de terceros.

    Muchas correcciones llegan con la revisión (13.8), no por el repositorio de seguridad.
    """
    found = []
    for line in simulation.splitlines():
        if line.startswith('Inst ') and ('-security' in line.lower()
                                         or re.search(r'[( ]Debian:', line)):
            match = re.match(r'Inst (\S+)(?: \[([^\]]*)\])? \((\S+)', line)
            if match:
                found.append((match.group(1), match.group(2) or '', match.group(3)))
    return found


def security_updates(simulation):
    return [name for name, _, _ in security_details(simulation)]


def stamp():
    return datetime.datetime.now().strftime('%Y-%m-%d %H:%M')


# --- Copias de las bases de datos --------------------------------------------
# Todo lo que sea una base en un CT se copia al nodo cada noche y antes de tocarlo.

COPIES = '/var/lib/aprobaciones/copias'     # solo para root
KEEP_COPIES = 7
MIRROR = CFG['copias_segundo_disco']        # punto de montaje en otro disco; vacío, sin segunda copia
_MYSQL = 'export MYSQL_PWD="${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}"; '
_DUMP = ('t=$(command -v mysqldump || command -v mariadb-dump); '
         'exec "$t" -uroot --all-databases --single-transaction')
_COUNT = ('t=$(command -v mysql || command -v mariadb); exec "$t" -uroot -N -e '
          '"select count(*) from information_schema.tables where table_schema not in '
          "('mysql','sys','information_schema','performance_schema')\"")
# En Docker: por programa, (volcado, cuántas tablas). La clave sale del entorno del contenedor.
DATABASES = {
    'postgres': ('exec pg_dumpall -U "${POSTGRES_USER:-postgres}"',
                 'U="${POSTGRES_USER:-postgres}"; exec psql -U "$U" -d "${POSTGRES_DB:-$U}" -Atc '
                 '"select count(*) from information_schema.tables where table_schema not in '
                 "('pg_catalog','information_schema')\""),
    'mysqld': (_MYSQL + _DUMP, _MYSQL + _COUNT),
    'mariadbd': (_MYSQL + _DUMP, _MYSQL + _COUNT),
}
# Las filas de cada tabla: primero escribe las preguntas y luego las hace.
_ASK = ('select concat("select \'", table_schema, ".", table_name, "\', count(*) from `", table_schema, "`.`", table_name, '
        '"`;") from information_schema.tables where table_type = "BASE TABLE" and table_schema not in '
        '("mysql","sys","information_schema","performance_schema")')
ROWS = {server: _MYSQL + 't=$(command -v mysql || command -v mariadb); q=$("$t" -uroot -N -e ' + shlex.quote(_ASK)
        + ') && printf %s "$q" | "$t" -uroot -N' for server in ('mysqld', 'mariadbd')}
# Instaladas en el propio CT, sin Docker: se vuelcan como root por el socket.
NATIVE = {'postgresql': 'exec su postgres -c pg_dumpall',
          'mariadb': 'exec mariadb-dump --all-databases --single-transaction',
          'mysql': 'exec mysqldump --all-databases --single-transaction'}
ENGINES = {'postgres': 'PostgreSQL', 'mysqld': 'MySQL', 'mariadbd': 'MariaDB',
           'postgresql': 'PostgreSQL', 'mariadb': 'MariaDB', 'mysql': 'MySQL'}
# Corre dentro del CT. Un fichero es una base si lo dice su cabecera, no su nombre.
FINDER = r'''
import json, os, shutil, subprocess, sys

root = sys.argv[1]
found = dict(servidores=[], nativos=[], ficheros=[])

def out(*argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=60)

if root == '/' and shutil.which('docker'):
    ids = out('docker', 'ps', '-q')
    if ids.returncode:
        raise SystemExit('docker no contesta')
    if ids.stdout.split():
        listed = out('docker', 'inspect', '--format', '{{.Name}} {{json .Config.Cmd}}',
                     *ids.stdout.split())
        if listed.returncode:
            raise SystemExit('docker inspect ha fallado')
        for line in listed.stdout.splitlines():
            name, _, command = line.strip().lstrip('/').partition(' ')
            first = str((json.loads(command or 'null') or [''])[0]).rsplit('/', 1)[-1]
            if first in ('postgres', 'mysqld', 'mariadbd'):
                found['servidores'].append([name, first])
if root == '/' and shutil.which('systemctl'):
    for service in ('postgresql', 'mariadb', 'mysql'):
        if out('systemctl', 'is-active', service).stdout.strip() == 'active':
            found['nativos'].append(service)
    if 'mariadb' in found['nativos'] and 'mysql' in found['nativos']:
        found['nativos'].remove('mysql')                # alias del mismo servicio

top = {'proc', 'sys', 'dev', 'run', 'tmp', 'usr', 'etc'}
paths = {'var/log', 'var/cache', 'var/lib/apt', 'var/lib/dpkg', 'var/lib/command-not-found',
         'var/lib/containerd'}

def skipped(parent, name):
    where = os.path.relpath(os.path.join(parent, name), root).replace(os.sep, '/')
    low = name.lower()
    return (where in top or where in paths or name in ('node_modules', '.cache', 'overlay2')
            or 'backup' in low or 'copia' in low
            or (os.path.dirname(where) == 'var/lib/docker' and name != 'volumes'))

for parent, folders, files in os.walk(root):
    folders[:] = [f for f in folders if not skipped(parent, f)]
    for name in files:
        if (not name.lower().endswith(('.db', '.db3', '.sqlite', '.sqlite3'))
                or os.path.relpath(parent, root).replace(os.sep, '/') == 'var/lib/docker/volumes'):
            continue
        path = os.path.join(parent, name)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        with open(path, 'rb') as handle:
            head = handle.read(20)
        if head.startswith(b'SQLite format 3'):
            found['ficheros'].append([path, 'sqlite'])
        elif head[16:20] == bytes.fromhex('edda0ced'):
            found['ficheros'].append([path, 'bolt'])
print(json.dumps(found))
'''
# La copia de SQLite usa su propia API: sale entera aunque la aplicación esté escribiendo.
COPIER = r'''
import os, shutil, sqlite3, sys, tempfile, urllib.parse

path, kind = sys.argv[1], sys.argv[2]
handle, spare = tempfile.mkstemp()
os.close(handle)
try:
    if kind == 'sqlite':
        source = sqlite3.connect('file:' + urllib.parse.quote(path) + '?mode=ro', uri=True)
        target = sqlite3.connect(spare)
        source.backup(target)
        target.close()
        source.close()
    else:
        shutil.copyfile(path, spare)
    with open(spare, 'rb') as done:
        shutil.copyfileobj(done, sys.stdout.buffer)
finally:
    os.unlink(spare)
'''


def prune(path, keep):
    """De la serie de «path» (misma base, distinta fecha) quedan las «keep» últimas."""
    series, suffix = re.fullmatch(r'(.+\.)\d{14}(\.(?:sql|db)\.gz)', path.name).groups()
    for old in sorted(path.parent.glob(series + '[0-9]' * 14 + suffix))[:-keep]:
        old.unlink()


def mirror(path):
    """Repite la copia en el segundo disco. Sin él montado no se escribe nada en su hueco."""
    if not MIRROR:
        return
    if not os.path.ismount(MIRROR):
        raise OSError(f'el segundo disco no está montado en {MIRROR}')
    target = Path(MIRROR) / Path(path).name
    half = target.with_name(target.name + '.a-medias')
    try:
        with open(path, 'rb') as source, \
                os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as out:
            shutil.copyfileobj(source, out)
        half.replace(target)
    finally:
        half.unlink(missing_ok=True)
    prune(target, KEEP_COPIES)


def databases(node, ct):
    """Todas las bases de un CT. Sin respuesta válida es un error, nunca «no hay»."""
    listed = node.databases_listing(ct)
    found = []
    for container, server in listed.get('servidores', []):
        found.append(dict(label=container, ext='sql', kind=server, where=f'en {container}',
                          argv=['docker', 'exec', container, 'sh', '-c', DATABASES[server][0]]))
    for service in listed.get('nativos', []):
        found.append(dict(label=service, ext='sql', kind=service, where='del equipo',
                          argv=['sh', '-c', NATIVE[service]]))
    for path, kind in listed.get('ficheros', []):
        short_path = path.replace('/var/lib/docker/volumes/', '/').replace('/_data/', '/')
        found.append(dict(label=re.sub(r'[^\w.-]+', '_', short_path.strip('/')), ext='db', kind=kind,
                          where=path.rsplit('/', 1)[-1], argv=['python3', '-c', COPIER, path, kind]))
    return found


def describe(found):
    """«PostgreSQL en tienda-db-1, SQLite datos.db», para la tarjeta."""
    names = [f"{ENGINES.get(d['kind'], 'SQLite' if d['kind'] == 'sqlite' else 'BoltDB')} {d['where']}"
             for d in found]
    return ', '.join(names[:4]) + (f' y {len(names) - 4} más' if len(names) > 4 else '')


def backup(node, ct, problems=None):
    """Copia al nodo todas las bases del CT. Intenta todas y lanza si alguna no se deja.

    Lo que falle en el segundo disco no detiene nada (la copia ya está): se apunta."""
    stamp_ = datetime.datetime.now().strftime('%Y%m%d%H%M%S')
    kept, failed = [], []
    for base in databases(node, ct):
        path = f"{COPIES}/ct{ct}.{base['label']}.{stamp_}.{base['ext']}.gz"
        try:
            node.export(ct, base['argv'], path, keep=KEEP_COPIES)
            kept.append(path)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            failed.append(f"{base['label']}: {str(exc)[-120:]}")
            continue
        try:
            mirror(path)
        except OSError as exc:
            note = f"CT {ct}, segunda copia de {base['label']}: {str(exc)[-120:]}"
            print(f'    {note}', file=sys.stderr, flush=True)
            if problems is not None:
                problems.append(note)
    if failed:
        raise RuntimeError('; '.join(failed))
    return kept


def backup_all(node, cts):
    """La copia de cada noche. Lo que falle queda apuntado para avisar por Telegram."""
    failed = []
    for ct, name in cts:
        try:
            with impacto.Vigia(ct, 'Copia de seguridad', own=(ct,), brake=lambda: None):
                print(f'    CT {ct} · {name}: {len(backup(node, ct, failed))} copia(s)', flush=True)
        except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
            failed.append(f'{name} (CT {ct}): {str(exc)[-200:]}')
            print(f'    CT {ct}: COPIA FALLIDA: {exc}', file=sys.stderr, flush=True)
    Path(COPIES).mkdir(mode=0o700, parents=True, exist_ok=True)
    Path(COPIES, 'fallos.json').write_text(json.dumps(dict(fecha=stamp(), fallos=failed)),
                                           encoding='utf-8')
    return failed


def rules(node):
    """La política común: la misma para los parches de las 04:00 y para el bot."""
    return politicas.Policy(CFG, node, excluded(read_local('parches-excluir.txt')),
                            old=os.path.dirname(STATE))


def stale(listing, now):
    """Solo los snapshots propios: los tuyos no se tocan."""
    limit_date = (now - datetime.timedelta(hours=KEEP_HOURS)).strftime('%Y%m%d%H%M')
    return [name for name, made in re.findall(r'(antes_parches_(\d{12}))', listing) if made < limit_date]


def weight(ct):
    """Primero los equipos que no llevan nada tuyo: si un parche sale mal, que se vea ahí."""
    return any(spec['ct'] == ct for spec in CFG['despliegues'].values())


def patch(node, ct, simulate=False, who='noche', policy=None, avoid=(), **when):
    """Parches de seguridad con snapshot previo y marcha atrás si algo deja de funcionar.

    Lanza politicas.Refused si la política no deja tocar ese CT."""
    policy = policy or rules(node)
    if not simulate:
        policy.require(ct, 'parches', who, **when)
        with politicas.grant(ct):
            node.expire(ct)
    node.refresh(ct)
    details = security_details(node.simulation(ct))
    packages = [name for name, _, _ in details]
    if not packages:
        print(f'    CT {ct}: sin parches de seguridad pendientes')
        return
    if simulate:
        print(f'    CT {ct}: instalaría {len(packages)}: {", ".join(packages)}')
        return

    # Con la versión: si publican una corregida, se vuelve a intentar.
    wanted = [f'{name} {new}' for name, _, new in details]
    if (node.patch_status(ct) or {}).get('fallidos') == wanted:
        print(f'    CT {ct}: los mismos parches ya fallaron; se esperan versiones nuevas')
        return
    if set(wanted) & set(avoid):
        print(f'    CT {ct}: lo mismo ha salido mal en otro equipo esta noche; se espera a saber por qué')
        return
    count = '1 parche' if len(packages) == 1 else f'{len(packages)} parches'
    with policy.permit(ct, 'parches', who, f'{count} de seguridad', **when, pedidos=wanted,
                       versiones=[f'{n} {old} → {new}' for n, old, new in details][:20]) as op:
        apply_patches(node, ct, op, policy, details, wanted)
    return True


def apply_patches(node, ct, op, policy, details, wanted):
    packages, began = [name for name, _, _ in details], time.time()

    def record(state, result, count=0, failed=None, **data):
        """El resultado queda en el disco; la actuación se cierra lo último."""
        print(f'    CT {ct}: {state}', flush=True)
        if result == 'revisar':
            policy.block(ct, state, data.get('snapshot'), op.id)
        node.save_patch(ct, dict(fecha=stamp(), estado=state, paquetes=count, fallidos=failed,
                                 detalle=[f'{n} {old} → {new}' for n, old, new in details][:20]))
        if op.changed and result != 'revisar':
            sincronia.note(ct, 'parches', time.time(), began, op.id)
        op.finish(result, state, **data)

    if node.free_mb(ct) < MIN_FREE_MB:
        return record('Sin espacio libre: no se ha tocado', 'sin cambios')
    try:
        copies = backup(node, ct)
    except politicas.ERRORS as exc:
        return record(f'Sin copia de la base, no se ha tocado: {str(exc)[-200:]}', 'sin cambios')
    op.step('copia', copias=[Path(copy).name for copy in copies])
    before = node.health(ct)
    name = 'antes_parches_' + datetime.datetime.now().strftime('%Y%m%d%H%M')
    op.step('snapshot', snapshot=name)
    try:
        node.snapshot(ct, name)
    except politicas.ERRORS as exc:
        tidy(node.remove, ct, name)          # por si quedó a medio hacer
        return record(f'Sin snapshot, no se ha tocado: {exc}', 'sin cambios')
    op.step('cambio', antes=recuperacion.packed(before))
    restarted = False
    try:
        node.upgrade(ct, packages)
        # Con librerías nuevas, lo que ya estaba arrancado sigue usando las viejas.
        restarted = node.needs_restart(ct)
        if restarted:
            node.restart(ct)
        op.step('comprobar')
        reasons = settled(node, ct, before)
    except politicas.ERRORS as exc:
        reasons = [str(exc)]
    if not reasons:
        record('Actualizado y reiniciado' if restarted else 'Actualizado', 'hecho', len(packages))
        return tidy(node.drop_old, ct, name)
    op.step('vuelta atrás')
    try:
        node.rollback(ct, name)
        missing = settled(node, ct, before)
        why = f'deshecho pero {"; ".join(missing)} (snapshot {name})' if missing else ''
    except politicas.ERRORS as exc:
        why = f'no se pudo volver al snapshot {name}: {exc}'
    if why:
        return record(f'REVISAR A MANO, {why}', 'revisar', failed=wanted, snapshot=name,
                      recuperacion='no ha funcionado')
    record('Deshecho: ' + '; '.join(reasons), 'deshecho', failed=wanted,
           recuperacion='vuelta al snapshot, comprobado')
    tidy(node.drop_old, ct, None)            # ya se volvió a él: no hace falta conservarlo


def tidy(task, *args):
    """Limpieza que puede esperar: si falla, el resultado ya conseguido sigue valiendo."""
    try:
        task(*args)
    except politicas.ERRORS as exc:
        print(f'    limpieza pendiente: {exc}', file=sys.stderr, flush=True)


def night(node, only=None, simulate=False):
    """Los parches de cada noche: primero lo que un corte dejó a medias, luego las copias y al
    final los CT uno a uno; Monitoring, si se ha pedido, el último. Devuelve los que fallaron."""
    policy = rules(node)
    if not simulate:
        recuperacion.recover(node, policy)
        if not only:
            backup_all(node, running(monitor=True))   # todos, se parcheen o no, y aunque haya carga
    if not ready('parchear'):
        print('El nodo está cargado: queda para el siguiente turno.')
        return []
    cts = node.eligible() + (node.monitoring() if CFG.get('parchear_monitoring') else [])
    failed, avoid = [], set()
    for ct, name in sorted((item for item in cts if not only or item[0] in only), key=lambda item: (item[0] == MONITOR, weight(item[0]))):
        print(f'CT {ct} · {name}…', flush=True)
        try:
            if simulate and policy.decide(ct, 'parches', 'noche'):
                raise politicas.Refused(policy.decide(ct, 'parches', 'noche'))
            done = patch(node, ct, simulate, policy=policy, avoid=avoid)
            avoid |= set((done and node.patch_status(ct) or {}).get('fallidos') or ())
        except politicas.Refused as no:
            print(f'    CT {ct}: no se toca. {no}', flush=True)
            continue
        except politicas.ERRORS as exc:
            failed.append(ct)
            print(f'    CT {ct}: ERROR: {exc}', file=sys.stderr, flush=True)
            continue
        if done and (ct != MONITOR or node.has_agent(ct)):
            try:
                analyze(node, ct)
            except politicas.ERRORS as exc:
                failed.append(ct)
                print(f'    CT {ct}: parcheado, pero sin analizar: {exc}', file=sys.stderr, flush=True)
    return failed


def check_system(data):
    family = (data.get('Metadata') or {}).get('OS', {}).get('Family')
    if family not in ('debian', 'ubuntu') or not any(
            r.get('Packages') for r in data.get('Results') or []):
        raise RuntimeError('Trivy no reconoció el sistema; no se publica como limpio.')


def author(ct):
    """Lo último que se ha cambiado en ese equipo desde el análisis anterior, para saber de quién es el mérito."""
    before = fallos.read(ct)
    done = [op for op in historial.Journal().operations(ct) if before and op.get('resultado') == 'hecho'
            and op.get('fin', 0) >= int(before['hora'])]
    return done[-1] if done else None


def analyze(node, ct):
    """Analiza un equipo entero. Guarda todo en el nodo y manda al panel un resumen."""
    impacto.hold()
    # Frenar aquí es copiar más despacio; un análisis no se para, porque nada lo repetiría hasta mañana.
    with impacto.Vigia(ct, 'Análisis', own=(ct, MONITOR), brake=lambda: None), sincronia.analysing(ct) as say:
        return analyze_all(node, ct, say)


def analyze_all(node, ct, say):
    found = fallos.Analisis(ct, time.time())
    # Solo descarga las listas: no instala ni cambia ningún programa.
    try:
        node.refresh(ct)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f'    CT {ct}: no se pudieron refrescar las listas APT: {exc}', file=sys.stderr)
    say(0, 0, SYSTEM)
    files = {path: node.read(ct, path) for path in SYSTEM_FILES}
    files = {path: text for path, text in files.items() if text is not None}
    data = node.scan_system(ct, files)
    check_system(data)
    found.scanner = node.scanner()          # después del primero, que es cuando baja su base si es vieja
    found.add(SYSTEM, '', data)
    rows, findings = parse(data, SYSTEM)
    candidates = node.apt_candidates(ct, SELECTED)
    for row in rows:
        if row['dependencia'] in candidates:
            row['version'], row['declarada'] = candidates[row['dependencia']]

    targets, cache, containers = [], {}, node.containers(ct)
    for number, (name, image, size) in enumerate(containers, 1):
        say(number, len(containers) + 2, name)
        if image not in cache:
            cache[image] = node.scan_image(ct, image, size)
        if not cache[image].get('Results'):
            raise RuntimeError(f'Trivy no devolvió resultados para {name}.')
        found.add(name, image, cache[image])
        packages, flaws = parse(cache[image], name)
        rows += packages
        findings += flaws
        targets.append(name)

    history = node.history(ct)
    known = history.get('versiones', {})

    say(len(containers) + 1, len(containers) + 2, MANUAL)
    stopped = node.stopped(ct)
    unwatched = [(name, 'Contenedor parado: no se analiza') for name in stopped]
    try:
        data, programs = node.scan_programs(ct)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        unwatched.append((MANUAL, f'No se pudieron analizar: {exc}'))
        found.missing(MANUAL, exc)
    else:
        if data:
            packages, flaws = parse(data, MANUAL)
            if packages:
                found.add(MANUAL, '', data)
                rows += packages
                findings += flaws
                targets.append(MANUAL)
            seen = {r.get('Target') for r in data.get('Results') or [] if r.get('Packages')}
            unwatched += [(path, 'Programa sin datos de versión')
                          for path in programs if path.lstrip('/') not in seen][:20]
    rows += [dict(nombre=UNWATCHED, dependencia=name, version='—', declarada=why, origen=MARK)
             for name, why in unwatched]
    current = versions([r for r in rows if r['nombre'] not in (UNWATCHED, CHANGE)])
    today = stamp()
    log = (diff(known, current, today) + history.get('cambios', []))[:MAX_CHANGES]
    rows += log
    patched = node.patch_status(ct)
    if patched:
        rows.append(dict(nombre=PATCHES, dependencia=patched['estado'][:96],
                         version=str(patched['paquetes']), declarada=patched['fecha'], origen=MARK))

    for name in stopped:
        found.missing(name, 'Contenedor parado: no se analiza', stopped=True)

    # Todo analizado: solo ahora se guarda, primero entero en el nodo y luego el resumen en el CT.
    kept = fallos.store(found, lambda name, raw: node.rescan(raw), author(ct))
    if kept is None:
        raise RuntimeError('Ya hay un análisis más nuevo de este equipo.')
    for name in dict.fromkeys(row['fuente'].removeprefix('Trivy / ') for row in kept):      # hoy no se ha podido mirar
        findings += [{k: row[k] for k in ('paquete', 'version', 'corregida', 'cve', 'prioridad', 'fuente')}
                     for row in kept if row['fuente'] == f'Trivy / {name}']
        targets += [name] if name not in (SYSTEM, *targets) else []
    previous = {}
    for path in (APPS, FINDINGS):
        text = node.read(ct, path)
        previous[path] = json.loads(text) if text and text.strip() else []
        if text is not None:
            node.write(ct, path + '.previo', text)
    rows += summary(findings, [SYSTEM, *targets])
    rows += enrich(node, findings, [SYSTEM, *targets])
    rows, findings = limit(merge_apps(previous[APPS], rows, targets),
                           merge_findings(previous[FINDINGS], findings))
    node.write(ct, APPS, json.dumps(rows, ensure_ascii=False))
    node.write(ct, FINDINGS, json.dumps(findings, ensure_ascii=False))
    sincronia.Cola().analyzed(ct, found.at, node.written_at(ct, FINDINGS))
    node.send(ct)
    node.save_history(ct, {'versiones': {**known, **current}, 'cambios': log})
    return len(rows), len(findings)


def running(monitor=False):
    """Los encendidos. Los clones de las pruebas no cuentan: ni se inventarían, ni se investigan, ni se avisa de ellos."""
    listing = subprocess.check_output(['pct', 'list'], text=True).splitlines()[1:]
    return [(int(parts[0]), parts[-1]) for parts in (line.split() for line in listing)
            if parts[1] == 'running' and (monitor or int(parts[0]) != MONITOR) and not a_clone(parts[0], parts[-1])]


def started():
    """Qué contenedores hay arrancados según el propio Linux, sin pedírselo a Proxmox. None si no se sabe."""
    try:
        return tuple(sorted(name for name in os.listdir(CGROUPS) if name.isdigit()))
    except OSError:
        return None


def a_clone(ct, name):
    """Lo dice su marca, no solo el nombre. Si no se puede leer y se llama así, se deja fuera."""
    if not name.startswith(sandbox.PREFIX):
        return False
    try:
        return sandbox.owned(subprocess.check_output(['pct', 'config', ct], text=True))
    except (OSError, subprocess.CalledProcessError):
        return True


def load_installer(path):
    """Las funciones de alta de agentes de nodo.py, sin abrir su menú."""
    spec = importlib.util.spec_from_file_location('instalador_agentes', path)
    module = importlib.util.module_from_spec(spec)
    previous = os.umask(0o077)
    os.umask(previous)
    try:
        spec.loader.exec_module(module)
    finally:
        os.umask(previous)      # nodo.py la cambia al cargarse
    return module


def excluded(text):
    return {int(word) for word in (line.split('#')[0].strip() for line in text.splitlines())
            if word.isdigit()}


def changed(before, now):
    return sorted(ct for ct, items in now.items() if before.get(str(ct)) != items)


def enrol(node, skip):
    for ct, name in node.unmanaged():
        if ct in skip:
            continue
        print(f'CT {ct} · {name}: instalando agente…', flush=True)
        try:
            policy = rules(node)
            policy.require(ct, 'alta', 'noche')
            with politicas.grant(ct):
                node.install(ct)
            policy.journal.note(ct, 'alta', 'noche', 'hecho', 'Agente instalado')
        except (RuntimeError, ValueError, OSError, SystemExit,
                subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            print(f'    CT {ct} sin agente: {str(exc)[:160]}', flush=True)


class Node:
    KEEP = 600      # segundos que vale lo ya preguntado

    def remembered(self, key, seconds, ask):
        """Cada orden «pct» es cara y el bot pregunta qué equipos hay varias veces por vuelta.
        Un sí vale un rato; un no o un fallo se vuelve a preguntar."""
        kept, now = self.__dict__.setdefault('_kept', {}), time.monotonic()
        if key in kept and now - kept[key][0] < seconds:
            return kept[key][1]
        value = ask()
        if value:
            kept[key] = now, value
        return value

    def listed(self, monitor=False):
        """La lista vale mientras sigan arrancados los mismos: apagar o encender uno se nota al momento."""
        now_on = started()
        if now_on is None:
            return running(monitor)
        return self.remembered(('lista', monitor, now_on), self.KEEP, lambda: running(monitor))

    def run(self, ct, *args, input=None, timeout=120):
        done = subprocess.run(['pct', 'exec', str(ct), '--', *args], input=input,
                              capture_output=True, text=True, errors='replace', timeout=timeout)
        if done.returncode:
            failure = RuntimeError(f'CT {ct}: {args[0]} falló: {done.stderr.strip()[-300:]}')
            failure.detail = done.stderr.strip()[-6000:]
            raise failure
        return done.stdout

    def read(self, ct, path):
        out = self.run(ct, 'sh', '-c', 'if [ -f "$1" ]; then echo si; cat "$1"; else echo no; fi',
                       'sh', path)
        found, _, text = out.partition('\n')
        return text if found == 'si' else None

    def write(self, ct, path, text):
        self.run(ct, 'sh', '-c', 'umask 077; cat > "$1.tmp" && mv "$1.tmp" "$1"', 'sh', path,
                 input=text)

    def has_agent(self, ct):
        try:
            return self.remembered(('agente', ct), self.KEEP, lambda: bool(
                self.run(ct, 'sh', '-c', 'test -s /etc/infra/key && echo si || true').strip()))
        except (RuntimeError, subprocess.TimeoutExpired) as exc:     # uno colgado no para al resto
            print(f'CT {ct} no contesta: {exc}', file=sys.stderr, flush=True)
            return False

    def eligible(self):
        """Los que llevan agente. Monitoring no sale aquí aunque lo lleve: va siempre el último."""
        return [(ct, name) for ct, name in self.listed() if self.has_agent(ct)]

    def monitoring(self):
        return [(ct, name) for ct, name in self.listed(monitor=True) if ct == MONITOR]

    def watched(self):
        """Los que se analizan: todos los que llevan agente, Monitoring incluido."""
        return self.eligible() + [item for item in self.monitoring() if self.has_agent(item[0])]

    def containers(self, ct):
        if not self.run(ct, 'sh', '-c', 'command -v docker || true').strip():
            return []
        ids = self.run(ct, 'docker', 'ps', '-q').split()
        if not ids:
            return []
        found = []
        for item in json.loads(self.run(ct, 'docker', 'inspect', *ids)):
            image = item['Image']
            try:
                size = self.run(ct, 'docker', 'image', 'inspect', '--format', '{{.Size}}', image)
            except RuntimeError as exc:
                if 'No such image' not in str(exc):
                    raise
                # La imagen se borró con el contenedor en marcha: se analiza el contenedor.
                image = 'contenedor:' + item['Id']
                size = self.run(ct, 'docker', 'inspect', '--size', '--format', '{{.SizeRootFs}}',
                                item['Id'])
            found.append((item['Name'].lstrip('/'), image, int(size)))
        return found

    def apt_candidates(self, ct, names):
        result = {}
        for name in names:
            fields = dict(line.strip().split(': ', 1)
                          for line in self.run(ct, 'apt-cache', 'policy', name).splitlines()
                          if line.strip().startswith(('Installed: ', 'Candidate: ')))
            if fields.get('Installed') not in (None, '(none)'):
                result[name] = (fields['Installed'], fields.get('Candidate', '—'))
        return result

    def intelligence(self):
        """Las listas públicas y la edad de la base de Trivy del CT de Monitoring."""
        if inteligencia is None:
            raise RuntimeError('inteligencia.py no está instalado')
        if not hasattr(self, 'intel'):
            self.intel = inteligencia.Intel()
        try:
            text = self.run(MONITOR, 'cat', inteligencia.TRIVY_DB)
        except (RuntimeError, subprocess.TimeoutExpired):
            text = None
        return self.intel, inteligencia.db_age(text, time.time())

    def free(self):
        return int(self.run(MONITOR, 'df', '-PB1', '/var/tmp').splitlines()[-1].split()[3])

    def workdir(self):
        return self.run(MONITOR, 'mktemp', '-d', '/var/tmp/analisis.XXXXXX').strip()

    def cleanup(self, path):
        if path.startswith('/var/tmp/analisis.'):
            try:
                self.run(MONITOR, 'rm', '-rf', '--', path)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                # El análisis ya está hecho: no se tira por no poder limpiar.
                print(f'    Aviso: quedó sin borrar {path} en el CT {MONITOR}: {exc}', file=sys.stderr)

    def trivy(self, *args):
        # Con la carpeta fija: sin ella, al no haber HOME, Trivy usa /tmp y la edad que se avisa
        # es la de otra base.
        cache = [] if inteligencia is None else \
            ['--cache-dir', inteligencia.TRIVY_DB.removesuffix('/db/metadata.json')]
        return json.loads(self.run(MONITOR, 'trivy', *cache, *args, '--scanners', 'vuln',
                                   '--list-all-pkgs', '--format', 'json', '--quiet',
                                   '--timeout', '20m', timeout=1300))

    def scanner(self):
        """Qué Trivy es y de cuándo es su base: sin saberlo no se puede comparar un análisis con otro."""
        cache = [] if inteligencia is None else ['--cache-dir', inteligencia.TRIVY_DB.removesuffix('/db/metadata.json')]
        seen = json.loads(self.run(MONITOR, 'trivy', *cache, 'version', '--format', 'json'))
        return dict(version=seen['Version'], base=seen['VulnerabilityDB']['UpdatedAt'])

    def rescan(self, raw):
        """{(CVE, paquete)} que la base de hoy encuentra en un inventario guardado."""
        work = self.workdir()
        try:
            self.write(MONITOR, work + '/antes.json', json.dumps(raw))
            self.run(MONITOR, 'trivy', 'convert', '--quiet', '--format', 'cyclonedx', '--output', work + '/lista.json',
                     work + '/antes.json')
            data = self.trivy('sbom', work + '/lista.json')
        finally:
            self.cleanup(work)
        return {(flaw['VulnerabilityID'], flaw['PkgName']) for result in data.get('Results') or []
                for flaw in result.get('Vulnerabilities') or []}

    def scan_system(self, ct, files):
        work = self.workdir()
        try:
            for path, text in files.items():
                target = work + path
                self.run(MONITOR, 'mkdir', '-p', target.rsplit('/', 1)[0])
                self.write(MONITOR, target, text)
            return self.trivy('rootfs', work)
        finally:
            self.cleanup(work)

    def scan_image(self, ct, image, size):
        if self.free() < 2 * size + RESERVE:
            raise RuntimeError(f'CT {MONITOR} sin espacio libre para la imagen de {size} bytes.')
        work = self.workdir()
        try:
            if image.startswith('contenedor:'):
                root = work + '/raiz'
                self.pipe(ct, ['docker', 'export', image.removeprefix('contenedor:')],
                          'mkdir "$1" && tar -xf - -C "$1" --no-same-owner '
                          '--no-same-permissions --exclude="dev/*"', root)
                return self.trivy('rootfs', root)
            self.pipe(ct, ['docker', 'save', image], 'cat > "$1"', work + '/imagen.tar')
            return self.trivy('image', '--input', work + '/imagen.tar')
        finally:
            self.cleanup(work)

    def scan_programs(self, ct):
        listed = self.run(ct, 'sh', '-c', LISTING, timeout=600).splitlines()
        if not listed:
            return None, []
        size = self.run(ct, 'sh', '-c', f"{{ {LISTING}; }} | tr '\\n' '\\0' |"
                        " du -cb --files0-from=- | tail -1", timeout=600)
        if self.free() < 2 * int(size.split()[0]) + RESERVE:
            raise RuntimeError(f'CT {MONITOR} sin espacio libre para los programas.')
        work = self.workdir()
        try:
            self.pipe(ct, ['sh', '-c', f'{{ {LISTING}; }} | tar -cf - -T -'],
                      'mkdir "$1" && tar -xf - -C "$1" --no-same-owner --no-same-permissions',
                      work + '/raiz')
            programs = [p for p in listed if not p.endswith(('.json', '.jar', '/METADATA', '/PKG-INFO'))]
            return self.trivy('rootfs', work + '/raiz'), programs
        finally:
            self.cleanup(work)

    def stopped(self, ct):
        if not self.run(ct, 'sh', '-c', 'command -v docker || true').strip():
            return []
        return self.run(ct, 'docker', 'ps', '-a', '--filter', 'status=exited',
                        '--format', '{{.Names}}').split()

    def unmanaged(self):
        managed = {ct for ct, _ in self.watched()}
        return [(ct, name) for ct, name in running(monitor=True) if ct not in managed]

    def install(self, ct):
        """Alta del agente con el instalador que ya se usa, sin preguntas."""
        installer = load_installer(beside(AGENT_MENU))
        ident = str(ct)
        installer.M = str(MONITOR)
        installer.running = {str(c): n for c, n in running()}
        if ct == MONITOR:       # el menú no se ofrece a sí mismo; aquí es un equipo más
            suitable = installer.compatible

            def compatible(i):
                own, installer.M = installer.M, ''
                try:
                    return suitable(i)
                finally:
                    installer.M = own
            installer.compatible = compatible
        if not installer.compatible(ident):
            raise RuntimeError('no es un Debian/Ubuntu con systemd')
        if installer.npm(ident):
            raise RuntimeError('es Nginx Proxy Manager: instalar a mano')
        address = installer.ipv4(ident)
        if not address or not ipaddress.ip_address(address).is_private:
            raise RuntimeError('sin una IP privada única')
        installer.handle(ident, 'alta')

    def refresh(self, ct):
        self.run(ct, 'sh', '-c', 'apt-get update -qq && { systemctl start infra-updates.service || true; }',
                 timeout=600)

    def simulation(self, ct):
        return self.run(ct, 'apt-get', '-s', 'upgrade', timeout=600)

    def free_mb(self, ct):
        return int(self.run(ct, 'df', '-PBM', '/').splitlines()[-1].split()[3].rstrip('M'))

    def working(self, ct):
        """Contenedor -> (veces reiniciado, desde cuándo), solo los que están bien ahora mismo."""
        found = {}
        for line in self.run(ct, 'sh', '-c', CONTAINERS).splitlines():
            name, state, count, since, *health = line.split()
            if state == 'running' and (not health or health[0] == 'healthy'):
                found[name.lstrip('/')] = (count, since)
        return found

    def health(self, ct):
        """Servicios caídos, contenedores que se sostienen y puertos abiertos.

        Uno que se reinicia en bucle parece en marcha casi siempre: se mira dos veces, y solo
        cuenta el que sigue siendo el mismo."""
        docker = self.working(ct)
        if docker:
            time.sleep(WATCH)
            again = self.working(ct)
            docker = {name for name, seen in docker.items() if again.get(name) == seen}
        failed = self.run(ct, 'systemctl', '--failed', '--plain', '--no-legend')
        ports = self.run(ct, 'ss', '-ltnH')
        return ({line.split()[0] for line in failed.splitlines() if line.strip()},
                set(docker),
                {line.split()[3].rsplit(':', 1)[1] for line in ports.splitlines() if line.strip()
                 and not line.split()[3].startswith(('127.', '[::1]'))})

    def pct(self, *args):
        if args[0] in politicas.CHANGES:
            politicas.check(args[1])
        # Rendirse con un clon no lo para: seguiría copiando por debajo, con el equipo bloqueado.
        limit = 3 * 3600 if args[0] == 'clone' else 900
        done = subprocess.run(['pct', *args], capture_output=True, text=True, timeout=limit)
        if done.returncode:
            raise RuntimeError(f'pct {args[0]}: {done.stderr.strip()[-200:]}')
        return done.stdout

    def host(self, *args):
        done = subprocess.run(list(args), capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise RuntimeError(f'{args[0]}: {done.stderr.strip()[-200:]}')
        return done.stdout

    def snapshot(self, ct, name):
        self.pct('snapshot', str(ct), name)

    def upgrade(self, ct, packages):
        politicas.check(ct)
        self.run(ct, 'env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '--only-upgrade',
                 '-y', '-q', '-o', 'Dpkg::Options::=--force-confdef',
                 '-o', 'Dpkg::Options::=--force-confold', *packages, timeout=1800)
        time.sleep(60)  # deja que los servicios y contenedores vuelvan a arrancar

    def needs_restart(self, ct):
        return bool(self.run(ct, 'sh', '-c', "grep -l '\\.so.*(deleted)' /proc/[0-9]*/maps"
                             ' 2>/dev/null || true').strip())

    def restart(self, ct):
        self.pct('reboot', str(ct))
        time.sleep(90)  # arranque del CT y de sus contenedores

    def rollback(self, ct, name):
        try:
            self.pct('stop', str(ct))
        except RuntimeError as exc:         # ya estaba parado; si no, lo dirá la vuelta atrás
            print(f'    CT {ct}: {exc}', file=sys.stderr, flush=True)
        try:
            self.pct('rollback', str(ct), name)
        finally:
            self.wake(ct)

    def wake(self, ct):
        """Que un tropiezo al arrancar no deje el CT parado."""
        try:
            self.pct('start', str(ct))
        except (RuntimeError, subprocess.TimeoutExpired):
            time.sleep(15)
            if 'running' not in self.pct('status', str(ct)):
                self.pct('start', str(ct))

    def remove(self, ct, name):
        if name in self.pct('listsnapshot', str(ct)):
            self.pct('delsnapshot', str(ct), name)

    def drop_old(self, ct, keep):
        for name in re.findall(r'antes_parches_\d{12}', self.pct('listsnapshot', str(ct))):
            if name != keep:
                self.pct('delsnapshot', str(ct), name)

    def expire(self, ct):
        for name in stale(self.pct('listsnapshot', str(ct)), datetime.datetime.now()):
            self.pct('delsnapshot', str(ct), name)

    def patch_status(self, ct):
        try:
            with open(f'{os.path.dirname(STATE)}/parches-{ct}.json', encoding='utf-8') as source:
                return json.load(source)
        except (OSError, ValueError):
            return None

    def save_patch(self, ct, result):
        historial.write_atomic(f'{os.path.dirname(STATE)}/parches-{ct}.json', json.dumps(result))

    def history(self, ct):
        try:
            with open(f'{os.path.dirname(STATE)}/historial-{ct}.json', encoding='utf-8') as source:
                return json.load(source)
        except (OSError, ValueError):
            return {}

    def save_history(self, ct, data):
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        with open(f'{os.path.dirname(STATE)}/historial-{ct}.json', 'w', encoding='utf-8') as out:
            json.dump(data, out)

    def pipe(self, ct, source, script, target, into=None):
        """Pasa la salida de un CT a la entrada de otro: el de Monitoring, si no se dice cuál."""
        out = subprocess.Popen(['pct', 'exec', str(ct), '--', *source], stdout=subprocess.PIPE)
        done = subprocess.Popen(['pct', 'exec', str(into or MONITOR), '--', 'sh', '-c', script, 'sh', target], stdin=subprocess.PIPE)
        clock = threading.Timer(3600, lambda: (out.kill(), done.kill()))        # frenado tarda más
        clock.start()
        try:
            with contextlib.suppress(BrokenPipeError):      # el que recibe ha fallado: lo dice su código
                for piece in iter(lambda: out.stdout.read(1 << 18), b''):
                    done.stdin.write(piece)
                    impacto.breathe(len(piece))
            with contextlib.suppress(BrokenPipeError):
                done.stdin.close()
            out.stdout.close()
            broken = out.wait(timeout=60) or done.wait(timeout=1800)
        finally:
            clock.cancel()
        if broken:
            raise RuntimeError(f'CT {ct}: no se pudo exportar con {source[0]}.')

    def feed(self, ct, argv, pieces, timeout):
        """Da «pieces» a la entrada de una orden del CT. Devuelve (código, salida, errores)."""
        late = threading.Event()
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            with subprocess.Popen(['pct', 'exec', str(ct), '--', *argv], stdin=subprocess.PIPE,
                                  stdout=out, stderr=err) as done:
                clock = threading.Timer(timeout, lambda: (late.set(), done.kill()))
                clock.start()
                try:
                    with contextlib.suppress(BrokenPipeError):      # ha terminado antes: lo dice su código
                        for piece in pieces:
                            done.stdin.write(piece)
                    with contextlib.suppress(BrokenPipeError):
                        done.stdin.close()
                    done.wait()
                finally:
                    clock.cancel()
                    if done.returncode is None:
                        done.kill()
            if late.is_set():
                raise subprocess.TimeoutExpired(argv[:3], timeout)
            err.seek(0)                 # de los errores importa el primero; de la salida, el final
            out.seek(max(0, out.seek(0, 2) - (1 << 20)))
            return (done.returncode, out.read().decode('utf-8', 'replace'),
                    err.read(1 << 20).decode('utf-8', 'replace'))

    def databases_listing(self, ct):
        return json.loads(self.run(ct, 'python3', '-c', FINDER, '/', timeout=600))

    def export(self, ct, argv, path, keep=3):
        """Guarda en el nodo, comprimido y solo para root, lo que imprime una orden del CT.

        Si la orden falla o no imprime nada no queda fichero. De cada serie se guardan «keep»."""
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        half, size = path.with_name(path.name + '.a-medias'), 0
        handle = os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(handle, 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb') as packed, \
                    subprocess.Popen(['pct', 'exec', str(ct), '--', *argv],
                                     stdout=subprocess.PIPE) as out:
                clock = threading.Timer(1800, out.kill)
                clock.start()
                try:
                    for piece in iter(lambda: out.stdout.read(1 << 20), b''):
                        size += len(piece)
                        packed.write(piece)
                        impacto.breathe(len(piece))
                finally:
                    clock.cancel()
            if out.returncode or not size:
                raise RuntimeError(f'CT {ct}: el volcado ha fallado o está vacío.')
            half.replace(path)
        finally:
            half.unlink(missing_ok=True)
        prune(path, keep)

    def written_at(self, ct, path):
        """Cuándo se escribió: con eso se reconoce después en Prometheus."""
        return self.run(ct, 'stat', '-c', '%.7Y', path).strip()

    def send(self, ct):
        self.run(ct, 'systemctl', 'start', 'infra-report.service')


def units(script):
    found = {}
    for name, action, title, when in (
            ('analisis-cve', 'analizar', 'Análisis diario de CVE', '*-*-* 06:00'),
            ('analisis-cve-parches', 'parchear', 'Parches de seguridad automáticos', '*-*-* 04:00'),
            ('analisis-cve-nuevos', 'vigilar', 'CVE de lo nuevo o cambiado', 'hourly')):
        found[name + '.service'] = (f'[Unit]\nDescription={title}\n\n[Service]\nType=oneshot\n'
                                    f'ExecStart=/usr/bin/python3 {script} {action}\n'
                                    'Nice=10\nIOSchedulingClass=best-effort\nIOSchedulingPriority=7\n')
        found[name + '.timer'] = (f'[Unit]\nDescription={title}\n\n[Timer]\nOnCalendar={when}\n'
                                  'Persistent=true\n\n[Install]\nWantedBy=timers.target\n')
    return found


def ready(action, calm=None):
    """Lo pesado espera a que el nodo esté tranquilo; si no lo está, queda para otro turno."""
    if action not in ('analizar', 'parchear'):
        return True
    calm = calm or ajustes.calm
    return calm(ajustes.load()['carga']['maxima'], 90 * 60)


def schedule():
    for name, text in units(os.path.abspath(__file__)).items():
        with open('/etc/systemd/system/' + name, 'w', encoding='utf-8') as out:
            out.write(text)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', '--now', 'analisis-cve.timer',
                    'analisis-cve-nuevos.timer', 'analisis-cve-parches.timer'], check=True)
    print('Programado: parches de seguridad a las 04:00, análisis a las 06:00 y novedades cada hora. '
          'Registro: journalctl -u analisis-cve-parches -u analisis-cve')


def inventory(node, cts):
    found = {}
    for ct, _ in cts:
        try:
            found[ct] = sorted(f'{name}@{image}' for name, image, _ in node.containers(ct))
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f'CT {ct}: no se pudo listar: {exc}', file=sys.stderr)
    return found


def beside(name, here=None):
    """Junto a este script, una carpeta más arriba o en /root: según cómo se instalara."""
    here = str(here or os.path.dirname(os.path.abspath(__file__)))
    paths = [os.path.join(folder, name) for folder in (here, os.path.dirname(here), '/root')]
    return next((path for path in paths if os.path.exists(path)), paths[0])


def read_local(name):
    path = beside(name)
    if not os.path.exists(path):
        return ''
    with open(path, encoding='utf-8') as source:
        return source.read()


def load_state():
    try:
        with open(STATE, encoding='utf-8') as source:
            return json.load(source)
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, 'w', encoding='utf-8') as out:
        json.dump(state, out)


def review(node, cts):
    node.run(MONITOR, 'trivy', '--version')
    print(f'Trivy presente en CT {MONITOR}. Libre: {node.free() / 1e9:.1f} GB')
    for ct, name in cts:
        try:
            images = node.containers(ct)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f'CT {ct} · {name} · ERROR: {exc}')
            continue
        print(f'CT {ct} · {name} · {len(images)} contenedores')
        for container, image, size in images:
            note = ' (sin imagen: se analiza el contenedor)' if image.startswith('contenedor:') else ''
            print(f'    {container}: {size / 1e9:.2f} GB{note}')


def refresh_panels(script=None):
    """Si se ha añadido o quitado Cloudflare o Nginx, los paneles se rehacen; si no, no se toca nada."""
    here = Path(__file__).resolve().parent
    script = next((p for p in ([script] if script else [here / 'grafana-elite.py', here.parent / 'grafana-elite.py'])
                   if p.is_file()), None)
    if not script:
        return
    try:
        done = subprocess.run([sys.executable, str(script), 'repasar'], capture_output=True, text=True, timeout=300)
        if done.returncode:
            print('Paneles sin repasar:', done.stderr.strip()[-300:], file=sys.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print('Paneles sin repasar:', type(exc).__name__, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('revisar', 'analizar', 'vigilar', 'parchear', 'programar'), default='revisar', nargs='?')
    parser.add_argument('--ct', type=int, action='append', help='repetible; por defecto todos')
    parser.add_argument('--simular', action='store_true', help='con parchear: solo listar')
    args = parser.parse_args()
    if args.accion == 'programar':
        schedule()
        return 0
    node = Node()
    if args.accion in ('analizar', 'vigilar', 'parchear'):
        import fcntl  # solo existe en Linux
        lock = open('/run/analisis-cve.lock', 'w')
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.accion != 'parchear' and not ready(args.accion):
            print('El nodo está cargado: queda para el siguiente turno.')
            return 0
    if args.accion == 'vigilar':
        recuperacion.recover(node, rules(node))
        enrol(node, excluded(read_local('analisis-excluir.txt')))
        refresh_panels()
    cts = node.watched()
    if args.ct:
        missing = set(args.ct) - {ct for ct, _ in cts}
        if missing:
            parser.error(f'CT apagado, inexistente o sin agente: {sorted(missing)}')
        cts = [item for item in cts if item[0] in args.ct]
    if args.accion == 'revisar':
        review(node, cts)
        return 0
    if args.accion == 'parchear':
        return 1 if night(node, args.ct, args.simular) else 0
    state, present = load_state(), inventory(node, cts)
    if args.accion == 'vigilar':
        fresh = changed(state, present)
        cts = [item for item in cts if item[0] in fresh]
    failed = []
    for ct, name in cts:
        print(f'CT {ct} · {name}…', flush=True)
        try:
            apps, findings = analyze(node, ct)
            print(f'    {apps} componentes y {findings} avisos enviados', flush=True)
            if ct in present:
                state[str(ct)] = present[ct]
                save_state(state)
        except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
            failed.append(ct)
            print(f'    SIN PUBLICAR: {exc}', file=sys.stderr, flush=True)
    if failed:
        print(f'Fallaron: {failed}. Sus datos anteriores no se han tocado.', file=sys.stderr)
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
