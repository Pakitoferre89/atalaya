#!/usr/bin/env python3
"""Análisis de CVE de todos los CT. Se ejecuta en la Shell del nodo Proxmox.

Trivy solo se instala en el CT de Monitoring. De cada CT se copia la base de
paquetes y, si tiene Docker, sus imágenes en ejecución. Los resultados vuelven
a /etc/infra del CT y los envía el agente que ya tiene.
"""
import argparse
import base64
import datetime
import gzip
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

for folder in Path(__file__).resolve().parents[:2]:    # suelto en /root o dentro del repositorio
    sys.path.append(str(folder))
import ajustes
try:
    import inteligencia
except ImportError:        # instalación antigua sin el módulo: se analiza igual
    inteligencia = None

CFG = ajustes.load()
MONITOR = CFG['monitoring_ct']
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


def summary(findings, targets):
    """Totales exactos por objetivo: la lista de avisos se recorta, estos no."""
    count = {}
    for f in group(findings):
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
    unique = group(findings)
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


def worse(before, after):
    reasons = [f'falla {unit}' for unit in sorted(after[0] - before[0])]
    reasons += [f'no arranca {name}' for name in sorted(before[1] - after[1])]
    reasons += [f'nadie escucha en el puerto {port}' for port in sorted(before[2] - after[2])]
    return reasons


def patchable(cts, skip):
    return [(ct, name) for ct, name in cts if ct not in NEVER_PATCH and ct not in skip]


def stale(listing, now):
    """Solo los snapshots propios: los tuyos no se tocan."""
    limit_date = (now - datetime.timedelta(hours=KEEP_HOURS)).strftime('%Y%m%d%H%M')
    return [name for name, made in re.findall(r'(antes_parches_(\d{12}))', listing) if made < limit_date]


def patch(node, ct, simulate=False):
    """Parches de seguridad con snapshot previo y marcha atrás si algo deja de funcionar."""
    if not simulate and not (node.patch_status(ct) or {}).get('estado', '').startswith('REVISAR'):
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

    previous = node.patch_status(ct) or {}
    if previous.get('fallidos') == packages:
        print(f'    CT {ct}: los mismos parches ya fallaron; se esperan versiones nuevas')
        return

    def record(state, count=0, failed=None):
        print(f'    CT {ct}: {state}', flush=True)
        node.save_patch(ct, dict(fecha=stamp(), estado=state, paquetes=count, fallidos=failed,
                                 detalle=[f'{n} {old} → {new}' for n, old, new in details][:20]))
        return True

    if node.free_mb(ct) < MIN_FREE_MB:
        return record('Sin espacio libre: no se ha tocado')
    before = node.health(ct)
    name = 'antes_parches_' + datetime.datetime.now().strftime('%Y%m%d%H%M')
    try:
        node.snapshot(ct, name)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        return record(f'Sin snapshot, no se ha tocado: {exc}')
    restarted = False
    try:
        node.upgrade(ct, packages)
        # Con librerías nuevas, lo que ya estaba arrancado sigue usando las viejas.
        restarted = node.needs_restart(ct)
        if restarted:
            node.restart(ct)
        reasons = worse(before, node.health(ct))
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        reasons = [str(exc)]
    if reasons:
        try:
            node.rollback(ct, name)
            missing = worse(before, node.health(ct))
            if missing:
                return record(f'REVISAR A MANO, deshecho pero {"; ".join(missing)} (snapshot {name})',
                              failed=packages)
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            return record(f'REVISAR A MANO, no se pudo volver al snapshot {name}: {exc}')
        record('Deshecho: ' + '; '.join(reasons), failed=packages)
        node.drop_old(ct, None)  # ya se volvió a él: no hace falta conservarlo
        return True
    record('Actualizado y reiniciado' if restarted else 'Actualizado', len(packages))
    node.drop_old(ct, name)
    return True


def check_system(data):
    family = (data.get('Metadata') or {}).get('OS', {}).get('Family')
    if family not in ('debian', 'ubuntu') or not any(
            r.get('Packages') for r in data.get('Results') or []):
        raise RuntimeError('Trivy no reconoció el sistema; no se publica como limpio.')


def analyze(node, ct):
    # Solo descarga las listas: no instala ni cambia ningún programa.
    try:
        node.refresh(ct)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f'    CT {ct}: no se pudieron refrescar las listas APT: {exc}', file=sys.stderr)
    files = {path: node.read(ct, path) for path in SYSTEM_FILES}
    files = {path: text for path, text in files.items() if text is not None}
    data = node.scan_system(ct, files)
    check_system(data)
    rows, findings = parse(data, SYSTEM)
    candidates = node.apt_candidates(ct, SELECTED)
    for row in rows:
        if row['dependencia'] in candidates:
            row['version'], row['declarada'] = candidates[row['dependencia']]

    targets, cache = [], {}
    for name, image, size in node.containers(ct):
        if image not in cache:
            cache[image] = node.scan_image(ct, image, size)
        if not cache[image].get('Results'):
            raise RuntimeError(f'Trivy no devolvió resultados para {name}.')
        packages, found = parse(cache[image], name)
        rows += packages
        findings += found
        targets.append(name)

    history = node.history(ct)
    known = history.get('versiones', {})

    unwatched = [(name, 'Contenedor parado: no se analiza') for name in node.stopped(ct)]
    try:
        data, programs = node.scan_programs(ct)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        unwatched.append((MANUAL, f'No se pudieron analizar: {exc}'))
    else:
        if data:
            packages, found = parse(data, MANUAL)
            if packages:
                rows += packages
                findings += found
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

    # Todo analizado: solo ahora se toca el CT.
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
    node.send(ct)
    node.save_history(ct, {'versiones': {**known, **current}, 'cambios': log})
    return len(rows), len(findings)


def running():
    listing = subprocess.check_output(['pct', 'list'], text=True).splitlines()[1:]
    return [(int(parts[0]), parts[-1]) for parts in (line.split() for line in listing)
            if parts[1] == 'running' and int(parts[0]) != MONITOR]


def load_installer(path):
    """Carga la lógica de alta de monitoring-71.py sin ejecutar su menú."""
    with open(path, encoding='utf-8') as source:
        text = source.read()
    found = re.search(r"action=='agentes':.*?b64decode\('([^']+)'", text, re.S)
    if not found:
        raise RuntimeError('No se reconoce el instalador de agentes.')
    module = types.ModuleType('instalador_agentes')
    previous = os.umask(0o077)
    os.umask(previous)
    try:
        code = gzip.decompress(base64.b64decode(found.group(1))).decode()
        exec(compile(code, 'instalador_agentes', 'exec'), module.__dict__)
    finally:
        os.umask(previous)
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
            node.install(ct)
        except (RuntimeError, ValueError, OSError, SystemExit,
                subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            print(f'    CT {ct} sin agente: {str(exc)[:160]}', flush=True)


class Node:
    def run(self, ct, *args, input=None, timeout=120):
        done = subprocess.run(['pct', 'exec', str(ct), '--', *args], input=input,
                              capture_output=True, text=True, errors='replace', timeout=timeout)
        if done.returncode:
            raise RuntimeError(f'CT {ct}: {args[0]} falló: {done.stderr.strip()[-300:]}')
        return done.stdout

    def read(self, ct, path):
        out = self.run(ct, 'sh', '-c', 'if [ -f "$1" ]; then echo si; cat "$1"; else echo no; fi',
                       'sh', path)
        found, _, text = out.partition('\n')
        return text if found == 'si' else None

    def write(self, ct, path, text):
        self.run(ct, 'sh', '-c', 'umask 077; cat > "$1.tmp" && mv "$1.tmp" "$1"', 'sh', path,
                 input=text)

    def eligible(self):
        return [(ct, name) for ct, name in running()
                if self.run(ct, 'sh', '-c', 'test -s /etc/infra/key && echo si || true').strip()]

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
        managed = {ct for ct, _ in self.eligible()}
        return [(ct, name) for ct, name in running() if ct not in managed]

    def install(self, ct):
        """Alta del agente con el instalador que ya se usa, sin preguntas."""
        installer = load_installer(beside('monitoring-71.py'))
        ident = str(ct)
        installer.M = str(MONITOR)
        installer.running = {str(c): n for c, n in running()}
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

    def health(self, ct):
        failed = self.run(ct, 'systemctl', '--failed', '--plain', '--no-legend')
        docker = self.run(ct, 'sh', '-c', 'command -v docker >/dev/null &&'
                          ' docker ps --format "{{.Names}}" || true')
        ports = self.run(ct, 'ss', '-ltnH')
        return ({line.split()[0] for line in failed.splitlines() if line.strip()},
                set(docker.split()),
                {line.split()[3].rsplit(':', 1)[1] for line in ports.splitlines() if line.strip()
                 and not line.split()[3].startswith(('127.', '[::1]'))})

    def pct(self, *args):
        done = subprocess.run(['pct', *args], capture_output=True, text=True, timeout=900)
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
        self.pct('stop', str(ct))
        try:
            self.pct('rollback', str(ct), name)
        finally:
            self.pct('start', str(ct))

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
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        with open(f'{os.path.dirname(STATE)}/parches-{ct}.json', 'w', encoding='utf-8') as out:
            json.dump(result, out)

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

    def pipe(self, ct, source, script, target):
        """Pasa la salida de un CT a la entrada del CT de Monitoring."""
        out = subprocess.Popen(['pct', 'exec', str(ct), '--', *source], stdout=subprocess.PIPE)
        into = subprocess.run(['pct', 'exec', str(MONITOR), '--', 'sh', '-c', script, 'sh', target],
                              stdin=out.stdout, timeout=1800)
        out.stdout.close()
        if out.wait(timeout=60) or into.returncode:
            raise RuntimeError(f'CT {ct}: no se pudo exportar con {source[0]}.')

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
                finally:
                    clock.cancel()
            if out.returncode or not size:
                raise RuntimeError(f'CT {ct}: el volcado ha fallado o está vacío.')
            half.replace(path)
        finally:
            half.unlink(missing_ok=True)
        series = path.name[:-len('AAAAMMDDhhmmss.sql.gz')]
        for old in sorted(path.parent.glob(series + '*.sql.gz'))[:-keep]:
            old.unlink()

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
        if not ready(args.accion):
            print('El nodo está cargado: queda para el siguiente turno.')
            return 0
    if args.accion == 'vigilar':
        enrol(node, excluded(read_local('analisis-excluir.txt')))
    cts = node.eligible()
    if args.ct:
        missing = set(args.ct) - {ct for ct, _ in cts}
        if missing:
            parser.error(f'CT apagado, inexistente o sin agente: {sorted(missing)}')
        cts = [item for item in cts if item[0] in args.ct]
    if args.accion == 'revisar':
        review(node, cts)
        return 0
    if args.accion == 'parchear':
        failed = []
        for ct, name in patchable(cts, excluded(read_local('parches-excluir.txt'))):
            print(f'CT {ct} · {name}…', flush=True)
            try:
                if patch(node, ct, args.simular):
                    analyze(node, ct)
            except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
                failed.append(ct)
                print(f'    CT {ct}: ERROR: {exc}', file=sys.stderr, flush=True)
        return 1 if failed else 0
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
