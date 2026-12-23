#!/usr/bin/env python3
"""Mira cada día qué dependencias de tus repositorios tienen versión nueva o fallos conocidos.

En el CT de agentes:
    python3 agente.py instalar | revisar

Solo lee: no instala paquetes, no ejecuta código del repositorio y no cambia nada en GitHub.
Para probarlo con una carpeta que ya tienes: python3 agente.py revisar --carpeta RUTA
"""
import argparse
import base64
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HOME = Path('/opt/agente')
CONFIG = Path('/etc/agente/config.json')
TOKEN = Path('/etc/agente/token')
RESULT = Path('/var/lib/agente/ultimo.json')

# Nada de scripts ni de node_modules: npm solo compara la lista de versiones.
CARGA_MAXIMA = 5.0           # load de 5 min; el nodo tiene 12 núcleos
ESPERA = 90 * 60              # lo pesado espera hasta 90 min y, si no, queda para el siguiente turno
SAFE = ('--json', '--package-lock-only', '--ignore-scripts')
SEVERITY = {'critical': 'crítica', 'high': 'alta', 'moderate': 'media', 'low': 'baja'}


def manifests(root):
    """Carpetas con dependencias declaradas y bloqueadas."""
    found = []
    for path in sorted(Path(root).rglob('package.json')):
        if 'node_modules' in path.parts or not (path.parent / 'package-lock.json').is_file():
            continue
        data = json.loads(path.read_text(encoding='utf-8'))
        if data.get('dependencies') or data.get('devDependencies'):
            found.append(path.parent)
    return found


def parts(version):
    return tuple(int(x) for x in re.findall(r'\d+', version.split('-')[0])[:3])


def jump(current, latest):
    old, new = parts(current), parts(latest)
    # En las versiones 0.x, cambiar el segundo número rompe igual que un salto mayor.
    if old[:1] != new[:1] or (old[:1] == (0,) and old[:2] != new[:2]):
        return 'mayor'
    return 'menor' if old[:2] != new[:2] else 'parche'


def order(version):
    """Para comparar: una versión previa va antes que la definitiva."""
    return parts(version), '-' not in version


def answer(folder, npm, *args):
    text = npm(folder, *args, *SAFE)
    try:
        data = json.loads(text or '')
    except ValueError:
        raise RuntimeError(f'npm {args[0]} no contestó: {text.strip()[-200:]}') from None
    if 'error' in data:
        error = data['error'] if isinstance(data['error'], dict) else {'summary': data['error']}
        reason = ' · '.join(str(x) for x in (error.get('code'), error.get('summary'),
                                             data.get('message')) if x)
        raise RuntimeError(f'npm {args[0]}: {reason or text.strip()[-150:]}')
    return data


# Abandonados: la corrección salió con otro nombre.
SUCCESSORS = {'pypdf2': 'pypdf'}


def fix(available):
    if available is False:
        return 'sin arreglo'
    major = isinstance(available, dict) and available.get('isSemVerMajor')
    return 'con salto mayor' if major else 'sin salto mayor'


def review(folder, npm):
    lock = json.loads((Path(folder) / 'package-lock.json').read_text(encoding='utf-8'))
    installed = {key[len('node_modules/'):]: value.get('version', '')
                 for key, value in lock.get('packages', {}).items()
                 if key.startswith('node_modules/')}
    outdated = answer(folder, npm, 'outdated')
    flawed = answer(folder, npm, 'audit').get('vulnerabilities', {})
    found = []
    for name in sorted(set(outdated) | set(flawed)):
        new = outdated.get(name, {})
        if isinstance(new, list):
            new = new[0]
        flaw = flawed.get(name)
        current, latest = installed.get(name, ''), new.get('latest', '')
        newer = [v for v in (latest, new.get('wanted', ''))
                 if not current or order(v) > order(current)]
        if not flaw and not newer:
            continue
        found.append(dict(
            nombre=name, actual=current, compatible=new.get('wanted', ''), ultima=latest,
            salto=jump(current, newer[0]) if current and newer else '',
            severidad=SEVERITY.get(flaw['severity'], '') if flaw else '',
            arreglo=fix(flaw['fixAvailable']) if flaw else ''))
    return found


def pins(folder):
    """Lo que requirements.txt fija con «==»; lo demás no se sabe qué versión es."""
    path = Path(folder) / 'requirements.txt'
    if not path.is_file() or path.is_symlink():
        return {}
    return dict(re.findall(r'^\s*([A-Za-z0-9][\w.-]*)\s*==\s*([\w.+!-]+)\s*(?:#.*)?$',
                           path.read_text(encoding='utf-8'), re.M))


def python_folders(root):
    return [p.parent for p in sorted(Path(root).rglob('requirements.txt'))
            if 'node_modules' not in p.parts]


def pypi_json(path):
    with urllib.request.urlopen('https://pypi.org/pypi/' + path, timeout=60) as response:
        return json.load(response)


def final(releases):
    """Versiones definitivas y no retiradas."""
    return [v for v, files in releases.items() if re.fullmatch(r'\d+(\.\d+)*(\.post\d+)?', v)
            and files and not all(f.get('yanked') for f in files)]


def mature(releases, days=3):
    """Sin lo publicado en los últimos días: una versión envenenada suele retirarse antes."""
    limit = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(time.time() - days * 86400))
    return {v: files for v, files in releases.items() if not files or min(f.get('upload_time', '') for f in files) <= limit}


def osv_json(ident):
    with urllib.request.urlopen('https://api.osv.dev/v1/vulns/' + ident, timeout=20) as response:
        return json.load(response)


def graded(flaws_, osv):
    """PyPI no gradúa los fallos: se pregunta a OSV, al que solo se envía el identificador.
    Lo que no tenga gravedad conocida cuenta como alto, para que no pase desapercibido."""
    order = ['baja', 'media', 'alta', 'crítica']
    found = []
    for flaw in flaws_:
        names = [flaw.get('id', ''), *flaw.get('aliases', [])]
        level = None
        for ident in sorted(names, key=lambda n: not n.startswith('GHSA')):
            if not re.fullmatch(r'(GHSA|PYSEC|CVE)-[\w-]+', ident):
                continue
            try:
                given = osv(ident).get('database_specific', {}).get('severity', '')
            except (OSError, ValueError, AttributeError):
                continue
            level = SEVERITY.get(str(given).lower())
            if level:
                break
        found.append(level or 'alta')
    return max(found, key=order.index, default='')


def review_python(folder, fetch=pypi_json, osv=osv_json):
    """Como review(), preguntando a PyPI: no instala nada."""
    pinned = pins(folder)
    if not pinned:
        raise RuntimeError('requirements.txt sin versiones fijadas (==).')
    found = []
    for name, current in sorted(pinned.items(), key=lambda item: item[0].lower()):
        data = fetch(f'{name}/json')
        latest = data['info']['version']
        flaws_ = fetch(f'{name}/{current}/json').get('vulnerabilities') or []
        releases = data.get('releases', {})
        same = [v for v in final(releases if flaws_ else mature(releases))
                if jump(current, v) != 'mayor' and parts(v) > parts(current)]
        compatible = max(same, key=parts, default='')
        newer = parts(latest) > parts(current)
        if not flaws_ and not newer:
            continue
        arreglo = ''
        if flaws_:
            # Solo cuentan las versiones que este paquete llegó a publicar.
            fixes = [[v for v in f.get('fixed_in', [])
                      if parts(current) < parts(v) <= parts(latest)] for f in flaws_]
            if not all(fixes):
                successor = SUCCESSORS.get(name.lower())
                arreglo = f'cambiar a {successor}' if successor else 'sin arreglo'
            elif all(any(jump(current, v) != 'mayor' for v in options) for options in fixes):
                arreglo = 'sin salto mayor'
            else:
                arreglo = 'con salto mayor'
        found.append(dict(nombre=name, actual=current, compatible=compatible, ultima=latest,
                          salto=jump(current, latest) if newer else '',
                          severidad=graded(flaws_, osv), arreglo=arreglo))
    return found


def report(repos, clone, npm, now, pypi=pypi_json):
    """Un resumen por carpeta y una línea por dependencia. Lo que falla se dice."""
    events = []
    for repo in repos:
        name = repo.split('/')[-1]

        def failed(folder, reason, name=name):
            events.append(dict(tipo='repaso', repo=name, carpeta=folder, estado='fallo',
                               pendientes=0, mayores=0, criticos=0, altos=0,
                               motivo=str(reason)[:200], hora=now))

        with tempfile.TemporaryDirectory() as target:
            try:
                clone(repo, target)
                node = manifests(target)
                folders = node + [p for p in python_folders(target) if p not in node]
            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                failed('', exc)
                continue
            if not folders:
                failed('', 'No hay ninguna carpeta con package-lock.json ni requirements.txt.')
            for path in folders:
                folder = path.relative_to(target).as_posix()
                try:
                    found = review(path, npm) if path in node \
                        else review_python(path, pypi)
                except (RuntimeError, OSError, ValueError, KeyError,
                        subprocess.TimeoutExpired) as exc:
                    failed(folder, exc)
                    continue
                count = lambda key, value: sum(1 for d in found if d[key] == value)
                events.append(dict(tipo='repaso', repo=name, carpeta=folder, estado='ok',
                                   pendientes=len(found), mayores=count('salto', 'mayor'),
                                   criticos=count('severidad', 'crítica'),
                                   altos=count('severidad', 'alta'), motivo='', hora=now))
                events += [dict(d, tipo='dependencia', repo=name, carpeta=folder, hora=now)
                           for d in found]
    return events


def run_npm(folder, *args):
    program = shutil.which('npm')
    if not program:
        raise RuntimeError('npm no está instalado.')
    done = subprocess.run([program, *args], cwd=folder, capture_output=True, text=True,
                          encoding='utf-8', timeout=600)
    # npm sale con 1 cuando hay algo pendiente: lo que vale es lo que escribe.
    return done.stdout or done.stderr


def clone_command(repo, target, token):
    if not re.fullmatch(r'[A-Za-z0-9][\w.-]*/[A-Za-z0-9][\w.-]*', repo) or '..' in repo:
        raise ValueError(f'Repositorio no válido: {repo}')
    header = base64.b64encode(f'x-access-token:{token}'.encode()).decode()
    # Por variables de entorno: en la orden lo vería cualquiera que liste procesos.
    env = {'GIT_CONFIG_COUNT': '1', 'GIT_TERMINAL_PROMPT': '0',
           'GIT_CONFIG_KEY_0': 'http.https://github.com/.extraheader',
           'GIT_CONFIG_VALUE_0': 'AUTHORIZATION: Basic ' + header}
    return ['git', 'clone', '--quiet', '--depth=1', f'https://github.com/{repo}.git', str(target)], env


def cloner(token):
    def clone(repo, target):
        command, env = clone_command(repo, target, token)
        done = subprocess.run(command, env={**os.environ, **env}, capture_output=True, text=True,
                              timeout=600)
        if done.returncode:
            raise RuntimeError('No se pudo clonar: ' + done.stderr.strip()[-150:])
    return clone


def merged(path, **values):
    """La configuración que ya hubiera, con estos valores cambiados."""
    old = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
    return {**old, **values}


def load5(path='/proc/loadavg'):
    """La carga media de 5 minutos del nodo (dentro del CT se ve la de todo el nodo)."""
    try:
        return float(Path(path).read_text(encoding='utf-8').split()[1])
    except (OSError, ValueError, IndexError):
        return 0.0        # sin lectura no se frena nada


def calm(limit=CARGA_MAXIMA, wait=ESPERA, sleep=time.sleep, clock=time.time, load=load5,
         step=300):
    """Espera a que el nodo esté tranquilo. Falso si sigue cargado pasado el tiempo."""
    end = clock() + wait
    while load() > limit:
        if clock() >= end:
            return False
        sleep(step)
    return True


def units(script):
    return {
        'agente.service': ('[Unit]\nDescription=Repaso de dependencias\nAfter=network-online.target\n'
                           'Wants=network-online.target\n\n[Service]\nType=oneshot\nUser=agente\n'
                           f'ExecStart=/usr/bin/python3 {script} revisar\n'
                           'Nice=15\nIOSchedulingClass=idle\nCPUQuota=400%\nCPUWeight=20\n'),
        'agente.timer': ('[Unit]\nDescription=Repaso de dependencias\n\n[Timer]\n'
                         'OnCalendar=*-*-* 07:00\nPersistent=true\n\n'
                         '[Install]\nWantedBy=timers.target\n'),
    }


def refresh_units(script, folder=Path('/etc/systemd/system'), run=subprocess.run):
    """Reescribe las unidades sin preguntar nada; los horarios cambiados aparte se respetan."""
    for name, text in units(script).items():
        (folder / name).write_text(text, encoding='utf-8')
    run(['systemctl', 'daemon-reload'])


def local_first():
    """El Node bueno está en /usr/local, y «pct exec» no mira ahí."""
    path = os.environ.get('PATH', '')
    if '/usr/local/bin' not in path.split(':'):
        os.environ['PATH'] = '/usr/local/bin:' + path


def drop_node_cache(local=Path('/usr/local')):
    """«n» guarda entera cada versión que baja, con su npm viejo: solo sirve para no volver a bajarla."""
    if (local / 'bin/node').is_file():
        shutil.rmtree(local / 'n', ignore_errors=True)


def install():
    missing = [p for p in ('git', 'npm') if not shutil.which(p)]
    if missing:
        raise SystemExit(f"Falta {' y '.join(missing)}: apt install git npm")
    repos = input('Repositorios (dueño/nombre, separados por espacios) > ').split()
    for repo in repos:
        clone_command(repo, '/tmp/x', '')
    token = getpass.getpass('Token de GitHub de solo lectura (no se muestra) > ').strip()
    if not repos or not token:
        raise SystemExit('Faltan datos. No se modifica nada.')
    if subprocess.run(['id', 'agente'], capture_output=True).returncode:
        subprocess.run(['useradd', '--system', '--create-home', 'agente'], check=True)
    HOME.mkdir(parents=True, exist_ok=True)
    script = HOME / 'agente.py'
    script.write_bytes(Path(__file__).read_bytes())
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps(merged(CONFIG, repos=repos)), encoding='utf-8')
    with open(os.open(TOKEN, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640), 'w') as out:
        out.write(token)
    shutil.chown(TOKEN, 'root', 'agente')
    RESULT.parent.mkdir(parents=True, exist_ok=True)
    shutil.chown(RESULT.parent, 'agente', 'agente')
    for name, text in units(script.as_posix()).items():
        Path('/etc/systemd/system', name).write_text(text, encoding='utf-8')
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', '--now', 'agente.timer'], check=True)
    print('Instalado. Repaso cada día a las 07:00. Ahora: systemctl start agente')


def health(agent, events, started, ended, calls=0):
    """Cómo ha ido la ejecución: el panel enseña si los agentes están sanos."""
    failed = [e for e in events if e.get('estado') == 'fallo']
    return dict(tipo='ejecucion', agente=agent, duracion=round(ended - started),
                llamadas_ia=calls, fallos=len(failed),
                motivo=str(failed[0].get('motivo', ''))[:200] if failed else '',
                hora=int(started))


def summary(events):
    for event in events:
        if event['tipo'] == 'repaso':
            where = f"{event['repo']} · {event['carpeta'] or '.'}"
            if event['estado'] == 'fallo':
                print(f"{where}: NO REVISADO. {event['motivo']}")
            else:
                print(f"{where}: {event['pendientes']} pendientes ({event['mayores']} con salto "
                      f"mayor), {event['criticos']} críticas, {event['altos']} altas")


def check(folder):
    if folder:
        name = Path(folder).resolve().name
        events = report([name], lambda repo, target: shutil.copytree(
            folder, target, dirs_exist_ok=True,
            ignore=shutil.ignore_patterns('node_modules', '.git')), run_npm, int(time.time()))
    else:
        if not calm():
            print('El nodo está cargado: el repaso queda para el siguiente turno.')
            return
        repos = json.loads(CONFIG.read_text(encoding='utf-8'))['repos']
        started = int(time.time())
        events = report(repos, cloner(TOKEN.read_text().strip()), run_npm, started)
        events.append(health('repaso', events, started, time.time()))
        temporary = RESULT.with_suffix('.tmp')
        temporary.write_text(json.dumps(events, ensure_ascii=False), encoding='utf-8')
        temporary.replace(RESULT)
    summary(events)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('instalar', 'revisar', 'unidades'))
    parser.add_argument('--carpeta')
    args = parser.parse_args()
    local_first()
    if args.accion == 'unidades':
        drop_node_cache()
        return refresh_units(HOME.joinpath('agente.py').as_posix())
    install() if args.accion == 'instalar' else check(args.carpeta)


if __name__ == '__main__':
    sys.exit(main())
