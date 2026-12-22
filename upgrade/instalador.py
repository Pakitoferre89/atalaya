"""Pone al día un Monitoring ya instalado, guardando antes lo que hubiera.

No se ejecuta a mano: monitoring-71.py lo envía al CT con los ficheros dentro de DATA.
"""
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DATA = {}
ROOT = Path('/')
BACKUP = Path('respaldo-71')
# Sin esto no es la instalación que se sabe actualizar.
NEEDED = ('runtime/installed', 'app/collector.py', 'guard-v4/guard.py', 'conf/rules.yml',
          'runtime/collector/network.json', 'runtime/collector/pve.json', 'runtime/collector/keys/npm.key',
          'runtime/inventory/npm.report', 'compose.yaml', 'npm.py')
OLD_BOARDS = {'dashboards/npm-incidencias-v4.json': 'infra-incidentes-v4',
              'dashboards/npm-seguridad-v4.json': 'infra-npm-seg-v4'}
MOUNT = '      - ./runtime/collector:/etc/infra:ro'
CHECK = """import urllib.request as u
s=u.urlopen('http://collector:9280/metrics',timeout=10).read().decode()
print('Agentes registrados:',s.count('infra_registrado{'))
for l in s.splitlines():
 if l.startswith('infra_api{'):print(l)
print('Registros de estado:',s.count('infra_ficha{'))
from pathlib import Path
assert "emit('ficha'," in Path('/app/collector.py').read_text()
assert s.count('infra_ficha{')==s.count('infra_registrado{')>0
"""


def run(*command):
    subprocess.run(command, check=True)


def compose(*args):
    run('docker', 'compose', *args)


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def need(condition, reason):
    if not condition:
        raise SystemExit(reason)


def place(name):
    """Los nombres con «/» delante son del sistema; los demás, de la carpeta de Monitoring."""
    return ROOT / name.lstrip('/') if name.startswith('/') else Path(name)


def text(name):
    return place(name).read_text(encoding='utf-8')


def write(name, data, mode):
    path = place(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as new:
        new.write(data)
        os.fchmod(new.fileno(), mode)
    os.replace(new.name, path)


def online():
    compose('config', '-q')
    compose('up', '-d', '--no-deps', '--no-build', '--force-recreate', 'collector')
    compose('restart', 'grafana', 'prometheus')
    run('bash', 'verify.sh')


def restore():
    plan = json.loads((BACKUP / 'plan').read_text(encoding='utf-8'))
    run('systemctl', 'stop', 'infra-guard.timer', 'infra-guard.service')
    for number, (name, mode) in enumerate(plan):
        if mode is None:
            place(name).unlink(missing_ok=True)
        else:
            write(name, (BACKUP / str(number)).read_bytes(), mode)
    try:
        online()
    finally:
        run('systemctl', 'start', 'infra-guard.timer')
    BACKUP.rename(Path(f'respaldo-71-restaurado-{time.time_ns()}'))
    print('Recuperados archivos y servicios. Los datos se conservan.')


def verify():
    run('systemctl', 'is-active', 'infra-guard.timer')
    compose('exec', '-T', 'collector', 'python', '-c', CHECK)


def compatible():
    """Se comprueba todo antes de tocar nada."""
    need(not BACKUP.exists(), 'Ya hay respaldo 7.1. Usa estado o revertir.')
    for name in NEEDED:
        need(place(name).is_file(), f'Falta {name}. Se requiere la instalación existente con PVE y NPM conectados.')
    need('infra_ua_text' in text('npm.py'), 'Se requiere NPM V4 o superior.')
    run('systemctl', 'is-active', 'infra-guard.timer')
    compose('config', '-q')
    config = json.loads(output('docker', 'compose', 'config', '--format', 'json'))
    need(config['name'] == 'infra-monitor', 'Proyecto de Compose inesperado')
    need(not any(volume.get('target') == '/app/collector.py'
                 for volume in config['services']['collector']['volumes']),
         'Ya existe un montaje personalizado del collector')
    need(output('docker', 'compose', 'ps', '-q', 'collector'), 'Collector detenido')
    need(shutil.disk_usage('.').free > 200 * 1024 ** 2, 'Libera al menos 200 MiB en Monitoring')


def without_omniroute(board):
    """Conserva un panel de NPM ampliado, sin las piezas del motor antiguo."""
    for row in board['panels']:
        if row['type'] == 'row' and 'OmniRoute' in row['title']:
            row['title'] = 'Diagnóstico · motor de seguridad'
            row['panels'] = [panel for panel in row['panels'] if 'OmniRoute' not in panel['title']]
            for panel in row['panels']:
                panel['gridPos']['y'] = row['gridPos']['y'] + 1
                for target in panel.get('targets', []):
                    target['expr'] = target['expr'].replace('  │  IA {{.ia}}', '')
    return json.dumps(board, ensure_ascii=False, indent=2)


def wanted():
    """{fichero: contenido, o None si sobra}, respetando los paneles que se hayan ampliado."""
    data = dict(DATA)
    old = text('compose.yaml')
    need(old.count(MOUNT) == 1 and '  collector:' in old.split(MOUNT)[0],
         'No se reconoce la definición de collector')
    data['compose.yaml'] = old.replace(MOUNT, MOUNT + '\n      - ./app/collector.py:/app/collector.py:ro')
    for name in [name for name in data if name.startswith('dashboards/') and place(name).is_file()]:
        board = json.loads(text(name))
        need(board['uid'] == json.loads(data[name])['uid'], f'UID inesperado en {name}')
        if name.endswith('/pve.json') and len(board['panels']) >= 13:
            del data[name]
        elif name.endswith('/npm.json') and len(board['panels']) > 10:
            data[name] = without_omniroute(board)
    for name, uid in OLD_BOARDS.items():
        if place(name).exists():
            need(json.loads(text(name))['uid'] == uid, f'Panel personalizado {name}')
            data[name] = None
    plugin = place('plugin/plugin.json')
    if plugin.is_file() and json.loads(plugin.read_text(encoding='utf-8'))['id'] == 'local-infra-app':
        data['plugin/plugin.json'] = None
    return data


def changes(data):
    """[(fichero, permisos de ahora o None si es nuevo)] de lo que no está ya igual."""
    plan = []
    for name, content in data.items():
        path = place(name)
        need(not path.is_symlink() and (not path.exists() or path.is_file()), f'Ruta inesperada {name}')
        if content is not None and name.endswith('.py'):
            compile(content, name, 'exec')
        if content is None or not path.exists() or path.read_bytes() != content.encode():
            plan.append([name, path.stat().st_mode & 0o777 if path.exists() else None])
    return plan


def save(plan):
    """La copia se da por hecha solo cuando está entera."""
    with tempfile.TemporaryDirectory(dir='.') as folder:
        stage = Path(folder) / 'files'
        stage.mkdir(mode=0o700)
        for number, (name, mode) in enumerate(plan):
            if mode is not None:
                shutil.copyfile(place(name), stage / str(number))
        (stage / 'plan').write_text(json.dumps(plan), encoding='utf-8')
        stage.rename(BACKUP)


def install(plan, data):
    save(plan)
    try:
        run('systemctl', 'stop', 'infra-guard.timer', 'infra-guard.service')
        for name, _ in plan:
            if data[name] is None:
                place(name).unlink()
            else:
                executable = name.endswith('.sh') or name.startswith('/usr/local/bin/')
                write(name, data[name].encode(), 0o755 if executable else 0o644)
        online()
        run('systemctl', 'start', 'infra-guard.service')
        run('systemctl', 'start', 'infra-guard.timer')
        verify()
    except BaseException:
        print('Falló la actualización. Intentando restaurar la copia anterior.', flush=True)
        restore()
        raise
    print('Actualización 7.1 aplicada. Accede a /d/infra-agentes/estado. '
          'Respaldo en /opt/monitor-compose/respaldo-71')


def act(action):
    if action == 'revertir':
        need((BACKUP / 'plan').exists(), 'No hay copia 7.1 activa')
        return restore()
    if action == 'estado':
        run('bash', 'verify.sh')
        return verify()
    need(action in ('revisar', 'instalar'), 'Acción inválida')
    compatible()
    data = wanted()
    plan = changes(data)
    print('Compatibilidad correcta. Se actualizarán o archivarán estos archivos:')
    for name, _ in plan:
        print(' ', name)
    print('Se mantienen .env, override, runtime, credenciales y volúmenes. '
          'Comprueba los paneles personalizados antes de instalar.')
    if action == 'instalar':
        install(plan, data)


def main(action):
    before, mask = os.getcwd(), os.umask(0o077)
    os.chdir(ROOT / 'opt/monitor-compose')
    try:
        with open('.monitoring-71.lock', 'w', encoding='utf-8') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            act(action)
    finally:
        os.chdir(before)
        os.umask(mask)


if __name__ == '__main__':
    main(sys.argv[1])
