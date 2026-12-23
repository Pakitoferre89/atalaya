#!/usr/bin/env python3
"""Vigila que Atalaya siga viva después de cambiar su código y, si no, vuelve a la versión anterior.

No usa nada de Atalaya, ni Monitoring, ni Telegram, ni Internet: si todo eso falla, esto sigue.
Solo toca código. Los datos, el historial y las autorizaciones se quedan como estén.

    guardian.py instalar            lo pone en marcha (una ronda por minuto)
    guardian.py guardar             apunta la versión que hay, antes de cambiarla
    guardian.py vigilar ORIGEN MOTIVO   ya se ha cambiado: empieza a vigilarla
    guardian.py ronda               una comprobación
    guardian.py estado              qué vigila y qué versiones guarda
    guardian.py volver [VERSIÓN]    vuelve a mano a la anterior o a la que digas
"""
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import fcntl
except ImportError:                 # las pruebas también corren en Windows
    fcntl = None

HOME = Path('/usr/local/lib/atalaya-guardian/guardian.py')
SERVICE = 'aprobaciones.service'
# Lo que es código de Atalaya. Lo demás que haya en la carpeta no se guarda ni se toca.
CODE = ('*.py', 'bot/*.py', 'cerebro/*.py', 'cerebro/*.json', 'lector/*.py', 'inventory/*.py', 'inventory/lecciones.json', 'atalaya-ui/*.js', 'atalaya-ui/*.css', 'upgrade/*.py', 'upgrade/dashboards/*.json',
        'v7/root/opt/monitor-compose/**/*.py', 'v7/root/opt/monitor-compose/**/*.json', 'v7/root/opt/monitor-compose/**/*.yml',
        'v7/root/opt/monitor-compose/*.sh', 'v7/root/usr/local/bin/monitoring')
AGENT = ('imagenes.py', 'propuesta.py', 'agente.py')
PANELS = ('grafana-elite.py', 'grafana-estilo.py', 'grafana-atalaya.py', 'grafana-seguridad.py', 'atalaya-ui/')
STAGES = (900, 3600, 6 * 3600, 24 * 3600, 72 * 3600)
NAMES = ('15 minutos', '1 hora', '6 horas', '24 horas', '72 horas')
KEEP = 7 * 86400
CHANGING = 1800                     # lo que puede tardar en instalarse un cambio
ROUNDS = 3                          # rondas malas seguidas antes de hacer algo
SILENT, WORKING = 15 * 60, 4 * 3600     # sin latido, parada; con un cambio en marcha se le deja más
TASKS = ('analisis-cve.service', 'analisis-cve-nuevos.service', 'analisis-cve-parches.service')
REHEARSAL = ('import aprobaciones, sandbox, recuperacion, verificacion; c = aprobaciones.load_central(); '
             'n = c.Node(); dict(n.eligible()); c.rules(n)')


def run(args, timeout=60, **options):
    """(código, salida). Lo que se cuelga o no existe es un fallo, no una excepción."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, **options)
        return done.returncode, (done.stdout + done.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 255, type(exc).__name__


def online():
    """¿Hay Internet? Se prueba por dirección, para que tampoco dependa del DNS."""
    for host in ('1.1.1.1', '8.8.8.8'):
        with contextlib.suppress(OSError):
            socket.create_connection((host, 443), timeout=3).close()
            return True
    return False


def write(path, data):
    """Entero o nada, aunque se vaya la luz."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    half = path.with_name(path.name + '.guardian')
    with os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0), 0o600), 'wb') as out:
        out.write(data if isinstance(data, bytes) else data.encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(half, path)


def load(path, default):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


class Guardian:
    def __init__(self, root='/root', base='/var/lib/atalaya-guardian', shared='/var/lib/atalaya', config='/etc/atalaya/config.json',
                 secrets='/root/.aprobaciones.json', lock='/run/analisis-cve.lock', run=run, online=online, clock=time.time):
        self.root, self.base, self.shared, self.config = Path(root), Path(base), Path(shared), Path(config)
        self.secrets, self.lock, self.run, self.online, self.clock = Path(secrets), Path(lock), run, online, clock
        self.state = dict(dict(versiones={}, vigilando=[], confianza='', anterior='', malas=0, avisos=[]), **load(self.base / 'estado.json', {}))

    # -- Versiones ------------------------------------------------------------------------------

    def files(self):
        return sorted({p.relative_to(self.root).as_posix() for pattern in CODE for p in self.root.glob(pattern)
                       if p.is_file() and not p.is_symlink() and p.stat().st_size < 2_000_000})

    def fingerprint(self):
        """{fichero: huella} de lo instalado y el nombre corto que lo identifica."""
        found = {name: hashlib.sha256((self.root / name).read_bytes()).hexdigest() for name in self.files()}
        if self.config.exists():
            found['@config'] = hashlib.sha256(self.config.read_bytes()).hexdigest()
        return found, hashlib.sha256(json.dumps(found, sort_keys=True).encode()).hexdigest()[:12]

    def keep(self, origin='', reason=''):
        """Guarda una copia exacta de lo que hay ahora. Dos veces lo mismo es una sola versión."""
        found, name = self.fingerprint()
        folder = self.base / 'versiones' / name
        if self.manifest(name) != found:
            half = folder.with_name(name + '.a-medias')
            shutil.rmtree(half, ignore_errors=True)
            for each in found:
                write(half / each, (self.config if each == '@config' else self.root / each).read_bytes())
            write(half / '@ficheros', json.dumps(found))
            shutil.rmtree(folder, ignore_errors=True)
            half.replace(folder)
        known = self.state['versiones'].setdefault(name, dict(hora=self.clock(), origen=origin, motivo=reason))
        known['vista'] = self.clock()
        return name

    def manifest(self, name):
        """Lo que contiene una versión guardada, o None si no está entera."""
        folder = self.base / 'versiones' / name
        found = load(folder / '@ficheros', None) if name else None
        if not isinstance(found, dict):
            return None
        for each, mark in found.items():
            try:
                if hashlib.sha256((folder / each).read_bytes()).hexdigest() != mark:
                    return None
            except OSError:
                return None
        return found

    def changed(self, old, new):
        a, b = self.manifest(old) or {}, self.manifest(new) or {}
        return sorted(name for name in a.keys() | b.keys() if a.get(name) != b.get(name))

    def tidy(self):
        """Todo se guarda siete días desde la última vez que estuvo puesto; lo necesario, siempre."""
        wanted = {self.state['confianza'], self.state['anterior'], self.fingerprint()[1]}
        wanted |= {w[key] for w in self.state['vigilando'] for key in ('id', 'previa')}
        for name, known in list(self.state['versiones'].items()):
            if name not in wanted and self.clock() - known.get('vista', known['hora']) > KEEP:
                shutil.rmtree(self.base / 'versiones' / name, ignore_errors=True)
                del self.state['versiones'][name]

    # -- Cambios --------------------------------------------------------------------------------

    def before(self, origin=''):
        """Antes de cambiar nada. Una autocorrección espera a que acabe de vigilarse la anterior."""
        if origin == 'autocorreccion' and self.state['vigilando']:
            raise SystemExit('Todavía se vigila el cambio anterior: así se sabe cuál causa cada fallo.')
        self.state['anterior'] = self.keep('antes', '')
        if not self.state['confianza']:
            self.state['confianza'] = self.state['anterior']       # la que lleva funcionando hasta hoy
        self.state['cambiando'] = self.clock()
        self.save()
        return self.state['anterior']

    def watch(self, origin, reason):
        """El cambio ya está puesto. Las tareas que ya fallaban antes no serán culpa suya."""
        previous, name = self.state['anterior'], self.keep(origin, reason)
        self.state.pop('cambiando', None)
        if not previous or name == previous:
            self.state['confianza'] = self.state['confianza'] or name       # recién instalado: no hay otra
            return self.save()
        self.state['vigilando'] = [w for w in self.state['vigilando'] if w['id'] not in (name,)]
        self.state['vigilando'].append(dict(id=name, previa=previous, desde=self.clock(), origen=origin, motivo=reason, hechas=0,
                                            fallaban=self.broken_tasks(), ficheros=self.changed(previous, name)))
        self.state.update(malas=0, reiniciado=0)
        self.save()

    # -- Comprobar ------------------------------------------------------------------------------

    def shown(self, unit, *names):
        _, out = self.run(['systemctl', 'show', unit, '-p', ','.join(names)])
        return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)

    def working(self):
        """¿Hay un cambio en marcha? Quien lo hace tiene el cerrojo."""
        if fcntl is None or not self.lock.exists():
            return False
        with open(self.lock) as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return False
            except OSError:
                return True

    def beats(self):
        """Las versiones viejas no dejan latido: a esas no se les pide."""
        return any('latido.json' in p.read_text(encoding='utf-8', errors='ignore') for p in self.root.glob('bot/*.py'))

    def basics(self):
        """Lo que tiene que cumplirse en cada ronda. Todo se mira en este equipo."""
        unit = self.shown(SERVICE, 'ActiveState', 'SubState', 'ActiveEnterTimestampMonotonic')
        if unit.get('ActiveState') != 'active':
            return f"Atalaya no arranca ({unit.get('SubState') or 'parada'})"
        if self.beats():
            up = int(unit.get('ActiveEnterTimestampMonotonic') or 0) / 1e6
            quiet = min(self.clock() - load(self.shared / 'latido.json', {}).get('hora', 0), max(0, self.uptime() - up))
            if quiet > (WORKING if self.working() else SILENT):
                return f'Atalaya lleva {int(quiet // 60)} minutos sin dar señales'
        return ''

    @staticmethod
    def uptime():
        return time.monotonic()         # el mismo reloj que usa systemd; /proc/uptime es otro dentro de un contenedor

    def broken_tasks(self):
        return [unit for unit in TASKS if self.shown(unit, 'Result').get('Result') not in ('success', '', None)]

    def deep(self, watched):
        """Lo que se mira en cada etapa: que todo cargue, que las tareas acaben y ensayar las que aún no han tocado."""
        code, out = self.run([sys.executable, '-c', REHEARSAL], cwd=str(self.root), timeout=120)
        if code:
            return 'Al ensayar sus tareas falla: ' + (out.splitlines() or ['sin respuesta'])[-1][:160]
        code, out = self.run([sys.executable, str(self.root / 'aprobaciones.py'), 'ocupado'], cwd=str(self.root))
        if code not in (0, 3):
            return 'No responde a la consola: ' + (out.splitlines() or [''])[-1][:160]
        if watched['origen'] == 'autocorreccion':        # en los demás cambios, si el cerebro no contesta Atalaya sigue sin él
            code, out = self.run([sys.executable, str(self.root / 'aprobaciones.py'), 'cerebro'], cwd=str(self.root), timeout=180)
            if code:
                return 'El cerebro no contesta bien: ' + (out.splitlines() or [''])[-1][:160]
        failed = [unit for unit in self.broken_tasks() if unit not in watched['fallaban']]
        if failed and self.online():           # sin Internet, que no se pueda analizar no es culpa del código
            return 'Ha fallado una tarea: ' + ', '.join(failed)
        return ''

    # -- Ronda ----------------------------------------------------------------------------------

    def round(self):
        now, half = self.clock(), self.state.get('volviendo')
        if half:                                # se fue la luz a mitad: se termina
            return self.restore(half['a'], half['motivo'])
        if self.state.get('cambiando'):
            if now - self.state['cambiando'] < CHANGING:
                return None                     # se está instalando: aún no hay nada que juzgar
            self.watch('a medias', 'El cambio no terminó de instalarse')
        watched = self.state['vigilando'][-1] if self.state['vigilando'] else None
        if watched and self.fingerprint()[1] != watched['id']:
            # Alguien ha tocado el código a mano: lo que haya no es lo que se probó.
            self.state['vigilando'] = [w for w in self.state['vigilando'] if w['id'] == self.fingerprint()[1]]
            self.note('aviso', 'El código ha cambiado sin avisar al guardián', watched)
            return self.save()
        trouble, stage = self.basics(), None
        if not trouble and watched and watched['hechas'] < len(STAGES) and now - watched['desde'] >= STAGES[watched['hechas']]:
            stage, trouble = watched['hechas'], self.deep(watched)
        if not trouble:
            self.state['malas'] = 0
            if load(self.shared / 'latido.json', {}).get('hora', 0) > (self.state.get('reiniciado') or 0):
                self.state['reiniciado'] = 0        # que arranque no basta: tiene que haber dado señales
            self.state.pop('sin_salida', None)
            if stage is not None:
                watched['hechas'] = stage + 1
                watched['etapa'] = NAMES[stage]
                if watched['hechas'] == len(STAGES):
                    self.state['confianza'], self.state['vigilando'] = watched['id'], []
                    self.note('confianza', 'Tres días sin problemas: es la nueva versión de confianza', watched)
            self.tidy()
            return self.save()
        self.state['malas'] += 1
        self.state['problema'] = trouble
        if self.state['malas'] >= ROUNDS:
            self.act(watched, trouble)
        return self.save()

    def act(self, watched, trouble):
        """Primero reiniciar, que no cambia nada. Si no basta y hay un cambio reciente, volver atrás."""
        now = self.clock()
        if 'señales' in trouble and not self.state.get('reiniciado'):
            self.run(['systemctl', 'restart', SERVICE], timeout=120)
            self.state.update(malas=0, reiniciado=now)
            return self.note('reinicio', trouble, watched)
        current = self.fingerprint()[1]
        for target in ([watched['previa']] if watched else []) + [self.state['confianza']]:
            if target and target != current and self.manifest(target) and target not in self.state.get('fallidas', []):
                if self.working() and self.state['malas'] < 240 and 'no arranca' not in trouble:
                    return None                 # con un equipo a medio cambiar se espera
                return self.restore(target, trouble)
        if not self.state.get('sin_salida'):
            self.state['sin_salida'] = self.clock()
            self.note('sin_salida', trouble + '. No queda otra versión a la que volver', watched)
        if self.state['malas'] % 60 == 0:
            self.run(['systemctl', 'restart', SERVICE], timeout=120)
        return None

    # -- Volver ---------------------------------------------------------------------------------

    def restore(self, target, reason):
        """Pone el código de otra versión. Se puede cortar en cualquier punto: la ronda siguiente lo termina."""
        wanted = self.manifest(target)
        if wanted is None:
            self.state.pop('volviendo', None)
            self.note('sin_salida', f'La copia de {target} no está entera', None)
            return self.save()
        half = self.state.get('volviendo') or dict(a=target, desde=self.fingerprint()[1], motivo=reason, hora=self.clock())
        self.state['volviendo'] = half
        self.save()
        failed = half['desde']
        self.run(['systemctl', 'stop', SERVICE], timeout=180)
        now, bad, folder = self.fingerprint()[0], self.manifest(failed) or {}, self.base / 'versiones' / target
        for name, mark in wanted.items():
            if now.get(name) == mark or name == '@config' and now.get(name) != bad.get(name):
                continue                        # igual, o ajustes que has cambiado tú después: se respetan
            path = self.config if name == '@config' else self.root / name
            mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
            write(path, (folder / name).read_bytes())
            os.chmod(path, mode)
        for name in bad.keys() - wanted.keys() - {'@config'}:
            (self.root / name).unlink(missing_ok=True)
        self.run(['systemctl', 'start', SERVICE], timeout=120)
        gone = next((w for w in self.state['vigilando'] if w['id'] == failed), None)
        self.state['vigilando'] = [w for w in self.state['vigilando'] if w['id'] != failed]
        self.state['fallidas'] = ([f for f in self.state.get('fallidas', []) if f not in (failed, target)] + [failed])[-20:]
        self.state.update(malas=0, reiniciado=0)
        self.state.pop('volviendo', None)
        self.extras(self.changed(failed, target))
        self.note('recuperado', reason, gone or dict(id=failed, previa=target, origen='', motivo='', ficheros=self.changed(failed, target)), a=target)
        return self.save()

    def extras(self, names):
        """Lo que vive fuera de la carpeta. Si no se puede, Atalaya funciona igual."""
        agents = str(load(self.config, {}).get('agentes_ct') or '')
        if agents.isdigit() and any(name in AGENT for name in names):
            for name in AGENT:
                self.run(['pct', 'push', agents, str(self.root / name), '/opt/agente/' + name])
        if any(name.startswith(PANELS) for name in names):
            for action in ('revertir', 'instalar'):
                self.run([sys.executable, str(self.root / 'grafana-elite.py'), action], cwd=str(self.root), timeout=300)

    # -- Contarlo -------------------------------------------------------------------------------

    def note(self, kind, reason, watched, **more):
        watched = watched or {}
        self.state['avisos'] = (self.state['avisos'] + [dict(
            more, id=f'{int(self.clock())}-{kind}', hora=self.clock(), tipo=kind, motivo=reason, version=watched.get('id', ''),
            origen=watched.get('origen', ''), cambio=watched.get('motivo', ''), ficheros=watched.get('ficheros', [])[:12])])[-30:]

    def save(self):
        write(self.base / 'estado.json', json.dumps(self.state, ensure_ascii=False))
        latest = self.state['vigilando'][-1] if self.state['vigilando'] else None
        back = [n for n in self.state['avisos'] if n['tipo'] == 'recuperado' and self.clock() - n['hora'] < 86400]
        seen = dict(estado='bloqueado' if self.state.get('sin_salida') else 'recuperado' if back else 'vigilando' if latest else 'tranquilo',
                    vigila=latest, confianza=self.state['confianza'], avisos=self.state['avisos'], versiones=len(self.state['versiones']))
        text = json.dumps(seen, ensure_ascii=False)
        with contextlib.suppress(OSError):          # si esa carpeta no se puede escribir, el guardián sigue
            if json.dumps(load(self.shared / 'guardian.json', {}), ensure_ascii=False) != text:
                write(self.shared / 'guardian.json', text)

    def shout(self):
        """Si a los diez minutos Atalaya no lo ha contado ella, un mensaje corto y sin formato. Sin Telegram, no pasa nada."""
        seen = load(self.shared / 'guardian-visto.json', {}).get('vistos', [])
        for one in self.state['avisos']:
            if one['tipo'] in ('recuperado', 'sin_salida') and one['id'] not in seen and not one.get('dicho') and self.clock() - one['hora'] > 600:
                keys = load(self.secrets, {})
                text = ('Guardián de Atalaya: ' + ('he vuelto a la versión anterior. ' if one['tipo'] == 'recuperado' else 'no consigo que arranque. ')
                        + one['motivo'] + '. En Proxmox: guardian.py estado')
                with contextlib.suppress(OSError, KeyError, ValueError):
                    urllib.request.urlopen(f"https://api.telegram.org/bot{keys['token']}/sendMessage", urllib.parse.urlencode(
                        dict(chat_id=keys['user'], text=text)).encode(), timeout=10).close()
                    one['dicho'] = True
                    self.save()

    def report(self):
        latest = self.state['vigilando'][-1] if self.state['vigilando'] else None
        print(f"Vigila {latest['id']} ({latest['origen']}: {latest['motivo']}), "
              f"{latest['hechas']} de {len(STAGES)} etapas" if latest else 'Nada que vigilar.')
        print('Versión de confianza:', self.state['confianza'] or 'ninguna todavía')
        for name, known in sorted(self.state['versiones'].items(), key=lambda pair: -pair[1]['hora']):
            print(' ', name, time.strftime('%d/%m %H:%M', time.localtime(known['hora'])), known['origen'], known['motivo'],
                  '' if self.manifest(name) else '(incompleta)')
        for one in self.state['avisos'][-5:]:
            print(' ·', time.strftime('%d/%m %H:%M', time.localtime(one['hora'])), one['tipo'], one['motivo'])


@contextlib.contextmanager
def alone(path='/run/atalaya-guardian.lock'):
    """Una ronda, un guardar o un volver a la vez."""
    with open(path, 'w') as handle:
        if fcntl:
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def install():
    """Copia propia y temporizador propio: cambiar el código de Atalaya no cambia al guardián."""
    if Path(__file__).resolve() != HOME:
        write(HOME, Path(__file__).read_bytes())
    os.chmod(HOME, 0o755)
    units = Path('/etc/systemd/system')
    write(units / 'atalaya-guardian.service',
          '[Unit]\nDescription=Guardián de Atalaya\n\n[Service]\nType=oneshot\nTimeoutStartSec=900\n'
          f'ExecStart=/usr/bin/python3 {HOME} ronda\n')
    write(units / 'atalaya-guardian.timer',
          '[Unit]\nDescription=Guardián de Atalaya\n\n[Timer]\nOnBootSec=3min\nOnUnitInactiveSec=1min\nAccuracySec=5s\n\n'
          '[Install]\nWantedBy=timers.target\n')
    for name in ('atalaya-guardian.service', 'atalaya-guardian.timer'):
        os.chmod(units / name, 0o644)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', '--now', 'atalaya-guardian.timer'], check=True)
    print('Guardián en marcha.')


def main(args):
    action, rest = (args or ['estado'])[0], args[1:]
    if action == 'instalar':
        return install()
    place = re.search(r'python3?\s+(\S+)/aprobaciones\.py', run(['systemctl', 'show', SERVICE, '-p', 'ExecStart'])[1])
    with alone():
        one = Guardian(root=place[1] if place else '/root')
        if action == 'ronda':
            one.round()
            one.shout()
        elif action == 'guardar':
            print(one.before(*rest[:1]))
        elif action == 'vigilar':
            one.watch(rest[0] if rest else 'a mano', ' '.join(rest[1:]))
        elif action == 'volver':
            target = rest[0] if rest else one.state['anterior']
            if not target or one.manifest(target) is None:
                raise SystemExit('Esa versión no está. Mira: guardian.py estado')
            one.restore(target, 'Pedido a mano')
        elif action == 'estado':
            one.report()
        else:
            raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
