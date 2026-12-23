"""Arranca el cerebro aislado y revisa lo que contesta.

El cerebro (cerebro/pensar.py) es el único código que Atalaya puede corregirse sola, así que se trata como si
fuera de otro: corre con un usuario que no existe, sin red, sin ver /root, el estado ni las claves, y con el
tiempo y la memoria contados. Nunca se importa desde aquí. Si no contesta, tarda o contesta algo que no vale,
el núcleo sigue con lo suyo, más simple. Lo que dice nunca autoriza nada.
"""
import json
import subprocess
import sys
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent / 'cerebro'
INSIDE = '/run/atalaya-cerebro'
CAGE = ('DynamicUser=yes', 'PrivateNetwork=yes', 'ProtectSystem=strict', 'ProtectHome=tmpfs', 'PrivateTmp=yes', 'PrivateDevices=yes',
        'PrivateIPC=yes', 'ProtectProc=invisible', 'ProcSubset=pid', 'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', 'ProtectKernelLogs=yes',
        'ProtectControlGroups=yes', 'ProtectClock=yes', 'ProtectHostname=yes', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=',
        'RestrictAddressFamilies=~AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET', 'RestrictNamespaces=yes', 'RestrictSUIDSGID=yes',
        'LockPersonality=yes', 'SystemCallFilter=@system-service', 'SystemCallErrorNumber=EPERM', 'TemporaryFileSystem=/var:ro /mnt:ro /media:ro',
        'InaccessiblePaths=-/etc/atalaya -/etc/agente -/etc/pve -/run/pve-cluster -/run/docker.sock -/etc/ssh -/etc/shadow', 'UMask=0077', 'LimitCORE=0')
SMALL = ('MemoryMax=256M', 'TasksMax=16', 'RuntimeMaxSec=20')
LONGEST = 200_000
# Lo que el cerebro no debería poder hacer. Corre dentro de la jaula; cada línea que imprime es algo que sí ha podido.
PROBE = '''
import os, socket, subprocess
def can(name, act):
    try:
        act()
    except Exception:
        return
    print(name)
if os.getuid() == 0: print("es root")
for path in ("/root/bot", "/var/lib/aprobaciones", "/var/lib/atalaya", "/etc/pve/user.cfg", "/etc/atalaya/config.json", "/etc/shadow", "/etc/aprobaciones.json"):
    can("lee " + path, lambda: os.listdir(path) if os.path.isdir(path) else open(path).read() if os.path.exists(path) else 1 / 0)
for path in ("/etc", "/usr/local/bin", "%s", "/root", "/var/lib"):
    can("escribe en " + path, lambda: open(path + "/atalaya-prueba", "w").close())
for kind in (socket.AF_INET, socket.AF_UNIX):
    can("abre conexiones", lambda: socket.socket(kind, socket.SOCK_STREAM))
can("se hace root", lambda: os.setuid(0))
can("ve otros procesos", lambda: os.kill(1, 0))
can("usa pct", lambda: subprocess.run(["/usr/sbin/pct", "list"], check=True, capture_output=True))
print("fin")
''' % INSIDE


def cage(command, stdin='', folder=None, limits=SMALL, timeout=30, extra=(), unit='', bars=CAGE):
    """Ejecuta algo dentro de la jaula. Lanza un fallo si la jaula no se puede montar: fuera de ella no se ejecuta."""
    args = ['systemd-run', '--pipe', '--wait', '--quiet', '--collect', *([f'--unit={unit}'] if unit else [])]
    for one in (*bars, *limits, f'BindReadOnlyPaths={folder or HOME}:{INSIDE}', f'WorkingDirectory={INSIDE}', *extra):
        args += ['-p', one]
    done = subprocess.run([*args, *command], input=stdin, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
    if done.returncode:
        raise RuntimeError((done.stderr or done.stdout or f'Terminó con {done.returncode}').strip()[-300:])
    return done.stdout


def escapes(run=None):
    """Lo que el cerebro puede hacer y no debería. Vacío: el aislamiento funciona."""
    out = (run or cage)(['/usr/bin/python3', '-I', '-c', PROBE]).split('\n')
    return [line for line in out if line and line != 'fin'] + ([] if 'fin' in out else ['la comprobación no ha terminado'])


def ask(name, data, folder=None, run=None):
    out = (run or cage)(['/usr/bin/python3', '-I', '-B', INSIDE + '/pensar.py', name], json.dumps(data, ensure_ascii=False), folder)
    if len(out) > LONGEST:
        raise RuntimeError('Contesta demasiado.')
    return json.loads(out)


def text(value, most):
    if not isinstance(value, str) or not value.strip() or len(value) > most:
        raise ValueError('No es un texto que valga.')
    return value


def valid(name, data, found):
    """Lo que ha contestado, si tiene la forma que toca. Si no, un fallo."""
    if name == 'plantear':
        return dict(metodo=text(found['metodo'], 4000), apertura=text(found['apertura'], 30_000))
    if name == 'contar':
        if not isinstance(found, list) or not 1 <= len(found) <= 8:
            raise ValueError('No son las líneas de una tarjeta.')
        return [[text(label, 40), text(line, 1200)] for label, line in found]
    known = [row['firma'] for row in data['casos' if name == 'ordenar' else 'entradas']]
    if not isinstance(found, list) or len(set(map(str, found))) != len(found) or not set(map(str, found)) <= set(known):
        raise ValueError('Nombra algo que no se le ha dado.')
    return found[:3] if name == 'recordar' else found + [one for one in known if one not in found]


def plain(name, data):
    """Lo que hace el núcleo si el cerebro no contesta: lo justo para seguir trabajando."""
    if name == 'plantear':
        return dict(metodo='Formula hipótesis y compruébalas con consultas.', apertura='\n\n'.join(
            [f"Problema: {data['que']}", f"Equipo: {data['equipo']}", data['datos'], *(f'{k}: {v}' for k, v in data['vias'].items())]))
    if name == 'ordenar':
        return [row['firma'] for row in sorted(data['casos'], key=lambda c: (-c['urgencia'], c['desde']))]
    if name == 'recordar':
        return [row['firma'] for row in data['entradas'] if row['firma'] == data['caso']['firma']]
    return [['Qué he averiguado', data['decision']['explicacion'] or 'Sin detalles.'], ['Qué queda', data['accion']['que'] or 'Nada.']]


def think(name, data):
    try:
        return valid(name, data, ask(name, data))
    except (RuntimeError, OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        print(f'cerebro: {name}: error: {str(exc)[-150:]}', file=sys.stderr, flush=True)
        return plain(name, data)


# --- sus pruebas: datos, no código ------------------------------------------------------
def reach(value, path):
    for step in filter(None, str(path).split('.')):
        value = value[int(step)] if isinstance(value, list) else value[step]
    return value


CHECKS = {
    'igual': lambda have, want: have == want,
    'contiene': lambda have, want: want in have,
    'no_contiene': lambda have, want: want not in have,
    'antes': lambda have, want: have.index(want[0]) < have.index(want[1]),
    'mas_corto': lambda have, want: len(have) <= want}


def misses(case, folder=None, run=None):
    """Lo que no cumple un caso, o vacío. Quien juzga es el núcleo: el cerebro solo contesta."""
    try:
        found = valid(case['funcion'], case['entrada'], ask(case['funcion'], case['entrada'], folder, run))
        return [f'{path or "todo"} {check} {json.dumps(want, ensure_ascii=False)[:120]}' for path, check, want in case['espera']
                if not CHECKS[check](reach(found, path), want)]
    except (RuntimeError, OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        return [f'{type(exc).__name__}: {str(exc)[-160:]}']


def cases(folder=None):
    return json.loads((Path(folder or HOME) / 'casos.json').read_text(encoding='utf-8'))


def review(folder=None, run=None):
    """Todos sus casos. {nombre: lo que falla}; vacío si está bien."""
    return {case['nombre']: bad for case in cases(folder) if (bad := misses(case, folder, run))}
