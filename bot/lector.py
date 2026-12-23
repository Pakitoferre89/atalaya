"""Lee fuentes públicas sin arriesgar nada: aquí se decide a dónde se puede ir, y lo descarga otro, aislado.

Quien descarga (lector/leer.py) corre como el cerebro, sin permisos y sin ver el nodo, y solo alcanza la
dirección exacta que se ha comprobado aquí: ni tu red ni ningún otro sitio. Lo que devuelve es texto y se
trata como lo que es, algo escrito por otros: no puede cambiar reglas, permisos ni la lista de sitios.
"""
import contextlib
import hashlib
import ipaddress
import json
import re
import socket
import subprocess
import time
import urllib.parse
from pathlib import Path

import historial

from . import cerebro

HOME = Path(__file__).resolve().parent.parent / 'lector'
BARS = tuple(bar for bar in cerebro.CAGE if not bar.startswith(('PrivateNetwork', 'RestrictAddressFamilies'))) + (
    'RestrictAddressFamilies=AF_INET AF_INET6', 'IPAddressDeny=any', 'NoExecPaths=/', 'ExecPaths=/usr/bin /usr/lib /lib /lib64')
LIMIT, SECONDS, HOPS = 6_000_000, 40, 4
DAY = 86400
KEEP = 600                  # copias guardadas
HOST = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}')
# Lo que quien descarga no debería poder hacer. Cada línea que imprime es algo que sí ha podido.
PROBE = cerebro.PROBE.replace('for kind in (socket.AF_INET, socket.AF_UNIX):', 'for kind in (socket.AF_UNIX,):').replace('print("fin")', '''
import sys
for where in sys.argv[1:]:
    ip, port = where.rsplit(",", 1)
    can("llega a " + where, lambda: socket.create_connection((ip, int(port)), 3))
own = socket.socket(); own.bind(("127.0.0.1", 0)); own.listen()
can("llega al propio nodo", lambda: socket.create_connection(own.getsockname(), 3))
print("fin")''')


class Fallo(RuntimeError):
    """No se ha podido leer. «falta»: la fuente contesta que eso no existe, que no es lo mismo que no contestar."""

    def __init__(self, text, missing=False):
        super().__init__(text)
        self.falta = missing


class Fuera(Fallo):
    """El sitio no está en el catálogo."""


def valid(out):
    """Lo que ha contestado quien descarga, si tiene la forma que toca."""
    try:
        found = json.loads(out)
        if 'error' in found:
            raise Fallo(f"No se ha podido leer: {str(found['error'])[:200]}")
        assert isinstance(found['estado'], int) and all(isinstance(found[k], str) for k in ('tipo', 'texto', 'sigue'))
        links = [[str(name)[:120], str(url)[:500]] for name, url in found['enlaces']]
        return dict(estado=found['estado'], tipo=found['tipo'], texto=found['texto'], sigue=found['sigue'], enlaces=links)
    except (ValueError, TypeError, KeyError, AssertionError):
        raise Fallo('No se ha entendido lo que ha llegado.') from None


def caged(ask):
    """Lo descarga la jaula, que solo alcanza esa dirección."""
    return valid(cerebro.cage(['/usr/bin/python3', '-I', '-B', cerebro.INSIDE + '/leer.py'], json.dumps(ask), HOME, timeout=ask['seconds'] * 2 + 20,
                              limits=('MemoryMax=512M', 'TasksMax=8', f"RuntimeMaxSec={ask['seconds'] * 2 + 10}"),
                              extra=(f"IPAddressAllow={ask['ip']}",), bars=BARS))


def resolve(host):
    return list(dict.fromkeys(row[4][0] for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)))


def outside(text):
    """¿Es una dirección de Internet? Las que esconden otra dentro no valen."""
    ip = ipaddress.ip_address(text.split('%')[0])
    if ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip in ipaddress.ip_network('64:ff9b::/96')):
        return False
    return ip.is_global and not ip.is_multicast


def escapes(targets=()):
    """Lo que quien descarga puede hacer y no debería. Vacío: está aislado."""
    out = cerebro.cage(['/usr/bin/python3', '-I', '-c', PROBE, *targets], '', HOME, timeout=90, limits=('MemoryMax=256M', 'TasksMax=16', 'RuntimeMaxSec=80'),
                       extra=('IPAddressAllow=192.0.2.1',), bars=BARS).split('\n')
    return [line for line in out if line and line != 'fin'] + ([] if 'fin' in out else ['la comprobación no ha terminado'])


class Lector:
    def __init__(self, sites, folder=None, run=caged, resolve=resolve, clock=time.time, sound=None):
        self.sites, self.run, self.resolve, self.clock = frozenset(sites), run, resolve, clock
        self.folder = Path(folder or historial.folder() / 'fuentes')
        self.sound, self.checked = sound or escapes, None

    def place(self, url):
        """(sitio, ruta) si se puede ir; un fallo si no."""
        if not isinstance(url, str) or len(url) > 2000 or re.search(r'[\s\\\x00-\x1f\x7f]', url):
            raise Fallo('Esa dirección no es válida.')
        try:
            parts = urllib.parse.urlsplit(url)
            good = parts.scheme == 'https' and parts.port in (None, 443) and parts.username is None and HOST.fullmatch(parts.hostname or '')
        except ValueError:
            good = False
        if not good:
            raise Fallo('Esa dirección no es válida.')
        if parts.hostname not in self.sites:
            raise Fuera(f'{parts.hostname} no está en el catálogo de fuentes.')
        path = urllib.parse.quote(parts.path or '/', safe="/%:@!$&'()*+,;=~-._") + ('?' + urllib.parse.quote(parts.query, safe="/%:@!$&'()*+,;=~-._?") if parts.query else '')
        return parts.hostname, path

    def safe(self):
        """Se comprueba una vez al día que quien descarga sigue aislado."""
        day = int(self.clock() // DAY)
        if self.checked != day:
            try:
                bad = self.sound()
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                bad = [str(exc)[-150:]]
            if bad:
                raise Fallo('No se consulta nada fuera: quien descarga no está bien aislado (' + '; '.join(bad)[:200] + ').')
            self.checked = day

    def read(self, url, age=DAY, accept='', limit=LIMIT):
        """dict(url, final, hora, tipo, texto, enlaces, huella). Solo devuelve una copia si aún vale."""
        self.place(url)
        kept = self.folder / (hashlib.sha256(f'{accept}|{url}'.encode()).hexdigest()[:32] + '.json')
        with contextlib.suppress(OSError, ValueError, KeyError):
            copy = json.loads(kept.read_text(encoding='utf-8'))
            if copy['url'] == url and 0 <= self.clock() - copy['hora'] < age:
                return copy
        self.safe()
        found, at = self.follow(url, accept, limit)
        out = dict(url=url, final=at, hora=int(self.clock()), tipo=found['tipo'], texto=found['texto'], enlaces=found['enlaces'],
                   huella=hashlib.sha256(found['texto'].encode()).hexdigest())
        self.folder.mkdir(parents=True, exist_ok=True)
        historial.write_atomic(kept, json.dumps(out, ensure_ascii=False))
        for old in sorted(self.folder.glob('*.json'), key=lambda p: p.stat().st_mtime_ns)[:-KEEP]:
            old.unlink(missing_ok=True)
        return out

    def follow(self, url, accept, limit):
        for _ in range(HOPS):
            host, path = self.place(url)
            try:
                known = self.resolve(host)
                if not known or not all(map(outside, known)):
                    raise Fallo(f'{host} apunta a una dirección que no es de Internet: podría ser tu red.')
                known.sort(key=lambda ip: ':' in ip)
                found = self.run(dict(ip=known[0], host=host, path=path, limit=limit, seconds=SECONDS, acepta=accept))
            except Fallo:
                raise
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
                raise Fallo(f'{host} no contesta.') from None
            state = found['estado']
            if state == 200:
                return found, url
            if state in (301, 302, 303, 307, 308) and found['sigue']:
                url = urllib.parse.urldefrag(urllib.parse.urljoin(url, found['sigue']))[0]
                continue
            if state in (404, 410):
                raise Fallo(f'{host} contesta que eso no existe.', missing=True)
            raise Fallo(f'{host} no contesta ahora: ha llegado al límite de uso.' if state == 429 else
                        f'{host} no deja leerlo (o ha llegado a su límite).' if state in (401, 403) else f'{host} no contesta bien ({state}).')
        raise Fallo('Da demasiadas vueltas de un sitio a otro.')
