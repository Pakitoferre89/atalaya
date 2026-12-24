"""Vincular la app del móvil: qué lleva el QR y el código con el que se comprueba que el servidor es el tuyo.

El QR lleva la dirección, un nombre y la huella de la clave pública. Nada de eso es secreto ni da acceso: para entrar
hace falta tu usuario de Grafana. El código sale del certificado instalado, no de quien conteste en la red.
"""
import base64
import hashlib
import shlex
import socket
import ssl
from pathlib import Path
from urllib.parse import quote, urlsplit

import ajustes

REPO = 'https://github.com/Pakitoferre89/atalaya'
DOWNLOAD = REPO + '/releases/latest/download/Atalaya.apk'
HELP = REPO + '/blob/main/GUIA.md#la-app-de-android'
SEGNO = 'segno==1.6.6 --hash=sha256:28c7d081ed0cf935e0411293a465efd4d500704072cdb039778a2ab8736190c7'
CERTIFICATE = '/opt/monitor-compose/runtime/tls/monitor.crt'
LIB = '/var/lib/infra/avisos/lib'               # la misma carpeta que las tarjetas, dentro del collector
LETTERS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'     # sin I, L, O ni U: no se confunden al leerlas
TERMINAL = ('import sys; sys.path.insert(0, %r); import segno; '
            'segno.make(sys.argv[1], error="m", micro=False).terminal(compact=True, border=2)' % LIB)
HAVE = 'import sys; sys.path.insert(0, %r); import segno; sys.exit(segno.__version__ != %r)' % (LIB, SEGNO.split()[0][7:])


def version():
    with open(Path(__file__).resolve().parent.parent / 'VERSION', encoding='ascii') as f:
        return f.read().strip()


# --- la clave del servidor --------------------------------------------------------------
def pieces(data, at, end):
    """Lo que hay dentro de un trozo DER: (tipo, comienzo del trozo, comienzo del contenido, final)."""
    while at < end:
        size, body = data[at + 1], at + 2
        if size & 0x80:
            body += size & 0x7f
            size = int.from_bytes(data[at + 2:body], 'big')
        if body + size > end:
            raise ValueError('certificado cortado')
        yield data[at], at, body, body + size
        at = body + size


def fingerprint(pem):
    """SHA-256 de la clave pública (SPKI): no cambia al renovar el certificado con la misma clave."""
    try:
        data = ssl.PEM_cert_to_DER_cert(pem.strip())
        whole = next(pieces(data, 0, len(data)))
        body = next(pieces(data, *whole[2:]))
        fields = [p for p in pieces(data, *body[2:]) if p[0] != 0xA0]     # la versión, si la lleva
        return hashlib.sha256(data[fields[5][1]:fields[5][3]]).digest()
    except (ValueError, IndexError, StopIteration):
        return None


def code(digest):
    """El que se compara a ojo, igual que lo calcula la app."""
    bits = int.from_bytes(digest[:8], 'big') >> 4
    text = ''.join(LETTERS[bits >> 55 - 5 * n & 31] for n in range(12))
    return '-'.join(text[n:n + 4] for n in (0, 4, 8))


def link(url, name, digest):
    text = f"atalaya:1?d={quote(urlsplit(url).netloc, safe='')}&n={quote(name[:32], safe='')}"
    return text + ('&k=' + base64.urlsafe_b64encode(digest).decode().rstrip('=') if digest else '')


def installed(cfg, run):
    return run(cfg['monitoring_ct'], 'cat', CERTIFICATE)


def presented(url):
    """(certificado que enseña esa dirección, si lo firma una autoridad pública). Sin respuesta, («», False)."""
    parts = urlsplit(url)
    at = (parts.hostname, parts.port or 443)
    for public in (True, False):
        context = ssl.create_default_context()
        if not public:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE      # solo se mira cuál es
        try:
            with socket.create_connection(at, timeout=6) as raw, context.wrap_socket(raw, server_hostname=at[0]) as s:
                return ssl.DER_cert_to_PEM_cert(s.getpeercert(True)), public
        except ssl.SSLCertVerificationError:
            continue
        except OSError:
            break
    return '', False


def look(cfg, run, name):
    """Todo lo que hace falta para vincular un móvil. «codigo» vacío: certificado público, no hay nada que comparar."""
    url = ajustes.grafana(cfg)
    shown, public = presented(url)
    if public:
        return dict(url=url, qr=link(url, name, None), codigo='', aviso='')
    mine = fingerprint(installed(cfg, run))
    if not mine:
        raise RuntimeError('no se ha podido leer el certificado de Monitoring')
    warn = 'Ahora mismo no contesta: comprueba que Monitoring está en marcha.' if not shown else \
        '' if fingerprint(shown) == mine else 'En esa dirección contesta otra clave, que no es la instalada. No vincules ningún móvil hasta saber por qué.'
    return dict(url=url, qr=link(url, name, mine), codigo=code(mine), aviso=warn)


# --- dibujarlo --------------------------------------------------------------------------
def collector(*command):
    return ('sh', '-c', 'cd /opt/monitor-compose && exec docker compose exec -T collector ' + ' '.join(map(shlex.quote, command)))


# La imagen no lleva «pip», para que no cuente sus fallos: se usa el que Python trae guardado, sin instalarlo.
PIP = '''python "$(python -c "import ensurepip, pathlib; print(next(pathlib.Path(ensurepip.__file__).parent.glob('_bundled/pip-*.whl')))")/pip"'''


def ready(cfg, run):
    """La pieza que dibuja el QR, con su versión y su suma fijadas. Se instala una vez, donde las tarjetas."""
    ct = cfg['monitoring_ct']
    install = f"printf '%s\\n' {shlex.quote(SEGNO)} | {PIP} install --disable-pip-version-check --no-cache-dir -q --no-deps --require-hashes --upgrade --target {LIB} -r /dev/stdin"
    run(ct, *collector('sh', '-c', f'mkdir -p {LIB} && (python -c {shlex.quote(HAVE)} 2>/dev/null || {install})'))


def terminal(cfg, run, text):
    ready(cfg, run)
    return run(cfg['monitoring_ct'], *collector('python', '-c', TERMINAL, text))
