"""Descarga una página pública y devuelve su texto. Corre aislado: solo alcanza la dirección que le dan.

No sigue redirecciones, no guarda nada, no ejecuta nada y no sabe nada de Atalaya. Lee una petición en JSON
por la entrada y escribe otro JSON. Quien decide a dónde se puede ir es el núcleo (bot/lector.py).
"""
import html.parser
import http.client
import json
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.parse
import zlib

KINDS = re.compile(r'(?:text/(?:html|plain|xml|markdown|csv)|application/(?:[\w.-]+\+)?(?:json|xml)|application/xhtml\+xml)$')
DROP = {'script', 'style', 'noscript', 'template', 'svg', 'iframe', 'object', 'select', 'button', 'form'}
VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'}
BLOCK = {'p', 'div', 'br', 'li', 'tr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'pre', 'table', 'section', 'article', 'dt', 'dd', 'ul', 'ol', 'blockquote', 'title'}
HIDDEN = re.compile(r'(?i)display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d])')
LINKS = 400


class Rechazado(Exception):
    """No se acepta lo que ha llegado, y se dice por qué."""


def clean(text):
    """Sin caracteres invisibles ni de los que cambian el orden de lectura."""
    return ''.join(c for c in text if c in '\n\t' or unicodedata.category(c) not in ('Cc', 'Cf', 'Co', 'Cn', 'Cs'))


class Page(html.parser.HTMLParser):
    """El texto que vería una persona, y sus enlaces."""

    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base, self.out, self.links, self.stack, self.link = base, [], [], [], None

    def handle_starttag(self, tag, attrs):
        attrs = {k: v or '' for k, v in attrs}
        if tag in BLOCK:
            self.out.append('\n')
        elif tag in ('td', 'th') and self.out and self.out[-1].strip():
            self.out.append(' | ')
        if tag in VOID:
            return
        gone = tag in DROP or 'hidden' in attrs or attrs.get('aria-hidden') == 'true' or bool(HIDDEN.search(attrs.get('style', '')))
        self.stack.append((tag, gone or bool(self.stack and self.stack[-1][1])))
        if tag == 'a' and not self.stack[-1][1]:
            self.link = [attrs.get('href', ''), len(self.out)]

    def handle_endtag(self, tag):
        if tag not in [name for name, _ in self.stack]:
            return
        while self.stack.pop()[0] != tag:
            pass
        if tag == 'a' and self.link:
            where = urllib.parse.urldefrag(urllib.parse.urljoin(self.base, self.link[0]))[0]
            name = ' '.join(''.join(self.out[self.link[1]:]).split())[:120]
            if where.startswith('https://') and len(self.links) < LINKS:
                self.links.append([clean(name), where[:500]])
            self.link = None
        if tag in BLOCK:
            self.out.append('\n')

    def handle_data(self, data):
        if not (self.stack and self.stack[-1][1]):
            self.out.append(data if any(name == 'pre' for name, _ in self.stack) else re.sub(r'\s+', ' ', data))

    def text(self):
        lines = (' '.join(line.split()) for line in ''.join(self.out).split('\n'))
        return '\n'.join(line for line in lines if line)


def body(answer, limit, seconds, clock=time.monotonic):
    """Lo que ha llegado, entero o nada: algo cortado podría parecer que no dice lo que sí dice."""
    if int(answer.headers.get('Content-Length') or 0) > limit:
        raise Rechazado('Es demasiado grande.')
    coding, until = (answer.headers.get('Content-Encoding') or 'identity').lower(), clock() + seconds
    if coding not in ('identity', 'gzip'):
        raise Rechazado('Viene con una compresión que no se admite.')
    unzip, out = zlib.decompressobj(31) if coding == 'gzip' else None, bytearray()
    while True:
        part = answer.read1(65536)
        if clock() > until:
            raise Rechazado('Lo que tarda es demasiado.')
        if not part:
            return bytes(out)
        out += unzip.decompress(part, limit + 1 - len(out)) if unzip else part
        if len(out) > limit:
            raise Rechazado('Es demasiado grande.')


def secure(ip, host, seconds):
    """Conecta con esa dirección y exige que demuestre ser ese sitio."""
    return ssl.create_default_context().wrap_socket(socket.create_connection((ip, 443), seconds), server_hostname=host)


def grab(ask, connect=secure):
    line = http.client.HTTPConnection(ask['host'], timeout=ask['seconds'])
    line.sock = connect(ask['ip'], ask['host'], ask['seconds'])
    try:
        line.request('GET', ask['path'], headers={'Host': ask['host'], 'User-Agent': 'atalaya', 'Accept-Encoding': 'identity',
                                                  'Accept': ask.get('acepta') or 'text/html, application/json, text/plain, application/xml;q=0.8'})
        answer = line.getresponse()
        kind = (answer.headers.get('Content-Type') or '').lower()
        found = dict(estado=answer.status, tipo=kind[:80], texto='', enlaces=[], sigue=(answer.headers.get('Location') or '')[:2000])
        if answer.status != 200:
            return found
        if not KINDS.match(kind.split(';')[0].strip()):
            raise Rechazado('No es un formato de texto.')
        charset = re.search(r'charset="?([\w-]+)', kind)
        raw = body(answer, ask['limit'], ask['seconds'])
    finally:
        line.close()
    try:
        text = raw.decode(charset[1] if charset else 'utf-8', 'replace')
    except LookupError:
        text = raw.decode('utf-8', 'replace')
    if 'html' in kind:
        page = Page(f"https://{ask['host']}{ask['path']}")
        page.feed(text)
        page.close()
        return dict(found, texto=clean(page.text()), enlaces=page.links)
    return dict(found, texto=clean(text))


if __name__ == '__main__':
    try:
        json.dump(grab(json.load(sys.stdin)), sys.stdout)
    except (Rechazado, OSError, http.client.HTTPException, ValueError, zlib.error) as exc:
        json.dump(dict(error=f'{exc}'[:200] if isinstance(exc, Rechazado) else type(exc).__name__), sys.stdout)
