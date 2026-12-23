"""Lo que Atalaya cambia en cada CT: qué, por qué, cuánto tardó, cómo acabó y cómo se recuperó.

Cada actuación escribe una línea antes de empezar y otra al acabar, en
/var/lib/atalaya/historial.jsonl. La que empieza y no acaba es un corte: recuperacion.py la
resuelve al volver, y mientras tanto ese CT no se toca.
"""
import contextlib
import datetime as dt
import json
import os
import re
import secrets
import time
from pathlib import Path

LIMIT = 4 * 1024 * 1024         # con más, lo viejo pasa a historial.1.jsonl
WAITING = 50                    # avisos sin entregar que se guardan
_unsaved = []                   # finales que no se han podido escribir (disco lleno): se reintentan


def folder():
    return Path(os.environ.get('ATALAYA_DATOS') or '/var/lib/atalaya')


def write_atomic(path, text):
    """El fichero queda entero, el viejo o el nuevo, aunque se vaya la luz a la mitad."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    half = path.with_name(path.name + '.a-medias')
    with os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w',
                   encoding='utf-8') as out:
        out.write(text)
        out.flush()
        os.fsync(out.fileno())
    os.replace(half, path)


@contextlib.contextmanager
def alone(name):
    """El bot y los parches de las 04:00 no escriben el mismo fichero a la vez."""
    try:
        import fcntl            # solo existe en Linux
    except ImportError:
        yield
        return
    folder().mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(folder() / (name + '.cerrojo'), 'w') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def redact(text, names=False):
    """Sin IP, correos, claves ni cadenas que parezcan un token.

    names: deja los nombres largos terminados en número (contenedores, snapshots), que hacen
    falta para entender el historial. Lo que sale hacia la IA va sin ellos."""
    def token(match):
        found = match.group(0)
        if names and re.fullmatch(r'[A-Za-z]+(?:[_-][A-Za-z]+)*[_-]?\d{1,14}', found):
            return found
        return '[token]' if re.search(r'\d', found) and re.search(r'[A-Za-z]', found) else found

    text = re.sub(r'eyJ[\w-]+\.[\w-]+\.[\w-]+', '[token]', text)
    text = re.sub(r'(?i)bearer\s+\S+', 'Bearer [oculto]', text)
    text = re.sub(r'://[^\s/@"\']+@', '://[oculto]@', text)
    text = re.sub(r'(?i)((?<![a-z])(?:[a-z0-9]+[_-])*(?:[a-z]*password|passwd|pwd|pass|passphrase|token|secret|credentials?|api[_-]?key|'
                  r'authorization|key)(?:[_-][a-z0-9]+)*)(["\']?\s*[:=]\s*["\']?)[^\s"\',;&]+', r'\1\2[oculto]', text)
    text = re.sub(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', '[correo]', text)
    text = re.sub(r'(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])',
                  lambda m: '[ip]' if '::' in m[0] or m[0].count(':') >= 5 else m[0], text)
    text = re.sub(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', '[ip]', text)
    text = re.sub(r'[A-Za-z0-9_+=-]{24,}', token, text)
    return text[:6000]


class Operation:
    """Una actuación en marcha. «changed» dice si ya se ha empezado a cambiar el CT."""

    def __init__(self, journal, ident, ct, kind):
        self.journal, self.id, self.ct, self.kind = journal, ident, ct, kind
        self.changed = self.closed = False

    def step(self, name, **data):
        self.journal.write(id=self.id, ct=self.ct, suceso='paso', paso=name, **data)
        self.changed = self.changed or name == 'cambio'

    def finish(self, result, text='', **data):
        self.journal.close(self.id, self.ct, result, text, **data)
        self.closed = True


class Journal:
    def __init__(self):
        self.path = folder() / 'historial.jsonl'
        self.written = lambda: None         # quien trabaje mucho rato seguido da aquí señales de vida

    # --- escribir -------------------------------------------------------------
    def write(self, **event):
        """Una línea al final, en el disco antes de seguir. Si no se puede, falla: sin registro
        no se empieza nada."""
        with alone('historial'):
            for old in list(_unsaved):
                self._append(old)
                _unsaved.remove(old)
            self._append(dict(hora=int(time.time()), **event))
        self.written()

    def _append(self, event):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        size = self.path.stat().st_size if self.path.exists() else 0
        if size > LIMIT:
            self._turn_page()
        torn = False
        if size:
            with open(self.path, 'rb') as before:
                before.seek(-1, os.SEEK_END)
                torn = before.read(1) != b'\n'       # la última línea quedó cortada por un apagón
        line = json.dumps(event, ensure_ascii=False).encode()
        with os.fdopen(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'ab') as out:
            out.write((b'\n' if torn else b'') + line + b'\n')
            out.flush()
            os.fsync(out.fileno())

    def _turn_page(self):
        """Lo viejo se aparta; lo que siga abierto se queda, que es lo que no se puede olvidar."""
        pending = {op['id'] for op in self.open()}
        keep = [e for e in self.events() if e['id'] in pending]
        write_atomic(self.path.with_name('historial.1.jsonl'),
                     self.path.read_text(encoding='utf-8', errors='replace'))
        write_atomic(self.path, ''.join(json.dumps(e, ensure_ascii=False) + '\n' for e in keep))

    def begin(self, ct, kind, who, reason='', **data):
        ident = secrets.token_hex(6)
        self.write(id=ident, ct=ct, suceso='inicio', tipo=kind, quien=who,
                   motivo=redact(str(reason), names=True)[:300], **data)
        return Operation(self, ident, ct, kind)

    def close(self, ident, ct, result, text='', **data):
        event = dict(id=ident, ct=ct, suceso='fin', resultado=result,
                     texto=redact(str(text), names=True)[:600], **data)
        try:
            self.write(**event)
        except OSError:
            _unsaved.append(dict(hora=int(time.time()), **event))

    def note(self, ct, kind, who, result, text='', **data):
        """Algo que empieza y acaba a la vez."""
        self.write(id=secrets.token_hex(6), ct=ct, suceso='fin', tipo=kind, quien=who, resultado=result,
                   texto=redact(str(text), names=True)[:300], **data)

    # --- leer -------------------------------------------------------------------
    def raw(self):
        try:
            return self.path.read_bytes()
        except FileNotFoundError:
            return b''

    def events(self):
        found = []
        for line in self.raw().split(b'\n'):
            with contextlib.suppress(ValueError):
                event = json.loads(line)
                if isinstance(event, dict) and 'id' in event and 'hora' in event:
                    found.append(event)
        return found + _unsaved

    def operations(self, ct=None):
        """Cada actuación entera, con sus pasos, por orden de comienzo."""
        found = {}
        for event in self.events():
            op = found.setdefault(event['id'], dict(id=event['id'], inicio=event['hora'], pasos=[]))
            if event.get('suceso') == 'paso':
                op['pasos'].append([event.get('paso'), event['hora']])
            elif event.get('suceso') == 'fin':
                op['fin'] = event['hora']
            op.update({k: v for k, v in event.items() if k not in ('id', 'hora', 'suceso', 'paso')})
        return [op for op in found.values() if ct is None or op.get('ct') == ct]

    def open(self):
        return [op for op in self.operations() if 'fin' not in op]

    def lines(self, ct=None, last=20):
        """El historial para leerlo en la consola."""
        out = []
        for op in self.operations(ct)[-last:]:
            when = dt.datetime.fromtimestamp(op['inicio']).strftime('%d/%m %H:%M')
            took = f" en {max(1, round((op['fin'] - op['inicio']) / 60))} min" \
                if 'fin' in op and op.get('resultado') != 'impedida' else ''
            detail = ' · '.join(filter(None, [
                op.get('motivo'), ', '.join(op.get('versiones') or [])[:200], op.get('texto'),
                op.get('recuperacion') and 'recuperación: ' + op['recuperacion']]))
            where = 'Todos los equipos' if op.get('ct') == '*' else f"CT {op.get('ct')}"
            out.append(f"{when} · {where} · {op.get('tipo', '?')} · {op.get('quien', '?')} · "
                       f"{op.get('resultado', 'SIN ACABAR')}{took}\n    {detail}")
        return out


class Outbox:
    """Avisos que tienen que llegar: se guardan antes de enviarlos y se borran al entregarlos."""

    def __init__(self):
        self.path = folder() / 'avisos.json'

    def read(self):
        try:
            found = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return []
        return found if isinstance(found, list) else []

    def put(self, text, **more):
        with alone('avisos'):
            items = self.read() + [dict(id=secrets.token_hex(6), texto=text, **more)]
            write_atomic(self.path, json.dumps(items[-WAITING:], ensure_ascii=False))

    def amend(self, ct, change):
        """Cambia el texto de lo que aún no se ha entregado de ese equipo."""
        with alone('avisos'):
            items = self.read()
            if any(item.get('cola') == ct for item in items):
                items = [dict(item, texto=change(item['texto'])) if item.get('cola') == ct else item for item in items]
                write_atomic(self.path, json.dumps(items, ensure_ascii=False))

    def flush(self, send):
        """Los entrega en orden. Si «send» falla, ese y los siguientes esperan."""
        for item in self.read():
            send(item)
            with alone('avisos'):
                left = [i for i in self.read() if i.get('id') != item.get('id')]
                write_atomic(self.path, json.dumps(left, ensure_ascii=False))
