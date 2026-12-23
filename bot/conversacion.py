"""Una investigación a medias, guardada para seguir donde estaba: un límite de la IA o un reinicio no la tiran.

Solo vale un día, con la misma manera de investigar y si nada de lo que se investiga ha cambiado.
"""
import base64
import gzip
import hashlib
import json

import historial

from .mecanico import METHOD

LASTS, KEEP = 86400, 6


def path(case):
    return historial.folder() / 'conversaciones' / (hashlib.sha256(case['firma'].encode()).hexdigest()[:24] + '.json')


def keep(case, state, now):
    body = json.dumps(dict(estado=state, circunstancias=case['al_empezar'], metodo=METHOD, hora=int(now)), ensure_ascii=False).encode()
    historial.write_atomic(path(case), base64.b64encode(gzip.compress(body, 5)).decode())
    for old in sorted(path(case).parent.glob('*.json'), key=lambda f: f.stat().st_mtime)[:-KEEP]:
        old.unlink(missing_ok=True)


def take(case, circumstances, now):
    """La conversación, si todavía sirve."""
    try:
        found = json.loads(gzip.decompress(base64.b64decode(path(case).read_text(encoding='utf-8'))))
        good = found['metodo'] == METHOD and now - found['hora'] < LASTS and found['circunstancias'] == circumstances
    except (OSError, EOFError, ValueError, KeyError, TypeError):
        return None
    return found['estado'] if good else None


def drop(case):
    path(case).unlink(missing_ok=True)
