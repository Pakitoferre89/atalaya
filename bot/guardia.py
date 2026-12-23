"""Lo que une a Atalaya con su guardián: le deja señales de vida y cuenta por Telegram lo que él ha hecho.

El guardián (guardian.py) es un programa aparte y no necesita nada de esto para trabajar.
"""
import contextlib
import html
import json
import threading

import historial

from . import fallos

EVERY = 60
TELL = dict(
    recuperado=('🟠 <b>El guardián ha recuperado Atalaya</b>', 'Ha vuelto a la versión anterior, que funcionaba. Tus datos y el historial no se han tocado.'),
    reinicio=('🟡 <b>El guardián ha reiniciado Atalaya</b>', 'No ha cambiado ninguna versión.'),
    sin_salida=('🔴 <b>El guardián no encontraba una versión que funcionara</b>', 'Ya responde otra vez.'))


class Guardia:
    beaten = 0

    def still_alive(self, now):
        """Señal de vida. Solo vale la del hilo principal: es el que puede quedarse colgado."""
        if now - self.beaten >= EVERY and threading.current_thread() is threading.main_thread():
            self.beaten = now
            with contextlib.suppress(OSError):          # con el disco lleno, el trabajo sigue
                historial.write_atomic(historial.folder() / 'latido.json', json.dumps(dict(hora=now)))

    def tell_guardian(self, now):
        """Cada recuperación, una sola vez. Lo que ya dijo él porque nadie más podía, no se repite."""
        path = historial.folder() / 'guardian-visto.json'
        seen = (fallos.load(path) or {}).get('vistos', [])
        news = [one for one in (fallos.load(historial.folder() / 'guardian.json') or {}).get('avisos', []) if one['id'] not in seen]
        for one in news:
            title, done = TELL.get(one['tipo'], ('', ''))
            if title and not one.get('dicho'):
                said = lambda text: html.escape(historial.redact(str(text), names=True))
                lines = [title, f"<b>Qué pasaba:</b> {said(one['motivo'])}"]
                if one.get('cambio') or one.get('ficheros'):
                    lines.append(f"<b>Desde el cambio:</b> {said(one.get('cambio') or 'sin nombre')} ({said(', '.join(one.get('ficheros', [])[:4]))})")
                lines.append(f'<b>Qué ha hecho:</b> {done}')
                if one['tipo'] == 'recuperado':
                    lines.append('<b>Qué queda:</b> ese cambio no se vuelve a instalar solo.')
                self.notify('\n'.join(lines), self.detail())
        if news:
            historial.write_atomic(path, json.dumps(dict(vistos=(seen + [one['id'] for one in news])[-60:])))
