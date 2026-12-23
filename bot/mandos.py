"""Lo que se le puede escribir al bot: /estado, /pendientes, /pausar y /reanudar.

El bot hace las cosas de una en una y una actualización puede tardar muchos minutos. Mientras
tanto un hilo aparte (attend) mira si has escrito algo y contesta. Ese hilo solo lee, pone o quita
la pausa y responde: los botones esperan su turno y el estado del bot no lo toca.
"""
import contextlib
import datetime as dt
import html
import json
import re
import socket
import sys
import time

import historial
import politicas
from . import afectados, cobertura, fallos, vinculo
from .comun import APPS, CFG, PLANNED, VALID
from .textos import short

COMMANDS = dict(estado='Cómo está todo y qué se está haciendo',
                pendientes='Qué se aplicará, qué espera tu botón y qué está bloqueado',
                pausar='Nada automático durante un tiempo: /pausar 24h',
                reanudar='Quita la pausa',
                volver='Deshacer un cambio de las últimas 48 horas',
                app='Atalaya en el móvil: descarga y QR para vincularla')
KINDS = dict(parches='parches', app='actualización', imagen='imagen nueva', desplegar='despliegue',
             reconstruir='reconstrucción', etiqueta='imagen fijada', base='versión de la base de datos', prueba='prueba en un clon', alta='alta del agente',
             limpieza='limpieza de snapshots', plataforma='imágenes de Monitoring',
             sobra='quitar lo que sobra', propias='imágenes propias de Monitoring', sistema='versión de Debian', retroporte='backport de Debian', verificar='comprobación de copias', reversion='vuelta atrás')
RESULTS = {'hecho': '✅', 'deshecho': '↩️', 'revisar': '🔴'}
HOW = ('Escribe cuánto: <b>/pausar 24h</b>, /pausar 3h o /pausar 2d. Sin número son 24 horas, y como '
       'mucho 7 días.')
LOOK_EVERY = 5


def moment(when):
    return dt.datetime.fromtimestamp(when).strftime('%d/%m a las %H:%M')


def duration(text):
    """Segundos que pide «24h», «2d» o «5» (horas); None si no se entiende."""
    if not text.strip():
        return politicas.PAUSE
    found = re.fullmatch(r'(\d{1,4})\s*([hd]?)', text.strip().lower())
    seconds = int(found[1]) * (86400 if found[2] == 'd' else 3600) if found else 0
    return min(seconds, politicas.LONGEST) or None


class Mandos:
    # --- quién habla y qué pide ---------------------------------------------------
    def command(self, update, now):
        """Un mensaje escrito. Solo cuenta si es tuyo, en tu chat y nadie lo ha atendido ya."""
        message = update.get('message') or {}
        if message.get('from', {}).get('id') != self.user or message.get('chat', {}).get('id') != self.user:
            return
        found = re.fullmatch(r'/(\w+)(?:@\w+)?(?:\s+(.*))?', (message.get('text') or '').strip(), re.S)
        if not found or not self.claim(update['update_id']):
            return
        name, rest, markup, more = found[1].lower(), found[2] or '', None, {}
        if name == 'pausar':
            answer = self.pause(rest, now, min(now, message.get('date') or now))
        elif name == 'reanudar':
            answer = self.resume(now)
        elif name in ('estado', 'pendientes'):
            answer = (self.situation if name == 'estado' else self.awaiting)(now)
        elif name == 'volver':
            answer, markup = self.list_back(now)
        elif name == 'app':
            answer, markup, more = self.phone()
        else:
            answer = 'ℹ️ <b>Lo que puedes pedirme</b>\n' + '\n'.join(
                f'/{key} — {what}' for key, what in COMMANDS.items())
        body = dict(chat_id=self.user, text=answer, parse_mode='HTML', disable_web_page_preview=True,
                    pie=self.under(answer), **more, **({'reply_markup': markup} if markup else {}))
        try:
            self.post('sendMessage', body)      # sin say(): puede ser el otro hilo
        except OSError:
            if name in ('pausar', 'reanudar'):  # se ha hecho: tiene que saberse
                self.outbox.put(answer)

    def phone(self):
        """«/app»: la tarjeta con el QR. No lleva el código que se compara: quien cambiara el QR cambiaría los dos."""
        try:
            found = vinculo.look(CFG, self.node.run, f'Atalaya · {socket.gethostname()}')
            vinculo.ready(CFG, self.node.run)
        except (*politicas.ERRORS, ValueError) as exc:
            print('app:', exc, file=sys.stderr, flush=True)
            return '🟠 <b>Atalaya en el móvil</b>\nNo puedo preparar el QR: Monitoring no contesta. Vuelve a pedirlo en un rato.', None, {}
        check = '3. Compara el código que enseña con el que da «atalaya app» en la consola de tu servidor.\n' if found['codigo'] else ''
        text = ('📱 <b>Atalaya en el móvil</b>\n1. Instala la app con el botón «Descargar».\n'
                '2. Ábrela y escanea este QR. Si lo estás viendo en ese mismo móvil, guarda la imagen y elígela en la app.\n'
                f"{check}{'4' if check else '3'}. Entra con tu usuario de Grafana.\n\n"
                f"A mano: {found['url']}\nVersión {vinculo.version()} · Fuera de casa hace falta tu VPN o tu propio HTTPS."
                + (f"\n\n⚠️ {found['aviso']}" if found['aviso'] else ''))
        keys = dict(inline_keyboard=[[dict(text='Descargar', url=vinculo.DOWNLOAD), dict(text='Instrucciones', url=vinculo.HELP)]])
        return text, keys, {} if 'otra clave' in found['aviso'] else dict(qr=found['qr'])

    @staticmethod
    def under(text):
        """Bajo la imagen, el título y los mandos, que se pueden tocar: lo demás ya se lee en ella."""
        title, *rest = text.split('\n')
        return '\n'.join([title] + [line for line in rest if re.search(r'(?<![\w<])/[a-z]{4,}', line)])

    def claim(self, ident):
        """Cada mensaje lo atiende un solo hilo, una sola vez, también tras un reinicio."""
        path = historial.folder() / 'mandos.json'
        with self.claiming:
            if not self.claimed:
                with contextlib.suppress(OSError, ValueError, TypeError):
                    self.claimed.extend(json.loads(path.read_text(encoding='utf-8')))
            if ident in self.claimed:
                return False
            self.claimed.append(ident)
            del self.claimed[:-100]
            with contextlib.suppress(OSError):
                historial.write_atomic(path, json.dumps(self.claimed))
            return True

    def menu(self):
        """Los mandos en el menú «/» de tu chat."""
        self.post('setMyCommands', dict(
            commands=[dict(command=name, description=what) for name, what in COMMANDS.items()],
            scope=dict(type='chat', chat_id=self.user)))

    # --- mientras el bot trabaja ----------------------------------------------------
    def peek(self):
        """Contesta lo escrito sin tocar los botones, que siguen en la cola para el bot."""
        if not self.asking.acquire(blocking=False):
            return False                # el bot está libre y ya está escuchando él
        try:
            try:
                updates = self.updates(0)
            finally:
                self.asking.release()
            for update in updates:
                self.command(update, self.clock())
            return True
        except Exception as exc:        # este hilo no puede morirse
            print('mandos:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr, flush=True)
            return False

    def attend(self):
        while True:
            time.sleep(LOOK_EVERY if self.peek() else 2 * LOOK_EVERY)

    # --- la pausa -------------------------------------------------------------------
    def pause(self, text, now, since=None, who='telegram'):
        seconds = duration(text)
        if not seconds:
            return '🟠 <b>No he entendido cuánto tiempo</b>\n' + HOW
        until = (since or now) + seconds
        if until <= now:
            return f'🟠 <b>Esa pausa ya habría terminado</b>\nLa pediste para acabar el {moment(until)}.'
        try:
            self.policy.pause(until, who)
        except OSError as exc:
            return f'🔴 <b>No se ha podido poner la pausa</b>\n{html.escape(str(exc)[:200])}'
        busy = '\nLo que ya está en marcha se termina.' if self.under_way(now) else ''
        return (f'⏸ <b>En pausa hasta el {moment(until)}</b>\nNada se instala ni se prueba solo: ni parches, '
                f'ni versiones, ni agentes.{busy}\nSiguen los avisos, tus botones y las copias de cada noche.'
                '\n\nPara quitarla antes: /reanudar')

    def resume(self, now, who='telegram'):
        try:
            had = self.policy.resume(who)
        except OSError as exc:
            return f'🔴 <b>No se ha podido quitar la pausa</b>\n{html.escape(str(exc)[:200])}'
        text = '🟢 <b>Atalaya sigue</b>\nLo automático vuelve a su hora.' if had else \
            '🟢 <b>No había ninguna pausa</b>'
        if self.policy.blocks():
            text += '\n🔒 Lo bloqueado sigue bloqueado hasta que lo revises: /pendientes'
        return text

    def pause_watch(self, now):
        """Cuenta que la pausa ha terminado y prueba entonces lo que llegó durante ella."""
        until = self.policy.paused(now)
        if until == politicas.UNREADABLE:
            if not self.state.get('pause_unreadable'):
                self.state['pause_unreadable'] = True
                self.save()
                self.notify('🟠 <b>La pausa no se puede leer</b>\nEl fichero está dañado. Por si acaso, no se '
                            'aplica nada automático.\n\nPara seguir: /reanudar')
            return
        self.state.pop('pause_unreadable', None)
        if until:
            return
        if self.policy.over(now):
            self.notify('▶️ <b>La pausa ha terminado</b>\nLo automático vuelve a su hora.')
        waiting = self.state.pop('untried', None)
        if waiting:
            for key in waiting:
                self.state.get('seen', {}).pop(key, None)
            self.state['scanned'] = 0
            self.save()

    # --- preguntas ------------------------------------------------------------------
    def named(self):
        """{CT: (nombre, en marcha)}, o vacío si el nodo no contesta."""
        with contextlib.suppress(*politicas.ERRORS):
            rows = [line.split() for line in self.node.pct('list').splitlines()[1:]]
            return {int(row[0]): (row[-1], row[1] == 'running') for row in rows if row}
        return {}

    def under_way(self, now):
        try:
            return self.policy.journal.open()
        except OSError:
            return []

    @staticmethod
    def place(ct, names):
        if ct == politicas.ALL:
            return 'Todos los equipos'
        name = names.get(int(ct), ('',))[0] if str(ct).isdigit() else ''
        return f'{html.escape(name)} (CT {ct})' if name else f'CT {ct}'

    def on_hold(self, now):
        until = self.policy.paused(now)
        if not until:
            return ''
        return '⏸ <b>En pausa</b>: el fichero no se puede leer. /reanudar' if until == politicas.UNREADABLE \
            else f'⏸ <b>En pausa hasta el {moment(until)}</b>. /reanudar'

    def situation(self, now):
        names, locks, hold = self.named(), self.policy.blocks(), self.on_hold(now)
        lines = [hold] if hold else []
        if names:
            stopped = sum(not alive for _, alive in names.values())
            lines.append(f'🖥 {len(names) - stopped} en marcha · {stopped} parado{"" if stopped == 1 else "s"}')
        else:
            lines.append('🔴 No he podido preguntar al nodo por los equipos')
        for ct in locks:
            lines.append(f'🔒 {self.place(ct, names)}: bloqueado hasta que lo revises')
        try:
            fullest = {}
            for name, _, used in self.policy.usage(strict=False):
                fullest[name] = max(used, fullest.get(name, 0))
            lines.append('💾 ' + ' · '.join(f'{html.escape(n)} {used:.0f} %' for n, used in fullest.items()))
        except politicas.ERRORS:
            lines.append('🟠 No he podido leer el almacenamiento')
        doing = [f"⚙️ Ahora: {KINDS.get(op.get('tipo'), op.get('tipo'))} · {self.place(op.get('ct'), names)}, "
                 f"desde hace {max(1, round((now - op['inicio']) / 60))} min" for op in self.under_way(now)]
        lines += doing or ['⚙️ Ahora mismo no hace nada']
        lines += filter(None, [afectados.told(afectados.tally([row for ct in names for row in afectados.census(fallos.records(ct))])), cobertura.told(cobertura.Libro().data.get('cifras'))])
        lines += ['', '<b>Últimos cambios</b>'] + (self.latest_changes(names) or ['Ninguno todavía'])
        tone = '🟠' if hold or locks or not names else '🟢'
        return f'{tone} <b>Estado de Atalaya</b>\n' + '\n'.join(lines)

    def latest_changes(self, names):
        try:
            done = [op for op in self.policy.journal.operations() if op.get('tipo') in KINDS
                    and op['tipo'] not in ('prueba', 'limpieza', 'verificar')
                    and op.get('resultado') not in (None, 'impedida', 'sin cambios')]
        except OSError:
            return ['No se puede leer el historial']
        return [f"{RESULTS.get(op['resultado'], '•')} {moment(op['inicio'])} · {KINDS[op['tipo']]} · "
                f"{self.place(op.get('ct'), names)}: {html.escape(op['resultado'])}" for op in done[:-4:-1]]

    def awaiting(self, now):
        names, hold = self.named(), self.on_hold(now)
        scheduled, buttons = [], []
        for offer in list(self.state.get('offers', {}).values()):
            if now - offer['made'] > (PLANNED if 'at' in offer else VALID):
                continue
            what = html.escape(self.titled(offer, names))
            if 'at' in offer:
                scheduled.append((offer['at'], f"⏰ {moment(offer['at'])} · {what}"))
            elif not self.finished(offer):      # quizá se hizo a mano y el repaso aún no ha pasado
                buttons.append(f'👆 {what}')
        blocked = [f"🔒 {self.place(ct, names)}: {html.escape(str(lock.get('motivo', ''))[:200])}"
                   for ct, lock in self.policy.blocks().items()]
        parts = [hold] if hold else []
        for title, rows in (('Se aplicará solo', [text for _, text in sorted(scheduled)]),
                            ('Espera tu botón', buttons), ('Bloqueado hasta que lo revises', blocked)):
            if rows:
                more = [f'… y {len(rows) - 12} más'] if len(rows) > 12 else []
                parts.append('\n'.join([f'<b>{title}</b>'] + rows[:12] + more))
        tone = '🟠' if blocked else '🔵' if scheduled or buttons else '🟢'
        shares = '\n\n<b>Fallos graves: quién los quita</b>\n' + '\n'.join(self.shares()) if self.shares() else ''
        return (f'{tone} <b>Pendiente</b>\n' + '\n\n'.join(parts) if scheduled or buttons or blocked else
                '🟢 <b>No hay nada pendiente</b>' + ('\n' + hold if hold else '')) + shares

    def titled(self, offer, names):
        kind, (name, _, image) = offer['kind'], str(offer['target']).partition('|')
        if kind == 'parches':
            return f"Parches · {names.get(int(name), ('CT ' + name,))[0] if name.isdigit() else name}"
        if kind == 'sobra':
            return f"Quitar lo que sobra · {names.get(int(name), ('CT ' + name,))[0]}"
        if kind == 'retroporte':
            return f"Backport de {image} · {names.get(int(name), ('CT ' + name,))[0]}"
        if kind == 'sistema':
            return f"Cambio de Debian · {names.get(int(name), ('CT ' + name,))[0]}"
        if kind == 'reversion':
            ct = offer['ct']
            return f"Volver atrás · {names.get(ct, (f'CT {ct}',))[0]}"
        if kind == 'app':
            pin = f" {offer['pin']}" if offer.get('pin') else ''
            return APPS.get(name, {}).get('title', name) + pin
        if kind == 'propias':
            return 'Monitoring · imágenes propias'
        if kind == 'plataforma':
            return 'Monitoring · ' + ('imágenes' if name == 'monitoring' else name)
        if kind == 'imagen':
            return f'{image} · {short(name)}'
        return {'desplegar': 'Desplegar ', 'etiqueta': 'Imagen fijada de ', 'base': 'Base de datos de ', 'reconstruir': 'Reconstruir ',
                'arreglo': 'Proponer arreglo de '}.get(kind, '') + short(name)
