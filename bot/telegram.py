"""Hablar por Telegram: envíos, avisos pendientes de entregar, tarjetas gráficas y pulsaciones."""
import contextlib
import html
import importlib.util
import json
import re
import secrets
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import politicas
import recuperacion
from .comun import APPS, CFG, DEPLOY, FIXES, PLANNED, VALID, keyboard, market
from .sincronia import CHECKING, Cola
from .textos import reason

MARKS = {'🟢': 'good', '✅': 'good', '🟠': 'warn', '🟡': 'warn', '⚠': 'warn', '🔴': 'bad', '❌': 'bad',
         '⏳': 'info'}
DONE = '✅ Ya está al día: no hay que hacer nada.'
REPLACED = '✅ Hay un aviso más nuevo de esto: vale el otro.'
PICTOGRAMS = re.compile('[\U0001f000-\U0001faff\u2300-\u23ff\u2600-\u27bf\u2b00-\u2bff\ufe0f\u200d]')
DRAW = ('import io,json,sys; sys.path.insert(0, "/var/lib/infra/avisos/lib"); import tarjetas; '
        'out = io.BytesIO(); tarjetas.card(json.load(sys.stdin)).save(out, "PNG"); '
        'sys.stdout.buffer.write(out.getvalue())')


def plain(line):
    """(tono según su marca, texto sin etiquetas ni emojis)."""
    tone = next((tone for mark, tone in MARKS.items() if line.lstrip('<b>i ').startswith(mark)), '')
    text = html.unescape(re.sub(r'<[^>]+>', '', line)).replace('➜', '→')
    return tone, PICTOGRAMS.sub('', text).strip()


def picture_of(text):
    """El mismo mensaje, como datos para la tarjeta: título, tono y el resto línea a línea."""
    lines = text.strip().split('\n')
    tone, title = plain(lines[0])
    body = []
    for line in lines[1:] if len(title) <= 40 else lines:
        state, words = plain(line)
        if words or body and body[-1][2]:
            body.append([state, '<b>' in line, words])
        if state in ('good', 'warn') and words.startswith('Terminado'):
            tone = state
    while body and not body[-1][2]:
        body.pop()
    return dict(tone=tone or 'info', title=title, stamp=time.strftime('%d/%m · %H:%M'), body=body,
                foot='Atalaya')


def short_caption(text):
    """Pie de la imagen: el encabezado, lo que se pulsa o se copia y en qué estado está."""
    lines = [re.sub(r'</?blockquote[^>]*>', '', line) for line in text.split('\n') if line.strip()]
    wanted = [n for n, line in enumerate(lines)
              if n < 2 or '<a ' in line or re.search(r'\d+\.\d+\.\d+\.\d+', line)
              or line.lstrip().startswith(('⚠', '⏳', '✅', 'Cancelado', '<b>Confirma'))]
    size, kept = 0, set()
    for n in sorted(wanted, key=lambda n: (n >= 2 and '<a ' in lines[n], n)):   # el estado antes que los enlaces
        if size + len(lines[n]) + 1 <= 1024:
            size += len(lines[n]) + 1
            kept.add(n)
    return '\n'.join(lines[n] for n in sorted(kept))


def render_in_monitoring(art):
    """El nodo no tiene Pillow: se dibuja en el collector de Monitoring."""
    command = ('cd /opt/monitor-compose && exec docker compose exec -T collector python -c '
               + shlex.quote(DRAW))
    done = subprocess.run(['pct', 'exec', str(CFG['monitoring_ct']), '--', 'sh', '-c', command],
                          input=json.dumps(art).encode(), capture_output=True, timeout=60)
    if done.returncode or not done.stdout:
        raise RuntimeError('no se ha podido dibujar la tarjeta')
    return done.stdout


def illustrated(post, render, state, save, mode):
    """Envuelve el envío a Telegram: cada mensaje sale como tarjeta, o en texto si no se puede."""
    def send(method, body, files=None):
        under, qr = body.get('pie') or short_caption(body.get('text', '')), body.get('qr')      # los dos son nuestros, no de Telegram
        body = {key: value for key, value in body.items() if key not in ('pie', 'qr')}
        photos = state.setdefault('photos', [])
        editing = method == 'editMessageText' and body.get('message_id') in photos
        fresh = method == 'sendMessage' and (qr or mode == 'grafico'
                                             or mode == 'auto' and body['text'].startswith('🔴'))
        if not (editing or fresh):
            return post(method, body)
        text = body['text']
        keep = {key: body[key] for key in ('chat_id', 'message_id', 'reply_markup') if key in body}
        try:
            picture = {'photo': render(dict(picture_of(text), **({'qr': qr} if qr else {})))}
            if fresh:
                sent = post('sendPhoto', dict(keep, caption=under, parse_mode='HTML'), picture)
                if isinstance(sent, dict):
                    photos.append(sent.get('message_id'))
                    del photos[:-300]
                    save()
                return sent
            media = dict(type='photo', media='attach://photo', caption=under, parse_mode='HTML')
            return post('editMessageMedia', dict(keep, media=media), picture)
        except Exception as exc:        # la tarjeta es un adorno: el mensaje sale igual
            print('Tarjeta gráfica:', type(exc).__name__, getattr(exc, 'code', ''), file=sys.stderr, flush=True)
        if editing:
            return post('editMessageCaption', dict(keep, caption=text[:1024] if len(text) <= 1024
                                                   else under, parse_mode='HTML'))
        return post(method, body)
    return send


def load_alerts():
    """telegram-elite.py, para subir imágenes igual que él."""
    spec = importlib.util.spec_from_file_location('avisos', Path(__file__).resolve().parent.parent / 'telegram-elite.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bot(token):
    def post(method, body, files=None):
        kind, data = (load_alerts().multipart(body, files) if files
                      else ('application/json', json.dumps(body).encode()))
        request = urllib.request.Request(f'https://api.telegram.org/bot{token}/{method}', data,
                                         {'Content-Type': kind})
        with urllib.request.urlopen(request, timeout=65) as response:
            return json.load(response)['result']
    return post


def seen(link):
    return 'Ver PR' if '/pull/' in link else 'Ver cambios en GitHub'


class Telegram:
    def say(self, text, markup=None):
        self.said.append(text)
        body = dict(chat_id=self.user, text=text, parse_mode='HTML',
                    disable_web_page_preview=True)
        if markup:
            body['reply_markup'] = markup
        sent = self.post('sendMessage', body)
        return sent.get('message_id') if isinstance(sent, dict) else None

    def notify(self, text, markup=None, ct=None):
        """Un resultado: se guarda antes de enviarlo y, si Telegram no contesta, se repite."""
        self.said.append(text)
        self.outbox.put(text, **({'botones': markup} if markup else {}), **({'cola': ct} if ct else {}))
        self.deliver()

    def deliver(self, now=None):
        """Lo que falta por contar: los avisos guardados y los equipos bloqueados."""
        try:
            self.outbox.flush(self.send_saved)
            for ct, lock in self.policy.stored().items():
                if not lock.get('avisado'):
                    self.lock_card(ct, lock)
                    self.policy.told(ct)
        except OSError as exc:
            print(f'Avisos pendientes: {type(exc).__name__}', file=sys.stderr, flush=True)

    def send_saved(self, item):
        body = dict(chat_id=self.user, text=item['texto'], parse_mode='HTML')
        if item.get('botones'):
            body['reply_markup'] = item['botones']
        method = 'sendMessage'
        if item.get('mensaje'):
            method, body['message_id'] = 'editMessageText', item['mensaje']
        else:
            body['disable_web_page_preview'] = True
        try:
            sent = self.post(method, body)
            if item.get('cola') and isinstance(sent, dict) and CHECKING in item['texto']:
                Cola().update(item['cola'], mensaje=sent.get('message_id'), texto=item['texto'], botones=item.get('botones'))
        except urllib.error.HTTPError as exc:
            if exc.code != 400:
                raise
            if method == 'sendMessage':         # no le gusta el formato: sale en texto liso
                body.pop('parse_mode')
                self.post(method, dict(body, text=html.unescape(re.sub(r'<[^>]+>', '', item['texto']))))

    def lock_card(self, ct, lock):
        name = recuperacion.machine_name(self.node, ct) if str(ct).isdigit() else ''
        title = f'{html.escape(name)} (CT {ct})' if name else f'CT {ct}'
        kept = f"\nSnapshot guardado: {lock['snapshot']}." if lock.get('snapshot') else ''
        if ct == politicas.ALL:
            title = 'Todos los equipos'
        self.say(f"🔴 <b>{title}: bloqueado hasta que lo revises</b>\n"
                 f"{html.escape(str(lock.get('motivo', '')))}{kept}\n\nAtalaya no le aplicará nada, ni sola ni "
                 'con botón. Cuando esté bien, pulsa el botón.',
                 keyboard(('Ya lo he revisado', f"r:{ct}.{lock.get('desde', 0)}")))

    def edit(self, message, text, markup=None, sure=False):
        body = dict(chat_id=self.user, message_id=message, text=text, parse_mode='HTML')
        if markup:
            body['reply_markup'] = markup
        # La tarjeta es solo informativa: si Telegram la rechaza, la orden sigue.
        try:
            self.post('editMessageText', body)
        except OSError as exc:
            if sure and getattr(exc, 'code', None) != 400:
                self.outbox.put(text, mensaje=message, **({'botones': markup} if markup else {}))

    def offer(self, kind, target, text, now, button='Actualizar', link='', sure=False, **extra):
        ident = secrets.token_urlsafe(9)
        markup = keyboard((button, ('c:' if sure else 'a:') + ident), *([('Cancelar', 'x:' + ident)] if sure else []),
                          *([('Rechazar', 'q:' + ident)] if extra.get('pull') else []))
        if link:
            markup['inline_keyboard'].append([{'text': seen(link), 'url': link}])
        message = self.say(text, markup)
        self.withdraw(kind, target, REPLACED)
        self.state.setdefault('offers', {})[ident] = dict(kind=kind, target=target, text=text, made=now,
                                                          confirm=sure, message=message, **extra)
        self.save()

    def withdraw(self, kind, target, why=DONE):
        """Las tarjetas de algo que ya no está pendiente: dicen por qué y pierden el botón."""
        offers = self.state.get('offers', {})
        old = [i for i, o in offers.items() if (o['kind'], str(o['target'])) == (kind, str(target))]
        for offer in [offers.pop(ident) for ident in old]:
            if offer.get('message'):
                self.edit(offer['message'], offer['text'].split('\n\n⏰')[0] + '\n\n' + why)
        if old:
            self.save()

    def drain(self, now):
        """Atiende las pulsaciones que estuvieran esperando y dice si había alguna.

        Falla si no hay conexión con Telegram."""
        return bool(self.poll(now, wait=0))

    def poll(self, now, wait=50):
        with self.asking:       # Telegram no admite dos consultas a la vez
            updates = self.updates(wait)
        for update in updates:
            # Se guarda antes de actuar: un reinicio no repite la orden.
            self.state['offset'] = update['update_id'] + 1
            self.save()
            if 'callback_query' in update:
                self.pressed(update['callback_query'], now)
            else:
                self.command(update, now)
        return len(updates)

    def updates(self, wait):
        return self.post('getUpdates', {'offset': self.state.get('offset', 0), 'timeout': wait,
                                        'allowed_updates': ['callback_query', 'message']})

    def pressed(self, query, now):
        message = query.get('message', {})
        if query.get('from', {}).get('id') != self.user \
                or message.get('chat', {}).get('id') != self.user:
            return
        # Una pulsación que esperó a que acabara otra ya no admite respuesta (HTTP 400),
        # pero sigue valiendo.
        with contextlib.suppress(OSError):
            self.post('answerCallbackQuery', {'callback_query_id': query['id']})
        action, _, ident = query.get('data', '').partition(':')
        offer = self.state.get('offers', {}).get(ident)
        where = message.get('message_id')
        if action == 'n':               # «Todavía no»: vuelve la tarjeta del bloqueo
            return self.edit(where, '🔴 <b>Sigue bloqueado</b>\nCuando lo hayas revisado, pulsa el botón.',
                             keyboard(('Ya lo he revisado', 'r:' + ident)))
        if action == 'v':
            return self.ask_back(ident, now)
        if action in FIXES:
            return self.fix_pressed(action, ident, where, now)
        if action in ('r', 'R'):
            return self.reviewed(ident, where, sure=action == 'R')
        if not offer or now - offer['made'] > (PLANNED if 'at' in offer else VALID):
            self.edit(where, 'Este botón ya no vale. Si sigue pendiente, se volverá a avisar.')
            return
        if action == 'q' and offer.get('pull') and 'at' not in offer:
            return self.reject(ident, offer, where)
        if action == 'x':
            if 'pin' in offer:      # frenada: la misma no vuelve a programarse sola
                key = f"{offer['kind']}:{offer['target']}"
                self.state.setdefault('vetoed', {})[key] = offer['pin']
            del self.state['offers'][ident]
            self.save()
            self.edit(where, offer['text'] + '\n\nCancelado.')
        elif action == 'a':
            offer['confirm'] = True
            self.save()
            self.edit(where, offer['text'] + '\n\n⚠️ ' + self.warning(offer) + '\n<b>Confirma.</b>',
                      keyboard(('Confirmar', 'c:' + ident), ('Cancelar', 'x:' + ident)))
        elif action == 'c' and offer['confirm']:
            del self.state['offers'][ident]     # de un solo uso, antes de ejecutar
            self.save()
            self.run_offer(offer, where, now)

    def reviewed(self, ident, where, sure):
        """«Ya lo he revisado»: el equipo vuelve a recibir cambios."""
        ct, _, since = ident.partition('.')
        lock = self.policy.blocks().get(ct)
        if not lock or str(lock.get('desde', 0)) != since:
            return self.edit(where, 'Este botón ya no vale: ese bloqueo ya no está.')
        reason = html.escape(str(lock.get('motivo', '')))
        if not sure:
            return self.edit(where, f'⚠️ <b>¿Seguro que está bien?</b>\n{reason}\n\nAl confirmar, vuelve a '
                                    'recibir parches y versiones, también de noche.',
                             keyboard(('Confirmar', 'R:' + ident), ('Todavía no', 'n:' + ident)))
        self.unlock(ct)
        self.edit(where, f'✅ <b>Revisado</b>\n{reason}\n\nAtalaya vuelve a ocuparse de este equipo.')

    def unlock(self, ct, who='boton'):
        lock = self.policy.unblock(ct, who)
        keep = self.state.get('keep', [])
        if lock and lock.get('snapshot') in keep:       # ya caduca como los demás
            keep.remove(lock['snapshot'])
        self.state['scanned'] = 0
        self.save()
        return lock

    def warning(self, offer):
        if offer['kind'] in ('desplegar', 'etiqueta', 'base'):
            spec = DEPLOY.get(offer['target'], {})
            merge = 'Se integra la propuesta, se' if offer.get('pull') else 'Se'
            text = f'{merge} hace un snapshot y se reconstruye con Docker. La web se corta un momento.'
            if spec.get('market'):
                text += ' Comprueba que el mercado esté cerrado.'
        elif offer['kind'] == 'app':
            text = APPS.get(offer['target'], {}).get('warning', '')
        elif offer['kind'] == 'arreglo':
            text = 'Crea una rama y un PR en GitHub. No integra ni despliega nada.'
        elif offer['kind'] == 'reconstruir':
            text = ('Se hace un snapshot, se reconstruye con Docker y el servicio se reinicia. El '
                    'código no cambia.')
            if DEPLOY.get(offer['target'], {}).get('market'):
                text += ' Comprueba que el mercado esté cerrado.'
        elif offer['kind'] == 'imagen':
            text = 'Se hace un snapshot, se baja la imagen nueva y el servicio se reinicia.'
        elif offer['kind'] in ('plataforma', 'propias'):
            text = ('Se hace un snapshot y se cambian las imágenes: unos minutos sin paneles ni avisos. Si algo no '
                    'responde, Monitoring vuelve entero a como estaba.')
        elif offer['kind'] == 'sobra':
            text = ('Se hace un snapshot y se desinstalan. Si algo deja de funcionar, el equipo vuelve a como estaba. '
                    'Cualquiera de ellos se recupera con «apt install».')
        elif offer['kind'] == 'retroporte':
            text = ('Se hace un snapshot, se añade el repositorio oficial de backports solo para esos paquetes y se instalan. Si algo deja de '
                    'funcionar, el equipo vuelve a como estaba. Después podrás «Volver atrás».')
        elif offer['kind'] == 'sistema':
            text = ('Se hace un snapshot y se cambia el sistema entero: unos minutos sin servicio y un reinicio. Lo '
                    'que se guarde en el equipo mientras tanto se perdería si hay que volver atrás.')
        else:
            text = 'Se hace un snapshot antes y puede reiniciar el equipo.'
            if market(offer['target']):
                text += ' Comprueba que el mercado esté cerrado.'
        if offer['kind'] != 'arreglo':
            project = offer['kind'] in ('desplegar', 'reconstruir', 'imagen', 'etiqueta')
            note = self.database_note(self.offer_ct(offer))
            if project and note.startswith('Tiene'):
                note += ' Si hay que deshacer, la base no se restaura sola.'
            text += '\n' + html.escape(note)
        return text
